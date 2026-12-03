package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"log/slog"
	"time"
)

// searchIndex is a PostgreSQL index built after migrations, concurrently,
// so an upgrade never blocks writes to a large users or logs table for the
// length of the build. Definitions are constants; nothing here is caller
// input.
type searchIndex struct {
	name string
	def  string // the part after "ON"
}

// searchIndexes serve user search, the console's connection filter and log
// search by user and application. Each must match the expression its query
// uses exactly (userquery.go, logsearch).
var searchIndexes = []searchIndex{
	// The default users list: ORDER BY last_login DESC (missing last) and
	// user_id in byte order, as queryBuilder.orderBy writes it.
	{"users_default_order", `users (tenant_id, (CASE WHEN last_login IS NULL THEN 0 ELSE 1 END) DESC, last_login DESC, user_id COLLATE "C")`},
	// Exact and prefix matches: LOWER(col) = ? and LOWER(col) LIKE 'x%'.
	// text_pattern_ops serves both under any database collation.
	{"users_search_email", `users (tenant_id, LOWER(email) text_pattern_ops)`},
	{"users_search_username", `users (tenant_id, LOWER(username) text_pattern_ops)`},
	{"users_search_name", `users (tenant_id, LOWER(name) text_pattern_ops)`},
	{"users_search_nickname", `users (tenant_id, LOWER(nickname) text_pattern_ops)`},
	{"users_search_given_name", `users (tenant_id, LOWER(given_name) text_pattern_ops)`},
	{"users_search_family_name", `users (tenant_id, LOWER(family_name) text_pattern_ops)`},
	// Identity terms: the containment prefilter in queryBuilder.identity.
	{"users_identities", `users USING gin ((CAST(LOWER(identities) AS jsonb)) jsonb_path_ops)`},
	// Log search by user name and application name: = and prefix LIKE on
	// COALESCE(field, '') COLLATE "C", as logsearch.SQL writes it.
	{"tenant_logs_user_name", `tenant_logs (tenant_id, (COALESCE(CAST(searchable_body AS jsonb) ->> 'user_name', '') COLLATE "C"))`},
	{"tenant_logs_client_name", `tenant_logs (tenant_id, (COALESCE(CAST(searchable_body AS jsonb) ->> 'client_name', '') COLLATE "C"))`},
}

// trigramIndexes serve contains and suffix matches (LIKE '%x%', the bare
// term's email:*@t) when pg_trgm is available.
var trigramIndexes = []searchIndex{
	{"users_trgm_email", `users USING gin (LOWER(email) gin_trgm_ops)`},
	{"users_trgm_name", `users USING gin (LOWER(name) gin_trgm_ops)`},
}

// ensureSearchIndexes builds missing search indexes on PostgreSQL. It runs
// after every Migrate and is cheap once they exist. An index left invalid
// by an interrupted build is dropped and rebuilt. pg_trgm is used when
// installed, installed when the server offers it and the role may, and
// otherwise skipped: only contains searches then stay sequential.
func (s *Store) ensureSearchIndexes(ctx context.Context) error {
	if s.d.name != "postgres" {
		return nil
	}
	unlock, err := s.lockIndexBuild(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	for _, ix := range searchIndexes {
		if err := s.buildIndex(ctx, ix); err != nil {
			return err
		}
	}
	ok, err := s.trigramReady(ctx)
	if err != nil || !ok {
		return err
	}
	for _, ix := range trigramIndexes {
		if err := s.buildIndex(ctx, ix); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) buildIndex(ctx context.Context, ix searchIndex) error {
	var valid sql.NullBool
	err := s.db.QueryRowContext(ctx, `SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND c.relname = $1`, ix.name).Scan(&valid)
	switch {
	case err == nil && valid.Bool:
		return nil
	case err == nil:
		if _, err := s.db.ExecContext(ctx, `DROP INDEX CONCURRENTLY IF EXISTS `+ix.name); err != nil {
			return fmt.Errorf("sqlstore: drop invalid index %s: %w", ix.name, err)
		}
	case err != sql.ErrNoRows:
		return fmt.Errorf("sqlstore: inspect index %s: %w", ix.name, err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE INDEX CONCURRENTLY IF NOT EXISTS `+ix.name+` ON `+ix.def); err != nil {
		return fmt.Errorf("sqlstore: build index %s: %w", ix.name, err)
	}
	return nil
}

// trigramReady reports whether pg_trgm is installed, installing it when
// the server offers it. Lacking it, or the privilege, is not an error.
func (s *Store) trigramReady(ctx context.Context) (bool, error) {
	var installed, available int
	if err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM pg_extension WHERE extname = 'pg_trgm'),
		(SELECT COUNT(*) FROM pg_available_extensions WHERE name = 'pg_trgm')`).Scan(&installed, &available); err != nil {
		return false, fmt.Errorf("sqlstore: inspect pg_trgm: %w", err)
	}
	if installed > 0 {
		return true, nil
	}
	if available == 0 {
		slog.Info("sqlstore: pg_trgm is not available on this PostgreSQL server; contains searches on users run without an index")
		return false, nil
	}
	if _, err := s.db.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS pg_trgm`); err != nil {
		slog.Info("sqlstore: could not install pg_trgm; contains searches on users run without an index. "+
			"A database owner can run CREATE EXTENSION pg_trgm to enable it", "err", err)
		return false, nil
	}
	return true, nil
}

// indexBuildLock is the advisory lock key of index builds (the migration
// lock is 7347209).
const indexBuildLock = 7347210

// lockIndexBuild serializes index builds across servers starting together.
// It polls pg_try_advisory_lock instead of blocking in pg_advisory_lock: a
// server blocked in that call has a statement in progress, which a
// concurrent CREATE INDEX CONCURRENTLY waits for, so the two would deadlock.
func (s *Store) lockIndexBuild(ctx context.Context) (func(), error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	for {
		var got bool
		if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, indexBuildLock).Scan(&got); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("sqlstore: index build lock: %w", err)
		}
		if got {
			break
		}
		select {
		case <-ctx.Done():
			_ = conn.Close()
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return func() {
		if _, err := conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, indexBuildLock); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn }) // closing releases it server-side
		}
		_ = conn.Close()
	}, nil
}
