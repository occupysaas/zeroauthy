// Package sqlstore implements store.Store over database/sql for SQLite,
// PostgreSQL and MySQL.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	_ "modernc.org/sqlite"             // registers the "sqlite" driver

	"github.com/zeroauthy/zeroauthy/internal/store"
)

type querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// Store implements store.Store over database/sql. A Store either wraps the
// pool or, inside atomic/WithTx, one transaction.
type Store struct {
	db *sql.DB
	q  querier
	tx *sql.Tx
	d  dialect
	st *txState // shared by every Store bound to tx; nil outside one
	// orgLimits is shared by the pool Store and every transaction Store; nil
	// (tests building a bare Store) means the frozen limits.
	orgLimits *atomic.Pointer[store.OrgLimits]
	// orgIIClock is injectable in storage expiry boundary tests, set before use.
	orgIIClock func() time.Time
	// logsClock is injected before use in checkpoint and lease boundary tests.
	logsClock func() time.Time
	// eventsClock is injected before use in event ordering and lease tests.
	eventsClock func() time.Time
	// replica, rq and rs are the optional read replica (replica.go); nil
	// without storage.replica_dsn and in transaction Stores.
	replica *sql.DB
	rq      querier
	rs      *replicaState
	// stopReplica stops the replica monitor; nil without a replica.
	stopReplica func()
	// forceReplicaReads treats every allow-listed read as opted in; set
	// only by TestConformanceWithReplica.
	forceReplicaReads bool
}

// txState is the state of one transaction shared by its nested calls.
type txState struct {
	checkedLeases map[string]store.TLSLease
	depth         int   // savepoints currently open
	broken        error // set when a ROLLBACK TO SAVEPOINT failed; see savepoint
}

// usable returns the error that broke s's transaction, if any.
func (s *Store) usable() error {
	if s.st != nil {
		return s.st.broken
	}
	return nil
}

// row is a *sql.Row, or the error that broke the transaction. A replica
// row (readRow) carries the cancel of its read timeout and a fallback that
// re-runs the read on the primary.
type row struct {
	r        *sql.Row
	err      error
	cancel   context.CancelFunc
	fallback func(err error) (row, bool)
}

func (r row) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	err := r.r.Scan(dest...)
	if r.cancel != nil {
		r.cancel()
	}
	if err != nil && r.fallback != nil {
		if p, ok := r.fallback(err); ok {
			return p.Scan(dest...)
		}
	}
	return err
}

// Open connects to the database named by dsn (sqlite://, postgres(ql)://,
// mysql://) and verifies the connection. It does not migrate.
func Open(ctx context.Context, dsn string) (*Store, error) {
	return OpenWith(ctx, dsn, Options{})
}

// OpenWith is Open with a pool size and an optional read replica. A replica
// that cannot be reached is not an error: the store serves every read from
// the primary until the replica monitor finds it healthy. Errors never
// quote a DSN.
func OpenWith(ctx context.Context, dsn string, o Options) (*Store, error) {
	d, native, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}
	var rd dialect
	var rnative string
	if o.ReplicaDSN != "" {
		if d.name == "sqlite" {
			return nil, errReplicaDriver
		}
		rd, rnative, err = parseDSN(o.ReplicaDSN)
		if err != nil {
			return nil, fmt.Errorf("sqlstore: storage.replica_dsn: %w", err)
		}
		if rd.name != d.name {
			return nil, errReplicaDriver
		}
	}
	db, err := openPool(ctx, d, native, o.MaxOpenConns)
	if err != nil {
		return nil, err
	}
	if d.name == "postgres" {
		var ctype string
		if err := db.QueryRowContext(ctx, `SELECT datctype FROM pg_database WHERE datname = current_database()`).Scan(&ctype); err == nil &&
			pgCtypeFoldsASCIIOnly(ctype) {
			slog.Warn("sqlstore: the PostgreSQL database's LC_CTYPE is not a UTF-8 locale, so case-insensitive user search "+
				"and sort will fold ASCII letters only; create the database with a UTF-8 LC_CTYPE (for example C.UTF-8 or en_US.UTF-8)",
				"datctype", ctype)
		}
	}
	s := &Store{db: db, q: db, d: d, orgLimits: &atomic.Pointer[store.OrgLimits]{}}
	if o.ReplicaDSN != "" {
		s.attachReplica(ctx, rd, rnative, o)
	}
	return s, nil
}

// pgCtypeFoldsASCIIOnly reports whether PostgreSQL's lower() under this
// LC_CTYPE folds ASCII letters only: C, POSIX, or any locale that does not
// name UTF-8.
func pgCtypeFoldsASCIIOnly(ctype string) bool {
	c := strings.ToLower(ctype)
	if c == "c" || c == "posix" {
		return true
	}
	return !strings.Contains(c, "utf8") && !strings.Contains(c, "utf-8")
}

// parseDSN maps a zeroauthy storage DSN to a dialect and a driver DSN.
func parseDSN(dsn string) (dialect, string, error) {
	scheme, rest, ok := strings.Cut(dsn, "://")
	if !ok {
		return dialect{}, "", fmt.Errorf("sqlstore: unsupported storage DSN (no scheme)")
	}
	switch scheme {
	case "sqlite":
		const pragmas = "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate"
		sep := "?"
		if strings.Contains(rest, "?") {
			sep = "&"
		}
		return dSQLite, "file:" + rest + sep + pragmas, nil
	case "postgres", "postgresql":
		return dPostgres, dsn, nil
	case "mysql":
		u, err := url.Parse(dsn)
		if err != nil {
			// Not wrapped: a *url.Error embeds the whole DSN, password included.
			return dialect{}, "", errors.New("sqlstore: mysql DSN is not a valid URL; check the host, the port and the percent-encoding of the user name and password")
		}
		cfg := mysql.NewConfig()
		cfg.User = u.User.Username()
		cfg.Passwd, _ = u.User.Password()
		cfg.Net = "tcp"
		port := u.Port()
		if port == "" {
			port = "3306"
		}
		cfg.Addr = net.JoinHostPort(u.Hostname(), port)
		cfg.DBName = strings.TrimPrefix(u.Path, "/")
		cfg.Loc = time.UTC
		cfg.Params = map[string]string{}
		for k, v := range u.Query() {
			cfg.Params[k] = v[len(v)-1]
		}
		cfg.ParseTime = false      // never let the DSN override: times are BIGINT
		cfg.ClientFoundRows = true // RowsAffected counts matched rows, so an unchanged UPDATE is not "not found"
		cfg.Params["sql_mode"] = "'STRICT_ALL_TABLES,NO_ZERO_DATE'"
		cfg.Params["time_zone"] = "'+00:00'"
		return dMySQL, cfg.FormatDSN(), nil
	default:
		return dialect{}, "", fmt.Errorf("sqlstore: unsupported storage DSN scheme %q", scheme)
	}
}

func (s *Store) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	if err := s.usable(); err != nil {
		return nil, err
	}
	return s.q.ExecContext(ctx, s.d.rebind(q), args...)
}

func (s *Store) query(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	if err := s.usable(); err != nil {
		return nil, err
	}
	return s.q.QueryContext(ctx, s.d.rebind(q), args...)
}

func (s *Store) queryRow(ctx context.Context, q string, args ...any) row {
	if err := s.usable(); err != nil {
		return row{err: err}
	}
	return row{r: s.q.QueryRowContext(ctx, s.d.rebind(q), args...)}
}

// atomic runs fn in one transaction begun with opts (nil for the defaults).
// Inside a transaction, fn runs inline on the same Store, within a savepoint:
// opts are ignored, and an error or panic from fn rolls back to the savepoint
// only, so the enclosing transaction stays usable (on PostgreSQL a failed
// statement would otherwise abort it) and every nested call is
// all-or-nothing. fn must use t, never s: with SQLite's single connection,
// touching the pool from inside a transaction would deadlock. An error or
// panic from fn rolls the transaction back. atomic never retries: fn may
// have side effects, so the public WithTx (which is built on it) does not
// retry either. Repository writes use atomicRetry.
func (s *Store) atomic(ctx context.Context, opts *sql.TxOptions, fn func(t *Store) error) error {
	if s.tx != nil {
		return s.savepoint(ctx, fn)
	}
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	finished := false
	defer func() {
		if !finished {
			_ = tx.Rollback()
		}
	}()
	t := &Store{db: s.db, q: tx, tx: tx, d: s.d, st: &txState{}, orgLimits: s.orgLimits, orgIIClock: s.orgIIClock, logsClock: s.logsClock, eventsClock: s.eventsClock}
	if err := fn(t); err != nil {
		return err
	}
	if err := t.st.broken; err != nil { // fn carried on after a failed rollback
		return err
	}
	if err := t.validateCheckedLeases(ctx); err != nil {
		return err
	}
	finished = true
	return tx.Commit()
}

// savepoint runs fn inside SAVEPOINT sp_<depth> of the current transaction,
// rolling back to it when fn fails or panics. If that rollback fails (MySQL
// has already rolled the whole transaction back after a deadlock, say), the
// transaction is marked broken: every later statement through it returns
// the error, and the outermost atomic rolls back and returns it instead of
// committing, so a caller that handles fn's error cannot carry on unaware.
func (s *Store) savepoint(ctx context.Context, fn func(t *Store) error) (err error) {
	if err := s.usable(); err != nil {
		return err
	}
	s.st.depth++
	name := fmt.Sprintf("sp_%d", s.st.depth)
	defer func() { s.st.depth-- }()
	if _, err := s.q.ExecContext(ctx, "SAVEPOINT "+name); err != nil {
		return err
	}
	before := maps.Clone(s.st.checkedLeases)
	ok := false
	var fnErr error
	defer func() {
		if ok {
			return
		}
		s.st.checkedLeases = before
		if _, rbErr := s.q.ExecContext(ctx, "ROLLBACK TO SAVEPOINT "+name); rbErr != nil {
			cause := rbErr
			if fnErr != nil && s.d.isDeadlock(fnErr) {
				cause = fnErr // let the outermost atomicRetry retry
			}
			s.st.broken = fmt.Errorf("sqlstore: transaction unusable: rollback to savepoint failed (%v) after: %v: %w", rbErr, fnErr, cause)
			return
		}
		_, _ = s.q.ExecContext(ctx, "RELEASE SAVEPOINT "+name)
	}()
	if fnErr = fn(s); fnErr != nil {
		return fnErr
	}
	ok = true
	_, err = s.q.ExecContext(ctx, "RELEASE SAVEPOINT "+name)
	return err
}

func (s *Store) conflict(err error) error {
	if err != nil && s.d.isUniqueViolation(err) {
		return store.ErrConflict
	}
	return err
}

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Close stops the replica monitor and closes both pools.
func (s *Store) Close() error {
	if s.stopReplica != nil {
		s.stopReplica()
	}
	if s.replica != nil {
		_ = s.replica.Close()
	}
	return s.db.Close()
}

// sweep returns the transaction options for set-based DELETEs: READ
// COMMITTED on MySQL, where REPEATABLE READ's gap locks make a range DELETE
// deadlock with concurrent INSERTs; the defaults elsewhere.
func (s *Store) sweep() *sql.TxOptions {
	if s.d.name == "mysql" {
		return &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	return nil
}

// write runs one statement as a repository write, retried on deadlock.
// Outside a transaction and without opts it runs directly on the pool (one
// statement is atomic by itself); with opts it gets its own transaction (the
// isolation level), and inside a transaction a savepoint.
func (s *Store) write(ctx context.Context, opts *sql.TxOptions, q string, args ...any) (sql.Result, error) {
	var res sql.Result
	if s.tx == nil && opts == nil {
		err := s.retry(ctx, func() (err error) {
			res, err = s.exec(ctx, q, args...)
			return err
		})
		return res, err
	}
	err := s.atomicRetry(ctx, opts, func(t *Store) (err error) {
		res, err = t.exec(ctx, q, args...)
		return err
	})
	return res, err
}

// atomicRetry is atomic for repository write methods: the outermost call
// retries up to 5 attempts when the database aborts the transaction as a
// deadlock or serialization failure, with a short jittered backoff. fn must
// be safe to re-run (repository methods only touch the database). A nested
// call, already inside a transaction, never retries; it just propagates.
// After the last attempt the error is wrapped ("after 5 attempts: …"); a
// context that ends during the backoff returns ctx.Err().
func (s *Store) atomicRetry(ctx context.Context, opts *sql.TxOptions, fn func(t *Store) error) error {
	if s.tx != nil {
		return s.atomic(ctx, nil, fn)
	}
	return s.retry(ctx, func() error { return s.atomic(ctx, opts, fn) })
}

// retryBackoff is the jittered, exponentially growing wait after failed
// attempt i (about 10-20ms, 20-40ms, 40-80ms, 80-160ms); tests replace it.
// Heavily contended MySQL inserts (gap locks on unique indexes) on slow
// hosts can deadlock several times in a row, which three quick retries
// did not absorb.
var retryBackoff = func(i int) time.Duration {
	base := 10 << (i - 1)
	return time.Duration(base+rand.IntN(base+1)) * time.Millisecond
}

// retry runs op up to 5 times while it fails as a deadlock or serialization
// failure, with a short jittered backoff. After the last attempt the error is
// wrapped ("after 5 attempts: …"); a context that ends during the backoff
// returns ctx.Err().
func (s *Store) retry(ctx context.Context, op func() error) error {
	const attempts = 5
	for i := 1; ; i++ {
		err := op()
		if err == nil || !s.d.isDeadlock(err) {
			return err
		}
		if i == attempts {
			return fmt.Errorf("after %d attempts: %w", attempts, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(retryBackoff(i)):
		}
	}
}

func sortedLeaseKeys(m map[string]store.TLSLease) []string { return slices.Sorted(maps.Keys(m)) }

// insertIgnore inserts a tenant-scoped row unless its key exists. A plain read
// in a caller's transaction can miss a row that another transaction
// committed after it (MySQL REPEATABLE READ keeps the first read's view), so
// the insert itself skips duplicates instead of failing; this keeps adds
// idempotent under concurrency. into is "table (cols) VALUES (...)".
func (s *Store) insertIgnore(ctx context.Context, into string, args ...any) error {
	q := `INSERT INTO ` + into + ` ON CONFLICT DO NOTHING`
	if s.d.name == "mysql" {
		// Not INSERT IGNORE, which also hides other errors.
		q = `INSERT INTO ` + into + ` ON DUPLICATE KEY UPDATE tenant_id=tenant_id`
	}
	_, err := s.exec(ctx, q, args...)
	return err
}
