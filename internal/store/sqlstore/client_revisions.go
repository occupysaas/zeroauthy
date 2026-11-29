package sqlstore

import (
	"context"
	"database/sql"
	"errors"
)

// The SQL store implements store.ClientRevisions (Plan 45c).

// bumpClientRevision is called inside every client write's transaction.
func (s *Store) bumpClientRevision(ctx context.Context, tid string) error {
	if err := s.insertIgnore(ctx, `client_revisions (tenant_id, revision) VALUES (?, 0)`, tid); err != nil {
		return err
	}
	_, err := s.exec(ctx, `UPDATE client_revisions SET revision = revision + 1 WHERE tenant_id = ?`, tid)
	return err
}

func (s *Store) ClientRevision(ctx context.Context, tid string) (int64, error) {
	var n int64
	err := s.queryRow(ctx, `SELECT revision FROM client_revisions WHERE tenant_id = ?`, tid).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}
