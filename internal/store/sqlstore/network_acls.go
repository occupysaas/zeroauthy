package sqlstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// The SQL store implements store.NetworkACLStore (Plan 38c).

const networkACLCols = `tenant_id, id, description, active, priority, rule, created_at, updated_at`

func scanNetworkACL(row scanner) (*store.NetworkACL, error) {
	var a store.NetworkACL
	var created, updated int64
	if err := row.Scan(&a.TenantID, &a.ID, &a.Description, &a.Active, &a.Priority, &a.Rule, &created, &updated); err != nil {
		return nil, err
	}
	a.CreatedAt, a.UpdatedAt = fromMicros(created), fromMicros(updated)
	return &a, nil
}

// bumpNetworkACLRevision increments the tenant's revision inside a
// transaction. The row lock it takes serializes the tenant's ACL writes,
// which keeps the per-tenant limit exact under concurrent creates.
func (s *Store) bumpNetworkACLRevision(ctx context.Context, tid string) error {
	if err := s.insertIgnore(ctx, `network_acl_revisions (tenant_id, revision) VALUES (?, 0)`, tid); err != nil {
		return err
	}
	_, err := s.exec(ctx, `UPDATE network_acl_revisions SET revision = revision + 1 WHERE tenant_id = ?`, tid)
	return err
}

func (s *Store) CreateNetworkACL(ctx context.Context, a *store.NetworkACL) error {
	return s.atomicRetry(ctx, nil, func(tx *Store) error {
		if err := tx.bumpNetworkACLRevision(ctx, a.TenantID); err != nil {
			return err
		}
		var n int
		if err := tx.queryRow(ctx, `SELECT COUNT(*) FROM network_acls WHERE tenant_id = ?`, a.TenantID).Scan(&n); err != nil {
			return err
		}
		if n >= store.MaxNetworkACLs {
			return store.ErrNetworkACLLimit
		}
		_, err := tx.exec(ctx, `INSERT INTO network_acls (`+networkACLCols+`) VALUES (?,?,?,?,?,?,?,?)`,
			a.TenantID, a.ID, a.Description, a.Active, a.Priority, a.Rule, micros(a.CreatedAt), micros(a.UpdatedAt))
		return tx.conflict(err)
	})
}

func (s *Store) GetNetworkACL(ctx context.Context, tid, id string) (*store.NetworkACL, error) {
	a, err := scanNetworkACL(s.queryRow(ctx, `SELECT `+networkACLCols+` FROM network_acls WHERE tenant_id = ? AND id = ?`, tid, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return a, err
}

func (s *Store) ListNetworkACLs(ctx context.Context, tid string) ([]*store.NetworkACL, error) {
	rows, err := s.query(ctx, `SELECT `+networkACLCols+` FROM network_acls WHERE tenant_id = ? ORDER BY priority, id`, tid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*store.NetworkACL{}
	for rows.Next() {
		a, err := scanNetworkACL(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) UpdateNetworkACL(ctx context.Context, a *store.NetworkACL) error {
	return s.atomicRetry(ctx, nil, func(tx *Store) error {
		if err := tx.bumpNetworkACLRevision(ctx, a.TenantID); err != nil {
			return err
		}
		res, err := tx.exec(ctx, `UPDATE network_acls SET description = ?, active = ?, priority = ?, rule = ?, updated_at = ? WHERE tenant_id = ? AND id = ?`,
			a.Description, a.Active, a.Priority, a.Rule, micros(a.UpdatedAt), a.TenantID, a.ID)
		if err != nil {
			return tx.conflict(err)
		}
		return notFoundUnless(res)
	})
}

func (s *Store) DeleteNetworkACL(ctx context.Context, tid, id string) error {
	return s.atomicRetry(ctx, nil, func(tx *Store) error {
		if err := tx.bumpNetworkACLRevision(ctx, tid); err != nil {
			return err
		}
		res, err := tx.exec(ctx, `DELETE FROM network_acls WHERE tenant_id = ? AND id = ?`, tid, id)
		if err != nil {
			return err
		}
		return notFoundUnless(res)
	})
}

func (s *Store) NetworkACLRevision(ctx context.Context, tid string) (int64, error) {
	var n int64
	err := s.queryRow(ctx, `SELECT revision FROM network_acl_revisions WHERE tenant_id = ?`, tid).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

// notFoundUnless maps a write that matched no row to ErrNotFound (MySQL
// connections set ClientFoundRows, so an unchanged UPDATE still counts).
func notFoundUnless(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}
