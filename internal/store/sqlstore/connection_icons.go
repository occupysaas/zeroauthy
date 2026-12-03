package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

type connectionIcons struct{ s *Store }

func (s *Store) ConnectionIcons() store.ConnectionIcons { return connectionIcons{s} }
func (r connectionIcons) Put(ctx context.Context, v *store.ConnectionIcon) error {
	if err := store.ValidateConnectionIcon(v); err != nil {
		return err
	}
	q := `INSERT INTO connection_icons (tenant_id,id,content_type,data,created_at) VALUES (?,?,?,?,?) ON CONFLICT (tenant_id,id) DO NOTHING`
	if r.s.d.name == "mysql" {
		q = `INSERT INTO connection_icons (tenant_id,id,content_type,data,created_at) VALUES (?,?,?,?,?) ON DUPLICATE KEY UPDATE id=VALUES(id)`
	}
	_, err := r.s.exec(ctx, q, v.TenantID, v.ID, v.ContentType, v.Data, micros(v.CreatedAt))
	return err
}
func (r connectionIcons) Get(ctx context.Context, tid, id string) (*store.ConnectionIcon, error) {
	var v store.ConnectionIcon
	var created int64
	err := r.s.queryRow(ctx, `SELECT tenant_id,id,content_type,data,created_at FROM connection_icons WHERE tenant_id=? AND id=?`, tid, id).Scan(&v.TenantID, &v.ID, &v.ContentType, &v.Data, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	v.CreatedAt = fromMicros(created)
	return &v, nil
}
func (r connectionIcons) Delete(ctx context.Context, tid, id string) error {
	_, err := r.s.exec(ctx, `DELETE FROM connection_icons WHERE tenant_id=? AND id=?`, tid, id)
	return err
}
func (r connectionIcons) Count(ctx context.Context, tid string) (int, error) {
	var n int
	err := r.s.queryRow(ctx, `SELECT COUNT(*) FROM connection_icons WHERE tenant_id=?`, tid).Scan(&n)
	return n, err
}
func (r connectionIcons) ListOlderThan(ctx context.Context, before time.Time, after *store.ConnectionIconCursor, limit int) ([]*store.ConnectionIcon, error) {
	if err := store.ValidateConnectionIconListLimit(limit); err != nil {
		return nil, err
	}
	q := `SELECT tenant_id,id,content_type,created_at FROM connection_icons WHERE created_at<?`
	args := []any{micros(before)}
	if after != nil {
		q += ` AND (created_at > ? OR (created_at = ? AND (tenant_id > ? OR (tenant_id = ? AND id > ?))))`
		args = append(args, micros(after.CreatedAt), micros(after.CreatedAt), after.TenantID, after.TenantID, after.ID)
	}
	q += ` ORDER BY created_at,tenant_id,id LIMIT ?`
	args = append(args, limit)
	rows, err := r.s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*store.ConnectionIcon{}
	for rows.Next() {
		var v store.ConnectionIcon
		var created int64
		if err := rows.Scan(&v.TenantID, &v.ID, &v.ContentType, &created); err != nil {
			return nil, err
		}
		v.CreatedAt = fromMicros(created)
		out = append(out, &v)
	}
	return out, rows.Err()
}
