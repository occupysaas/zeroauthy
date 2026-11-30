package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

const hierarchyCols = `tenant_id, kid, key_type, state, parent_kid, wrapped, wrapping_private, public_key, revision, created_at, updated_at`

func hierarchyTable(typ string) string {
	if typ == store.TenantMasterKey {
		return "tenant_master_keys"
	}
	return "customer_root_keys"
}
func scanHierarchy(row scanner) (*store.HierarchyKey, error) {
	k := &store.HierarchyKey{}
	var c, u int64
	err := row.Scan(&k.TenantID, &k.KID, &k.Type, &k.State, &k.ParentKID, &k.Wrapped, &k.WrappingPrivate, &k.PublicKey, &k.Revision, &c, &u)
	k.CreatedAt, k.UpdatedAt = fromMicros(c), fromMicros(u)
	return k, err
}
func (s *Store) CreateHierarchyKey(ctx context.Context, k *store.HierarchyKey) error {
	if err := k.Validate(); err != nil {
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO `+hierarchyTable(k.Type)+` (`+hierarchyCols+`, slot) VALUES (?,?,?,?,?,?,?,?,1,?,?,?)`, k.TenantID, k.KID, k.Type, k.State, k.ParentKID, nonNil(k.Wrapped), nonNil(k.WrappingPrivate), k.PublicKey, micros(k.CreatedAt), micros(k.UpdatedAt), k.Slot())
	return s.conflict(err)
}
func (s *Store) GetHierarchyKey(ctx context.Context, t, id string) (*store.HierarchyKey, error) {
	for _, table := range []string{"tenant_master_keys", "customer_root_keys"} {
		k, err := scanHierarchy(s.queryRow(ctx, `SELECT `+hierarchyCols+` FROM `+table+` WHERE tenant_id=? AND kid=?`, t, id))
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		return k, err
	}
	return nil, store.ErrNotFound
}
func (s *Store) ListHierarchyKeys(ctx context.Context, t string) ([]*store.HierarchyKey, error) {
	out := []*store.HierarchyKey{}
	for _, table := range []string{"tenant_master_keys", "customer_root_keys"} {
		q := `SELECT ` + hierarchyCols + ` FROM ` + table
		var args []any
		if t != "" {
			q += ` WHERE tenant_id=?`
			args = append(args, t)
		}
		q += ` ORDER BY tenant_id,kid`
		rows, err := s.query(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			k, err := scanHierarchy(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, k)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
func (s *Store) CompareAndSwapHierarchyKey(ctx context.Context, k *store.HierarchyKey, rev int64) error {
	if err := k.Validate(); err != nil {
		return err
	}
	res, err := s.exec(ctx, `UPDATE `+hierarchyTable(k.Type)+` SET state=?, parent_kid=?, wrapped=?, wrapping_private=?, public_key=?, revision=revision+1, updated_at=?, slot=? WHERE tenant_id=? AND kid=? AND revision=?`, k.State, k.ParentKID, nonNil(k.Wrapped), nonNil(k.WrappingPrivate), k.PublicKey, micros(k.UpdatedAt), k.Slot(), k.TenantID, k.KID, rev)
	if err != nil {
		return s.conflict(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return store.ErrConflict
	}
	return nil
}
