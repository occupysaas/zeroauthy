package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"strings"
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
	return s.atomicRetry(ctx, nil, func(tx *Store) error {
		if k.Type == store.TenantMasterKey && k.State == "active" {
			rows, err := tx.query(ctx, `SELECT kid,state FROM customer_root_keys WHERE tenant_id=?`+tx.txLock(), k.TenantID)
			if err != nil {
				return err
			}
			for rows.Next() {
				var kid, state string
				if err = rows.Scan(&kid, &state); err != nil {
					rows.Close()
					return err
				}
				if state == "active" && kid != k.ParentKID {
					rows.Close()
					return store.ErrConflict
				}
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
		}
		_, err := tx.exec(ctx, `INSERT INTO `+hierarchyTable(k.Type)+` (`+hierarchyCols+`,slot) VALUES (?,?,?,?,?,?,?,?,1,?,?,?)`, k.TenantID, k.KID, k.Type, k.State, k.ParentKID, nonNil(k.Wrapped), nonNil(k.WrappingPrivate), k.PublicKey, micros(k.CreatedAt), micros(k.UpdatedAt), k.Slot())
		return tx.conflict(err)
	})
}
func (s *Store) GetHierarchyKey(ctx context.Context, t, id string) (*store.HierarchyKey, error) {
	for _, table := range []string{"tenant_master_keys", "customer_root_keys"} {
		k, err := scanHierarchy(s.queryRow(ctx, `SELECT `+hierarchyCols+` FROM `+table+` WHERE tenant_id=? AND kid=?`+s.txLock(), t, id))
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
		q += ` ORDER BY tenant_id,kid` + s.txLock()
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

func (s *Store) ListHierarchyKeysPage(ctx context.Context, from string, take int) ([]*store.HierarchyKey, string, error) {
	if take < 1 || take > 100 {
		take = 100
	}
	t, kid, _ := strings.Cut(from, "\x00")
	where := ` WHERE tenant_id>? OR (tenant_id=? AND kid>?)`
	q := `SELECT ` + hierarchyCols + ` FROM tenant_master_keys` + where + ` UNION ALL SELECT ` + hierarchyCols + ` FROM customer_root_keys` + where + ` ORDER BY tenant_id,kid LIMIT ?`
	rows, err := s.query(ctx, q, t, t, kid, t, t, kid, take+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := []*store.HierarchyKey{}
	for rows.Next() {
		k, err := scanHierarchy(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, k)
	}
	if err = rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > take {
		out = out[:take]
		k := out[len(out)-1]
		next = k.TenantID + "\x00" + k.KID
	}
	return out, next, nil
}
func (s *Store) PendingKeyTenants(ctx context.Context) ([]string, error) {
	rows, err := s.query(ctx, `SELECT DISTINCT tenant_id FROM tenant_master_keys WHERE state=? ORDER BY tenant_id`, "deactivated")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var t string
		if err = rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
