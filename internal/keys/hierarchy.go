package keys

import (
	"context"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"time"
)

// Hierarchy exposes metadata only. DEK-layer entries represent a TMK's DEK
// generation rather than enumerating every encrypted record (K2).
func (w *TenantWrapper) Hierarchy(ctx context.Context, t string) ([]map[string]any, error) {
	if _, _, err := w.tenantKey(ctx, t, ""); err != nil {
		return nil, err
	}
	r, err := store.KeyHierarchy(ctx, w.Store)
	if err != nil {
		return nil, err
	}
	rows, err := r.ListHierarchyKeys(ctx, t)
	if err != nil {
		return nil, err
	}
	stamp := time.Time{}
	for _, k := range rows {
		if stamp.IsZero() || k.CreatedAt.Before(stamp) {
			stamp = k.CreatedAt
		}
	}
	out := []map[string]any{{"kid": w.CurrentKID, "type": "environment-root-key", "state": "active", "parent_kid": nil, "created_at": stamp, "updated_at": stamp}}
	for _, k := range rows {
		m := map[string]any{"kid": k.KID, "type": k.Type, "state": k.State, "parent_kid": nil, "created_at": k.CreatedAt, "updated_at": k.UpdatedAt}
		if k.ParentKID != "" {
			m["parent_kid"] = k.ParentKID
		}
		if k.PublicKey != "" {
			m["public_key"] = k.PublicKey
		}
		out = append(out, m)
		if k.Type == store.TenantMasterKey {
			out = append(out, map[string]any{"kid": "dek-" + k.KID, "type": "tenant-encryption-key", "state": k.State, "parent_kid": k.KID, "created_at": k.CreatedAt, "updated_at": k.UpdatedAt})
		}
	}
	return out, nil
}
