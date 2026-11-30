package keys

import (
	"context"
	"crypto/rand"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"time"
)

func (w *TenantWrapper) DeleteCustomerKey(ctx context.Context, t, id string) error {
	return w.Store.WithTx(ctx, func(tx store.Store) error {
		r, err := store.KeyHierarchy(ctx, tx)
		if err != nil {
			return err
		}
		k, err := r.GetHierarchyKey(ctx, t, id)
		if err != nil {
			return err
		}
		if k.Type != store.CustomerRootKey {
			return ErrKeyType
		}
		if k.State == "destroyed" {
			return nil
		}
		rows, err := r.ListHierarchyKeys(ctx, t)
		if err != nil {
			return err
		}
		for _, tmk := range rows {
			if tmk.Type != store.TenantMasterKey || tmk.ParentKID != id || tmk.State == "destroyed" {
				continue
			}
			old, err := w.rootFor(ctx, r, t, id)
			if err != nil {
				return err
			}
			plain, err := old.Unwrap(tmk.Wrapped, hierarchyAAD(tmk))
			if err != nil {
				return err
			}
			tmk.Wrapped, err = w.roots[w.CurrentKID].Wrap(plain, hierarchyAAD(tmk))
			if err != nil {
				return err
			}
			tmk.ParentKID = w.CurrentKID
			tmk.UpdatedAt = time.Now().UTC()
			if err = r.CompareAndSwapHierarchyKey(ctx, tmk, tmk.Revision); err != nil {
				return err
			}
		}
		k.State = "destroyed"
		k.Wrapped = nil
		k.WrappingPrivate = nil
		k.PublicKey = ""
		k.UpdatedAt = time.Now().UTC()
		return r.CompareAndSwapHierarchyKey(ctx, k, k.Revision)
	})
}
func (w *TenantWrapper) Rekey(ctx context.Context, t string) error {
	// Ensure the lazy first key exists before switching generations.
	if _, _, err := w.tenantKey(ctx, t, ""); err != nil {
		return err
	}
	err := w.Store.WithTx(ctx, func(tx store.Store) error {
		r, err := store.KeyHierarchy(ctx, tx)
		if err != nil {
			return err
		}
		rows, err := r.ListHierarchyKeys(ctx, t)
		if err != nil {
			return err
		}
		parent := w.CurrentKID
		now := time.Now().UTC()
		for _, k := range rows {
			if k.Type == store.TenantMasterKey && k.State == "active" {
				parent = k.ParentKID
				k.State = "deactivated"
				k.UpdatedAt = now
				if err = r.CompareAndSwapHierarchyKey(ctx, k, k.Revision); err != nil {
					return err
				}
			}
		}
		id, err := newKeyID()
		if err != nil {
			return err
		}
		raw := make([]byte, 32)
		if _, err = rand.Read(raw); err != nil {
			return err
		}
		k := &store.HierarchyKey{TenantID: t, KID: id, Type: store.TenantMasterKey, State: "active", ParentKID: parent, CreatedAt: now, UpdatedAt: now}
		root, err := w.rootFor(ctx, r, t, parent)
		if err != nil {
			return err
		}
		k.Wrapped, err = root.Wrap(raw, hierarchyAAD(k))
		if err != nil {
			return err
		}
		return r.CreateHierarchyKey(ctx, k)
	})
	if err != nil {
		return err
	}
	_, err = w.RewrapRecords(ctx, t)
	return err
}

// DestroyUnusedTMKs is a separate migration phase. A deactivated generation
// is retained for at least 24h for in-flight operations and browser envelopes
// that do not live in the database. Persisted references always prevent erase.
func (w *TenantWrapper) DestroyUnusedTMKs(ctx context.Context, t string) error {
	refs, err := w.RecordReferences(ctx, t)
	if err != nil {
		return err
	}
	r, err := store.KeyHierarchy(ctx, w.Store)
	if err != nil {
		return err
	}
	rows, err := r.ListHierarchyKeys(ctx, t)
	if err != nil {
		return err
	}
	for _, k := range rows {
		if k.Type != store.TenantMasterKey || k.State != "deactivated" || refs["tmk:"+k.KID] != 0 || time.Since(k.UpdatedAt) < 24*time.Hour {
			continue
		}
		k.State = "destroyed"
		k.Wrapped = nil
		k.UpdatedAt = time.Now().UTC()
		if err = r.CompareAndSwapHierarchyKey(ctx, k, k.Revision); err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return nil
}

// ContinueRekeys resumes interrupted/conflicted record moves and retires unused
// generations after their grace period. The normal server sweeper calls it,
// so retirement does not depend on an operator invoking the CLI.
func (w *TenantWrapper) ContinueRekeys(ctx context.Context) error {
	if !w.enabled {
		return nil
	}
	m, ok := w.Store.(store.KeyHierarchyMaintenance)
	if !ok {
		return store.ErrKeyHierarchyUnavailable
	}
	tenants, err := m.PendingKeyTenants(ctx)
	if err != nil {
		return err
	}
	var combined error
	for _, t := range tenants {
		if _, err = w.RewrapRecords(ctx, t); err != nil {
			combined = errors.Join(combined, err)
			continue
		}
		combined = errors.Join(combined, w.DestroyUnusedTMKs(ctx, t))
	}
	return combined
}
