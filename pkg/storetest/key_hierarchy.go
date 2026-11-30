package storetest

import (
	"context"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"testing"
)

func testKeyHierarchy(t *testing.T, f Factory) {
	s := open(t, f)
	ctx := context.Background()
	mustNoErr(t, s.Tenants().Create(ctx, newTenant("a")))
	r, err := store.KeyHierarchy(ctx, s)
	mustNoErr(t, err)
	k := &store.HierarchyKey{TenantID: "ten_a", KID: "key1", Type: store.TenantMasterKey, State: "active", Wrapped: []byte("ciphertext"), CreatedAt: ts(0), UpdatedAt: ts(0)}
	mustNoErr(t, r.CreateHierarchyKey(ctx, k))
	other := k.Clone()
	other.KID = "key2"
	if err = r.CreateHierarchyKey(ctx, other); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("active uniqueness: %v", err)
	}
	row, err := r.GetHierarchyKey(ctx, k.TenantID, k.KID)
	mustNoErr(t, err)
	if row.Revision != 1 {
		t.Fatal("initial revision")
	}
	row.Wrapped[0] ^= 1
	original, err := r.GetHierarchyKey(ctx, k.TenantID, k.KID)
	mustNoErr(t, err)
	if original.Wrapped[0] == row.Wrapped[0] {
		t.Fatal("aliased key")
	}
	if _, err = r.GetHierarchyKey(ctx, "other", k.KID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("cross tenant")
	}
	row.State = "deactivated"
	mustNoErr(t, r.CompareAndSwapHierarchyKey(ctx, row, 1))
	if err = r.CompareAndSwapHierarchyKey(ctx, row, 1); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale CAS: %v", err)
	}
	mustNoErr(t, r.CreateHierarchyKey(ctx, other))
	err = s.WithTx(ctx, func(tx store.Store) error {
		rr, e := store.KeyHierarchy(ctx, tx)
		if e != nil {
			return e
		}
		row, e = rr.GetHierarchyKey(ctx, k.TenantID, k.KID)
		if e != nil {
			return e
		}
		row.State = "destroyed"
		if e = rr.CompareAndSwapHierarchyKey(ctx, row, row.Revision); e != nil {
			return e
		}
		return store.ErrInvalid
	})
	if !errors.Is(err, store.ErrInvalid) {
		t.Fatal(err)
	}
	row, err = r.GetHierarchyKey(ctx, k.TenantID, k.KID)
	mustNoErr(t, err)
	if row.State != "deactivated" {
		t.Fatal("rollback failed")
	}
}
