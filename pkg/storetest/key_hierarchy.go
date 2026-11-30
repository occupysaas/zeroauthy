package storetest

import (
	"context"
	"crypto/rand"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/keys"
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
	// Exercise real encrypted columns, JSON byte slices, and immutable payloads
	// through the driver's operator cursor and complete-row CAS.
	mustNoErr(t, s.Tenants().Create(ctx, newTenant("crypto")))
	root := make([]byte, 32)
	_, err = rand.Read(root)
	mustNoErr(t, err)
	native, err := keys.NewLocalWrapper(root)
	mustNoErr(t, err)
	blob, err := keys.SealClientSecret(native, "ten_crypto", "c", "throwaway-secret")
	mustNoErr(t, err)
	mustNoErr(t, s.Clients().Create(ctx, &store.Client{TenantID: "ten_crypto", ClientID: "c", Name: "preserved", Secrets: []store.ClientSecret{{Sealed: blob}}}))
	tw, err := keys.NewTenantWrapper(ctx, s, root, nil)
	mustNoErr(t, err)
	count, err := tw.RewrapRecords(ctx, "ten_crypto")
	mustNoErr(t, err)
	if count != 1 {
		t.Fatalf("record conversion count %d", count)
	}
	c, err := s.Clients().Get(ctx, "ten_crypto", "c")
	mustNoErr(t, err)
	if c.Name != "preserved" {
		t.Fatal("metadata changed")
	}
	plain, err := keys.OpenClientSecret(tw, "ten_crypto", "c", c.Secrets[0].Sealed)
	mustNoErr(t, err)
	if plain != "throwaway-secret" {
		t.Fatal("wrong plaintext")
	}
	mustNoErr(t, tw.Rekey(ctx, "ten_crypto"))
	c, err = s.Clients().Get(ctx, "ten_crypto", "c")
	mustNoErr(t, err)
	plain, err = keys.OpenClientSecret(tw, "ten_crypto", "c", c.Secrets[0].Sealed)
	mustNoErr(t, err)
	if plain != "throwaway-secret" {
		t.Fatal("rekey lost secret")
	}
	count, err = tw.RewrapRecords(ctx, "ten_crypto")
	mustNoErr(t, err)
	if count != 0 {
		t.Fatal("record conversion not idempotent")
	}

	for _, id := range []string{"key1", "key2"} {
		k, err := r.GetHierarchyKey(ctx, "ten_a", id)
		mustNoErr(t, err)
		k.State = "destroyed"
		k.Wrapped = nil
		mustNoErr(t, r.CompareAndSwapHierarchyKey(ctx, k, k.Revision))
	}
	nextRoot := make([]byte, 32)
	_, err = rand.Read(nextRoot)
	mustNoErr(t, err)
	next, err := keys.NewTenantWrapper(ctx, s, nextRoot, [][]byte{root})
	mustNoErr(t, err)
	count, err = next.RewrapRoots(ctx)
	mustNoErr(t, err)
	if count != 2 {
		t.Fatalf("root rotation count %d", count)
	}
	plain, err = keys.OpenClientSecret(next, "ten_crypto", "c", c.Secrets[0].Sealed)
	mustNoErr(t, err)
	if plain != "throwaway-secret" {
		t.Fatal("root rotation lost secret")
	}

	mustNoErr(t, next.ContinueRekeys(ctx))

}
