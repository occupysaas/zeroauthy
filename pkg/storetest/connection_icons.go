package storetest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func testConnectionIcons(t *testing.T, factory Factory) {
	s := open(t, factory)
	ctx := context.Background()
	for _, id := range []string{"a", "b"} {
		mustNoErr(t, s.Tenants().Create(ctx, newTenant(id)))
	}
	repo, err := store.IconStore(ctx, s)
	mustNoErr(t, err)
	row := func(n int) *store.ConnectionIcon {
		data := []byte(fmt.Sprintf("icon-%d", n))
		return &store.ConnectionIcon{TenantID: "ten_a", ID: fmt.Sprintf("%x", sha256.Sum256(data)), ContentType: "image/png", Data: data, CreatedAt: ts(time.Duration(n) * time.Second)}
	}
	a := row(0)
	mustNoErr(t, repo.Put(ctx, a))
	got, err := repo.Get(ctx, a.TenantID, a.ID)
	mustNoErr(t, err)
	mustEqual(t, got, a)
	got.Data[0] = 'x'
	got, err = repo.Get(ctx, a.TenantID, a.ID)
	mustNoErr(t, err)
	mustEqual(t, got, a)
	mustNoErr(t, repo.Put(ctx, a))
	n, err := repo.Count(ctx, "ten_a")
	mustNoErr(t, err)
	mustEqual(t, n, 1)
	_, err = repo.Get(ctx, "ten_b", a.ID)
	mustErrIs(t, err, store.ErrNotFound)
	for _, mutate := range []func(*store.ConnectionIcon){
		func(v *store.ConnectionIcon) { v.ID = "bad" },
		func(v *store.ConnectionIcon) { v.ID = strings.Repeat("A", 64) },
		func(v *store.ConnectionIcon) { v.ContentType = "image/svg+xml" },
		func(v *store.ConnectionIcon) { v.Data = nil },
		func(v *store.ConnectionIcon) { v.Data = make([]byte, 262145) },
		func(v *store.ConnectionIcon) { v.TenantID = "" },
		func(v *store.ConnectionIcon) { v.TenantID = strings.Repeat("t", 65) },
	} {
		v := row(5)
		mutate(v)
		mustErrIs(t, repo.Put(ctx, v), store.ErrInvalid)
	}
	mustErrIs(t, repo.Put(ctx, nil), store.ErrInvalid)
	for _, i := range []int{1, 2} {
		mustNoErr(t, repo.Put(ctx, row(i)))
	}
	list, err := repo.ListOlderThan(ctx, ts(2*time.Second), 1)
	mustNoErr(t, err)
	if len(list) != 1 || list[0].ID != a.ID || len(list[0].Data) != 0 {
		t.Fatalf("oldest limited metadata: %#v", list)
	}
	list, err = repo.ListOlderThan(ctx, ts(2*time.Second), 10)
	mustNoErr(t, err)
	if len(list) != 2 {
		t.Fatalf("strict cutoff: %#v", list)
	}
	mustNoErr(t, s.WithTx(ctx, func(tx store.Store) error {
		r, e := store.IconStore(ctx, tx)
		if e != nil {
			return e
		}
		return r.Put(ctx, row(3))
	}))
	mustNoErr(t, repo.Delete(ctx, "ten_b", a.ID))
	_, err = repo.Get(ctx, "ten_a", a.ID)
	mustNoErr(t, err)
	mustNoErr(t, repo.Delete(ctx, "ten_a", a.ID))
	mustNoErr(t, repo.Delete(ctx, "ten_a", a.ID))
	_, err = repo.Get(ctx, "ten_a", a.ID)
	mustErrIs(t, err, store.ErrNotFound)
	mustNoErr(t, s.Tenants().Delete(ctx, "ten_a"))
	n, err = repo.Count(ctx, "ten_a")
	mustNoErr(t, err)
	mustEqual(t, n, 0)
	list, err = repo.ListOlderThan(ctx, ts(10*time.Second).Add(time.Hour), 100)
	mustNoErr(t, err)
	mustEqual(t, len(list), 0)
}
