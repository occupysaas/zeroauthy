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
	for _, limit := range []int{-1, 0, 101} {
		_, err := repo.ListOlderThan(ctx, ts(2*time.Second), nil, limit)
		mustErrIs(t, err, store.ErrInvalid)
	}
	list, err := repo.ListOlderThan(ctx, ts(2*time.Second), nil, 1)
	mustNoErr(t, err)
	if len(list) != 1 || list[0].ID != a.ID || len(list[0].Data) != 0 {
		t.Fatalf("oldest limited metadata: %#v", list)
	}
	list, err = repo.ListOlderThan(ctx, ts(2*time.Second), nil, 10)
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
	list, err = repo.ListOlderThan(ctx, ts(10*time.Second).Add(time.Hour), nil, 100)
	mustNoErr(t, err)
	mustEqual(t, len(list), 0)
	t.Run("CursorPaging", func(t *testing.T) {
		s := open(t, factory)
		repo, err := store.IconStore(ctx, s)
		mustNoErr(t, err)
		for _, id := range []string{"a", "b"} {
			mustNoErr(t, s.Tenants().Create(ctx, newTenant(id)))
		}
		// Ties exercise both tenant and id ordering; the final row exercises time ordering.
		want := []*store.ConnectionIcon{
			{TenantID: "ten_a", ID: strings.Repeat("1", 64), CreatedAt: ts(0)},
			{TenantID: "ten_a", ID: strings.Repeat("2", 64), CreatedAt: ts(0)},
			{TenantID: "ten_b", ID: strings.Repeat("1", 64), CreatedAt: ts(0)},
			{TenantID: "ten_b", ID: strings.Repeat("2", 64), CreatedAt: ts(0)},
			{TenantID: "ten_a", ID: strings.Repeat("3", 64), CreatedAt: ts(time.Second)},
		}
		for i := len(want) - 1; i >= 0; i-- {
			v := want[i].Clone()
			v.ContentType = "image/png"
			v.Data = []byte{1}
			mustNoErr(t, repo.Put(ctx, v))
		}
		for _, size := range []int{1, 2, 100} {
			var after *store.ConnectionIconCursor
			var got []*store.ConnectionIcon
			for {
				page, err := repo.ListOlderThan(ctx, ts(2*time.Second), after, size)
				mustNoErr(t, err)
				if len(page) > size {
					t.Fatalf("oversized page: %d", len(page))
				}
				if len(page) == 0 {
					break
				}
				got = append(got, page...)
				if len(got) > len(want) {
					t.Fatal("cursor repeated rows")
				}
				last := page[len(page)-1]
				after = &store.ConnectionIconCursor{CreatedAt: last.CreatedAt, TenantID: last.TenantID, ID: last.ID}
			}
			mustEqual(t, len(got), len(want))
			for i, v := range got {
				mustEqual(t, v.TenantID, want[i].TenantID)
				mustEqual(t, v.ID, want[i].ID)
				mustEqual(t, v.CreatedAt, want[i].CreatedAt)
				mustEqual(t, len(v.Data), 0)
			}
		}
		// A cursor remains valid after its row is deleted, and must still honor cutoff.
		mustNoErr(t, repo.Delete(ctx, want[1].TenantID, want[1].ID))
		page, err := repo.ListOlderThan(ctx, ts(time.Second), &store.ConnectionIconCursor{CreatedAt: ts(0), TenantID: "ten_a", ID: strings.Repeat("2", 64)}, 100)
		mustNoErr(t, err)
		mustEqual(t, len(page), 2)
		mustEqual(t, page[0].TenantID, "ten_b")
		mustEqual(t, page[0].ID, strings.Repeat("1", 64))
		mustEqual(t, page[1].ID, strings.Repeat("2", 64))
	})

}
