package storetest

import (
	"context"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"testing"
)

func testPromptRenderings(t *testing.T, factory Factory) {
	s := open(t, factory)
	ctx := context.Background()
	for _, id := range []string{"a", "b"} {
		mustNoErr(t, s.Tenants().Create(ctx, newTenant(id)))
	}
	repo, err := store.RenderingStore(ctx, s)
	mustNoErr(t, err)
	row := func(screen string) *store.PromptRendering {
		return &store.PromptRendering{TenantID: "ten_a", Prompt: "login", Screen: screen, Config: []byte(`{"rendering_mode":"standard"}`), UpdatedAt: ts(0)}
	}
	a := row("login")
	mustNoErr(t, repo.Put(ctx, a))
	got, err := repo.Get(ctx, "ten_a", "login", "login")
	mustNoErr(t, err)
	mustEqual(t, got, a)
	got.Config[0] = 'x'
	got, err = repo.Get(ctx, "ten_a", "login", "login")
	mustNoErr(t, err)
	mustEqual(t, got, a)
	_, err = repo.Get(ctx, "ten_b", "login", "login")
	mustErrIs(t, err, store.ErrNotFound)
	mustNoErr(t, repo.PutMany(ctx, []*store.PromptRendering{row("b"), row("c")}))
	list, n, err := repo.List(ctx, "ten_a", store.RenderingFilter{Prompt: "login"}, 1, 2)
	mustNoErr(t, err)
	if n != 3 || len(list) != 1 || list[0].Screen != "login" {
		t.Fatalf("paging: %#v %d", list, n)
	}
	mustErrIs(t, repo.PutMany(ctx, []*store.PromptRendering{row("d"), {TenantID: "ten_a"}}), store.ErrInvalid)
	_, err = repo.Get(ctx, "ten_a", "login", "d")
	mustErrIs(t, err, store.ErrNotFound)
	mustNoErr(t, s.WithTx(ctx, func(tx store.Store) error {
		r, e := store.RenderingStore(ctx, tx)
		if e != nil {
			return e
		}
		return r.Put(ctx, row("tx"))
	}))
	mustNoErr(t, s.Tenants().Delete(ctx, "ten_a"))
	list, n, err = repo.List(ctx, "ten_a", store.RenderingFilter{}, 0, 100)
	mustNoErr(t, err)
	if n != 0 || len(list) != 0 {
		t.Fatal("tenant cascade")
	}
}
