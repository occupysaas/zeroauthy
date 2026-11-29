package storetest

import (
	"context"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// testClientRevisions (Plan 45c): every client create, update and delete
// bumps the tenant's client revision, and only that tenant's.
func testClientRevisions(t *testing.T, factory Factory) {
	s := open(t, factory)
	ctx := context.Background()
	for _, tid := range []string{"a", "b"} {
		mustNoErr(t, s.Tenants().Create(ctx, newTenant(tid)))
	}
	revs, ok := s.(store.ClientRevisions)
	if !ok {
		t.Skip("store does not track client revisions")
	}
	rev := func(tid string) int64 {
		t.Helper()
		n, err := revs.ClientRevision(ctx, tid)
		mustNoErr(t, err)
		return n
	}
	r0, b0 := rev("ten_a"), rev("ten_b")
	c := &store.Client{TenantID: "ten_a", ClientID: "app", Name: "App", AppType: "spa", WebOrigins: []string{"https://a.test"}, CreatedAt: ts(0)}
	mustNoErr(t, s.Clients().Create(ctx, c))
	r1 := rev("ten_a")
	if r1 <= r0 || rev("ten_b") != b0 {
		t.Fatalf("create: a %d→%d, b %d→%d", r0, r1, b0, rev("ten_b"))
	}
	c.WebOrigins = []string{"https://b.test"}
	mustNoErr(t, s.Clients().Update(ctx, c))
	r2 := rev("ten_a")
	if r2 <= r1 {
		t.Fatalf("update: %d→%d", r1, r2)
	}
	mustNoErr(t, s.Clients().Delete(ctx, "ten_a", "app"))
	if r3 := rev("ten_a"); r3 <= r2 {
		t.Fatalf("delete: %d→%d", r2, r3)
	}
	if err := s.Clients().Create(ctx, c); err == nil {
		r4 := rev("ten_a")
		if err := s.Clients().Create(ctx, c); err == nil {
			t.Fatal("duplicate create succeeded")
		}
		if rev("ten_a") != r4 {
			t.Fatal("a refused create bumped the revision")
		}
	}
}
