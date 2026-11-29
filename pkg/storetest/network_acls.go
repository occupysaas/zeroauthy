package storetest

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// testNetworkACLs covers Plan 38c's ACLs: CRUD, unique priorities, the
// per-tenant limit (also under concurrent creates), priority ordering, the
// revision bump on every write, tenant isolation and the tenant cascade.
func testNetworkACLs(t *testing.T, factory Factory) {
	s := open(t, factory)
	ctx := context.Background()
	for _, tid := range []string{"a", "b"} {
		mustNoErr(t, s.Tenants().Create(ctx, newTenant(tid)))
	}
	repo, err := store.NetworkACLs(ctx, s)
	if err != nil {
		t.Fatalf("store.NetworkACLs: %v", err)
	}
	acl := func(tid, id string, priority int) *store.NetworkACL {
		return &store.NetworkACL{TenantID: tid, ID: id, Description: "acl " + id, Active: true, Priority: priority,
			Rule: []byte(`{"action":{"block":true},"scope":"tenant","match_all":true}`), CreatedAt: ts(0), UpdatedAt: ts(0)}
	}
	rev := func(tid string) int64 {
		t.Helper()
		n, err := repo.NetworkACLRevision(ctx, tid)
		mustNoErr(t, err)
		return n
	}
	if rev("ten_a") != 0 {
		t.Fatal("revision before any write")
	}
	a1 := acl("ten_a", "acl-1", 50)
	mustNoErr(t, repo.CreateNetworkACL(ctx, a1))
	r1 := rev("ten_a")
	if r1 == 0 || rev("ten_b") != 0 {
		t.Fatalf("revision after create: a=%d b=%d", r1, rev("ten_b"))
	}
	got, err := repo.GetNetworkACL(ctx, "ten_a", "acl-1")
	mustNoErr(t, err)
	mustEqual(t, got, a1)
	_, err = repo.GetNetworkACL(ctx, "ten_b", "acl-1")
	mustErrIs(t, err, store.ErrNotFound)

	// Priorities and IDs are unique within a tenant only.
	mustErrIs(t, repo.CreateNetworkACL(ctx, acl("ten_a", "acl-2", 50)), store.ErrConflict)
	mustErrIs(t, repo.CreateNetworkACL(ctx, acl("ten_a", "acl-1", 51)), store.ErrConflict)
	if rev("ten_a") != r1 {
		t.Fatal("a refused create bumped the revision")
	}
	mustNoErr(t, repo.CreateNetworkACL(ctx, acl("ten_b", "acl-1", 50)))
	mustNoErr(t, repo.CreateNetworkACL(ctx, acl("ten_a", "acl-0", 10)))

	list, err := repo.ListNetworkACLs(ctx, "ten_a")
	mustNoErr(t, err)
	if len(list) != 2 || list[0].ID != "acl-0" || list[1].ID != "acl-1" {
		t.Fatalf("list order %v", aclIDs(list))
	}

	// Update replaces fields and keeps CreatedAt; another ACL's priority conflicts.
	up := a1.Clone()
	up.Description, up.Active, up.Priority, up.UpdatedAt = "changed", false, 60, ts(time.Hour)
	up.CreatedAt = ts(2 * time.Hour)
	up.Rule = []byte(`{"action":{"log":true},"scope":"management","match_all":true}`)
	before := rev("ten_a")
	mustNoErr(t, repo.UpdateNetworkACL(ctx, up))
	if rev("ten_a") <= before {
		t.Fatal("update did not bump the revision")
	}
	got, err = repo.GetNetworkACL(ctx, "ten_a", "acl-1")
	mustNoErr(t, err)
	want := up.Clone()
	want.CreatedAt = a1.CreatedAt
	mustEqual(t, got, want)
	clash := up.Clone()
	clash.Priority = 10
	mustErrIs(t, repo.UpdateNetworkACL(ctx, clash), store.ErrConflict)
	same := up.Clone()
	mustNoErr(t, repo.UpdateNetworkACL(ctx, same)) // its own priority
	missing := acl("ten_a", "nope", 70)
	mustErrIs(t, repo.UpdateNetworkACL(ctx, missing), store.ErrNotFound)

	// Delete.
	before = rev("ten_a")
	mustNoErr(t, repo.DeleteNetworkACL(ctx, "ten_a", "acl-0"))
	if rev("ten_a") <= before {
		t.Fatal("delete did not bump the revision")
	}
	mustErrIs(t, repo.DeleteNetworkACL(ctx, "ten_a", "acl-0"), store.ErrNotFound)
	_, err = repo.GetNetworkACL(ctx, "ten_a", "acl-0")
	mustErrIs(t, err, store.ErrNotFound)

	// The limit holds under concurrent creates: ten_a has 1, so 9 more fit.
	var mu sync.Mutex
	created, limited := 0, 0
	errs := parallel(15, func(i int) error {
		err := repo.CreateNetworkACL(ctx, acl("ten_a", fmt.Sprintf("c-%02d", i), 20+i))
		mu.Lock()
		defer mu.Unlock()
		switch err {
		case nil:
			created++
		case store.ErrNetworkACLLimit:
			limited++
		default:
			return err
		}
		return nil
	})
	for _, e := range errs {
		mustNoErr(t, e)
	}
	list, err = repo.ListNetworkACLs(ctx, "ten_a")
	mustNoErr(t, err)
	if created != store.MaxNetworkACLs-1 || limited != 6 || len(list) != store.MaxNetworkACLs {
		t.Fatalf("created %d limited %d stored %d", created, limited, len(list))
	}

	// The tenant cascade removes ACLs and the revision.
	mustNoErr(t, s.Tenants().Delete(ctx, "ten_b"))
	mustNoErr(t, s.Tenants().Create(ctx, newTenant("b")))
	list, err = repo.ListNetworkACLs(ctx, "ten_b")
	mustNoErr(t, err)
	if len(list) != 0 || rev("ten_b") != 0 {
		t.Fatalf("after tenant delete: %d ACLs, revision %d", len(list), rev("ten_b"))
	}
}

func aclIDs(list []*store.NetworkACL) []string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = a.ID
	}
	return out
}
