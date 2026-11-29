package storetest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// TestActionsDeployRaces is shared by every storage driver's Actions suite.
func TestActionsDeployRaces(t *testing.T, factory Factory) {
	ctx := context.Background()
	s := open(t, factory)
	a := s.Actions()
	const tid = "action-races"
	mustNoErr(t, s.Tenants().Create(ctx, &store.Tenant{ID: tid, Name: tid}))
	mustNoErr(t, a.PutBuild(ctx, &store.Build{TenantID: tid, ID: "build", Status: store.BuildBuilt}))
	mustNoErr(t, a.PutArtifact(ctx, tid, "build", []byte("throwaway")))
	create := func(id string) {
		t.Helper()
		mustNoErr(t, a.CreateAction(ctx, &store.Action{TenantID: tid, ID: id, Name: id, Trigger: "post-login", Runtime: "node22", DraftBuildID: "build"}))
	}
	race := func(f, g func()) {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, fn := range []func(){f, g} {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; fn() }()
		}
		close(start)
		wg.Wait()
	}
	for i := 0; i < 8; i++ {
		t.Run(fmt.Sprintf("deploy-deploy-%d", i), func(t *testing.T) {
			id := fmt.Sprintf("dd-%d", i)
			create(id)
			var v1, v2 *store.ActionVersion
			var e1, e2 error
			race(func() { v1, e1 = a.Deploy(ctx, tid, id, "") }, func() { v2, e2 = a.Deploy(ctx, tid, id, "") })
			for _, e := range []error{e1, e2} {
				if e != nil && !errors.Is(e, store.ErrActionVersionConflict) {
					t.Fatal(e)
				}
			}
			if e1 != nil && e2 != nil {
				t.Fatal("both deploys failed")
			}
			if e1 == nil && e2 == nil && v1.Number == v2.Number {
				t.Fatal("duplicate version numbers")
			}
		})
		t.Run(fmt.Sprintf("deploy-delete-%d", i), func(t *testing.T) {
			id := fmt.Sprintf("del-%d", i)
			create(id)
			var deployErr, deleteErr error
			race(func() { _, deployErr = a.Deploy(ctx, tid, id, "") }, func() { deleteErr = a.DeleteAction(ctx, tid, id, true) })
			mustNoErr(t, deleteErr)
			if deployErr != nil && !errors.Is(deployErr, store.ErrNotFound) {
				t.Fatal(deployErr)
			}
			vs, err := a.ListVersions(ctx, tid, id, store.PageRequest{})
			mustNoErr(t, err)
			if vs.Total != 0 {
				t.Fatal("orphaned version")
			}
			_, err = a.GetAction(ctx, tid, id)
			mustErrIs(t, err, store.ErrNotFound)
		})
		t.Run(fmt.Sprintf("bind-delete-%d", i), func(t *testing.T) {
			id := fmt.Sprintf("bd-%d", i)
			create(id)
			_, err := a.Deploy(ctx, tid, id, "")
			mustNoErr(t, err)
			var bindErr, deleteErr error
			race(func() { _, bindErr = a.ReplaceBindings(ctx, tid, "post-login", []store.Binding{{ActionID: id}}) }, func() { deleteErr = a.DeleteAction(ctx, tid, id, false) })
			if bindErr != nil && !errors.Is(bindErr, store.ErrNotFound) && !errors.Is(bindErr, store.ErrInvalid) {
				t.Fatal(bindErr)
			}
			if deleteErr != nil && !errors.Is(deleteErr, store.ErrConflict) {
				t.Fatal(deleteErr)
			}
			bs, err := a.Bindings(ctx, tid, "post-login")
			mustNoErr(t, err)
			if deleteErr == nil && len(bs) != 0 {
				t.Fatal("binding to deleted action")
			}
			if deleteErr != nil && (bindErr != nil || len(bs) != 1) {
				t.Fatal("delete conflict without successful binding")
			}
			if deleteErr != nil {
				mustNoErr(t, a.DeleteAction(ctx, tid, id, true))
			}
		})
	}
}
