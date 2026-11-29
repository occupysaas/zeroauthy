package grpcstore

import (
	"context"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"github.com/zeroauthy/zeroauthy/pkg/storetest"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

func TestRBACPluginRoundTrip(t *testing.T) {
	c := inProcess(t)
	defer c.Close()
	if err := c.CheckRBACSupport(context.Background()); err != nil {
		t.Fatal(err)
	}
	storetest.RunSuites(t, func(t *testing.T) store.Store { return inProcess(t) }, "RBAC")
}

type oldRBACPlugin struct{ *Server }

func (oldRBACPlugin) RBACCapabilities(context.Context, *storev1.PingRequest) (*storev1.RBACCapabilitiesResult, error) {
	return nil, status.Error(codes.Unimplemented, "pre-RBAC plugin")
}
func TestRBACOldPlugin(t *testing.T) {
	c := serveWith(t, oldRBACPlugin{NewServer(memory.New())})
	defer c.Close()
	if err := c.CheckRBACSupport(context.Background()); !errors.Is(err, store.ErrRBACUnavailable) {
		t.Fatalf("capability: %v", err)
	}
	err := c.ResourceServers().Create(context.Background(), &store.ResourceServer{TenantID: "t", ID: "a", Identifier: "https://api.test", EnforcePolicies: true})
	if !errors.Is(err, store.ErrRBACUnavailable) {
		t.Fatalf("setting silently downgraded: %v", err)
	}
}

// Before Task 8, ListRoles accepted an RBACPage but ignored its checkpoint fields.
type offsetOnlyRolesPlugin struct{ *Server }

func (p offsetOnlyRolesPlugin) RBACListRoles(ctx context.Context, q *storev1.RBACRequest) (*storev1.RBACResponse, error) {
	q.Page.From = ""
	q.Page.Take = 0
	return p.Server.RBACListRoles(ctx, q)
}
func TestRoleCheckpointWithOffsetOnlyPlugin(t *testing.T) {
	s := memory.New()
	ctx := t.Context()
	if err := s.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "t"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"rol_a", "rol_b"} {
		if err := s.RBAC().CreateRole(ctx, &store.Role{TenantID: "t", ID: id, Name: id}); err != nil {
			t.Fatal(err)
		}
	}
	p := offsetOnlyRolesPlugin{NewServer(s)}
	defer p.Close()
	c := serveWith(t, p)
	defer c.Close()
	first, err := c.RBAC().ListRoles(ctx, "t", store.RBACPage{Take: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != 1 || first.Items[0].ID != "rol_a" || first.Next != "rol_a" {
		t.Fatalf("first page: %+v", first)
	}
	second, err := c.RBAC().ListRoles(ctx, "t", store.RBACPage{Take: 1, From: first.Next})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Items) != 1 || second.Items[0].ID != "rol_b" || second.Next != "" {
		t.Fatalf("second page: %+v", second)
	}
}
