package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/tenantsetup"
)

// TestNetworkACLRouteScopes: the six operations are routed and refuse
// callers without their scope (401 anonymous, 403 another scope), and the
// scopes are in the Management API's catalog.
func TestNetworkACLRouteScopes(t *testing.T) {
	h := mgmtapi.Handler(mgmtAPI{h: &mgmt.Handlers{}})
	id := "0b7f4c1e-1111-4222-8333-444455556666"
	for _, op := range []struct{ method, path, scope string }{
		{"GET", "/api/v2/network-acls", "read:network_acls"},
		{"POST", "/api/v2/network-acls", "create:network_acls"},
		{"GET", "/api/v2/network-acls/" + id, "read:network_acls"},
		{"PUT", "/api/v2/network-acls/" + id, "update:network_acls"},
		{"PATCH", "/api/v2/network-acls/" + id, "update:network_acls"},
		{"DELETE", "/api/v2/network-acls/" + id, "delete:network_acls"},
	} {
		for _, scopes := range [][]string{nil, {"read:clients"}} {
			r := httptest.NewRequest(op.method, op.path, strings.NewReader(`{}`))
			want := 401
			if scopes != nil {
				want = 403
				r = r.WithContext(mgmt.WithCaller(r.Context(), mgmt.Caller{Kind: mgmt.M2M, Scopes: scopes}))
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Errorf("%s %s with %v: got %d want %d", op.method, op.path, scopes, w.Code, want)
			}
		}
		found := false
		for _, s := range tenantsetup.ManagementAPIScopes {
			found = found || s.Value == op.scope
		}
		if !found {
			t.Errorf("%s missing from the Management API scopes", op.scope)
		}
	}
}
