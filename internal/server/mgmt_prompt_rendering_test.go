package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/tenantsetup"
)

// TestRenderingRouteScopes: the six operations are routed and refuse
// callers without their scope (401 anonymous, 403 another scope), and the
// scopes are in the Management API's catalog.
func TestRenderingRouteScopes(t *testing.T) {
	h := mgmtapi.Handler(mgmtAPI{h: &mgmt.Handlers{}})
	for _, op := range []struct{ method, path, scope string }{
		{"GET", "/api/v2/prompts/rendering", "read:prompts"},
		{"PATCH", "/api/v2/prompts/rendering", "update:prompts"},
		{"GET", "/api/v2/prompts/login/screen/login/rendering", "read:prompts"},
		{"PATCH", "/api/v2/prompts/login/screen/login/rendering", "update:prompts"},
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
