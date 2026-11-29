package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/ffschema"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
)

// TestFormsFlowsRouteScopes: every frozen operation is routed and refuses
// callers without its scope (401 anonymous, 403 another scope).
func TestFormsFlowsRouteScopes(t *testing.T) {
	h := mgmtapi.Handler(mgmtAPI{h: &mgmt.Handlers{}})
	for id, op := range ffschema.Load().Operations {
		path := strings.NewReplacer("{id}", "ap_1234567890123456789012", "{flow_id}", "af_1234567890123456789012", "{execution_id}", "afe_1234567890123456789012").Replace(op.Path)
		for _, scopes := range [][]string{nil, {"read:clients"}} {
			r := httptest.NewRequest(op.Method, path, strings.NewReader(`{}`))
			want := 401
			if scopes != nil {
				want = 403
				r = r.WithContext(mgmt.WithCaller(r.Context(), mgmt.Caller{Kind: mgmt.M2M, Scopes: scopes}))
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Errorf("%s %s %s: got %d want %d", id, op.Method, path, w.Code, want)
			}
		}
	}
}
