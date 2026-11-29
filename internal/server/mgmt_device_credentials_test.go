package server

import (
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"net/http/httptest"
	"testing"
)

func TestDeviceCredentialRouteScopes(t *testing.T) {
	h := mgmtapi.Handler(mgmtAPI{h: &mgmt.Handlers{}})
	for _, op := range []struct{ method, path string }{{"GET", "/api/v2/device-credentials"}, {"POST", "/api/v2/device-credentials"}, {"DELETE", "/api/v2/device-credentials/id"}} {
		for _, auth := range []bool{false, true} {
			r := httptest.NewRequest(op.method, op.path, nil)
			want := 401
			if auth {
				r = r.WithContext(mgmt.WithCaller(r.Context(), mgmt.Caller{Kind: mgmt.M2M, Scopes: []string{"read:clients"}}))
				want = 403
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("%v: %d", op, w.Code)
			}
		}
	}
}
