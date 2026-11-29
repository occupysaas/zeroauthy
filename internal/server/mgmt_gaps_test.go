package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/tenantsetup"
)

// gapRoute is a Plan 38d route and the scopes it needs: every scope in
// all, and (when any is set) at least one of any.
type gapRoute struct {
	method, path string
	all, any     []string
}

// checkGapRoutes: each route refuses anonymous callers (401), a token with
// another scope (403), and a token missing one required scope (403); its
// scopes are in the Management API catalog.
func checkGapRoutes(t *testing.T, routes []gapRoute) {
	t.Helper()
	h := mgmtapi.Handler(mgmtAPI{h: &mgmt.Handlers{}})
	catalog := map[string]bool{}
	for _, s := range tenantsetup.ManagementAPIScopes {
		catalog[s.Value] = true
	}
	for _, rt := range routes {
		cases := map[string][]string{"anonymous": nil, "other scope": {"read:clients_x"}}
		if len(rt.all) > 1 {
			cases["missing one"] = rt.all[:len(rt.all)-1]
		}
		if len(rt.any) > 0 {
			cases["missing any"] = rt.all
		}
		for name, scopes := range cases {
			r := httptest.NewRequest(rt.method, rt.path, strings.NewReader(`{}`))
			want := 401
			if scopes != nil {
				want = 403
				r = r.WithContext(mgmt.WithCaller(r.Context(), mgmt.Caller{Kind: mgmt.M2M, Scopes: scopes}))
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Errorf("%s %s (%s): got %d want %d", rt.method, rt.path, name, w.Code, want)
			}
		}
		for _, s := range append(append([]string{}, rt.all...), rt.any...) {
			if !catalog[s] {
				t.Errorf("%s is not in the Management API scopes", s)
			}
		}
	}
}

func TestEffectiveRouteScopes(t *testing.T) {
	u := "/api/v2/users/auth0%7C000000000000000000000000"
	checkGapRoutes(t, []gapRoute{
		{"GET", u + "/effective-roles", []string{"read:user_effective_roles"}, nil},
		{"GET", u + "/effective-permissions?resource_server_identifier=x", []string{"read:user_effective_permissions"}, nil},
		{"GET", u + "/effective-permissions/sources/effective-roles?resource_server_identifier=x&permission_name=y", []string{"read:user_permission_source_roles"}, nil},
	})
}

func TestRevokeAccessRouteScopes(t *testing.T) {
	checkGapRoutes(t, []gapRoute{
		{"POST", "/api/v2/users/auth0%7C000000000000000000000000/revoke-access", []string{"delete:sessions", "delete:refresh_tokens"}, nil},
	})
}

func TestClientConnectionsRouteScopes(t *testing.T) {
	checkGapRoutes(t, []gapRoute{
		{"GET", "/api/v2/clients/app1/connections", []string{"read:connections"}, []string{"read:clients", "read:client_summary"}},
	})
}

func TestRetiredRouteScopes(t *testing.T) {
	checkGapRoutes(t, []gapRoute{
		{"POST", "/api/v2/rules", []string{"create:rules"}, nil},
		{"GET", "/api/v2/rules/rul_1", []string{"read:rules"}, nil},
		{"PATCH", "/api/v2/rules/rul_1", []string{"update:rules"}, nil},
		{"DELETE", "/api/v2/rules/rul_1", []string{"delete:rules"}, nil},
		{"PUT", "/api/v2/rules-configs/KEY", []string{"update:rules_configs"}, nil},
		{"DELETE", "/api/v2/rules-configs/KEY", []string{"delete:rules_configs"}, nil},
		{"POST", "/api/v2/hooks", []string{"create:hooks"}, nil},
		{"GET", "/api/v2/hooks/h1", []string{"read:hooks"}, nil},
		{"PATCH", "/api/v2/hooks/h1", []string{"update:hooks"}, nil},
		{"DELETE", "/api/v2/hooks/h1", []string{"delete:hooks"}, nil},
		{"GET", "/api/v2/hooks/h1/secrets", []string{"read:hooks"}, nil},
		{"POST", "/api/v2/hooks/h1/secrets", []string{"update:hooks"}, nil},
		{"PATCH", "/api/v2/hooks/h1/secrets", []string{"update:hooks"}, nil},
		{"DELETE", "/api/v2/hooks/h1/secrets", []string{"delete:hooks"}, nil},
	})
}
