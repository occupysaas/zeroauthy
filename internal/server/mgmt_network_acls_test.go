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

const aclSeed = `
tenants:
  - name: acme
    domains: [acme.example.test, login.acme.test]
    clients:
      - {client_id: acl-admin, app_type: non_interactive, client_secret: acl-s3cret, grant_types: [client_credentials]}
    client_grants:
      - client_id: acl-admin
        audience: "https://acme.example.test/api/v2/"
        scopes: ["read:network_acls", "create:network_acls", "update:network_acls", "delete:network_acls", "read:clients"]
`

// TestNetworkACLEnforcedOnWrite: an ACL created through the Management API
// applies on this server at once, can shut the tenant's own Management API
// to all but an office range, and leaves the Authentication API alone.
func TestNetworkACLEnforcedOnWrite(t *testing.T) {
	h, _ := newMgmtEnvSeed(t, aclSeed, nil)
	tok := clientToken(t, h, "acme.example.test", acmeMgmtAPI, "acl-admin", "acl-s3cret")
	rec, out := sendJSON(h, "POST", "https://acme.example.test/api/v2/network-acls", tok, map[string]any{
		"description": "office only", "active": true, "priority": 1,
		"rule": map[string]any{"action": map[string]any{"block": true}, "scope": "management", "not_match": map[string]any{"ipv4_cidrs": []string{"198.51.100.0/24"}}}})
	if rec.Code != 201 {
		t.Fatalf("create: %d %v", rec.Code, out)
	}
	id := out["id"].(string)
	// httptest requests come from 192.0.2.1.
	rec, out = sendJSON(h, "GET", "https://acme.example.test/api/v2/clients", tok, nil)
	if rec.Code != 403 || out["errorCode"] != "access_denied" {
		t.Fatalf("outside the office: %d %v", rec.Code, out)
	}
	if code := tokenStatus(h, "acl-admin", "acl-s3cret"); code != 200 {
		t.Fatalf("authentication API blocked by a management rule: %d", code)
	}
	req := httptest.NewRequest("DELETE", "https://acme.example.test/api/v2/network-acls/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.RemoteAddr = "198.51.100.20:4444"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatalf("delete from the office: %d %s", w.Code, w.Body)
	}
	if rec, _ := sendJSON(h, "GET", "https://acme.example.test/api/v2/clients", tok, nil); rec.Code != 200 {
		t.Fatalf("after delete: %d", rec.Code)
	}
}
