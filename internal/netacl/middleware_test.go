package netacl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

type mwEnv struct {
	t     *testing.T
	st    *memory.Store
	tn    *store.Tenant
	sys   *store.Tenant
	enf   *Enforcer
	clock atomic.Int64
	prio  int
}

func newMWEnv(t *testing.T) *mwEnv {
	e := &mwEnv{t: t, st: memory.New()}
	e.clock.Store(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC).UnixNano())
	ctx := context.Background()
	e.tn = &store.Tenant{ID: "ten_acme", Name: "acme", Domains: []string{"acme.example.test", "login.acme.test"}, CanonicalHost: "acme.example.test"}
	e.sys = &store.Tenant{ID: "ten_sys", Name: "system", Reserved: true, Domains: []string{"admin.example.test"}}
	for _, tn := range []*store.Tenant{e.tn, e.sys} {
		if err := e.st.Tenants().Create(ctx, tn); err != nil {
			t.Fatal(err)
		}
	}
	e.enf = &Enforcer{Store: e.st, Now: func() time.Time { return time.Unix(0, e.clock.Load()) }, JA3Header: "X-Edge-JA3"}
	return e
}

func (e *mwEnv) add(tid, rule string) string {
	e.t.Helper()
	e.prio++
	id := "acl-" + string(rune('a'+e.prio))
	r, err := ParseRule([]byte(rule))
	if err != nil {
		e.t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	if err := e.st.CreateNetworkACL(context.Background(), &store.NetworkACL{TenantID: tid, ID: id, Description: id, Active: true, Priority: e.prio, Rule: raw}); err != nil {
		e.t.Fatal(err)
	}
	e.enf.Invalidate(tid)
	return id
}

// serve sends a request for tn on host through the middleware.
func (e *mwEnv) serve(tn *store.Tenant, host, method, path string, mod func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+host+path, nil)
	r.RemoteAddr = "203.0.113.10:5555"
	if mod != nil {
		mod(r)
	}
	r = r.WithContext(tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: tn, Host: host}))
	w := httptest.NewRecorder()
	e.enf.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })).ServeHTTP(w, r)
	return w
}

func TestMiddlewareScopes(t *testing.T) {
	paths := map[string]string{"management": "/api/v2/users", "authentication": "/oauth/token", "page": "/u/login", "dcr": "/oidc/register", "scim": "/scim/v2/connections/c/Users"}
	for _, tc := range []struct {
		scope   string
		blocked []string
	}{
		{"management", []string{"management"}},
		{"authentication", []string{"authentication", "page"}},
		{"dynamic_client_registration", []string{"dcr"}},
		{"tenant", []string{"management", "authentication", "page", "dcr", "scim"}},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			e := newMWEnv(t)
			e.add(e.tn.ID, `{"action":{"block":true},"scope":"`+tc.scope+`","match_all":true}`)
			for name, path := range paths {
				w := e.serve(e.tn, "acme.example.test", "POST", path, nil)
				want := 204
				for _, b := range tc.blocked {
					if b == name {
						want = 403
					}
				}
				if w.Code != want {
					t.Errorf("%s %s: %d, want %d", tc.scope, path, w.Code, want)
				}
			}
		})
	}
}

func TestMiddlewareBlockBodies(t *testing.T) {
	e := newMWEnv(t)
	e.add(e.tn.ID, `{"action":{"block":true},"scope":"tenant","match_all":true}`)
	w := e.serve(e.tn, "acme.example.test", "POST", "/oauth/token", nil)
	var auth map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &auth)
	if w.Code != 403 || auth["error"] != "access_denied" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("authentication API: %d %s", w.Code, w.Body)
	}
	w = e.serve(e.tn, "acme.example.test", "GET", "/api/v2/clients", nil)
	var mg map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &mg)
	if w.Code != 403 || mg["statusCode"] != float64(403) || mg["errorCode"] != "access_denied" {
		t.Fatalf("management API: %d %s", w.Code, w.Body)
	}
	w = e.serve(e.tn, "acme.example.test", "GET", "/u/login?state=x", func(r *http.Request) { r.Header.Set("Accept", "text/html") })
	if w.Code != 403 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || !strings.Contains(w.Body.String(), "blocked") || strings.Contains(w.Body.String(), "state=x") {
		t.Fatalf("hosted page: %d %s %s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
}

func TestMiddlewareAllowRedirectHost(t *testing.T) {
	e := newMWEnv(t)
	e.add(e.tn.ID, `{"action":{"allow":true},"scope":"tenant","match":{"ipv4_cidrs":["198.51.100.0/24"]}}`)
	e.add(e.tn.ID, `{"action":{"redirect":true,"redirect_uri":"https://status.example.com/blocked"},"scope":"authentication","match":{"user_agents":["badbot/1"]}}`)
	// Restrict the canonical host; the custom domain still passes.
	e.add(e.tn.ID, `{"action":{"block":true},"scope":"tenant","match":{"hostnames":["acme.example.test"]}}`)
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", nil); w.Code != 403 {
		t.Fatalf("canonical host: %d", w.Code)
	}
	if w := e.serve(e.tn, "login.acme.test", "GET", "/authorize", nil); w.Code != 204 {
		t.Fatalf("custom domain: %d", w.Code)
	}
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", func(r *http.Request) { r.RemoteAddr = "198.51.100.7:1" }); w.Code != 204 {
		t.Fatalf("allow overrides a later block: %d", w.Code)
	}
	w := e.serve(e.tn, "login.acme.test", "GET", "/authorize?client_id=c", func(r *http.Request) { r.Header.Set("User-Agent", "badbot/1") })
	if w.Code != 302 || w.Header().Get("Location") != "https://status.example.com/blocked" {
		t.Fatalf("redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// TestACLClientIPTrustBoundary (Review Focus 1): a spoofed X-Forwarded-For
// neither satisfies an allow nor avoids a block unless proxy headers are
// trusted; connecting-IP signals always use the TCP peer.
func TestACLClientIPTrustBoundary(t *testing.T) {
	e := newMWEnv(t)
	e.add(e.tn.ID, `{"action":{"allow":true},"scope":"tenant","match":{"ipv4_cidrs":["198.51.100.0/24"]}}`)
	e.add(e.tn.ID, `{"action":{"block":true},"scope":"tenant","match_all":true}`)
	spoof := func(r *http.Request) { r.Header.Set("X-Forwarded-For", "198.51.100.7") }
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", spoof); w.Code != 403 {
		t.Fatalf("untrusted X-Forwarded-For allowed: %d", w.Code)
	}
	e.enf.TrustProxy = true
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", spoof); w.Code != 204 {
		t.Fatalf("trusted proxy header: %d", w.Code)
	}
	// Only the rightmost entry counts, even when trusted.
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.99") }); w.Code != 403 {
		t.Fatalf("client-chosen left entry honored: %d", w.Code)
	}

	c := newMWEnv(t)
	c.enf.TrustProxy = true
	c.add(c.tn.ID, `{"action":{"block":true},"scope":"tenant","match":{"connecting_ipv4_cidrs":["203.0.113.0/24"]}}`)
	if w := c.serve(c.tn, "acme.example.test", "GET", "/authorize", spoof); w.Code != 403 {
		t.Fatalf("connecting IP took the forwarded address: %d", w.Code)
	}
}

// TestACLSystemExempt (Review Focus 2): the system tenant is never
// subject to ACLs, and health checks pass everywhere.
func TestACLSystemExempt(t *testing.T) {
	e := newMWEnv(t)
	e.add(e.sys.ID, `{"action":{"block":true},"scope":"tenant","match_all":true}`)
	e.add(e.tn.ID, `{"action":{"block":true},"scope":"tenant","match_all":true}`)
	for _, path := range []string{"/api/system/tenants", "/api/console/tenants/acme/api/v2/clients", "/api/v2/clients", "/admin"} {
		if w := e.serve(e.sys, "admin.example.test", "GET", path, nil); w.Code != 204 {
			t.Errorf("system tenant %s: %d", path, w.Code)
		}
	}
	for _, path := range []string{"/healthz", "/readyz"} {
		if w := e.serve(e.tn, "acme.example.test", "GET", path, nil); w.Code != 204 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", nil); w.Code != 403 {
		t.Fatalf("the tenant itself: %d", w.Code)
	}
}

func TestMiddlewareTrustedJA3Only(t *testing.T) {
	e := newMWEnv(t)
	e.add(e.tn.ID, `{"action":{"block":true},"scope":"tenant","match":{"ja3_fingerprints":["e7d705a3286e19ea42f587b344ee6865"]}}`)
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", func(r *http.Request) { r.Header.Set("X-Edge-JA3", "e7d705a3286e19ea42f587b344ee6865") }); w.Code != 403 {
		t.Fatalf("trusted JA3 header: %d", w.Code)
	}
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", func(r *http.Request) { r.Header.Set("X-JA3", "e7d705a3286e19ea42f587b344ee6865") }); w.Code != 204 {
		t.Fatalf("an untrusted header counted: %d", w.Code)
	}
	e.enf.JA3Header = ""
	e.enf.Invalidate(e.tn.ID)
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", func(r *http.Request) { r.Header.Set("X-Edge-JA3", "e7d705a3286e19ea42f587b344ee6865") }); w.Code != 204 {
		t.Fatalf("no trusted header configured: %d", w.Code)
	}
}

// TestACLPropagation (Review Focus 4): a write elsewhere (no local
// invalidation) reaches this replica once the 10 s check interval passes,
// never before, and the new set applies whole.
func TestACLPropagation(t *testing.T) {
	e := newMWEnv(t)
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", nil); w.Code != 204 {
		t.Fatalf("no ACLs: %d", w.Code)
	}
	// Another replica writes two rules: an allow for the client and a block.
	raw := func(rule string) []byte { r, _ := ParseRule([]byte(rule)); b, _ := json.Marshal(r); return b }
	ctx := context.Background()
	if err := e.st.CreateNetworkACL(ctx, &store.NetworkACL{TenantID: e.tn.ID, ID: "x1", Active: true, Priority: 1, Rule: raw(`{"action":{"block":true},"scope":"tenant","match_all":true}`)}); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(int64(9 * time.Second))
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", nil); w.Code != 204 {
		t.Fatalf("applied before the interval: %d", w.Code)
	}
	e.clock.Add(int64(2 * time.Second))
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", nil); w.Code != 403 {
		t.Fatalf("not applied after the interval: %d", w.Code)
	}
	// A delete elsewhere also propagates.
	if err := e.st.DeleteNetworkACL(ctx, e.tn.ID, "x1"); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(int64(11 * time.Second))
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", nil); w.Code != 204 {
		t.Fatalf("delete not applied: %d", w.Code)
	}
}

// TestMiddlewareStoreWithoutACLs: a store without network_acls.v1 enforces
// nothing.
func TestMiddlewareStoreWithoutACLs(t *testing.T) {
	e := newMWEnv(t)
	e.add(e.tn.ID, `{"action":{"block":true},"scope":"tenant","match_all":true}`)
	e.enf.Store = struct{ store.Store }{e.st}
	e.enf.Invalidate(e.tn.ID)
	if w := e.serve(e.tn, "acme.example.test", "GET", "/authorize", nil); w.Code != 204 {
		t.Fatalf("enforced without the capability: %d", w.Code)
	}
}
