package mgmt_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type aclEnv struct {
	*clientsEnv
	changed []string
}

func newACLEnv(t *testing.T) *aclEnv {
	e := &aclEnv{clientsEnv: newClientsEnv(t)}
	e.h.NetworkACLsChanged = func(tid string) { e.changed = append(e.changed, tid) }
	return e
}

func (e *aclEnv) acl(t *testing.T, method, target string, body any, fn http.HandlerFunc) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	scope := map[string]string{"GET": "read:network_acls", "POST": "create:network_acls", "PUT": "update:network_acls", "PATCH": "update:network_acls", "DELETE": "delete:network_acls"}[method]
	rec, out := e.call(t, e.tn, m2mCaller(scope), method, target, body, fn)
	m, _ := out.(map[string]any)
	return rec, m
}

func (e *aclEnv) create(t *testing.T, body any) (*httptest.ResponseRecorder, map[string]any) {
	return e.acl(t, "POST", "/api/v2/network-acls", body, e.h.PostNetworkAcls)
}

const blockRule = `{"action":{"block":true},"scope":"tenant","match":{"ipv4_cidrs":["198.51.100.0/24"]}}`

func TestNetworkACLCRUD(t *testing.T) {
	e := newACLEnv(t)
	rec, out := e.create(t, `{"description":"office only","active":true,"rule":`+blockRule+`}`)
	if rec.Code != 201 || !uuidRE.MatchString(out["id"].(string)) || out["priority"] != float64(50) || out["active"] != true ||
		out["description"] != "office only" || out["created_at"] == nil || out["updated_at"] == nil || rec.Header().Get("Warning") != "" {
		t.Fatalf("create: %d %v", rec.Code, out)
	}
	rule, _ := out["rule"].(map[string]any)
	if rule["scope"] != "tenant" || rule["action"].(map[string]any)["block"] != true {
		t.Fatalf("rule echo %v", rule)
	}
	id := out["id"].(string)
	if !slices.Equal(e.changed, []string{e.tn.ID}) {
		t.Fatalf("change hook %v", e.changed)
	}

	// Unique priority (LR38c-6).
	if rec, out := e.create(t, `{"description":"dup","active":true,"priority":50,"rule":`+blockRule+`}`); rec.Code != 409 {
		t.Fatalf("duplicate priority: %d %v", rec.Code, out)
	}
	// Unevaluable signals are stored with a warning (LR38c-1/2).
	rec, out = e.create(t, `{"description":"geo","active":false,"priority":7,"rule":{"action":{"log":true},"scope":"authentication","match":{"geo_country_codes":["FR"],"asns":[64500]}}}`)
	if rec.Code != 201 || !strings.Contains(rec.Header().Get("Warning"), "asns") || !strings.Contains(rec.Header().Get("Warning"), "geo_country_codes") {
		t.Fatalf("geo: %d %q %v", rec.Code, rec.Header().Get("Warning"), out)
	}
	geoID := out["id"].(string)

	// List: ascending priority; include_totals object.
	rec2, raw := e.call(t, e.tn, m2mCaller("read:network_acls"), "GET", "/api/v2/network-acls", nil, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetNetworkAcls(w, r, mgmtapi.GetNetworkAclsParams{})
	})
	list, _ := raw.([]any)
	if rec2.Code != 200 || len(list) != 2 || list[0].(map[string]any)["id"] != geoID {
		t.Fatalf("list: %d %v", rec2.Code, raw)
	}
	yes, one := true, 1
	rec, out = e.acl(t, "GET", "/api/v2/network-acls?include_totals=true&per_page=1", nil, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetNetworkAcls(w, r, mgmtapi.GetNetworkAclsParams{IncludeTotals: &yes, PerPage: &one})
	})
	if acls, _ := out["network_acls"].([]any); rec.Code != 200 || len(acls) != 1 || out["total"] != float64(2) || out["limit"] != float64(1) || out["start"] != float64(0) {
		t.Fatalf("totals: %d %v", rec.Code, out)
	}

	// Get, PATCH (partial; rule replaced whole), PUT (full; priority back to 50).
	get := func(id string) (*httptest.ResponseRecorder, map[string]any) {
		return e.acl(t, "GET", "/api/v2/network-acls/"+id, nil, func(w http.ResponseWriter, r *http.Request) { e.h.GetNetworkAcl(w, r, id) })
	}
	if rec, out := get(id); rec.Code != 200 || out["id"] != id {
		t.Fatalf("get: %d %v", rec.Code, out)
	}
	rec, out = e.acl(t, "PATCH", "/api/v2/network-acls/"+id, `{"priority":9,"rule":{"action":{"allow":true},"scope":"management","match_all":true}}`, func(w http.ResponseWriter, r *http.Request) { e.h.PatchNetworkAcl(w, r, id) })
	if rec.Code != 200 || out["priority"] != float64(9) || out["description"] != "office only" || out["rule"].(map[string]any)["match_all"] != true || out["rule"].(map[string]any)["match"] != nil {
		t.Fatalf("patch: %d %v", rec.Code, out)
	}
	if rec, _ := e.acl(t, "PATCH", "/api/v2/network-acls/"+id, `{"priority":7}`, func(w http.ResponseWriter, r *http.Request) { e.h.PatchNetworkAcl(w, r, id) }); rec.Code != 409 {
		t.Fatalf("patch onto a taken priority: %d", rec.Code)
	}
	rec, out = e.acl(t, "PUT", "/api/v2/network-acls/"+id, `{"description":"replaced","active":false,"rule":`+blockRule+`}`, func(w http.ResponseWriter, r *http.Request) { e.h.PutNetworkAcl(w, r, id) })
	if rec.Code != 200 || out["priority"] != float64(50) || out["description"] != "replaced" || out["active"] != false {
		t.Fatalf("put: %d %v", rec.Code, out)
	}
	if rec, _ := e.acl(t, "PUT", "/api/v2/network-acls/"+id, `{"description":"x","rule":`+blockRule+`}`, func(w http.ResponseWriter, r *http.Request) { e.h.PutNetworkAcl(w, r, id) }); rec.Code != 400 {
		t.Fatalf("put without active: %d", rec.Code)
	}

	// Delete, then 404 everywhere.
	if rec, _ := e.acl(t, "DELETE", "/api/v2/network-acls/"+id, nil, func(w http.ResponseWriter, r *http.Request) { e.h.DeleteNetworkAcl(w, r, id) }); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec, out := get(id); rec.Code != 404 || out["errorCode"] != "inexistent_network_acl" {
		t.Fatalf("get deleted: %d %v", rec.Code, out)
	}
	if rec, _ := e.acl(t, "DELETE", "/api/v2/network-acls/"+id, nil, func(w http.ResponseWriter, r *http.Request) { e.h.DeleteNetworkAcl(w, r, id) }); rec.Code != 404 {
		t.Fatalf("delete again: %d", rec.Code)
	}
	if rec, _ := e.acl(t, "PATCH", "/api/v2/network-acls/"+id, `{"active":true}`, func(w http.ResponseWriter, r *http.Request) { e.h.PatchNetworkAcl(w, r, id) }); rec.Code != 404 {
		t.Fatalf("patch deleted: %d", rec.Code)
	}
	if len(e.changed) != 5 {
		t.Fatalf("change hook calls %d, want 5 (two creates, patch, put, delete; refused writes none)", len(e.changed))
	}
}

func TestNetworkACLValidation(t *testing.T) {
	e := newACLEnv(t)
	for name, body := range map[string]string{
		"not json":         `{`,
		"unknown field":    `{"description":"d","active":true,"rule":` + blockRule + `,"extra":1}`,
		"missing rule":     `{"description":"d","active":true}`,
		"missing active":   `{"description":"d","rule":` + blockRule + `}`,
		"missing desc":     `{"active":true,"rule":` + blockRule + `}`,
		"fractional prio":  `{"description":"d","active":true,"priority":1.5,"rule":` + blockRule + `}`,
		"prio too high":    `{"description":"d","active":true,"priority":101,"rule":` + blockRule + `}`,
		"string active":    `{"description":"d","active":"yes","rule":` + blockRule + `}`,
		"bad rule":         `{"description":"d","active":true,"rule":{"action":{"block":true},"scope":"tenant"}}`,
		"unknown signal":   `{"description":"d","active":true,"rule":{"action":{"block":true},"scope":"tenant","match":{"cities":["x"]}}}`,
		"signature":        `{"description":"d","active":true,"rule":{"action":{"block":true},"scope":"tenant","match":{"http_message_signature":{"keys":[{"id":"key_1234567890123456"}]}}}}`,
		"http redirect":    `{"description":"d","active":true,"rule":{"action":{"redirect":true,"redirect_uri":"http://x.test/"},"scope":"tenant","match_all":true}}`,
		"long description": `{"description":"` + strings.Repeat("d", 256) + `","active":true,"rule":` + blockRule + `}`,
	} {
		if rec, out := e.create(t, body); rec.Code != 400 || out["errorCode"] != "invalid_body" {
			t.Errorf("%s: %d %v", name, rec.Code, out)
		}
	}
	if len(e.changed) != 0 {
		t.Fatalf("refused writes called the change hook: %v", e.changed)
	}
	// The limit: 10 ACLs per tenant (LR38c-4).
	for i := range store.MaxNetworkACLs {
		if rec, out := e.create(t, map[string]any{"description": "n", "active": true, "priority": i + 1, "rule": map[string]any{"action": map[string]any{"block": true}, "scope": "tenant", "match_all": true}}); rec.Code != 201 {
			t.Fatalf("create %d: %d %v", i, rec.Code, out)
		}
	}
	if rec, out := e.create(t, `{"description":"n","active":true,"priority":99,"rule":`+blockRule+`}`); rec.Code != 400 || out["errorCode"] != "too_many_network_acls" {
		t.Fatalf("11th: %d %v", rec.Code, out)
	}
}

// TestNetworkACLsUnavailable: a storage plugin without network_acls.v1
// answers 501.
func TestNetworkACLsUnavailable(t *testing.T) {
	e := newACLEnv(t)
	e.h.Store = struct{ store.Store }{e.st}
	if rec, _ := e.create(t, `{"description":"d","active":true,"rule":`+blockRule+`}`); rec.Code != 501 {
		t.Fatalf("create without the capability: %d", rec.Code)
	}
}
