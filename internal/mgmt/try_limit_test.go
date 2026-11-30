package mgmt_test

import (
	"net/http"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/mgmt"
)

// TestActionTestRunLimit (Plan 45c item 6, LR45c-1): Action test runs are
// limited to 10 per minute per caller and tenant; the 11th is 429 with
// Retry-After, while another caller or another tenant is unaffected.
func TestActionTestRunLimit(t *testing.T) {
	e := newClientsEnv(t)
	run := func(caller mgmt.Caller, tenant string) (int, string) {
		tn := e.tn
		if tenant == "sys" {
			tn = e.sys
		}
		rec, _ := e.call(t, tn, caller, "POST", "/api/v2/actions/actions/act_missing/test", map[string]any{"payload": map[string]any{}}, func(w http.ResponseWriter, r *http.Request) {
			e.h.TestAction(w, r, "act_missing")
		})
		return rec.Code, rec.Header().Get("Retry-After")
	}
	alice := mgmt.Caller{Kind: mgmt.Operator, UserID: "auth0|alice"}
	for i := range 10 {
		if code, _ := run(alice, "acme"); code != 404 {
			t.Fatalf("run %d: %d", i+1, code)
		}
	}
	if code, retry := run(alice, "acme"); code != 429 || retry == "" {
		t.Fatalf("11th run: %d, Retry-After %q", code, retry)
	}
	if code, _ := run(mgmt.Caller{Kind: mgmt.Operator, UserID: "auth0|bob"}, "acme"); code != 404 {
		t.Fatalf("another operator: %d", code)
	}
	if code, _ := run(alice, "sys"); code != 404 {
		t.Fatalf("another tenant: %d", code)
	}
	m2m := m2mCaller("create:actions")
	for range 10 {
		run(m2m, "acme")
	}
	if code, _ := run(m2m, "acme"); code != 429 {
		t.Fatalf("M2M 11th run: %d", code)
	}
}
