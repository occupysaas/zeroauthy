package mgmt_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
)

// TestRetiredRoutes (G8, LR38d-7): Rules and Hooks never exist. Creates
// are refused with 403 naming Actions, reads and updates of an ID are 404,
// deletes succeed with 204.
func TestRetiredRoutes(t *testing.T) {
	e := newUsersEnv(t)
	for _, tc := range []struct {
		method, path string
		fn           http.HandlerFunc
		want         int
		code         string
	}{
		{"POST", "/api/v2/rules", e.h.PostRule, 403, "feature_retired"},
		{"POST", "/api/v2/hooks", e.h.PostHook, 403, "feature_retired"},
		{"PUT", "/api/v2/rules-configs/KEY", func(w http.ResponseWriter, r *http.Request) { e.h.PutRulesConfig(w, r, "KEY") }, 403, "feature_retired"},
		{"GET", "/api/v2/rules/rul_1", func(w http.ResponseWriter, r *http.Request) { e.h.GetRule(w, r, "rul_1", mgmtapi.GetRuleParams{}) }, 404, "inexistent_rule"},
		{"PATCH", "/api/v2/rules/rul_1", func(w http.ResponseWriter, r *http.Request) { e.h.PatchRule(w, r, "rul_1") }, 404, "inexistent_rule"},
		{"DELETE", "/api/v2/rules/rul_1", func(w http.ResponseWriter, r *http.Request) { e.h.DeleteRule(w, r, "rul_1") }, 204, ""},
		{"DELETE", "/api/v2/rules-configs/KEY", func(w http.ResponseWriter, r *http.Request) { e.h.DeleteRulesConfig(w, r, "KEY") }, 204, ""},
		{"GET", "/api/v2/hooks/h1", func(w http.ResponseWriter, r *http.Request) { e.h.GetHook(w, r, "h1", mgmtapi.GetHookParams{}) }, 404, "inexistent_hook"},
		{"PATCH", "/api/v2/hooks/h1", func(w http.ResponseWriter, r *http.Request) { e.h.PatchHook(w, r, "h1") }, 404, "inexistent_hook"},
		{"DELETE", "/api/v2/hooks/h1", func(w http.ResponseWriter, r *http.Request) { e.h.DeleteHook(w, r, "h1") }, 204, ""},
		{"GET", "/api/v2/hooks/h1/secrets", func(w http.ResponseWriter, r *http.Request) { e.h.GetHookSecrets(w, r, "h1") }, 404, "inexistent_hook"},
		{"POST", "/api/v2/hooks/h1/secrets", func(w http.ResponseWriter, r *http.Request) { e.h.PostHookSecrets(w, r, "h1") }, 404, "inexistent_hook"},
		{"PATCH", "/api/v2/hooks/h1/secrets", func(w http.ResponseWriter, r *http.Request) { e.h.PatchHookSecrets(w, r, "h1") }, 404, "inexistent_hook"},
		{"DELETE", "/api/v2/hooks/h1/secrets", func(w http.ResponseWriter, r *http.Request) { e.h.DeleteHookSecrets(w, r, "h1") }, 204, ""},
	} {
		rec, out := e.do(t, m2mCaller("read:rules"), tc.method, tc.path, `{"name":"x","script":"function(){}"}`, tc.fn)
		m, _ := out.(map[string]any)
		if rec.Code != tc.want || tc.code != "" && m["errorCode"] != tc.code {
			t.Errorf("%s %s: %d %v", tc.method, tc.path, rec.Code, m)
		}
		if tc.want == 403 && !strings.Contains(m["message"].(string), "Actions") {
			t.Errorf("%s %s: message %v does not name Actions", tc.method, tc.path, m["message"])
		}
	}
}
