package mgmt_test

import (
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"net/http"
	"strings"
	"testing"
)

func TestRenderingAPI(t *testing.T) {
	e := newClientsEnv(t)
	get := func(w http.ResponseWriter, r *http.Request) { e.h.GetRendering(w, r, "login", "login") }
	patch := func(w http.ResponseWriter, r *http.Request) { e.h.PatchRendering(w, r, "login", "login") }
	call := func(method, body string, fn http.HandlerFunc) (int, map[string]any) {
		rr, out := e.call(t, e.tn, m2mCaller("read:prompts", "update:prompts"), method, "/api/v2/prompts/login/screen/login/rendering", body, fn)
		m, _ := out.(map[string]any)
		return rr.Code, m
	}
	code, m := call("GET", "", get)
	if code != 200 || m["rendering_mode"] != "standard" {
		t.Fatalf("default %d %v", code, m)
	}
	code, _ = call("GET", "", func(w http.ResponseWriter, r *http.Request) { e.h.GetRendering(w, r, "login", "signup") })
	if code != 404 {
		t.Fatalf("unknown pair %d", code)
	}
	code, m = call("PATCH", `{"context_configuration":["tenant.name"],"use_page_template":true}`, patch)
	if code != 200 || m["use_page_template"] != true {
		t.Fatalf("patch %d %v", code, m)
	}
	code, m = call("PATCH", `{"default_head_tags_disabled":true}`, patch)
	if code != 200 || m["use_page_template"] != true {
		t.Fatalf("partial merge %d %v", code, m)
	}
	code, _ = call("PATCH", `{"configs":[{"prompt":"login","screen":"login","use_page_template":false},{"prompt":"login-id","screen":"login-id","rendering_mode":"standard"}]}`, e.h.PatchBulkRendering)
	if code != 200 {
		t.Fatalf("bulk %d", code)
	}
	code, m = call("GET", "", get)
	if code != 200 || m["use_page_template"] != false {
		t.Fatalf("bulk merge %d %v", code, m)
	}
	code, _ = call("PATCH", `{"configs":[{"prompt":"login","screen":"login","use_page_template":true},{"prompt":"login","screen":"signup"}]}`, e.h.PatchBulkRendering)
	if code != 404 {
		t.Fatalf("invalid bulk %d", code)
	}
	_, m = call("GET", "", get)
	if m["use_page_template"] != false {
		t.Fatal("bulk was not atomic")
	}
	rr, out := e.call(t, e.tn, m2mCaller("read:prompts"), "GET", "/api/v2/prompts/rendering?prompt=login-id&include_totals=true", nil, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetAllRendering(w, r, mgmtapi.GetAllRenderingParams{})
	})
	if rr.Code != 200 || out.(map[string]any)["total"] != float64(1) {
		t.Fatalf("list %d %v", rr.Code, out)
	}
	code, _ = call("PATCH", `{"surprise":true}`, patch)
	if code != 400 {
		t.Fatalf("unknown field %d", code)
	}
}

func TestRenderingClientMetadata(t *testing.T) {
	e := newClientsEnv(t)
	_, v := e.create(t, m2mCaller(allClientScopes...), `{"name":"metadata","client_metadata":{"tier":"gold"}}`)
	id := v["client_id"].(string)
	_, v = e.patch(t, m2mCaller(allClientScopes...), id, `{"name":"renamed"}`)
	if v["client_metadata"].(map[string]any)["tier"] != "gold" {
		t.Fatalf("metadata lost on partial client update: %v", v["client_metadata"])
	}
}

type renderingUnavailableStore struct{ store.Store }

func TestRenderingCapabilityOff(t *testing.T) {
	e := newClientsEnv(t)
	e.h.Store = renderingUnavailableStore{e.st}
	for _, fn := range []http.HandlerFunc{
		func(w http.ResponseWriter, r *http.Request) { e.h.GetRendering(w, r, "login", "login") },
		func(w http.ResponseWriter, r *http.Request) { e.h.PatchRendering(w, r, "login", "login") },
		func(w http.ResponseWriter, r *http.Request) {
			e.h.GetAllRendering(w, r, mgmtapi.GetAllRenderingParams{})
		}, e.h.PatchBulkRendering,
	} {
		rr, _ := e.call(t, e.tn, m2mCaller("read:prompts", "update:prompts"), "GET", "/api/v2/prompts/rendering", `{}`, fn)
		if rr.Code != 501 {
			t.Fatalf("capability off %d", rr.Code)
		}
	}
}

func TestRenderingStoredOnlyPair(t *testing.T) {
	e := newClientsEnv(t)
	for _, pair := range [][2]string{{"customized-consent", "customized-consent"}, {"mfa-push", "mfa-push-list"}, {"reset-password", "reset-password-mfa-email-challenge"}, {"invitation", "accept-invitation"}} {
		rr, _ := e.call(t, e.tn, m2mCaller("read:prompts"), "GET", "/api/v2/prompts/rendering", nil, func(w http.ResponseWriter, r *http.Request) {
			e.h.GetRendering(w, r, mgmtapi.PromptGroupNameEnum(pair[0]), mgmtapi.ScreenGroupNameEnum(pair[1]))
		})
		if rr.Code != 200 {
			t.Fatalf("known stored-only pair %v: %d", pair, rr.Code)
		}
	}
}

// A rejected rendering names what is wrong (the console shows it at the
// field) without echoing submitted values.
func TestRenderingValidationMessage(t *testing.T) {
	e := newClientsEnv(t)
	patch := func(w http.ResponseWriter, r *http.Request) { e.h.PatchRendering(w, r, "login-id", "login-id") }
	body := `{"rendering_mode":"advanced","head_tags":[{"tag":"script","attributes":{"src":"https://cdn.example.test/secret-path-fixture.js"}}]}`
	rr, out := e.call(t, e.tn, m2mCaller("read:prompts", "update:prompts"), "PATCH", "/api/v2/prompts/login-id/screen/login-id/rendering", body, patch)
	m, _ := out.(map[string]any)
	msg, _ := m["message"].(string)
	if rr.Code != 400 || !strings.Contains(msg, "head tag 0") || !strings.Contains(msg, "SRI") || strings.Contains(msg, "secret-path-fixture") {
		t.Fatalf("%d %q", rr.Code, msg)
	}
}
