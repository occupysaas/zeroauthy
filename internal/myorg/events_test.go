package myorg

import (
	"context"
	"encoding/json"
	"log/slog"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/zeroauthy/zeroauthy/api"
	"github.com/zeroauthy/zeroauthy/internal/logs"
)

// one is the only event since the last call.
func (e *env) one(t *testing.T) logs.Event {
	t.Helper()
	got := e.events
	e.events = nil
	if len(got) != 1 {
		t.Fatalf("%d log events, want 1: %+v", len(got), got)
	}
	return got[0]
}

func target(ev logs.Event) map[string]any {
	m, _ := ev.Details["target"].(map[string]any)
	return m
}

// TestChangesAreLogged: each change to the organization leaves one tenant
// log event naming who made it, where, and what it changed.
func TestChangesAreLogged(t *testing.T) {
	e := newEnv(t)
	tok := e.adminToken(t)
	bob, role := "/members/auth0%7Cbob", e.roles["Member"]
	check := func(typ, operation string, status int, want map[string]any) {
		t.Helper()
		ev := e.one(t)
		if ev.Type != "my_organization_api_"+typ || ev.Description == "" || ev.TenantID != e.tn.ID || ev.UserID != e.admin.UserID || ev.ClientID != "portal" ||
			ev.OrganizationID != e.orgA.ID || ev.OrganizationName != e.orgA.Name || ev.IP == "" || ev.Hostname != host || ev.Date.IsZero() {
			t.Errorf("%s event: %+v", operation, ev)
		}
		if ev.Details["operation"] != operation || ev.Details["status"] != status || !reflect.DeepEqual(target(ev), want) {
			t.Errorf("details = %v, want %s %d %v", ev.Details, operation, status, want)
		}
	}

	e.do(t, tok, "PATCH", "/details", map[string]any{"display_name": "Acme Inc"})
	check("org_details_succeeded", "PATCH /details", 200, map[string]any{"fields": []string{"display_name"}})

	e.do(t, tok, "POST", bob+"/roles", map[string]any{"role_ids": []string{role}})
	check("member_succeeded", "POST /members/{user_id}/roles", 204, map[string]any{"user_id": "auth0|bob", "role_ids": []string{role}})
	e.do(t, tok, "POST", bob+"/unassign-roles", map[string]any{"role_ids": []string{role}})
	check("member_succeeded", "POST /members/{user_id}/unassign-roles", 204, map[string]any{"user_id": "auth0|bob", "role_ids": []string{role}})
	e.do(t, tok, "POST", "/delete-memberships", map[string]any{"members": []string{"auth0|bob"}})
	check("member_succeeded", "POST /delete-memberships", 204, map[string]any{"user_id": "auth0|bob"})

	_, out := e.do(t, tok, "POST", "/domains", map[string]any{"domain": "new.test"})
	id := out["id"].(string)
	check("domain_succeeded", "POST /domains", 201, map[string]any{"domain_id": id, "domain": "new.test"})
	e.do(t, tok, "DELETE", "/domains/"+id, nil)
	check("domain_succeeded", "DELETE /domains/{domain_id}", 204, map[string]any{"domain_id": id})

	e.disableInvitationEmail(t)
	rec, _ := e.do(t, tok, "POST", "/member-invitations", map[string]any{"invitees": []any{map[string]any{"email": "x@acme.test"}}, "user_store_id": e.conn.ID})
	var made []struct{ ID string }
	mustJSON(t, rec.Body.Bytes(), &made)
	ids := map[string]any{"invitation_ids": []string{made[0].ID}}
	check("invitation_succeeded", "POST /member-invitations", 201, ids)
	e.do(t, tok, "POST", "/delete-member-invitations", map[string]any{"invitations": []string{made[0].ID}})
	check("invitation_succeeded", "POST /delete-member-invitations", 204, ids)
}

// TestFailuresAreLogged: refused changes are logged with the reason,
// including those refused before the handler touches the store.
func TestFailuresAreLogged(t *testing.T) {
	e := newEnv(t)
	tok := e.adminToken(t)
	for _, tc := range []struct {
		method, path string
		body         any
		typ, reason  string
	}{
		{"PATCH", "/details", map[string]any{}, "org_details_failed", "invalid_body"},
		{"POST", "/members/auth0%7Cbob/roles", map[string]any{"role_ids": []string{}}, "member_failed", "invalid_body"},
		{"POST", "/members/auth0%7Cbob/roles", map[string]any{"role_ids": []string{e.roles["Hidden"]}}, "member_failed", "forbidden"},
		{"POST", "/delete-memberships", map[string]any{"members": []string{"auth0|nobody"}}, "member_failed", "not_found"},
		{"POST", "/member-invitations", map[string]any{"invitees": []any{}}, "invitation_failed", "invalid_body"},
		{"GET", "/roles?take=0", nil, "role_failed", "invalid_query"},
	} {
		e.do(t, tok, tc.method, tc.path, tc.body)
		if ev := e.one(t); ev.Type != "my_organization_api_"+tc.typ || ev.Details["reason"] != tc.reason {
			t.Errorf("%s %s: %s %v", tc.method, tc.path, ev.Type, ev.Details)
		}
	}
}

// TestFailedVerificationIsLogged: verification answers 202 either way, so
// its event must follow the domain's status, not the response's.
func TestFailedVerificationIsLogged(t *testing.T) {
	e := newEnv(t)
	e.h.DNS = &fakeDNS{}
	tok := e.adminToken(t)
	_, out := e.do(t, tok, "POST", "/domains", map[string]any{"domain": "new.test"})
	e.one(t)
	rec, _ := e.do(t, tok, "POST", "/domains/"+out["id"].(string)+"/verify", nil)
	if ev := e.one(t); rec.Code != 202 || ev.Type != "my_organization_api_domain_failed" || ev.Details["reason"] != "verification_failed" {
		t.Errorf("%d %s %v", rec.Code, ev.Type, ev.Details)
	}
}

// TestReadsAreNotLogged: Auth0 has no succeeded code for its read-only
// resources, and a console listing pages must not fill the logs.
func TestReadsAreNotLogged(t *testing.T) {
	e := newEnv(t)
	tok := e.adminToken(t)
	for _, p := range []string{"/config", "/config/identity-providers", "/details", "/members", "/members/auth0%7Cbob", "/roles", "/member-invitations", "/user-stores", "/domains", "/identity-providers"} {
		if rec, _ := e.do(t, tok, "GET", p, nil); rec.Code != 200 {
			t.Errorf("GET %s = %d", p, rec.Code)
		}
	}
	// Without a caller there is no organization to log against.
	e.do(t, "", "PATCH", "/details", map[string]any{})
	if len(e.events) != 0 {
		t.Errorf("events: %+v", e.events)
	}
}

// TestEveryOperationIsLogged: every operation of api/myorg.yaml records its
// resource's event, so a new one cannot be left out of the audit trail.
func TestEveryOperationIsLogged(t *testing.T) {
	e := newEnv(t)
	doc, err := openapi3.NewLoader().LoadFromData(api.MyOrgYAML)
	must(t, err)
	tok := e.adminToken(t, "openid")
	want := map[string]string{"config": "config", "details": "org_details", "members": "member", "delete-memberships": "member", "roles": "role",
		"member-invitations": "invitation", "delete-member-invitations": "invitation", "user-stores": "user_stores", "domains": "domain", "identity-providers": "idp"}
	param := regexp.MustCompile(`\{[a-z_]+\}`)
	for path, item := range doc.Paths.Map() {
		for method := range item.Operations() {
			e.do(t, tok, method, param.ReplaceAllString(path, "x"), map[string]any{})
			ev := e.one(t)
			resource := want[strings.Split(strings.TrimPrefix(path, "/"), "/")[0]]
			if resource == "" || ev.Type != "my_organization_api_"+resource+"_failed" || ev.Details["operation"] != method+" "+path || ev.Details["reason"] != "insufficient_scope" {
				t.Errorf("%s %s: %s %v", method, path, ev.Type, ev.Details)
			}
		}
	}
}

// TestStoredEvent: the event survives scrubbing into the tenant logs with
// its target, and SCIM token IDs are kept under a name the scrubber allows.
func TestStoredEvent(t *testing.T) {
	e := newEnv(t)
	rec := logs.NewRecorder(e.st, logs.Config{}, slog.New(slog.NewTextHandler(e.logs, nil)))
	e.recorder = rec
	tok := e.adminToken(t)
	e.do(t, tok, "POST", "/members/auth0%7Cbob/roles", map[string]any{"role_ids": []string{e.roles["Member"]}})
	e.do(t, tok, "DELETE", "/identity-providers/con_x/provisioning/scim-tokens/tok1", nil)
	must(t, rec.Flush(context.Background()))
	res, err := e.st.Logs().LatestLogs(context.Background(), e.tn.ID, nil, 10, time.Now().Add(time.Hour))
	must(t, err)
	got := map[string]map[string]any{}
	for _, l := range res {
		var body struct {
			Details struct {
				Target map[string]any `json:"target"`
			} `json:"details"`
		}
		must(t, json.Unmarshal(l.Body, &body))
		got[l.Type] = body.Details.Target
	}
	if m := got["my_organization_api_member_succeeded"]; m["user_id"] != "auth0|bob" || !reflect.DeepEqual(m["role_ids"], []any{e.roles["Member"]}) {
		t.Errorf("member target %v", m)
	}
	if m := got["my_organization_api_idp_failed"]; m["idp_id"] != "con_x" || m["idp_scim_id"] != "tok1" {
		t.Errorf("SCIM target %v", m)
	}
}
