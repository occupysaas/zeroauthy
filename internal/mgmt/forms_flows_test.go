package mgmt_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// ffAPI is the Plan 38b Management surface.
type ffAPI interface {
	ListForms(http.ResponseWriter, *http.Request, mgmtapi.ListFormsParams)
	CreateForm(http.ResponseWriter, *http.Request)
	GetForm(http.ResponseWriter, *http.Request, string, mgmtapi.GetFormParams)
	UpdateForm(http.ResponseWriter, *http.Request, string)
	DeleteForm(http.ResponseWriter, *http.Request, string)
	ListFlows(http.ResponseWriter, *http.Request, mgmtapi.ListFlowsParams)
	CreateFlow(http.ResponseWriter, *http.Request)
	GetFlow(http.ResponseWriter, *http.Request, string, mgmtapi.GetFlowParams)
	UpdateFlow(http.ResponseWriter, *http.Request, string)
	DeleteFlow(http.ResponseWriter, *http.Request, string)
	ListFlowExecutions(http.ResponseWriter, *http.Request, string, mgmtapi.ListFlowExecutionsParams)
	GetFlowExecution(http.ResponseWriter, *http.Request, string, string, mgmtapi.GetFlowExecutionParams)
	DeleteFlowExecution(http.ResponseWriter, *http.Request, string, string)
	ListFlowsVaultConnections(http.ResponseWriter, *http.Request, mgmtapi.ListFlowsVaultConnectionsParams)
	CreateFlowsVaultConnection(http.ResponseWriter, *http.Request)
	GetFlowsVaultConnection(http.ResponseWriter, *http.Request, string)
	UpdateFlowsVaultConnection(http.ResponseWriter, *http.Request, string)
	DeleteFlowsVaultConnection(http.ResponseWriter, *http.Request, string)
}

func ff(t *testing.T, e *clientsEnv) ffAPI {
	t.Helper()
	a, ok := any(e.h).(ffAPI)
	if !ok {
		t.Fatal("Forms and Flows Management handlers are missing")
	}
	return a
}

// ffCall runs one handler; the query string is parsed by the handler from
// the request (the generated params are passed empty).
func ffCall(t *testing.T, e *clientsEnv, method, target string, body any, fn http.HandlerFunc) (int, any, string) {
	t.Helper()
	w, out := e.call(t, e.tn, m2mCaller(), method, target, body, fn)
	return w.Code, out, w.Body.String()
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

var profileForm = map[string]any{"name": "Progressive profile",
	"languages": map[string]any{"primary": "en"},
	"nodes": []any{map[string]any{"id": "step_1", "type": "STEP", "config": map[string]any{
		"components": []any{
			map[string]any{"id": "rich", "category": "BLOCK", "type": "RICH_TEXT", "config": map[string]any{"content": "<p>Hi</p>"}},
			map[string]any{"id": "full_name", "category": "FIELD", "type": "TEXT", "required": true, "label": "Name"},
			map[string]any{"id": "next", "category": "BLOCK", "type": "NEXT_BUTTON", "config": map[string]any{"text": "Continue"}},
		}, "next_node": "$ending"}}},
	"start":  map[string]any{"next_node": "step_1"},
	"ending": map[string]any{"resume_flow": true}}

func TestFormsCRUD(t *testing.T) {
	e := newClientsEnv(t)
	a := ff(t, e)
	code, out, raw := ffCall(t, e, "POST", "/api/v2/forms", profileForm, a.CreateForm)
	if code != 201 {
		t.Fatalf("create: %d %s", code, raw)
	}
	f := obj(out)
	id, _ := f["id"].(string)
	if !strings.HasPrefix(id, "ap_") || len(id) > 30 || f["name"] != "Progressive profile" || f["created_at"] == nil || len(f["nodes"].([]any)) != 1 || f["ending"] == nil {
		t.Fatalf("created %v", f)
	}
	get := func(w http.ResponseWriter, r *http.Request) { a.GetForm(w, r, id, mgmtapi.GetFormParams{}) }
	if code, out, _ := ffCall(t, e, "GET", "/api/v2/forms/"+id, nil, get); code != 200 || obj(out)["start"] == nil {
		t.Fatalf("get: %d %v", code, out)
	}
	upd := func(w http.ResponseWriter, r *http.Request) { a.UpdateForm(w, r, id) }
	code, out, raw = ffCall(t, e, "PATCH", "/api/v2/forms/"+id, map[string]any{"name": "Renamed", "ending": nil}, upd)
	if code != 200 || obj(out)["name"] != "Renamed" || obj(out)["ending"] != nil || obj(out)["nodes"] == nil {
		t.Fatalf("patch: %d %s", code, raw)
	}
	list := func(w http.ResponseWriter, r *http.Request) { a.ListForms(w, r, mgmtapi.ListFormsParams{}) }
	code, out, raw = ffCall(t, e, "GET", "/api/v2/forms", nil, list)
	if arr, ok := out.([]any); code != 200 || !ok || len(arr) != 1 || obj(arr[0])["nodes"] != nil || obj(arr[0])["id"] != id {
		t.Fatalf("list: %d %s", code, raw)
	}
	code, out, raw = ffCall(t, e, "GET", "/api/v2/forms?include_totals=true&per_page=10", nil, list)
	if code != 200 || obj(out)["total"] != float64(1) || len(obj(out)["forms"].([]any)) != 1 {
		t.Fatalf("list totals: %d %s", code, raw)
	}
	del := func(w http.ResponseWriter, r *http.Request) { a.DeleteForm(w, r, id) }
	if code, _, raw := ffCall(t, e, "DELETE", "/api/v2/forms/"+id, nil, del); code != 204 {
		t.Fatalf("delete: %d %s", code, raw)
	}
	if code, _, _ := ffCall(t, e, "GET", "/api/v2/forms/"+id, nil, get); code != 404 {
		t.Fatalf("get deleted: %d", code)
	}
}

func TestFormsSchemaRefusals(t *testing.T) {
	e := newClientsEnv(t)
	a := ff(t, e)
	for name, body := range map[string]any{
		"missing name":   map[string]any{"nodes": []any{}},
		"unknown member": map[string]any{"name": "x", "colour": "red"},
		"unknown component": map[string]any{"name": "x", "nodes": []any{map[string]any{"id": "s", "type": "STEP", "config": map[string]any{
			"components": []any{map[string]any{"id": "f", "category": "FIELD", "type": "HOLOGRAM"}}}}}},
		"bad identifier": map[string]any{"name": "x", "start": map[string]any{"next_node": "has space"}},
		"not json":       "{",
	} {
		code, out, raw := ffCall(t, e, "POST", "/api/v2/forms", body, a.CreateForm)
		if code != 400 || obj(out)["statusCode"] != float64(400) {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
	// Stored-only components (LR38b-3) are accepted.
	pay := map[string]any{"name": "pay", "nodes": []any{map[string]any{"id": "s", "type": "STEP", "config": map[string]any{
		"components": []any{map[string]any{"id": "card", "category": "FIELD", "type": "PAYMENT", "config": map[string]any{"provider": "STRIPE", "charge": map[string]any{"type": "ONE_OFF", "one_off": map[string]any{"amount": 10, "currency": "USD"}}, "credentials": map[string]any{"public_key": "pk", "private_key": "sk"}}}}}}}}
	if code, _, raw := ffCall(t, e, "POST", "/api/v2/forms", pay, a.CreateForm); code != 201 {
		t.Errorf("payment field: %d %s", code, raw)
	}
}

func TestFlowsCRUDAndVendorActionsStored(t *testing.T) {
	e := newClientsEnv(t)
	a := ff(t, e)
	flow := map[string]any{"name": "update profile", "actions": []any{
		map[string]any{"id": "store", "type": "FLOW", "action": "STORE_VARS", "params": map[string]any{"vars": map[string]any{"n": "{{fields.full_name}}"}}},
		map[string]any{"id": "notify", "type": "SLACK", "action": "POST_MESSAGE", "params": map[string]any{"connection_id": "ac_slack", "text": "hi"}},
	}}
	code, out, raw := ffCall(t, e, "POST", "/api/v2/flows", flow, a.CreateFlow)
	if code != 201 {
		t.Fatalf("create: %d %s", code, raw)
	}
	id := obj(out)["id"].(string)
	if !strings.HasPrefix(id, "af_") || len(obj(out)["actions"].([]any)) != 2 {
		t.Fatalf("flow %v", out)
	}
	upd := func(w http.ResponseWriter, r *http.Request) { a.UpdateFlow(w, r, id) }
	if code, out, raw := ffCall(t, e, "PATCH", "/api/v2/flows/"+id, map[string]any{"actions": []any{}}, upd); code != 200 || len(obj(out)["actions"].([]any)) != 0 {
		t.Fatalf("patch: %d %s", code, raw)
	}
	bad := map[string]any{"name": "bad", "actions": []any{map[string]any{"id": "x", "type": "FLOW", "action": "TELEPORT", "params": map[string]any{}}}}
	if code, _, raw := ffCall(t, e, "POST", "/api/v2/flows", bad, a.CreateFlow); code != 400 {
		t.Fatalf("unknown action: %d %s", code, raw)
	}
	list := func(w http.ResponseWriter, r *http.Request) { a.ListFlows(w, r, mgmtapi.ListFlowsParams{}) }
	if code, out, raw := ffCall(t, e, "GET", "/api/v2/flows?include_totals=true", nil, list); code != 200 || obj(out)["total"] != float64(1) {
		t.Fatalf("list: %d %s", code, raw)
	}
}

// TestFlowDeleteInUse: a flow a form's FLOW node runs cannot be deleted.
func TestFlowDeleteInUse(t *testing.T) {
	e := newClientsEnv(t)
	a := ff(t, e)
	_, out, _ := ffCall(t, e, "POST", "/api/v2/flows", map[string]any{"name": "f"}, a.CreateFlow)
	flowID := obj(out)["id"].(string)
	form := map[string]any{"name": "uses flow", "nodes": []any{map[string]any{"id": "run", "type": "FLOW", "config": map[string]any{"flow_id": flowID, "next_node": "$ending"}}},
		"start": map[string]any{"next_node": "run"}}
	if code, _, raw := ffCall(t, e, "POST", "/api/v2/forms", form, a.CreateForm); code != 201 {
		t.Fatalf("form: %d %s", code, raw)
	}
	del := func(w http.ResponseWriter, r *http.Request) { a.DeleteFlow(w, r, flowID) }
	if code, _, raw := ffCall(t, e, "DELETE", "/api/v2/flows/"+flowID, nil, del); code != 409 {
		t.Fatalf("delete in use: %d %s", code, raw)
	}
}

// TestFlowDeleteInUseByEndingAndResend: an ending's after_submit flow and a
// RESEND_BUTTON's flow are references too.
func TestFlowDeleteInUseByEndingAndResend(t *testing.T) {
	e := newClientsEnv(t)
	a := ff(t, e)
	for _, ref := range []string{"after_submit", "resend"} {
		_, out, _ := ffCall(t, e, "POST", "/api/v2/flows", map[string]any{"name": ref}, a.CreateFlow)
		flowID := obj(out)["id"].(string)
		step := map[string]any{"id": "s", "type": "STEP", "config": map[string]any{"next_node": "$ending", "components": []any{}}}
		form := map[string]any{"name": ref, "start": map[string]any{"next_node": "s"}, "nodes": []any{step}}
		if ref == "after_submit" {
			form["ending"] = map[string]any{"after_submit": map[string]any{"flow_id": flowID}}
		} else {
			step["config"].(map[string]any)["components"] = []any{map[string]any{"id": "again", "category": "BLOCK", "type": "RESEND_BUTTON", "config": map[string]any{"active_text": "Resend", "button_text": "Resend", "waiting_text": "Wait", "flow_id": flowID}}}
		}
		if code, _, raw := ffCall(t, e, "POST", "/api/v2/forms", form, a.CreateForm); code != 201 {
			t.Fatalf("%s form: %d %s", ref, code, raw)
		}
		del := func(w http.ResponseWriter, r *http.Request) { a.DeleteFlow(w, r, flowID) }
		if code, _, raw := ffCall(t, e, "DELETE", "/api/v2/flows/"+flowID, nil, del); code != 409 {
			t.Fatalf("%s delete in use: %d %s", ref, code, raw)
		}
	}
}

// TestVaultConnectionsWriteOnly: setups are sealed, never returned, and
// identified by a fingerprint that changes with the setup.
func TestVaultConnectionsWriteOnly(t *testing.T) {
	e := newClientsEnv(t)
	a := ff(t, e)
	const sentinel = "VAULT_SECRET_SENTINEL_1"
	body := map[string]any{"name": "billing API", "app_id": "HTTP", "setup": map[string]any{"type": "BEARER", "token": sentinel}}
	code, out, raw := ffCall(t, e, "POST", "/api/v2/flows/vault/connections", body, a.CreateFlowsVaultConnection)
	if code != 201 || strings.Contains(raw, sentinel) || obj(out)["setup"] != nil || obj(out)["ready"] != true || obj(out)["fingerprint"] == "" {
		t.Fatalf("create: %d %s", code, raw)
	}
	id := obj(out)["id"].(string)
	fp := obj(out)["fingerprint"].(string)
	repo, _ := store.FormsFlows(t.Context(), e.st)
	v, err := repo.GetFlowVaultConnection(t.Context(), e.tn.ID, id)
	if err != nil || bytes.Contains(v.SetupSealed, []byte(sentinel)) {
		t.Fatalf("stored %v", err)
	}
	if plain, err := keys.OpenFlowVaultSetup(e.w, e.tn.ID, id, v.SetupSealed); err != nil || !bytes.Contains(plain, []byte(sentinel)) {
		t.Fatalf("sealed setup %v", err)
	}
	get := func(w http.ResponseWriter, r *http.Request) { a.GetFlowsVaultConnection(w, r, id) }
	if code, _, raw := ffCall(t, e, "GET", "/api/v2/flows/vault/connections/"+id, nil, get); code != 200 || strings.Contains(raw, sentinel) {
		t.Fatalf("get: %d %s", code, raw)
	}
	upd := func(w http.ResponseWriter, r *http.Request) { a.UpdateFlowsVaultConnection(w, r, id) }
	code, out, raw = ffCall(t, e, "PATCH", "/api/v2/flows/vault/connections/"+id, map[string]any{"setup": map[string]any{"type": "BEARER", "token": "other"}}, upd)
	if code != 200 || obj(out)["fingerprint"] == fp || strings.Contains(raw, "other") {
		t.Fatalf("patch: %d %s", code, raw)
	}
	// Vendor apps are stored but not ready (LR38b-1); uninitialized ones too.
	slack := map[string]any{"name": "chat", "app_id": "SLACK", "setup": map[string]any{"type": "WEBHOOK", "url": "https://hooks.slack.com/services/x"}}
	if code, out, raw := ffCall(t, e, "POST", "/api/v2/flows/vault/connections", slack, a.CreateFlowsVaultConnection); code != 201 || obj(out)["ready"] != false {
		t.Fatalf("slack: %d %s", code, raw)
	}
	if code, out, raw := ffCall(t, e, "POST", "/api/v2/flows/vault/connections", map[string]any{"name": "later", "app_id": "HTTP"}, a.CreateFlowsVaultConnection); code != 201 || obj(out)["ready"] != false {
		t.Fatalf("uninitialized: %d %s", code, raw)
	}
	list := func(w http.ResponseWriter, r *http.Request) {
		a.ListFlowsVaultConnections(w, r, mgmtapi.ListFlowsVaultConnectionsParams{})
	}
	if code, out, raw := ffCall(t, e, "GET", "/api/v2/flows/vault/connections", nil, list); code != 200 || len(out.([]any)) != 3 || strings.Contains(raw, "hooks.slack.com") {
		t.Fatalf("list: %d %s", code, raw)
	}
	del := func(w http.ResponseWriter, r *http.Request) { a.DeleteFlowsVaultConnection(w, r, id) }
	if code, _, _ := ffCall(t, e, "DELETE", "/api/v2/flows/vault/connections/"+id, nil, del); code != 204 {
		t.Fatalf("delete: %d", code)
	}
}

func TestFlowExecutionsAPI(t *testing.T) {
	e := newClientsEnv(t)
	a := ff(t, e)
	_, out, _ := ffCall(t, e, "POST", "/api/v2/flows", map[string]any{"name": "f"}, a.CreateFlow)
	flowID := obj(out)["id"].(string)
	repo, _ := store.FormsFlows(t.Context(), e.st)
	t0 := time.Now().UTC().Add(-time.Hour)
	for i, id := range []string{"afe_a", "afe_b", "afe_c"} {
		if err := repo.CreateFlowExecution(t.Context(), &store.FlowExecution{TenantID: e.tn.ID, ID: id, FlowID: flowID, TraceID: "tr_" + id, Status: "success",
			Debug: json.RawMessage(`{"actions":[]}`), CreatedAt: t0.Add(time.Duration(i) * time.Minute), UpdatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	list := func(w http.ResponseWriter, r *http.Request) {
		a.ListFlowExecutions(w, r, flowID, mgmtapi.ListFlowExecutionsParams{})
	}
	code, out, raw := ffCall(t, e, "GET", "/api/v2/flows/"+flowID+"/executions", nil, list)
	if arr, ok := out.([]any); code != 200 || !ok || len(arr) != 3 || obj(arr[0])["id"] != "afe_c" || obj(arr[0])["debug"] != nil {
		t.Fatalf("list: %d %s", code, raw)
	}
	code, out, raw = ffCall(t, e, "GET", "/api/v2/flows/"+flowID+"/executions?take=2", nil, list)
	next, _ := obj(out)["next"].(string)
	if code != 200 || len(obj(out)["executions"].([]any)) != 2 || next == "" {
		t.Fatalf("checkpoint: %d %s", code, raw)
	}
	code, out, raw = ffCall(t, e, "GET", "/api/v2/flows/"+flowID+"/executions?take=2&from="+next, nil, list)
	if code != 200 || len(obj(out)["executions"].([]any)) != 1 || obj(out)["next"] != nil {
		t.Fatalf("checkpoint 2: %d %s", code, raw)
	}
	get := func(hydrate bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			p := mgmtapi.GetFlowExecutionParams{}
			if hydrate {
				h := []mgmtapi.GetFlowExecutionParamsHydrate{"debug"}
				p.Hydrate = &h
			}
			a.GetFlowExecution(w, r, flowID, "afe_a", p)
		}
	}
	if code, out, _ := ffCall(t, e, "GET", "/api/v2/flows/x/executions/afe_a", nil, get(false)); code != 200 || obj(out)["debug"] != nil {
		t.Fatalf("get: %d %v", code, out)
	}
	if code, out, _ := ffCall(t, e, "GET", "/api/v2/flows/x/executions/afe_a?hydrate=debug", nil, get(true)); code != 200 || obj(out)["debug"] == nil {
		t.Fatalf("get hydrated: %d %v", code, out)
	}
	other := func(w http.ResponseWriter, r *http.Request) {
		a.GetFlowExecution(w, r, "af_other", "afe_a", mgmtapi.GetFlowExecutionParams{})
	}
	if code, _, _ := ffCall(t, e, "GET", "/api/v2/flows/af_other/executions/afe_a", nil, other); code != 404 {
		t.Fatalf("other flow: %d", code)
	}
	del := func(w http.ResponseWriter, r *http.Request) { a.DeleteFlowExecution(w, r, flowID, "afe_a") }
	if code, _, _ := ffCall(t, e, "DELETE", "/x", nil, del); code != 204 {
		t.Fatalf("delete: %d", code)
	}
}
