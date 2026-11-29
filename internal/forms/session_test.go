package forms

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/flows"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

type env struct {
	t    *testing.T
	st   store.Store
	ff   store.FormsFlowsRepo
	r    *Runner
	flow string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st := memory.New()
	ctx := context.Background()
	if err := st.Tenants().Create(ctx, &store.Tenant{ID: "ten_a", Name: "acme", Domains: []string{"acme.example.test"}}); err != nil {
		t.Fatal(err)
	}
	w, _ := keys.NewLocalWrapper(bytes.Repeat([]byte{4}, 32))
	ff, _ := store.FormsFlows(ctx, st)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	e := &env{t: t, st: st, ff: ff, r: &Runner{Flows: &flows.Engine{Store: st, Wrapper: w, Now: func() time.Time { return now }}}}
	// A flow that greets and fails on demand.
	actions, _ := json.Marshal([]any{
		map[string]any{"id": "maybe", "type": "FLOW", "action": "BOOLEAN_CONDITION", "params": map[string]any{"if": map[string]any{"operator": "EQUAL", "operands": []any{"{{fields.first}}", "fail"}},
			"then": []any{map[string]any{"id": "err", "type": "FLOW", "action": "ERROR_MESSAGE", "params": map[string]any{"message": "No {{fields.first}}"}}}}},
		map[string]any{"id": "greet", "type": "FLOW", "action": "STORE_VARS", "params": map[string]any{"vars": map[string]any{"greeting": "Hi {{fields.first}}"}}},
	})
	e.flow = "af_greet"
	if err := ff.CreateFlow(ctx, &store.Flow{TenantID: "ten_a", ID: e.flow, Name: "greet", Actions: actions, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	return e
}

func step(id, next string, comps ...map[string]any) map[string]any {
	c := []any{}
	for _, x := range comps {
		c = append(c, x)
	}
	return map[string]any{"id": id, "type": "STEP", "config": map[string]any{"components": c, "next_node": next}}
}

func field(id, typ string, required bool, cfg map[string]any) map[string]any {
	m := map[string]any{"id": id, "category": "FIELD", "type": typ, "required": required}
	if cfg != nil {
		m["config"] = cfg
	}
	return m
}

func block(id, typ string, cfg map[string]any) map[string]any {
	return map[string]any{"id": id, "category": "BLOCK", "type": typ, "config": cfg}
}

func (e *env) def(form map[string]any) *Definition {
	e.t.Helper()
	raw, _ := json.Marshal(form)
	d, err := Parse(&store.Form{TenantID: "ten_a", ID: "ap_1", Name: "f", Body: raw})
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

var ctxData = map[string]any{"user": map[string]any{"user_id": "auth0|u1", "email": "j@example.com"}}

func TestStepNavigation(t *testing.T) {
	e := newEnv(t)
	d := e.def(map[string]any{
		"start": map[string]any{"next_node": "one", "hidden_fields": []any{map[string]any{"key": "email", "value": "{{context.user.email}}"}}},
		"nodes": []any{
			step("one", "two", field("first", "TEXT", true, map[string]any{"max_length": 10}), field("age", "NUMBER", false, map[string]any{"min_value": 18}), block("next", "NEXT_BUTTON", map[string]any{"text": "Next"})),
			step("two", "$ending", field("ok", "LEGAL", true, nil), block("back", "PREVIOUS_BUTTON", map[string]any{"text": "Back"}),
				block("skip", "JUMP_BUTTON", map[string]any{"text": "Skip", "next_node": "three"})),
			step("three", "$ending", field("color", "CHOICE", false, map[string]any{"options": []any{map[string]any{"value": "red", "label": "Red"}}})),
		},
		"ending": map[string]any{"resume_flow": true},
	})
	ctx := context.Background()
	j, out, err := e.r.Begin(ctx, "ten_a", d, Prefill{Fields: map[string]any{"first": "Jo"}, Context: ctxData})
	if err != nil || out.Step == nil || out.Step.ID != "one" || j.Fields["email"] != "j@example.com" || j.Fields["first"] != "Jo" {
		t.Fatalf("begin %+v %+v %v", j, out, err)
	}
	// Validation errors keep the step.
	out, _ = e.r.Submit(ctx, "ten_a", d, j, Next(), url.Values{"first": {""}, "age": {"12"}})
	if out.Step.ID != "one" || out.Errors["first"] != ErrRequired || out.Errors["age"] != ErrTooSmall {
		t.Fatalf("invalid %+v", out)
	}
	out, _ = e.r.Submit(ctx, "ten_a", d, j, Next(), url.Values{"first": {"this is too long"}})
	if out.Errors["first"] != ErrTooLong {
		t.Fatalf("too long %+v", out)
	}
	out, _ = e.r.Submit(ctx, "ten_a", d, j, Next(), url.Values{"first": {"Jane"}, "age": {"30"}})
	if out.Step == nil || out.Step.ID != "two" || j.Fields["first"] != "Jane" || j.Fields["age"] != float64(30) {
		t.Fatalf("next %+v %v", out, j.Fields)
	}
	// Previous goes back without validating; next again comes forward.
	out, _ = e.r.Submit(ctx, "ten_a", d, j, Previous(), nil)
	if out.Step.ID != "one" {
		t.Fatalf("previous %+v", out)
	}
	e.r.Submit(ctx, "ten_a", d, j, Next(), url.Values{"first": {"Jane"}})
	// A jump follows the button's own target; a client cannot name one.
	out, _ = e.r.Submit(ctx, "ten_a", d, j, Jump("skip"), url.Values{"ok": {"true"}})
	if out.Step == nil || out.Step.ID != "three" {
		t.Fatalf("jump %+v", out)
	}
	if out, _ := e.r.Submit(ctx, "ten_a", d, j, Jump("nope"), nil); out.Step.ID != "three" || out.FormError == "" {
		t.Fatalf("unknown jump %+v", out)
	}
	// An option outside the list is refused; then the ending resumes.
	if out, _ := e.r.Submit(ctx, "ten_a", d, j, Next(), url.Values{"color": {"blue"}}); out.Errors["color"] != ErrInvalidOption {
		t.Fatalf("option %+v", out)
	}
	out, _ = e.r.Submit(ctx, "ten_a", d, j, Next(), url.Values{"color": {"red"}})
	if !out.Ending || !j.Done || j.Fields["color"] != "red" {
		t.Fatalf("ending %+v %+v", out, j)
	}
	// A finished journey accepts nothing more.
	if _, err := e.r.Submit(ctx, "ten_a", d, j, Next(), nil); err == nil {
		t.Fatal("submit after ending")
	}
}

func TestFlowAndRouterNodes(t *testing.T) {
	e := newEnv(t)
	d := e.def(map[string]any{
		"start": map[string]any{"next_node": "ask"},
		"nodes": []any{
			step("ask", "run", field("first", "TEXT", true, nil)),
			map[string]any{"id": "run", "type": "FLOW", "config": map[string]any{"flow_id": e.flow, "next_node": "route"}},
			map[string]any{"id": "route", "type": "ROUTER", "config": map[string]any{
				"rules":    []any{map[string]any{"id": "vip", "condition": map[string]any{"operator": "STARTS_WITH", "operands": []any{"{{vars.greeting}}", "Hi V"}}, "next_node": "vip"}},
				"fallback": "$ending"}},
			step("vip", "$ending", block("t", "RICH_TEXT", map[string]any{"content": "{{vars.greeting}}"})),
		},
	})
	ctx := context.Background()
	j, _, _ := e.r.Begin(ctx, "ten_a", d, Prefill{Context: ctxData})
	out, err := e.r.Submit(ctx, "ten_a", d, j, Next(), url.Values{"first": {"Vera"}})
	if err != nil || out.Step == nil || out.Step.ID != "vip" || j.Vars["greeting"] != "Hi Vera" {
		t.Fatalf("router %+v %v %v", out, j.Vars, err)
	}
	// A flow error stays on the submitting step with the flow's message.
	j, _, _ = e.r.Begin(ctx, "ten_a", d, Prefill{Context: ctxData})
	out, _ = e.r.Submit(ctx, "ten_a", d, j, Next(), url.Values{"first": {"fail"}})
	if out.Step == nil || out.Step.ID != "ask" || out.FormError != "No fail" {
		t.Fatalf("flow error %+v", out)
	}
	// Fallback reaches the ending.
	out, _ = e.r.Submit(ctx, "ten_a", d, j, Next(), url.Values{"first": {"Bob"}})
	if !out.Ending {
		t.Fatalf("fallback %+v", out)
	}
}

func TestRoutingLoopsAndDanglingPointers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	loop := e.def(map[string]any{"start": map[string]any{"next_node": "r1"}, "nodes": []any{
		map[string]any{"id": "r1", "type": "ROUTER", "config": map[string]any{"fallback": "r2"}},
		map[string]any{"id": "r2", "type": "ROUTER", "config": map[string]any{"fallback": "r1"}},
	}})
	if _, _, err := e.r.Begin(ctx, "ten_a", loop, Prefill{}); err == nil {
		t.Fatal("router loop accepted")
	}
	dangling := e.def(map[string]any{"start": map[string]any{"next_node": "missing"}, "nodes": []any{}})
	if _, _, err := e.r.Begin(ctx, "ten_a", dangling, Prefill{}); err == nil {
		t.Fatal("dangling pointer accepted")
	}
}

func TestJourneyRoundTripAndBounds(t *testing.T) {
	e := newEnv(t)
	d := e.def(map[string]any{"start": map[string]any{"next_node": "one"}, "nodes": []any{step("one", "$ending", field("first", "TEXT", true, nil), field("pw", "PASSWORD", true, map[string]any{"hash": "SHA256"}))}})
	ctx := context.Background()
	j, _, _ := e.r.Begin(ctx, "ten_a", d, Prefill{Vars: map[string]any{"crm": "c-1"}})
	raw, err := j.Encode()
	if err != nil {
		t.Fatal(err)
	}
	j2, err := DecodeJourney(raw)
	if err != nil || j2.Node != "one" || j2.Vars["crm"] != "c-1" {
		t.Fatalf("round trip %+v %v", j2, err)
	}
	huge := url.Values{"first": {string(bytes.Repeat([]byte("x"), MaxValueLen+1))}, "pw": {"secret-pass"}}
	if out, _ := e.r.Submit(ctx, "ten_a", d, j2, Next(), huge); out.Errors["first"] != ErrTooLong {
		t.Fatalf("bound %+v", out)
	}
	out, _ := e.r.Submit(ctx, "ten_a", d, j2, Next(), url.Values{"first": {"J"}, "pw": {"secret-pass"}})
	// PASSWORD values are stored hashed as configured, never in clear.
	if !out.Ending || j2.Fields["pw"] == "secret-pass" || len(j2.Fields["pw"].(string)) != 64 {
		t.Fatalf("password %+v %v", out, j2.Fields)
	}
	if _, err := DecodeJourney(bytes.Repeat([]byte("a"), MaxJourneyBytes+1)); err == nil {
		t.Fatal("oversized journey decoded")
	}
}

func TestSelectionBlankDuplicates(t *testing.T) {
	for _, typ := range []string{"CHOICE", "DROPDOWN", "CARDS"} {
		t.Run(typ, func(t *testing.T) {
			e := newEnv(t)
			d := e.def(map[string]any{"start": map[string]any{"next_node": "one"}, "nodes": []any{step("one", "$ending", field("pick", typ, true, map[string]any{"options": []any{map[string]any{"value": "red", "label": "Red"}}}))}})
			j, _, err := e.r.Begin(context.Background(), "ten_a", d, Prefill{})
			if err != nil {
				t.Fatal(err)
			}
			out, err := e.r.Submit(context.Background(), "ten_a", d, j, Next(), url.Values{"pick": {"", " "}})
			if err != nil || out.Errors["pick"] != ErrRequired {
				t.Fatalf("blank selection: %+v %v", out, err)
			}
		})
	}
}
