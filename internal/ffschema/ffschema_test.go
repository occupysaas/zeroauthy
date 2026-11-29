package ffschema

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestCatalogOperations(t *testing.T) {
	c := Load()
	if c.Source == "" || len(c.SHA256) != 64 || c.Read == "" {
		t.Fatalf("provenance %q %q %q", c.Source, c.Read, c.SHA256)
	}
	if len(c.Operations) != 18 {
		t.Fatalf("%d operations", len(c.Operations))
	}
	for id, op := range c.Operations {
		if len(op.Scopes) != 1 || !strings.HasPrefix(op.Path, "/api/v2/") {
			t.Errorf("%s: %+v", id, op)
		}
		for _, n := range []string{op.Request, op.Response} {
			if n == "" {
				continue
			}
			if _, err := Schema(n); err != nil {
				t.Errorf("%s: %s: %v", id, n, err)
			}
		}
	}
}

// leaves are the concrete members of a oneOf tree.
func leaves(t *testing.T, name string) []map[string]any {
	t.Helper()
	var s map[string]any
	if err := json.Unmarshal(Load().Defs[name], &s); err != nil {
		t.Fatal(err)
	}
	if one, ok := s["oneOf"].([]any); ok {
		var out []map[string]any
		for _, r := range one {
			ref := r.(map[string]any)["$ref"].(string)
			out = append(out, leaves(t, ref[strings.LastIndex(ref, "/")+1:])...)
		}
		return out
	}
	return []map[string]any{s}
}

func enumOf(t *testing.T, prop any) string {
	t.Helper()
	p := prop.(map[string]any)
	if ref, ok := p["$ref"].(string); ok {
		var s map[string]any
		_ = json.Unmarshal(Load().Defs[ref[strings.LastIndex(ref, "/")+1:]], &s)
		p = s
	}
	if c, ok := p["const"].(string); ok {
		return c
	}
	return p["enum"].([]any)[0].(string)
}

// TestCoreActionsInCatalog: every core action exists in the frozen catalog,
// and the vendor actions that are only stored are the rest.
func TestCoreActionsInCatalog(t *testing.T) {
	have := map[string][]string{}
	for _, l := range leaves(t, "FlowAction") {
		p := l["properties"].(map[string]any)
		typ, act := enumOf(t, p["type"]), enumOf(t, p["action"])
		have[typ] = append(have[typ], act)
	}
	for typ, acts := range CoreActions {
		for _, a := range acts {
			if !slices.Contains(have[typ], a) {
				t.Errorf("core action %s %s not in catalog", typ, a)
			}
		}
	}
	if ActionSupport("SLACK", "POST_MESSAGE") != Stored || ActionSupport("AUTH0", "MAKE_CALL") != Stored || ActionSupport("FLOW", "STORE_VARS") != Supported {
		t.Fatal("support classification")
	}
}

func TestComponentsInCatalog(t *testing.T) {
	var types []string
	for _, l := range leaves(t, "FormComponent") {
		types = append(types, enumOf(t, l["properties"].(map[string]any)["type"]))
	}
	for typ := range UnavailableComponents {
		if !slices.Contains(types, typ) {
			t.Errorf("%s not in catalog", typ)
		}
	}
	for _, want := range []string{"TEXT", "EMAIL", "PASSWORD", "RECAPTCHA", "HTML", "NEXT_BUTTON"} {
		if !slices.Contains(types, want) || ComponentSupport(want) != Supported {
			t.Errorf("%s missing or unsupported", want)
		}
	}
}

func TestValidate(t *testing.T) {
	ok := map[string]any{"name": "profile", "nodes": []any{map[string]any{"id": "step_1", "type": "STEP", "config": map[string]any{
		"components": []any{map[string]any{"id": "full_name", "category": "FIELD", "type": "TEXT", "required": true}}, "next_node": "$ending"}}},
		"start": map[string]any{"next_node": "step_1"}}
	if err := Validate("CreateFormRequestContent", ok); err != nil {
		t.Fatalf("valid form: %v", err)
	}
	bad := map[string]any{"name": "x", "nodes": []any{map[string]any{"id": "step_1", "type": "STEP", "config": map[string]any{
		"components": []any{map[string]any{"id": "f", "category": "FIELD", "type": "NOT_A_TYPE"}}}}}}
	err := Validate("CreateFormRequestContent", bad)
	if ve, isVE := err.(*ValidationError); !isVE || !strings.HasPrefix(ve.Message(), "Payload validation error") {
		t.Fatalf("invalid form: %v", err)
	}
	if err := Validate("CreateFormRequestContent", map[string]any{"name": "x", "extra": 1}); err == nil {
		t.Fatal("unknown property accepted")
	}
	flow := map[string]any{"name": "f", "actions": []any{map[string]any{"id": "store", "type": "FLOW", "action": "STORE_VARS", "params": map[string]any{"vars": map[string]any{"a": "{{fields.full_name}}"}}}}}
	if err := Validate("CreateFlowRequestContent", flow); err != nil {
		t.Fatalf("valid flow: %v", err)
	}
	secret := map[string]any{"name": "v", "app_id": "HTTP", "setup": map[string]any{"type": "BEARER", "token": "do-not-echo-123"}, "junk": true}
	err = Validate("CreateFlowsVaultConnectionRequestContent", secret)
	if err == nil || strings.Contains(err.Error(), "do-not-echo-123") {
		t.Fatalf("vault error %v", err)
	}
}
