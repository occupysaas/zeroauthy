package seed

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

// TestSeedNetworkACLs: a tenant's network_acls are created once by
// priority (runtime edits survive a restart), validated like the
// Management API's, and refused beyond the limit or with duplicate
// priorities.
func TestSeedNetworkACLs(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	doc := `tenants: [{name: acme, network_acls: [
  {description: office, active: true, priority: 1, rule: {action: {allow: true}, scope: tenant, match: {ipv4_cidrs: ["198.51.100.0/24"]}}},
  {description: everyone else, active: false, rule: {action: {block: true}, scope: management, match_all: true}}]}]`
	if err := applySeed(t, st, doc, ModeApply); err != nil {
		t.Fatal(err)
	}
	tn, _ := st.Tenants().GetByName(ctx, "acme")
	list, err := st.ListNetworkACLs(ctx, tn.ID)
	if err != nil || len(list) != 2 || list[0].Priority != 1 || list[1].Priority != 50 || list[1].Active || !uuidLike(list[0].ID) {
		t.Fatalf("seeded %+v %v", list, err)
	}
	var rule map[string]any
	_ = json.Unmarshal(list[0].Rule, &rule)
	if rule["scope"] != "tenant" {
		t.Fatalf("rule %s", list[0].Rule)
	}
	// A runtime edit survives the next start.
	edited := list[1].Clone()
	edited.Description, edited.Active = "edited", true
	if err := st.UpdateNetworkACL(ctx, edited); err != nil {
		t.Fatal(err)
	}
	if err := applySeed(t, st, doc, ModeApply); err != nil {
		t.Fatal(err)
	}
	if again, _ := st.ListNetworkACLs(ctx, tn.ID); len(again) != 2 || again[1].Description != "edited" {
		t.Fatalf("after restart %+v", again)
	}

	for name, bad := range map[string]string{
		"invalid rule":       `tenants: [{name: b, network_acls: [{description: x, active: true, rule: {action: {block: true}, scope: tenant}}]}]`,
		"unknown field":      `tenants: [{name: b, network_acls: [{description: x, active: true, colour: red, rule: {action: {block: true}, scope: tenant, match_all: true}}]}]`,
		"duplicate priority": `tenants: [{name: b, network_acls: [{description: x, active: true, priority: 3, rule: {action: {block: true}, scope: tenant, match_all: true}}, {description: y, active: true, priority: 3, rule: {action: {log: true}, scope: tenant, match_all: true}}]}]`,
		"missing active":     `tenants: [{name: b, network_acls: [{description: x, rule: {action: {block: true}, scope: tenant, match_all: true}}]}]`,
		"too many":           `tenants: [{name: b, network_acls: [` + strings.Repeat(`{description: x, active: true, rule: {action: {log: true}, scope: tenant, match_all: true}},`, 11) + `]}]`,
	} {
		f, err := Parse([]byte(bad))
		if err == nil {
			err = Apply(ctx, memory.New(), f, fixedNow, testWrapper(t))
		}
		if err == nil || !strings.Contains(err.Error(), "network ACL") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func uuidLike(s string) bool { return len(s) == 36 && strings.Count(s, "-") == 4 }
