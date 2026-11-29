package mgmt_test

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// listParamGaps are documented query parameters zeroauthy's contract does
// not declare yet, each with its owner. Plan 38d removes its own entries;
// an entry for a route or parameter that is now declared fails the test so
// the list cannot go stale.
var listParamGaps = map[string]string{
	// Early Access; tracked, not built (Plan 38d §1).
	"/clients?agent_id": "early access",
	"/roles?owner_id":   "early access",
	// Plan 38d Task 8.
	"/clients?external_client_id": "38d task 8",
	"/clients?from":               "38d task 8",
	"/clients?is_global":          "38d task 8",
	"/clients?q":                  "38d task 8",
	"/clients?take":               "38d task 8",
	"/custom-domains?from":        "38d task 8",
	"/custom-domains?take":        "38d task 8",
	"/logs?search":                "38d task 8",
	"/roles?from":                 "38d task 8",
	"/roles?take":                 "38d task 8",
	"/users/{}/refresh-tokens?include_totals": "38d task 8",
	"/users/{}/sessions?include_totals":       "38d task 8",
	"/users?primary_order":                    "38d task 8",
}

type contractParam struct {
	Ref  string `yaml:"$ref"`
	Name string `yaml:"name"`
	In   string `yaml:"in"`
}

// declaredQueryParams reads every GET route's query parameters from
// api/management.yaml, with {} for path parameters.
func declaredQueryParams(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile("../../api/management.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths      map[string]map[string]yaml.Node `yaml:"paths"`
		Components struct {
			Parameters map[string]contractParam `yaml:"parameters"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	brace := regexp.MustCompile(`\{[^}]+\}`)
	out := map[string][]string{}
	for path, ops := range doc.Paths {
		getNode, ok := ops["get"]
		if !ok || !strings.HasPrefix(path, "/api/v2/") {
			continue
		}
		var get struct {
			Parameters []contractParam `yaml:"parameters"`
		}
		if err := getNode.Decode(&get); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		// Path-level parameters apply to every operation.
		if shared, ok := ops["parameters"]; ok {
			var common []contractParam
			if err := shared.Decode(&common); err != nil {
				t.Fatalf("%s parameters: %v", path, err)
			}
			get.Parameters = append(get.Parameters, common...)
		}
		names := []string{}
		for _, p := range get.Parameters {
			if p.Ref != "" {
				p = doc.Components.Parameters[strings.TrimPrefix(p.Ref, "#/components/parameters/")]
			}
			if p.In == "query" {
				names = append(names, p.Name)
			}
		}
		out[brace.ReplaceAllString(strings.TrimPrefix(path, "/api/v2"), "{}")] = names
	}
	return out
}

// TestListParameterAudit (Plan 38d, Review Focus 4): every documented query
// parameter of a GET route zeroauthy serves is declared in the contract (and
// so reaches the handler), or is a named gap.
func TestListParameterAudit(t *testing.T) {
	raw, err := os.ReadFile("testdata/auth0-list-params.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Routes map[string][]string `json:"routes"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	declared := declaredQueryParams(t)
	var missing []string
	seenGap := map[string]bool{}
	for route, documented := range fixture.Routes {
		ours, served := declared[route]
		if !served {
			continue // the route itself is owned elsewhere or not served
		}
		for _, name := range documented {
			key := route + "?" + name
			if slices.Contains(ours, name) {
				if _, gap := listParamGaps[key]; gap {
					t.Errorf("%s is declared now; remove it from listParamGaps", key)
				}
				continue
			}
			if _, gap := listParamGaps[key]; gap {
				seenGap[key] = true
				continue
			}
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	for _, key := range missing {
		t.Errorf("documented parameter not declared: %s", key)
	}
	for key := range listParamGaps {
		if !seenGap[key] && !strings.Contains(key, "declared") {
			if _, ok := fixture.Routes[strings.SplitN(key, "?", 2)[0]]; !ok {
				t.Errorf("gap %s names a route the OpenAPI does not list", key)
			}
		}
	}
}
