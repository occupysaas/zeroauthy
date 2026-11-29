package netacl

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func rule(t *testing.T, raw string) Rule {
	t.Helper()
	var r Rule
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("rule %s: %v", raw, err)
	}
	return r
}

func acl(t *testing.T, id string, priority int, raw string) *ACL {
	t.Helper()
	return &ACL{ID: id, Description: id, Active: true, Priority: priority, Rule: rule(t, raw)}
}

func cidrs(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = `"10.0.` + string(rune('0'+i%10)) + `.0/24"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func TestValidate(t *testing.T) {
	ok := `{"action":{"block":true},"scope":"tenant","match":{"ipv4_cidrs":["10.0.0.0/8"]}}`
	for _, tc := range []struct {
		name, rule string
		priority   int
		desc       string
		wantErr    string
		warn       []string
	}{
		{name: "ok", rule: ok, priority: 50},
		{name: "single address", rule: `{"action":{"allow":true},"scope":"management","match":{"ipv4_cidrs":["192.0.2.7"],"ipv6_cidrs":["2001:db8::1","2001:db8::/32"]}}`, priority: 1},
		{name: "priority low", rule: ok, priority: 0, wantErr: "priority"},
		{name: "priority high", rule: ok, priority: 101, wantErr: "priority"},
		{name: "description long", rule: ok, priority: 5, desc: strings.Repeat("d", 256), wantErr: "description"},
		{name: "no action", rule: `{"action":{},"scope":"tenant","match_all":true}`, priority: 5, wantErr: "action"},
		{name: "two actions", rule: `{"action":{"block":true,"allow":true},"scope":"tenant","match_all":true}`, priority: 5, wantErr: "action"},
		{name: "bad scope", rule: `{"action":{"block":true},"scope":"everything","match_all":true}`, priority: 5, wantErr: "scope"},
		{name: "redirect without uri", rule: `{"action":{"redirect":true},"scope":"tenant","match_all":true}`, priority: 5, wantErr: "redirect_uri"},
		{name: "redirect http", rule: `{"action":{"redirect":true,"redirect_uri":"http://example.com/x"},"scope":"tenant","match_all":true}`, priority: 5, wantErr: "redirect_uri"},
		{name: "redirect relative", rule: `{"action":{"redirect":true,"redirect_uri":"/blocked"},"scope":"tenant","match_all":true}`, priority: 5, wantErr: "redirect_uri"},
		{name: "redirect uri on block", rule: `{"action":{"block":true,"redirect_uri":"https://example.com/"},"scope":"tenant","match_all":true}`, priority: 5, wantErr: "redirect_uri"},
		{name: "redirect ok", rule: `{"action":{"redirect":true,"redirect_uri":"https://example.com/blocked"},"scope":"tenant","match_all":true}`, priority: 5},
		{name: "match_all with match", rule: `{"action":{"block":true},"scope":"tenant","match_all":true,"match":{"hostnames":["a.example.com"]}}`, priority: 5, wantErr: "match_all"},
		{name: "nothing to match", rule: `{"action":{"block":true},"scope":"tenant"}`, priority: 5, wantErr: "match"},
		{name: "empty match", rule: `{"action":{"block":true},"scope":"tenant","match":{}}`, priority: 5, wantErr: "match"},
		{name: "empty list", rule: `{"action":{"block":true},"scope":"tenant","match":{"hostnames":[]}}`, priority: 5, wantErr: "hostnames"},
		{name: "21 cidrs", rule: `{"action":{"block":true},"scope":"tenant","match":{"ipv4_cidrs":` + cidrs(21) + `}}`, priority: 5, wantErr: "ipv4_cidrs"},
		{name: "20 cidrs", rule: `{"action":{"block":true},"scope":"tenant","match":{"ipv4_cidrs":` + cidrs(20) + `}}`, priority: 5},
		{name: "bad cidr", rule: `{"action":{"block":true},"scope":"tenant","match":{"ipv4_cidrs":["10.0.0.0/33"]}}`, priority: 5, wantErr: "ipv4_cidrs"},
		{name: "ipv6 in ipv4 list", rule: `{"action":{"block":true},"scope":"tenant","match":{"ipv4_cidrs":["2001:db8::/32"]}}`, priority: 5, wantErr: "ipv4_cidrs"},
		{name: "ipv4 in ipv6 list", rule: `{"action":{"block":true},"scope":"tenant","not_match":{"connecting_ipv6_cidrs":["10.0.0.1"]}}`, priority: 5, wantErr: "connecting_ipv6_cidrs"},
		{name: "bad hostname", rule: `{"action":{"block":true},"scope":"tenant","match":{"hostnames":["not a host"]}}`, priority: 5, wantErr: "hostnames"},
		{name: "signature refused", rule: `{"action":{"block":true},"scope":"tenant","match":{"http_message_signature":{"keys":[{"id":"key_123456789ABCDEFGH"}]}}}`, priority: 5, wantErr: "http_message_signature"},
		{name: "bad auth0_managed", rule: `{"action":{"block":true},"scope":"tenant","match":{"auth0_managed":["other.list"]}}`, priority: 5, wantErr: "auth0_managed"},
		{name: "geo warns", rule: `{"action":{"block":true},"scope":"tenant","match":{"geo_country_codes":["FR"],"asns":[64500]}}`, priority: 5, warn: []string{"asns", "geo_country_codes"}},
		{name: "managed warns", rule: `{"action":{"block":true},"scope":"tenant","not_match":{"auth0_managed":["auth0.low_reputation"]}}`, priority: 5, warn: []string{"auth0_managed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &ACL{Description: "d", Active: true, Priority: tc.priority, Rule: rule(t, tc.rule)}
			if tc.desc != "" {
				a.Description = tc.desc
			}
			warn, err := Validate(a)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error %v", err)
				}
			} else if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %v, want one naming %q", err, tc.wantErr)
			}
			if strings.Join(warn, ",") != strings.Join(tc.warn, ",") {
				t.Fatalf("warnings %v, want %v", warn, tc.warn)
			}
		})
	}
}

func TestValidateRejectsUnknownFields(t *testing.T) {
	for _, raw := range []string{
		`{"action":{"block":true},"scope":"tenant","match_all":true,"extra":1}`,
		`{"action":{"block":true,"deny":true},"scope":"tenant","match_all":true}`,
		`{"action":{"block":true},"scope":"tenant","match":{"countries":["FR"]}}`,
		`{"action":{"block":false},"scope":"tenant","match_all":true}`,
		`{"action":{"block":true},"scope":"tenant","match_all":false}`,
	} {
		if _, err := ParseRule([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func jsonUnmarshal(raw string, v any) error { return json.Unmarshal([]byte(raw), v) }

// cidrsN is n distinct /24s in 10.<k>.0.0/16.
func cidrsN(n, k int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = `"10.` + itoa(k) + `.` + itoa(i) + `.0/24"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func itoa(i int) string { return strconv.Itoa(i) }
