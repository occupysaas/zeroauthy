package netacl

import (
	"net/netip"
	"slices"
	"testing"
)

func req(client, peer, host, ua string) Request {
	r := Request{Host: host, UserAgent: ua, Scope: ScopeAuthentication}
	if client != "" {
		r.ClientIP = netip.MustParseAddr(client)
	}
	if peer != "" {
		r.PeerIP = netip.MustParseAddr(peer)
	}
	return r
}

func TestEvaluate(t *testing.T) {
	block := func(id string, p int, match string) *ACL {
		return acl(t, id, p, `{"action":{"block":true},"scope":"tenant",`+match+`}`)
	}
	for _, tc := range []struct {
		name string
		acls []*ACL
		r    Request
		want string // "action:ruleID"
	}{
		{"no rules", nil, req("10.1.2.3", "", "a.test", ""), "none:"},
		{"ipv4 match", []*ACL{block("b", 5, `"match":{"ipv4_cidrs":["10.0.0.0/8"]}`)}, req("10.1.2.3", "", "a.test", ""), "block:b"},
		{"ipv4 miss", []*ACL{block("b", 5, `"match":{"ipv4_cidrs":["10.0.0.0/8"]}`)}, req("192.0.2.1", "", "a.test", ""), "none:"},
		{"single address", []*ACL{block("b", 5, `"match":{"ipv4_cidrs":["192.0.2.1"]}`)}, req("192.0.2.1", "", "a.test", ""), "block:b"},
		{"ipv4 or ipv6 is one signal", []*ACL{block("b", 5, `"match":{"ipv4_cidrs":["10.0.0.0/8"],"ipv6_cidrs":["2001:db8::/32"]}`)}, req("2001:db8::5", "", "a.test", ""), "block:b"},
		{"and across signals", []*ACL{block("b", 5, `"match":{"ipv4_cidrs":["10.0.0.0/8"],"hostnames":["a.test"]}`)}, req("10.1.1.1", "", "b.test", ""), "none:"},
		{"and across signals both", []*ACL{block("b", 5, `"match":{"ipv4_cidrs":["10.0.0.0/8"],"hostnames":["A.Test"]}`)}, req("10.1.1.1", "", "a.test:443", ""), "block:b"},
		{"or within a signal", []*ACL{block("b", 5, `"match":{"user_agents":["curl/8.0","bot/1"]}`)}, req("10.1.1.1", "", "a.test", "bot/1"), "block:b"},
		{"connecting ip uses the peer", []*ACL{block("b", 5, `"match":{"connecting_ipv4_cidrs":["203.0.113.0/24"]}`)}, req("10.1.1.1", "203.0.113.9", "a.test", ""), "block:b"},
		{"connecting ip ignores the client", []*ACL{block("b", 5, `"match":{"connecting_ipv4_cidrs":["10.0.0.0/8"]}`)}, req("10.1.1.1", "203.0.113.9", "a.test", ""), "none:"},
		{"not_match", []*ACL{block("b", 5, `"not_match":{"ipv4_cidrs":["10.0.0.0/8"]}`)}, req("192.0.2.1", "", "a.test", ""), "block:b"},
		{"not_match excludes", []*ACL{block("b", 5, `"not_match":{"ipv4_cidrs":["10.0.0.0/8"]}`)}, req("10.0.0.1", "", "a.test", ""), "none:"},
		{"match and not_match", []*ACL{block("b", 5, `"match":{"hostnames":["a.test"]},"not_match":{"ipv4_cidrs":["10.0.0.0/8"]}`)}, req("192.0.2.1", "", "a.test", ""), "block:b"},
		{"match and not_match excluded", []*ACL{block("b", 5, `"match":{"hostnames":["a.test"]},"not_match":{"ipv4_cidrs":["10.0.0.0/8"]}`)}, req("10.0.0.2", "", "a.test", ""), "none:"},
		{"match_all", []*ACL{block("b", 5, `"match_all":true`)}, req("10.0.0.2", "", "a.test", ""), "block:b"},
		{"unevaluable never matches", []*ACL{block("b", 5, `"match":{"geo_country_codes":["FR"]}`)}, req("10.0.0.2", "", "a.test", ""), "none:"},
		{"unevaluable not_match never matches", []*ACL{block("b", 5, `"not_match":{"asns":[64500]}`)}, req("10.0.0.2", "", "a.test", ""), "none:"},
		{"missing client ip does not match", []*ACL{block("b", 5, `"match":{"ipv4_cidrs":["0.0.0.0/0"]}`)}, req("", "", "a.test", ""), "none:"},
		{"empty ja3 does not match", []*ACL{block("b", 5, `"match":{"ja3_fingerprints":["abc"]}`)}, req("10.0.0.2", "", "a.test", ""), "none:"},
		{"ja4 match", []*ACL{block("b", 5, `"match":{"ja4_fingerprints":["t13d_x"]}`)}, func() Request { r := req("10.0.0.2", "", "a.test", ""); r.JA4 = "t13d_x"; return r }(), "block:b"},
		{"priority order", []*ACL{
			block("late", 20, `"match_all":true`),
			acl(t, "early", 10, `{"action":{"allow":true},"scope":"tenant","match_all":true}`),
		}, req("10.0.0.2", "", "a.test", ""), "allow:early"},
		{"redirect", []*ACL{acl(t, "r", 5, `{"action":{"redirect":true,"redirect_uri":"https://example.com/sorry"},"scope":"tenant","match_all":true}`)}, req("10.0.0.2", "", "a.test", ""), "redirect:r"},
		{"inactive skipped", []*ACL{func() *ACL { a := block("b", 5, `"match_all":true`); a.Active = false; return a }()}, req("10.0.0.2", "", "a.test", ""), "none:"},
		{"scope management skips authentication", []*ACL{acl(t, "m", 5, `{"action":{"block":true},"scope":"management","match_all":true}`)}, req("10.0.0.2", "", "a.test", ""), "none:"},
		{"scope authentication", []*ACL{acl(t, "a", 5, `{"action":{"block":true},"scope":"authentication","match_all":true}`)}, req("10.0.0.2", "", "a.test", ""), "block:a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := Compile(tc.acls).Evaluate(tc.r, nil)
			if got := d.Action + ":" + d.RuleID; got != tc.want {
				t.Fatalf("decision %s, want %s", got, tc.want)
			}
			if d.Action == "redirect" && d.RedirectURI != "https://example.com/sorry" {
				t.Fatalf("redirect uri %q", d.RedirectURI)
			}
		})
	}
}

// TestEvaluateMonitoringContinues (Review Focus 3): a log rule at priority 1
// is counted and evaluation goes on to the block at priority 2.
func TestEvaluateMonitoringContinues(t *testing.T) {
	c := Compile([]*ACL{
		acl(t, "block", 2, `{"action":{"block":true},"scope":"tenant","match":{"ipv4_cidrs":["10.0.0.0/8"]}}`),
		acl(t, "watch", 1, `{"action":{"log":true},"scope":"tenant","match_all":true}`),
		acl(t, "after", 3, `{"action":{"log":true},"scope":"tenant","match_all":true}`),
	})
	var counted []string
	d := c.Evaluate(req("10.0.0.1", "", "a.test", ""), func(id string) { counted = append(counted, id) })
	if d.Action != "block" || d.RuleID != "block" || !slices.Equal(counted, []string{"watch", "block"}) {
		t.Fatalf("decision %+v counted %v", d, counted)
	}
	counted = nil
	d = c.Evaluate(req("192.0.2.1", "", "a.test", ""), func(id string) { counted = append(counted, id) })
	if d.Action != "none" || !slices.Equal(counted, []string{"watch", "after"}) {
		t.Fatalf("monitoring only: %+v counted %v", d, counted)
	}
}

func TestScopeOf(t *testing.T) {
	for path, want := range map[string]Scope{
		"/api/v2/users":          ScopeManagement,
		"/api/v2/":               ScopeManagement,
		"/oidc/register":         ScopeDCR,
		"/authorize":             ScopeAuthentication,
		"/oauth/token":           ScopeAuthentication,
		"/u/login":               ScopeAuthentication,
		"/me/v1/factors":         ScopeAuthentication,
		"/.well-known/jwks.json": ScopeAuthentication,
		"/login/callback":        ScopeAuthentication,
		"/scim/v2/connections/x": ScopeOther,
		"/api/v2x":               ScopeAuthentication,
	} {
		if got := ScopeOf(path); got != want {
			t.Errorf("ScopeOf(%q) = %v, want %v", path, got, want)
		}
	}
	for _, p := range []string{"/healthz", "/readyz"} {
		if !Exempt(p) {
			t.Errorf("%s should be exempt", p)
		}
	}
	if Exempt("/authorize") {
		t.Error("/authorize exempt")
	}
}

func BenchmarkEvaluate(b *testing.B) {
	var acls []*ACL
	for i := range 10 {
		var r Rule
		_ = jsonUnmarshal(`{"action":{"block":true},"scope":"tenant","match":{"ipv4_cidrs":`+cidrsN(20, i)+`,"hostnames":["a.test","b.test"]}}`, &r)
		acls = append(acls, &ACL{ID: string(rune('a' + i)), Active: true, Priority: i + 1, Rule: r})
	}
	c := Compile(acls)
	r := req("192.0.2.1", "198.51.100.1", "a.test", "bench")
	b.ReportAllocs()
	for b.Loop() {
		c.Evaluate(r, nil)
	}
}
