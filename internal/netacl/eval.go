package netacl

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
)

// Scope is the API a request belongs to.
type Scope uint8

// Request scopes; every one is also covered by the tenant rule scope.
const (
	ScopeOther Scope = iota
	ScopeManagement
	ScopeAuthentication
	ScopeDCR
)

// Request is what a rule is evaluated against. ClientIP is the client after
// the trusted proxy boundary, PeerIP the TCP peer; JA3/JA4 come only from
// operator-trusted headers (LR38c-11).
type Request struct {
	ClientIP, PeerIP netip.Addr
	Host, UserAgent  string
	JA3, JA4         string
	Scope            Scope
}

// Decision is the first matching rule's outcome.
type Decision struct {
	// Action is "none", "block", "allow" or "redirect".
	Action      string
	RedirectURI string
	RuleID      string
}

type matcher struct {
	ip, conn                  []netip.Prefix
	hasIP, hasConn            bool
	hosts, agents, ja3s, ja4s []string
}

type compiledRule struct {
	id, action, redirect string
	scope                string
	matchAll, never      bool
	match, notMatch      *matcher
}

// Compiled is a tenant's active ACLs ready to evaluate; it is immutable.
type Compiled struct{ rules []compiledRule }

// Compile orders the active ACLs by priority, then ID, and prepares their
// matchers. ACLs are assumed valid.
func Compile(acls []*ACL) *Compiled {
	active := make([]*ACL, 0, len(acls))
	for _, a := range acls {
		if a != nil && a.Active {
			active = append(active, a)
		}
	}
	slices.SortStableFunc(active, func(a, b *ACL) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), strings.Compare(a.ID, b.ID))
	})
	c := &Compiled{rules: make([]compiledRule, 0, len(active))}
	for _, a := range active {
		r := compiledRule{id: a.ID, scope: a.Rule.Scope, matchAll: isTrue(a.Rule.MatchAll), redirect: a.Rule.Action.RedirectURI}
		switch {
		case isTrue(a.Rule.Action.Block):
			r.action = "block"
		case isTrue(a.Rule.Action.Allow):
			r.action = "allow"
		case isTrue(a.Rule.Action.Redirect):
			r.action = "redirect"
		default:
			r.action = "log"
		}
		if !r.matchAll {
			r.never = unevaluable(a.Rule.Match) || unevaluable(a.Rule.NotMatch)
			r.match, r.notMatch = compileSignals(a.Rule.Match), compileSignals(a.Rule.NotMatch)
		}
		c.rules = append(c.rules, r)
	}
	return c
}

// Len is the number of active rules.
func (c *Compiled) Len() int {
	if c == nil {
		return 0
	}
	return len(c.rules)
}

func unevaluable(s *Signals) bool {
	return s != nil && (s.ASNs != nil || s.Auth0Managed != nil || s.GeoCountryCodes != nil || s.GeoSubdivisionCodes != nil)
}

func compileSignals(s *Signals) *matcher {
	if s == nil {
		return nil
	}
	m := &matcher{hasIP: s.IPv4CIDRs != nil || s.IPv6CIDRs != nil, hasConn: s.ConnectingIPv4CIDRs != nil || s.ConnectingIPv6CIDRs != nil,
		hosts: s.Hostnames, agents: s.UserAgents, ja3s: s.JA3Fingerprints, ja4s: s.JA4Fingerprints}
	for _, v := range append(slices.Clone(s.IPv4CIDRs), s.IPv6CIDRs...) {
		if p, ok := parsePrefix(v); ok {
			m.ip = append(m.ip, p)
		}
	}
	for _, v := range append(slices.Clone(s.ConnectingIPv4CIDRs), s.ConnectingIPv6CIDRs...) {
		if p, ok := parsePrefix(v); ok {
			m.conn = append(m.conn, p)
		}
	}
	return m
}

func covers(ruleScope string, s Scope) bool {
	switch ruleScope {
	case RuleScopeTenant:
		return true
	case RuleScopeManagement:
		return s == ScopeManagement
	case RuleScopeAuth:
		return s == ScopeAuthentication
	case RuleScopeDCR:
		return s == ScopeDCR
	}
	return false
}

// Evaluate applies the first matching rule. Every match, including log
// (monitoring) rules that let evaluation continue, is passed to count when
// it is not nil. It does not allocate.
func (c *Compiled) Evaluate(r Request, count func(ruleID string)) Decision {
	if c == nil {
		return Decision{Action: "none"}
	}
	r.ClientIP, r.PeerIP = r.ClientIP.Unmap(), r.PeerIP.Unmap()
	r.Host = hostOnly(r.Host)
	for i := range c.rules {
		rule := &c.rules[i]
		if !covers(rule.scope, r.Scope) || rule.never {
			continue
		}
		if !rule.matchAll {
			if rule.match != nil && !rule.match.matches(&r) {
				continue
			}
			if rule.notMatch != nil && rule.notMatch.matches(&r) {
				continue
			}
		}
		if count != nil {
			count(rule.id)
		}
		if rule.action == "log" {
			continue
		}
		return Decision{Action: rule.action, RedirectURI: rule.redirect, RuleID: rule.id}
	}
	return Decision{Action: "none"}
}

// matches is AND across the signals present and OR within each; IPv4 and
// IPv6 lists together are one signal.
func (m *matcher) matches(r *Request) bool {
	if m.hasIP && !inPrefixes(m.ip, r.ClientIP) {
		return false
	}
	if m.hasConn && !inPrefixes(m.conn, r.PeerIP) {
		return false
	}
	if m.hosts != nil && !anyFold(m.hosts, r.Host) {
		return false
	}
	if m.agents != nil && !anyEqual(m.agents, r.UserAgent) {
		return false
	}
	if m.ja3s != nil && !anyEqual(m.ja3s, r.JA3) {
		return false
	}
	if m.ja4s != nil && !anyEqual(m.ja4s, r.JA4) {
		return false
	}
	return true
}

func inPrefixes(ps []netip.Prefix, a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func anyEqual(vals []string, v string) bool {
	if v == "" {
		return false
	}
	for _, x := range vals {
		if x == v {
			return true
		}
	}
	return false
}

func anyFold(vals []string, v string) bool {
	if v == "" {
		return false
	}
	for _, x := range vals {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// hostOnly drops a port and a trailing dot without allocating.
func hostOnly(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return h[1:i]
		}
		return h
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.IndexByte(h, ':') == i {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}
