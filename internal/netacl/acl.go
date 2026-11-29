// Package netacl validates, compiles and evaluates tenant network access
// control lists (Plan 38c, D-0250). It is pure: storage, HTTP enforcement
// and logging live elsewhere.
package netacl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// Limits (LR38c-4 and the OpenAPI).
const (
	MaxACLs           = 10
	MaxValues         = 20
	MaxDescription    = 255
	MaxRedirectURI    = 2000
	MinPriority       = 1
	MaxPriority       = 100
	DefaultPriority   = 50
	maxUserAgent      = 512
	maxFingerprint    = 128
	maxHostnameLength = 253
)

// ErrInvalid wraps every validation failure; the message names the field.
var ErrInvalid = errors.New("netacl: invalid")

// ACL is one tenant access control list.
type ACL struct {
	ID          string
	Description string
	Active      bool
	Priority    int
	Rule        Rule
}

// Rule is an ACL's rule in Auth0's JSON shape.
type Rule struct {
	Action   Action   `json:"action"`
	Match    *Signals `json:"match,omitempty"`
	NotMatch *Signals `json:"not_match,omitempty"`
	MatchAll *bool    `json:"match_all,omitempty"`
	Scope    string   `json:"scope"`
}

// Action is a rule's action; exactly one flag is set, and only to true.
type Action struct {
	Block       *bool  `json:"block,omitempty"`
	Allow       *bool  `json:"allow,omitempty"`
	Log         *bool  `json:"log,omitempty"`
	Redirect    *bool  `json:"redirect,omitempty"`
	RedirectURI string `json:"redirect_uri,omitempty"`
}

// Signals is a match or not_match set.
type Signals struct {
	ASNs                 []int64         `json:"asns,omitempty"`
	Auth0Managed         []string        `json:"auth0_managed,omitempty"`
	GeoCountryCodes      []string        `json:"geo_country_codes,omitempty"`
	GeoSubdivisionCodes  []string        `json:"geo_subdivision_codes,omitempty"`
	IPv4CIDRs            []string        `json:"ipv4_cidrs,omitempty"`
	IPv6CIDRs            []string        `json:"ipv6_cidrs,omitempty"`
	JA3Fingerprints      []string        `json:"ja3_fingerprints,omitempty"`
	JA4Fingerprints      []string        `json:"ja4_fingerprints,omitempty"`
	UserAgents           []string        `json:"user_agents,omitempty"`
	Hostnames            []string        `json:"hostnames,omitempty"`
	ConnectingIPv4CIDRs  []string        `json:"connecting_ipv4_cidrs,omitempty"`
	ConnectingIPv6CIDRs  []string        `json:"connecting_ipv6_cidrs,omitempty"`
	HTTPMessageSignature json.RawMessage `json:"http_message_signature,omitempty"`
}

// Scope names (the OpenAPI's NetworkAclRuleScopeEnum).
const (
	RuleScopeManagement = "management"
	RuleScopeAuth       = "authentication"
	RuleScopeTenant     = "tenant"
	RuleScopeDCR        = "dynamic_client_registration"
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// ParseRule decodes a rule strictly (unknown fields are refused) and
// validates it.
func ParseRule(raw []byte) (Rule, error) {
	var r Rule
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Rule{}, invalid("rule: %s", decodeMessage(err))
	}
	if _, err := validateRule(&r); err != nil {
		return Rule{}, err
	}
	return r, nil
}

// decodeMessage keeps a decoder error to its field, never echoing values.
func decodeMessage(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return "wrong type for " + te.Field
	}
	msg := err.Error()
	if i := strings.Index(msg, "unknown field "); i >= 0 {
		return msg[i:]
	}
	return "malformed JSON"
}

// Validate checks a whole ACL and returns, sorted, the signals that are
// stored but never evaluated (LR38c-1, LR38c-2).
func Validate(a *ACL) ([]string, error) {
	if utf8.RuneCountInString(a.Description) > MaxDescription {
		return nil, invalid("description is longer than %d characters", MaxDescription)
	}
	if a.Priority < MinPriority || a.Priority > MaxPriority {
		return nil, invalid("priority must be %d to %d", MinPriority, MaxPriority)
	}
	return validateRule(&a.Rule)
}

func isTrue(b *bool) bool { return b != nil && *b }

func validateRule(r *Rule) ([]string, error) {
	n := 0
	for name, b := range map[string]*bool{"block": r.Action.Block, "allow": r.Action.Allow, "log": r.Action.Log, "redirect": r.Action.Redirect} {
		if b == nil {
			continue
		}
		if !*b {
			return nil, invalid("action.%s may only be true", name)
		}
		n++
	}
	if n != 1 {
		return nil, invalid("action must set exactly one of block, allow, log or redirect")
	}
	if isTrue(r.Action.Redirect) {
		if err := redirectURI(r.Action.RedirectURI); err != nil {
			return nil, err
		}
	} else if r.Action.RedirectURI != "" {
		return nil, invalid("action.redirect_uri is only allowed with redirect")
	}
	switch r.Scope {
	case RuleScopeManagement, RuleScopeAuth, RuleScopeTenant, RuleScopeDCR:
	default:
		return nil, invalid("scope must be management, authentication, tenant or dynamic_client_registration")
	}
	if r.MatchAll != nil {
		if !*r.MatchAll {
			return nil, invalid("match_all may only be true")
		}
		if r.Match != nil || r.NotMatch != nil {
			return nil, invalid("match_all cannot be combined with match or not_match")
		}
		return nil, nil
	}
	if r.Match == nil && r.NotMatch == nil {
		return nil, invalid("rule needs match, not_match or match_all")
	}
	var warn []string
	for _, s := range []struct {
		name string
		sig  *Signals
	}{{"match", r.Match}, {"not_match", r.NotMatch}} {
		if s.sig == nil {
			continue
		}
		w, err := validateSignals(s.name, s.sig)
		if err != nil {
			return nil, err
		}
		warn = append(warn, w...)
	}
	slices.Sort(warn)
	return slices.Compact(warn), nil
}

func redirectURI(raw string) error {
	if raw == "" || len(raw) > MaxRedirectURI {
		return invalid("action.redirect_uri is required with redirect, at most %d characters", MaxRedirectURI)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return invalid("action.redirect_uri must be an absolute https URL")
	}
	return nil
}

func validateSignals(prefix string, s *Signals) ([]string, error) {
	if len(s.HTTPMessageSignature) > 0 {
		return nil, invalid("%s.http_message_signature is not supported", prefix)
	}
	lists := []struct {
		name  string
		vals  []string
		check func(string) bool
	}{
		{"auth0_managed", s.Auth0Managed, managedList},
		{"geo_country_codes", s.GeoCountryCodes, short},
		{"geo_subdivision_codes", s.GeoSubdivisionCodes, short},
		{"ipv4_cidrs", s.IPv4CIDRs, isIPv4Value},
		{"ipv6_cidrs", s.IPv6CIDRs, isIPv6Value},
		{"connecting_ipv4_cidrs", s.ConnectingIPv4CIDRs, isIPv4Value},
		{"connecting_ipv6_cidrs", s.ConnectingIPv6CIDRs, isIPv6Value},
		{"ja3_fingerprints", s.JA3Fingerprints, fingerprint},
		{"ja4_fingerprints", s.JA4Fingerprints, fingerprint},
		{"user_agents", s.UserAgents, userAgent},
		{"hostnames", s.Hostnames, hostname},
	}
	present := 0
	for _, l := range lists {
		if l.vals == nil {
			continue
		}
		present++
		if len(l.vals) == 0 || len(l.vals) > MaxValues {
			return nil, invalid("%s.%s needs 1 to %d values", prefix, l.name, MaxValues)
		}
		for _, v := range l.vals {
			if !l.check(v) {
				return nil, invalid("%s.%s has an invalid value", prefix, l.name)
			}
		}
	}
	if s.ASNs != nil {
		present++
		if len(s.ASNs) == 0 || len(s.ASNs) > MaxValues {
			return nil, invalid("%s.asns needs 1 to %d values", prefix, MaxValues)
		}
		for _, a := range s.ASNs {
			if a < 0 || a > 4294967295 {
				return nil, invalid("%s.asns has an invalid value", prefix)
			}
		}
	}
	if present == 0 {
		return nil, invalid("%s needs at least one signal", prefix)
	}
	var warn []string
	if s.ASNs != nil {
		warn = append(warn, "asns")
	}
	for name, vals := range map[string][]string{"auth0_managed": s.Auth0Managed, "geo_country_codes": s.GeoCountryCodes, "geo_subdivision_codes": s.GeoSubdivisionCodes} {
		if vals != nil {
			warn = append(warn, name)
		}
	}
	return warn, nil
}

func short(v string) bool { return v != "" && len(v) <= 16 }

func managedList(v string) bool {
	rest, ok := strings.CutPrefix(v, "auth0.")
	return ok && rest != "" && len(v) <= 64 && !strings.ContainsAny(rest, ". \t\r\n")
}

func fingerprint(v string) bool { return v != "" && len(v) <= maxFingerprint && printable(v) }
func userAgent(v string) bool   { return v != "" && len(v) <= maxUserAgent && printable(v) }

func printable(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return false
		}
	}
	return true
}

func hostname(v string) bool {
	if v == "" || len(v) > maxHostnameLength {
		return false
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i] | 0x20
			if !(c >= 'a' && c <= 'z' || label[i] >= '0' && label[i] <= '9' || label[i] == '-') {
				return false
			}
		}
	}
	return true
}

// parsePrefix reads an address or a CIDR as a prefix.
func parsePrefix(v string) (netip.Prefix, bool) {
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(v)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

func isIPv4Value(v string) bool {
	p, ok := parsePrefix(v)
	return ok && p.Addr().Is4()
}

func isIPv6Value(v string) bool {
	p, ok := parsePrefix(v)
	return ok && p.Addr().Is6() && !p.Addr().Is4In6()
}
