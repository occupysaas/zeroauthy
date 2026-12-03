package acul

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Config is a validated rendering resource. Always use Parse at trust boundaries.
type Config struct {
	Mode                    string    `json:"rendering_mode"`
	Context                 []string  `json:"context_configuration,omitempty"`
	DefaultHeadTagsDisabled bool      `json:"default_head_tags_disabled"`
	UsePageTemplate         bool      `json:"use_page_template"`
	HeadTags                []HeadTag `json:"head_tags,omitempty"`
	Filters                 *Filters  `json:"filters,omitempty"`
}
type HeadTag struct {
	Tag        string         `json:"tag"`
	Attributes map[string]any `json:"attributes"`
	Content    string         `json:"content,omitempty"`
}

// Filters combines client, organization and domain entries with OR.
// An omitted match_type uses includes_any.
type Filters struct {
	MatchType     string         `json:"match_type,omitempty"`
	Clients       []EntityFilter `json:"clients,omitempty"`
	Organizations []EntityFilter `json:"organizations,omitempty"`
	Domains       []EntityFilter `json:"domains,omitempty"`
}

// EntityFilter is exactly one ID or one metadata key/value, as in Acul*Filter.
type EntityFilter struct {
	ID       string         `json:"id,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

var contextStatic = strings.Fields(`branding.settings branding.themes.default country_codes client.logo_uri client.description organization.display_name organization.branding screen.texts tenant.name tenant.friendly_name tenant.logo_url tenant.enabled_locales untrusted_data.submitted_form_data untrusted_data.authorization_params.login_hint untrusted_data.authorization_params.screen_hint untrusted_data.authorization_params.ui_locales user.organizations transaction.custom_domain.domain experiment`)
var contextDynamic = regexp.MustCompile(`^(client\.metadata\.|organization\.metadata\.|transaction\.custom_domain\.domain_metadata\.|user\.user_metadata\.|user\.app_metadata\.|untrusted_data\.authorization_params\.ext-)[^.]+$`)
var nonceSyntax = regexp.MustCompile(`^[A-Za-z0-9+/_=-]+$`)

// Parse enforces the OpenAPI shapes, design §3 limits and §6 security boundary.
// It accepts a complete resource (including a standard resource retaining tags).
func Parse(prompt, screen string, raw json.RawMessage) (*Config, error) {
	r, ok := Screens[screen]
	if !ok || r.Prompt != prompt {
		return nil, errors.New("unknown prompt/screen pair")
	}
	// The component limits permit at most roughly 600 KiB of attributes. Bound
	// the decoder too, before allocating arbitrary nested tenant input.
	if len(raw) > 1<<20 || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return nil, errors.New("rendering must be a bounded object")
	}
	c := &Config{Mode: "standard"}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(c); err != nil {
		return nil, fmt.Errorf("rendering shape: %w", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing rendering data")
	}
	if err := strictFilterEntries(raw); err != nil {
		return nil, err
	}
	if c.Mode != "standard" && c.Mode != "advanced" {
		return nil, errors.New("invalid rendering_mode")
	}
	if len(c.HeadTags) > 25 || len(c.Context) > 50 {
		return nil, errors.New("rendering item limit exceeded")
	}
	for _, item := range c.Context {
		if len(item) > 2048 || !slices.Contains(contextStatic, item) && !contextDynamic.MatchString(item) {
			return nil, errors.New("invalid context item")
		}
	}
	hasScript := false
	for i := range c.HeadTags {
		if err := validateTag(&c.HeadTags[i]); err != nil {
			return nil, fmt.Errorf("head tag %d: %w", i, err)
		}
		hasScript = hasScript || c.HeadTags[i].Tag == "script"
	}
	if c.Mode == "advanced" && !hasScript {
		return nil, errors.New("advanced rendering requires a script")
	}
	if f := c.Filters; f != nil {
		if f.MatchType != "" && f.MatchType != "includes_any" && f.MatchType != "excludes_any" {
			return nil, errors.New("invalid filter match_type")
		}
		if len(f.Clients)+len(f.Organizations)+len(f.Domains) > 100 {
			return nil, errors.New("filter limit exceeded")
		}
		for _, entries := range [][]EntityFilter{f.Clients, f.Organizations, f.Domains} {
			for _, e := range entries {
				if (e.ID != "") == (e.Metadata != nil) || len(e.ID) > 2048 {
					return nil, errors.New("filter requires exactly one id or metadata")
				}
				if e.Metadata != nil {
					if len(e.Metadata) != 1 {
						return nil, errors.New("filter metadata requires one key")
					}
					for k, v := range e.Metadata {
						b, err := json.Marshal(v)
						if k == "" || len(k) > 2048 || err != nil || len(b) > 2048 {
							return nil, errors.New("invalid filter metadata")
						}
					}
				}
			}
		}
	}
	return c, nil
}

func validateTag(h *HeadTag) error {
	allowed := map[string][]string{
		"script": {"src", "integrity", "defer", "async", "type", "crossorigin"},
		"link":   {"rel", "href", "integrity", "as", "crossorigin"},
		"meta":   {"name", "content"},
	}
	attrs, ok := allowed[h.Tag]
	if !ok || h.Content != "" {
		return errors.New("tag or inline content not allowed")
	}
	if len(h.Attributes) > 10 {
		return errors.New("too many attributes")
	}
	for k, v := range h.Attributes {
		if !slices.Contains(attrs, k) {
			return errors.New("attribute not allowed")
		}
		if k == "defer" || k == "async" {
			if _, ok := v.(bool); !ok {
				return errors.New("boolean attribute required")
			}
			continue
		}
		s, ok := v.(string)
		if !ok || len(s) > 2048 || strings.ContainsAny(s, "\x00\r\n") {
			return errors.New("invalid attribute value")
		}
	}
	str := func(k string) string { s, _ := h.Attributes[k].(string); return s }
	if h.Tag == "meta" {
		if str("name") == "" {
			return errors.New("meta name required")
		}
		return nil
	}
	key := "href"
	if h.Tag == "script" {
		key = "src"
	}
	if httpsOrigin(str(key)) == "" {
		return errors.New("absolute HTTPS URL required")
	}
	if h.Tag == "script" {
		if typ := str("type"); typ != "" && typ != "module" {
			return errors.New("script type must be module")
		}
	}
	if h.Tag == "link" {
		if !slices.Contains([]string{"stylesheet", "preload", "modulepreload", "icon"}, str("rel")) {
			return errors.New("invalid link rel")
		}
		if as := str("as"); as != "" && !slices.Contains([]string{"script", "style", "font", "image", "fetch"}, as) {
			return errors.New("invalid link as")
		}
		if str("rel") == "preload" && str("as") == "" {
			return errors.New("preload requires as")
		}
	}
	if h.Tag == "script" || str("rel") == "stylesheet" {
		if !validIntegrity(str("integrity")) {
			return errors.New("valid SRI required")
		}
	} else if str("integrity") != "" && !validIntegrity(str("integrity")) {
		return errors.New("invalid SRI")
	}
	if cross := str("crossorigin"); cross != "" && cross != "anonymous" {
		return errors.New("crossorigin must be anonymous")
	}
	h.Attributes["crossorigin"] = "anonymous"
	return nil
}
func validIntegrity(s string) bool {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		alg, digest, ok := strings.Cut(f, "-")
		n := map[string]int{"sha256": 32, "sha384": 48, "sha512": 64}[alg]
		b, err := base64.StdEncoding.DecodeString(digest)
		if !ok || n == 0 || err != nil || len(b) != n {
			return false
		}
	}
	return true
}
func webOrigin(raw string, httpsOnly bool) string {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\x00\t\n\r ;'\"<>\\") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" || u.Opaque != "" || (u.Scheme != "https" && (httpsOnly || u.Scheme != "http")) {
		return ""
	}
	if strings.ContainsAny(u.Host, "*%") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
func httpsOrigin(raw string) string { return webOrigin(raw, true) }

// CSP derives source origins only from validated tag URLs. Callbacks are
// reduced to origins; malformed values cannot inject CSP directives.
func (c *Config) CSP(nonce string, formActions []string) string {
	if !nonceSyntax.MatchString(nonce) {
		nonce = "invalid"
	}
	scripts, styles, fonts := []string{}, []string{}, []string{}
	add := func(a *[]string, s string) {
		if s != "" && !slices.Contains(*a, s) {
			*a = append(*a, s)
		}
	}
	for _, h := range c.HeadTags {
		src, _ := h.Attributes["src"].(string)
		href, _ := h.Attributes["href"].(string)
		rel, _ := h.Attributes["rel"].(string)
		as, _ := h.Attributes["as"].(string)
		switch {
		case h.Tag == "script":
			add(&scripts, httpsOrigin(src))
		case h.Tag == "link" && (rel == "stylesheet" || rel == "preload" && as == "style"):
			add(&styles, httpsOrigin(href))
		case h.Tag == "link" && rel == "preload" && as == "font":
			add(&fonts, httpsOrigin(href))
		}
	}
	callback := []string{"'self'"}
	for _, s := range formActions {
		add(&callback, webOrigin(s, false))
	}
	join := func(a []string) string {
		if len(a) == 0 {
			return "'none'"
		}
		return strings.Join(a, " ")
	}
	return "default-src 'none'; script-src " + join(append([]string{"'nonce-" + nonce + "'"}, scripts...)) + "; style-src " + join(append(styles, "'nonce-"+nonce+"'")) + "; img-src 'self' https: data:; font-src " + join(fonts) + "; connect-src " + join(append([]string{"'self'"}, scripts...)) + "; form-action " + join(callback) + "; frame-ancestors 'none'; base-uri 'none'"
}

// strictFilterEntries checks each filter entry in the raw document: the
// decoded struct cannot tell an absent id from "id": "" or "id": null.
// Each entry has exactly one member, a non-empty string id or a non-null
// metadata object (Acul*FilterById / Acul*FilterByMetadata).
func strictFilterEntries(raw json.RawMessage) error {
	var doc struct {
		Filters map[string]json.RawMessage `json:"filters"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Filters == nil {
		return nil // shape errors are reported by the main decoder
	}
	for _, kind := range []string{"clients", "organizations", "domains"} {
		var entries []map[string]json.RawMessage
		if v, ok := doc.Filters[kind]; !ok || json.Unmarshal(v, &entries) != nil {
			continue
		}
		for _, e := range entries {
			if len(e) != 1 {
				return errors.New("filter requires exactly one id or metadata")
			}
			if v, ok := e["id"]; ok {
				var id string
				if json.Unmarshal(v, &id) != nil || id == "" {
					return errors.New("filter id must be a non-empty string")
				}
			} else if v, ok := e["metadata"]; !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return errors.New("filter requires exactly one id or metadata")
			}
		}
	}
	return nil
}
