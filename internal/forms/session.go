// Package forms runs Forms for Actions (Plan 38b): the form definition,
// the journey through its STEP, FLOW and ROUTER nodes, field validation and
// (render.go) the hosted pages.
package forms

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zeroauthy/zeroauthy/internal/ffschema"
	"github.com/zeroauthy/zeroauthy/internal/flows"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Bounds on a journey (it lives in the authorization transaction).
const (
	MaxValueLen     = 4096
	MaxFieldsBytes  = 24 << 10 // Auth0's api.prompt.render fields limit
	MaxJourneyBytes = 64 << 10
	maxTransitions  = 32
	EndingNode      = "$ending"
)

// Field error codes, localized by the renderer.
const (
	ErrRequired      = "required"
	ErrTooLong       = "too_long"
	ErrTooShort      = "too_short"
	ErrTooSmall      = "too_small"
	ErrTooLarge      = "too_large"
	ErrInvalidEmail  = "invalid_email"
	ErrInvalidNumber = "invalid_number"
	ErrInvalidURL    = "invalid_url"
	ErrInvalidDate   = "invalid_date"
	ErrInvalidOption = "invalid_option"
	ErrInvalidPhone  = "invalid_phone"
	ErrCaptcha       = "captcha"
	ErrUnavailable   = "unavailable"
)

// ErrJourney reports a definition or journey that cannot proceed (a
// dangling pointer, a routing loop, a finished journey).
var ErrJourney = errors.New("forms: the form cannot continue")

// Definition is a parsed form.
type Definition struct {
	FormID   string
	Nodes    map[string]*Node
	Start    Start
	Ending   Ending
	Messages map[string]any
	Language struct{ Primary, Default string }
	// Translations are per language: {"<lang>": {...}}.
	Translations map[string]any
	CSS          string
}

// Node is a STEP, FLOW or ROUTER node.
type Node struct {
	ID, Type   string
	Components []Component
	NextNode   string
	FlowID     string
	Rules      []Rule
	Fallback   string
}

// Component is one block, field or widget of a step.
type Component struct {
	ID, Category, Type string
	Label, Hint        string
	Required           bool
	Sensitive          bool
	Config             map[string]any
}

// Rule is a router rule.
type Rule struct {
	ID        string
	Condition any
	NextNode  string
}

// Start is the start node.
type Start struct {
	NextNode     string
	HiddenFields []struct{ Key, Value string }
}

// Ending is the ending node.
type Ending struct {
	AfterSubmitFlow string
	RedirectTarget  string
	RedirectDelay   int
	Resume          bool
}

// Parse reads a stored form (already validated by the Management API).
func Parse(f *store.Form) (*Definition, error) {
	var raw struct {
		Nodes []struct {
			ID     string          `json:"id"`
			Type   string          `json:"type"`
			Config json.RawMessage `json:"config"`
		} `json:"nodes"`
		Start struct {
			NextNode     string `json:"next_node"`
			HiddenFields []struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"hidden_fields"`
		} `json:"start"`
		Ending *struct {
			Redirection *struct {
				Delay  int    `json:"delay"`
				Target string `json:"target"`
			} `json:"redirection"`
			AfterSubmit *struct {
				FlowID string `json:"flow_id"`
			} `json:"after_submit"`
			ResumeFlow *bool `json:"resume_flow"`
		} `json:"ending"`
		Messages  map[string]any `json:"messages"`
		Languages struct {
			Primary string `json:"primary"`
			Default string `json:"default"`
		} `json:"languages"`
		Translations map[string]any `json:"translations"`
		Style        struct {
			CSS string `json:"css"`
		} `json:"style"`
	}
	if err := json.Unmarshal(f.Body, &raw); err != nil {
		return nil, fmt.Errorf("forms: malformed form %s: %w", f.ID, err)
	}
	d := &Definition{FormID: f.ID, Nodes: map[string]*Node{}, Messages: raw.Messages, Translations: raw.Translations, CSS: raw.Style.CSS}
	d.Language.Primary, d.Language.Default = raw.Languages.Primary, raw.Languages.Default
	d.Start.NextNode = raw.Start.NextNode
	for _, h := range raw.Start.HiddenFields {
		d.Start.HiddenFields = append(d.Start.HiddenFields, struct{ Key, Value string }{h.Key, h.Value})
	}
	d.Ending.Resume = true
	if e := raw.Ending; e != nil {
		if e.Redirection != nil {
			d.Ending.RedirectTarget, d.Ending.RedirectDelay = e.Redirection.Target, e.Redirection.Delay
		}
		if e.AfterSubmit != nil {
			d.Ending.AfterSubmitFlow = e.AfterSubmit.FlowID
		}
		if e.ResumeFlow != nil {
			d.Ending.Resume = *e.ResumeFlow
		}
	}
	for _, n := range raw.Nodes {
		node := &Node{ID: n.ID, Type: n.Type}
		var cfg struct {
			Components []struct {
				ID        string         `json:"id"`
				Category  string         `json:"category"`
				Type      string         `json:"type"`
				Label     string         `json:"label"`
				Hint      string         `json:"hint"`
				Required  bool           `json:"required"`
				Sensitive bool           `json:"sensitive"`
				Config    map[string]any `json:"config"`
			} `json:"components"`
			NextNode string `json:"next_node"`
			FlowID   string `json:"flow_id"`
			Rules    []struct {
				ID        string `json:"id"`
				Condition any    `json:"condition"`
				NextNode  string `json:"next_node"`
			} `json:"rules"`
			Fallback string `json:"fallback"`
		}
		if len(n.Config) > 0 {
			if err := json.Unmarshal(n.Config, &cfg); err != nil {
				return nil, fmt.Errorf("forms: malformed node %s: %w", n.ID, err)
			}
		}
		node.NextNode, node.FlowID, node.Fallback = cfg.NextNode, cfg.FlowID, cfg.Fallback
		for _, c := range cfg.Components {
			node.Components = append(node.Components, Component{ID: c.ID, Category: c.Category, Type: c.Type, Label: c.Label, Hint: c.Hint, Required: c.Required, Sensitive: c.Sensitive, Config: c.Config})
		}
		for _, r := range cfg.Rules {
			node.Rules = append(node.Rules, Rule{ID: r.ID, Condition: r.Condition, NextNode: r.NextNode})
		}
		d.Nodes[n.ID] = node
	}
	return d, nil
}

// Journey is one user's progress through a form, kept server-side in the
// authorization transaction.
type Journey struct {
	FormID  string         `json:"form_id"`
	ID      string         `json:"id"`
	Node    string         `json:"node"`
	History []string       `json:"history,omitempty"`
	Fields  map[string]any `json:"fields"`
	Vars    map[string]any `json:"vars"`
	State   map[string]any `json:"state,omitempty"`
	Context map[string]any `json:"context,omitempty"`
	Resends map[string]int `json:"resends,omitempty"`
	// Masked are fields whose values flow debug output hides (PASSWORD and
	// sensitive fields).
	Masked []string `json:"masked,omitempty"`
	Done   bool     `json:"done,omitempty"`
}

// Encode serializes the journey, bounded.
func (j *Journey) Encode() ([]byte, error) {
	b, err := json.Marshal(j)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxJourneyBytes {
		return nil, fmt.Errorf("%w: the form data is too large", ErrJourney)
	}
	return b, nil
}

// DecodeJourney reads an encoded journey.
func DecodeJourney(b []byte) (*Journey, error) {
	if len(b) > MaxJourneyBytes {
		return nil, fmt.Errorf("%w: the form data is too large", ErrJourney)
	}
	var j Journey
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("%w: malformed journey", ErrJourney)
	}
	if j.Fields == nil {
		j.Fields = map[string]any{}
	}
	if j.Vars == nil {
		j.Vars = map[string]any{}
	}
	return &j, nil
}

// Prefill is what api.prompt.render (and the transaction) supply.
type Prefill struct {
	Fields, Vars, Context map[string]any
	JourneyID             string
}

// Outcome is what to show next: a step (with field errors or a form
// error), or the ending.
type Outcome struct {
	Step      *Node
	Errors    map[string]string
	FormError string
	Ending    bool
	Redirect  string
	// RedirectDelay is the ending's redirection delay in seconds.
	RedirectDelay int
}

// Navigation is the button a submission used.
type Navigation struct {
	Kind      string // next, previous, jump, resend
	Component string
}

func Next() Navigation                   { return Navigation{Kind: "next"} }
func Previous() Navigation               { return Navigation{Kind: "previous"} }
func Jump(component string) Navigation   { return Navigation{Kind: "jump", Component: component} }
func Resend(component string) Navigation { return Navigation{Kind: "resend", Component: component} }

// CaptchaVerifier checks a RECAPTCHA widget response with the widget's
// keys (Plan 19 providers).
type CaptchaVerifier func(ctx context.Context, siteKey, secretKey, response, remoteIP string) (bool, error)

// Runner advances journeys.
type Runner struct {
	Flows   *flows.Engine
	Captcha CaptchaVerifier
}

func (j *Journey) scope() *flows.Scope {
	s := &flows.Scope{Fields: j.Fields, Vars: j.Vars, Context: j.Context}
	for _, id := range j.Masked {
		s.Mask(j.Fields[id])
	}
	return s
}

// Begin starts a journey: hidden fields, prefilled fields and vars, then
// the nodes up to the first step (or the ending).
func (r *Runner) Begin(ctx context.Context, tenantID string, d *Definition, p Prefill) (*Journey, *Outcome, error) {
	j := &Journey{FormID: d.FormID, ID: p.JourneyID, Fields: map[string]any{}, Vars: map[string]any{}, State: map[string]any{}, Context: p.Context}
	for k, v := range p.Fields {
		j.Fields[k] = v
	}
	for k, v := range p.Vars {
		j.Vars[k] = v
	}
	sc := j.scope()
	for _, h := range d.Start.HiddenFields {
		v, err := sc.Eval(h.Value)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: hidden field %s: %v", ErrJourney, h.Key, err)
		}
		j.Fields[h.Key] = v
	}
	if b, _ := json.Marshal(j.Fields); len(b) > MaxFieldsBytes {
		return nil, nil, fmt.Errorf("%w: fields exceed %d bytes", ErrJourney, MaxFieldsBytes)
	}
	out, err := r.advance(ctx, tenantID, d, j, d.Start.NextNode, "")
	return j, out, err
}

// Submit applies one submission of the current step.
func (r *Runner) Submit(ctx context.Context, tenantID string, d *Definition, j *Journey, nav Navigation, values url.Values) (*Outcome, error) {
	if j.Done {
		return nil, fmt.Errorf("%w: the form was already submitted", ErrJourney)
	}
	cur := d.Nodes[j.Node]
	if cur == nil || cur.Type != "STEP" {
		return nil, fmt.Errorf("%w: no current step", ErrJourney)
	}
	stay := func(o *Outcome) *Outcome { o.Step = cur; return o }
	switch nav.Kind {
	case "previous":
		if len(j.History) == 0 {
			return stay(&Outcome{}), nil
		}
		j.Node = j.History[len(j.History)-1]
		j.History = j.History[:len(j.History)-1]
		return &Outcome{Step: d.Nodes[j.Node]}, nil
	case "resend":
		c := cur.component(nav.Component, "RESEND_BUTTON")
		if c == nil {
			return stay(&Outcome{FormError: ErrUnavailable}), nil
		}
		max := 3
		if n, ok := c.Config["max_attempts"].(float64); ok && n > 0 {
			max = int(n)
		}
		if j.Resends == nil {
			j.Resends = map[string]int{}
		}
		if j.Resends[c.ID] >= max {
			return stay(&Outcome{FormError: "too_many_attempts"}), nil
		}
		j.Resends[c.ID]++
		if msg, err := r.runFlow(ctx, tenantID, j, toString(c.Config["flow_id"])); err != nil || msg != "" {
			return stay(&Outcome{FormError: msg}), err
		}
		return stay(&Outcome{}), nil
	}
	target := cur.NextNode
	if nav.Kind == "jump" {
		c := cur.component(nav.Component, "JUMP_BUTTON")
		if c == nil {
			return stay(&Outcome{FormError: ErrUnavailable}), nil
		}
		target = toString(c.Config["next_node"])
	}
	errs, err := r.collect(ctx, cur, j, values)
	if err != nil {
		return nil, err
	}
	if len(errs) > 0 {
		return stay(&Outcome{Errors: errs}), nil
	}
	return r.advance(ctx, tenantID, d, j, target, cur.ID)
}

func (n *Node) component(id, typ string) *Component {
	for i := range n.Components {
		if n.Components[i].ID == id && n.Components[i].Type == typ {
			return &n.Components[i]
		}
	}
	return nil
}

// advance follows pointers through FLOW and ROUTER nodes until a step or
// the ending. A flow error returns to the submitting step (from).
func (r *Runner) advance(ctx context.Context, tenantID string, d *Definition, j *Journey, ptr, from string) (*Outcome, error) {
	back := func(msg string) (*Outcome, error) {
		if from == "" {
			return nil, fmt.Errorf("%w: %s", ErrJourney, msg)
		}
		j.Node = from
		return &Outcome{Step: d.Nodes[from], FormError: msg}, nil
	}
	for range maxTransitions {
		if ptr == EndingNode {
			if d.Ending.AfterSubmitFlow != "" {
				msg, err := r.runFlow(ctx, tenantID, j, d.Ending.AfterSubmitFlow)
				if err != nil {
					return nil, err
				}
				if msg != "" {
					return back(msg)
				}
			}
			out := &Outcome{Ending: true, RedirectDelay: d.Ending.RedirectDelay}
			if d.Ending.RedirectTarget != "" {
				v, err := j.scope().Eval(d.Ending.RedirectTarget)
				if u, perr := url.Parse(toString(v)); err != nil || perr != nil || u.Scheme != "https" || u.Host == "" {
					return back("the form's redirection is not an https URL")
				}
				out.Redirect = toString(v)
			}
			if from != "" {
				j.History = append(j.History, from)
			}
			j.Node, j.Done = EndingNode, true
			return out, nil
		}
		n := d.Nodes[ptr]
		if n == nil {
			return nil, fmt.Errorf("%w: node %q does not exist", ErrJourney, ptr)
		}
		switch n.Type {
		case "STEP":
			if from != "" {
				j.History = append(j.History, from)
			}
			j.Node = n.ID
			return &Outcome{Step: n}, nil
		case "FLOW":
			msg, err := r.runFlow(ctx, tenantID, j, n.FlowID)
			if err != nil {
				return nil, err
			}
			if msg != "" {
				return back(msg)
			}
			ptr = n.NextNode
		case "ROUTER":
			next := n.Fallback
			sc := j.scope()
			for _, rule := range n.Rules {
				ok, err := sc.Condition(rule.Condition)
				if err != nil {
					return back("the form cannot evaluate a router rule")
				}
				if ok {
					next = rule.NextNode
					break
				}
			}
			ptr = next
		default:
			return nil, fmt.Errorf("%w: node type %q", ErrJourney, n.Type)
		}
	}
	return nil, fmt.Errorf("%w: the form routes in a loop", ErrJourney)
}

// runFlow runs a flow node; a failed execution returns its user message.
func (r *Runner) runFlow(ctx context.Context, tenantID string, j *Journey, flowID string) (string, error) {
	if r.Flows == nil {
		return "", errors.New("forms: flows are not available")
	}
	if j.State == nil {
		j.State = map[string]any{}
	}
	res, err := r.Flows.Execute(ctx, flows.Run{TenantID: tenantID, FlowID: flowID, JourneyID: j.ID, Scope: j.scope(), State: j.State})
	if errors.Is(err, store.ErrNotFound) {
		return "This form is not available.", nil
	}
	if err != nil {
		return "", err
	}
	if b, _ := json.Marshal(j.Vars); len(b) > flows.MaxVarsBytes {
		return "", fmt.Errorf("%w: variables too large", ErrJourney)
	}
	if res.Status == flows.StatusFailed {
		return res.FailureMessage(), nil
	}
	return "", nil
}

var urlRE = regexp.MustCompile(`^https?://[^\s/$.?#].[^\s]*$`)
var telRE = regexp.MustCompile(`^\+?[0-9 ()-]{3,32}$`)

// collect validates and stores the step's field values; field errors are
// returned per component ID.
func (r *Runner) collect(ctx context.Context, n *Node, j *Journey, values url.Values) (map[string]string, error) {
	errs := map[string]string{}
	got := map[string]any{}
	for _, c := range n.Components {
		if c.Category == "WIDGET" && c.Type == "RECAPTCHA" {
			if r.Captcha == nil {
				errs[c.ID] = ErrUnavailable
				continue
			}
			ok, err := r.Captcha(ctx, toString(c.Config["site_key"]), toString(c.Config["secret_key"]), values.Get("g-recaptcha-response"), "")
			if err != nil || !ok {
				errs[c.ID] = ErrCaptcha
			}
			continue
		}
		if c.Category != "FIELD" {
			continue
		}
		if ffschema.ComponentSupport(c.Type) != ffschema.Supported {
			if c.Required {
				errs[c.ID] = ErrUnavailable
			}
			continue
		}
		v, code := fieldValue(c, values[c.ID])
		if code != "" {
			errs[c.ID] = code
			continue
		}
		if v != nil {
			got[c.ID] = v
			if (c.Type == "PASSWORD" || c.Sensitive) && !slices.Contains(j.Masked, c.ID) {
				j.Masked = append(j.Masked, c.ID)
			}
		}
	}
	if len(errs) > 0 {
		return errs, nil
	}
	for k, v := range got {
		j.Fields[k] = v
	}
	if b, _ := json.Marshal(j.Fields); len(b) > MaxFieldsBytes {
		return map[string]string{"": ErrTooLong}, nil
	}
	return nil, nil
}

func cfgNum(c Component, k string) (float64, bool) {
	f, ok := c.Config[k].(float64)
	return f, ok
}

// fieldValue parses one field's submitted values into its output type.
func fieldValue(c Component, raw []string) (any, string) {
	for _, s := range raw {
		if len(s) > MaxValueLen {
			return nil, ErrTooLong
		}
	}
	first := ""
	if len(raw) > 0 {
		first = strings.TrimSpace(raw[0])
	}
	empty := first == "" && len(raw) <= 1
	switch c.Type {
	case "BOOLEAN", "LEGAL":
		on := first == "true" || first == "on" || first == "1"
		if c.Required && !on {
			return nil, ErrRequired
		}
		return on, ""
	}
	if empty {
		if c.Required {
			return nil, ErrRequired
		}
		return nil, ""
	}
	n := utf8.RuneCountInString(first)
	switch c.Type {
	case "TEXT", "TEL", "PASSWORD":
		if min, ok := cfgNum(c, "min_length"); ok && float64(n) < min {
			return nil, ErrTooShort
		}
		if max, ok := cfgNum(c, "max_length"); ok && float64(n) > max {
			return nil, ErrTooLong
		}
		if c.Type == "TEL" && !telRE.MatchString(first) {
			return nil, ErrInvalidPhone
		}
		if c.Type == "PASSWORD" {
			return hashPassword(toString(c.Config["hash"]), raw[0]), ""
		}
		return first, ""
	case "EMAIL":
		if a, err := mail.ParseAddress(first); err != nil || a.Address != first {
			return nil, ErrInvalidEmail
		}
		return first, ""
	case "URL":
		if u, err := url.Parse(first); err != nil || !urlRE.MatchString(first) || u.Host == "" {
			return nil, ErrInvalidURL
		}
		return first, ""
	case "NUMBER":
		f, err := strconv.ParseFloat(first, 64)
		if err != nil {
			return nil, ErrInvalidNumber
		}
		if min, ok := cfgNum(c, "min_value"); ok && f < min {
			return nil, ErrTooSmall
		}
		if max, ok := cfgNum(c, "max_value"); ok && f > max {
			return nil, ErrTooLarge
		}
		return f, ""
	case "DATE":
		layout := "2006-01-02"
		if toString(c.Config["format"]) == "TIME" {
			layout = "15:04"
		}
		if _, err := time.Parse(layout, first); err != nil {
			return nil, ErrInvalidDate
		}
		return first, ""
	case "CHOICE", "DROPDOWN", "CARDS":
		var allowed []string
		opts, _ := c.Config["options"].([]any)
		for _, o := range opts {
			if m, ok := o.(map[string]any); ok {
				allowed = append(allowed, toString(m["value"]))
			}
		}
		other := false
		if ao, ok := c.Config["allow_other"].(map[string]any); ok {
			other, _ = ao["enabled"].(bool)
		}
		var picked []any
		for _, s := range raw {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if !slices.Contains(allowed, s) && !other {
				return nil, ErrInvalidOption
			}
			picked = append(picked, s)
		}
		if multiple, _ := c.Config["multiple"].(bool); multiple {
			if len(picked) == 0 && c.Required {
				return nil, ErrRequired
			}
			return picked, ""
		}
		if len(picked) == 0 {
			if c.Required {
				return nil, ErrRequired
			}
			return nil, ""
		}
		if len(picked) > 1 {
			return nil, ErrInvalidOption
		}
		return picked[0], ""
	}
	return first, ""
}

// hashPassword applies the PASSWORD field's configured hash; NONE keeps
// the value (it is still masked from debug output by the engine).
func hashPassword(alg, v string) string {
	var h hash.Hash
	switch alg {
	case "MD5":
		h = md5.New()
	case "SHA1":
		h = sha1.New()
	case "SHA256":
		h = sha256.New()
	case "SHA512":
		h = sha512.New()
	default:
		return v
	}
	h.Write([]byte(v))
	return hex.EncodeToString(h.Sum(nil))
}

func toString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	}
	b, _ := json.Marshal(v)
	return string(b)
}
