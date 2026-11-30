package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/events/eventcontext"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

const continueLabel = "action-continue/v1"
const continueLifetime = 15 * time.Minute
const maxRedirects = 5

// ErrInvalidContinue never exposes whether a state exists or why it failed.
var ErrInvalidContinue = errors.New("actions: invalid continuation state")

// Pinned source and sealed secrets are retained rather than looking up bindings
// again: deploying or deleting Actions cannot change a suspended login.
type continueUnit struct {
	Name, ActionID, VersionKey, Code, BuildID string
	Secrets                                   []store.ActionSecret
	Modules                                   []store.ModuleRef
	ModuleVersions                            []store.ActionModuleVersion
}
type continuePayload struct {
	Input                   PostLoginInput
	Units                   []continueUnit
	Roles                   []roleJSON
	Effects                 Effects
	Target                  []string
	Position, RedirectCount int
	Remaining               time.Duration
	// Prompt is the form an Action rendered (Plan 38b), until it completes.
	Prompt *PromptState `json:",omitempty"`
}

func continuationOf(f *flow) map[string]string {
	if f.input == nil {
		return nil
	}
	return f.input.Continuation
}

func (e *Engine) suspend(ctx context.Context, st store.Store, f *flow, index int) (*Redirect, error) {
	if f.reset != nil {
		return e.suspendReset(ctx, st, f, index)
	}
	if f.input == nil || f.input.Session == nil || f.input.Session.ID == "" || f.input.User == nil {
		return nil, fmt.Errorf("actions: redirect requires a login session")
	}
	if err := suspendable(f); err != nil {
		return nil, err
	}
	p := continuePayload{Input: *f.input, Roles: f.roles, Effects: f.acc.eff, Target: f.acc.target, Position: f.position + index, RedirectCount: f.redirectCount + 1, Remaining: f.remaining, Prompt: f.acc.prompt}
	p.Input.Prompt = nil
	if f.acc.prompt != nil {
		f.acc.redirect.URL = f.input.Tenant.Origin() + "/u/forms/" + url.PathEscape(f.acc.prompt.FormID)
	}
	var err error
	if p.Units, err = continueUnits(ctx, st, f, index); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	state := secrets.RandomString(43)
	hash := secrets.HashToken(state)
	sessID := f.input.Session.ID
	sealed, err := keys.SealBound(keys.ForStore(e.Secrets, st), continueLabel, []string{f.tenantID, hash, sessID, f.input.Tenant.Origin()}, plain)
	if err != nil {
		return nil, err
	}
	return e.storeContinue(ctx, st, f, state, sessID, sealed)
}

func suspendable(f *flow) error {
	if f.redirectCount >= maxRedirects {
		return fmt.Errorf("actions: too many redirects")
	}
	if f.remaining <= 0 {
		return ErrTimeout
	}
	return nil
}

// continueUnits snapshots the redirecting Action and the flow's tail.
func continueUnits(ctx context.Context, st store.Store, f *flow, index int) ([]continueUnit, error) {
	var out []continueUnit
	for _, u := range f.units[index:] {
		versions, err := resolveModuleVersions(ctx, st.Actions(), f.tenantID, u)
		if err != nil {
			return nil, err
		}
		out = append(out, continueUnit{Name: u.name, ActionID: u.actionID, VersionKey: u.versionKey, Code: u.code, BuildID: u.buildID, Secrets: u.secrets, Modules: u.moduleRefs, ModuleVersions: versions})
	}
	return out, nil
}

// storeContinue saves the sealed state under binding and builds the redirect.
func (e *Engine) storeContinue(ctx context.Context, st store.Store, f *flow, state, binding string, sealed []byte) (*Redirect, error) {
	now := e.now()
	c := &store.ContinueState{TenantID: f.tenantID, StateHash: secrets.HashToken(state), SessionID: binding, Sealed: sealed, CreatedAt: now, ExpiresAt: now.Add(continueLifetime)}
	if err := st.Actions().CreateContinue(ctx, c); err != nil {
		return nil, err
	}
	u, _ := url.Parse(f.acc.redirect.URL)
	q := u.Query()
	for k, v := range f.acc.redirect.Query {
		q.Set(k, v)
	}
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return &Redirect{URL: u.String(), Query: map[string]string{"state": state}, FormID: f.acc.redirect.FormID}, nil
}

// requestOrigin is the origin a continuation must be resumed on.
func requestOrigin(req RequestInfo) string {
	if req.Origin == "" && req.Hostname != "" {
		return "https://" + tenant.NormalizeHost(req.Hostname)
	}
	return req.Origin
}

// ContinuePostLogin consumes a single-use, session-, tenant- and origin-bound
// continuation, resumes the redirecting Action, then executes its pinned tail.
func (e *Engine) ContinuePostLogin(ctx context.Context, tenantID, state string, sess *store.LoginSession, req RequestInfo) (*Result, error) {
	return e.ContinuePostLoginValidated(ctx, tenantID, state, sess, req, nil)
}

// ContinuePostLoginValidated runs validate after consuming and opening a valid
// envelope, before any Action runs or metadata commits. validate receives the
// trusted original caller flow parameters; returning an error aborts the flow
// and discards its held effects. The consumed state cannot be retried.
func (e *Engine) ContinuePostLoginValidated(ctx context.Context, tenantID, state string, sess *store.LoginSession, req RequestInfo, validate func(context.Context, map[string]string) error) (*Result, error) {
	if state == "" || len(state) > 512 || IsResetState(state) || sess == nil || sess.ID == "" || sess.TenantID != tenantID {
		return nil, ErrInvalidContinue
	}
	c, err := e.Store.Actions().ConsumeContinue(ctx, tenantID, secrets.HashToken(state), sess.ID, e.now())
	if err != nil || c.SessionID != sess.ID {
		return nil, ErrInvalidContinue
	}
	origin := requestOrigin(req)
	plain, err := keys.OpenBound(e.Secrets, continueLabel, []string{tenantID, c.StateHash, sess.ID, origin}, c.Sealed)
	if err != nil {
		return nil, ErrInvalidContinue
	}
	var p continuePayload
	if json.Unmarshal(plain, &p) != nil || len(p.Units) == 0 || p.Input.Session == nil || p.Input.Session.ID != sess.ID || p.Input.User == nil || p.Input.User.UserID != sess.UserID || p.Input.Tenant.Tenant == nil || p.Input.Tenant.Tenant.ID != tenantID || p.Input.Tenant.Origin() != origin || p.RedirectCount < 1 || p.RedirectCount > maxRedirects || p.Remaining <= 0 {
		return nil, ErrInvalidContinue
	}
	if validate != nil {
		if err := validate(ctx, maps.Clone(p.Input.Continuation)); err != nil {
			return nil, err
		}
	}
	ctx = eventcontext.Enrich(ctx, p.Input.Client, p.Input.Connection)
	// Keep the original flow/event snapshot, with the current request and session.
	p.Input.Request, p.Input.Session = req, sess
	f := &flow{tenantID: tenantID, trigger: TriggerPostLogin, handler: "onContinuePostLogin", hostname: p.Input.Tenant.Host, input: &p.Input,
		roles: p.Roles, acc: newAccum(TriggerPostLogin, p.Target, nil, true), cache: e.caches.get(tenantID, TriggerPostLogin), redirectCount: p.RedirectCount, position: p.Position, state: state, remaining: p.Remaining}
	f.acc.eff = p.Effects
	f.acc.customizeMFA, _ = p.Input.Tenant.Tenant.SettingsExtra["customize_mfa_in_postlogin_action"].(bool)
	p.Input.EnrolledFactors, err = e.enrolledFactors(ctx, tenantID, p.Input.User.UserID)
	if err != nil {
		return nil, err
	}

	for _, u := range p.Units {
		// A continuation must be self-contained. Missing snapshots cannot
		// silently fall back to mutable store lifetime/retention decisions.
		if len(u.ModuleVersions) != len(u.Modules) {
			return nil, ErrInvalidContinue
		}
		f.units = append(f.units, unit{name: u.Name, actionID: u.ActionID, versionKey: u.VersionKey, code: u.Code, buildID: u.BuildID, secrets: u.Secrets, moduleRefs: u.Modules, moduleVersions: u.ModuleVersions})
	}
	names := make([]string, len(f.roles))
	for i, r := range f.roles {
		names[i] = r.Name
	}
	f.event = func() map[string]any { return postLoginEvent(&p.Input, names, f.acc) }
	return e.run(ctx, f, p.Input.User)
}

// PurgeContinue drops abandoned and expired suspended flows. Held metadata is
// only inside the sealed payload and is discarded with it.
func PurgeContinue(ctx context.Context, st store.Store, now time.Time) (int, error) {
	return st.Actions().PurgeContinue(ctx, now)
}
