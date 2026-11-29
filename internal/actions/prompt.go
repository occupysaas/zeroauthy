package actions

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// PromptBinding identifies who may advance a rendered form: the login
// session (post-login) or the reset ticket and page cookie
// (password-reset-post-challenge), on the request's origin.
type PromptBinding struct {
	Session    *store.LoginSession
	TicketHash string
	PageCookie string
	Origin     string
}

// PromptStep advances the form. It returns a result when the form is
// complete; otherwise the (possibly updated) state is kept for the next
// request.
type PromptStep func(ctx context.Context, p *PromptState, formContext map[string]any) (*PromptResult, error)

// ErrPromptFormMismatch reports a form page for a different form than the
// suspended Action rendered.
var ErrPromptFormMismatch = errors.New("actions: the form does not match the suspended Action")

// AdvancePrompt runs one request of a rendered form (Plan 38b). The
// suspended flow's sealed state is consumed, opened under its binding,
// passed to step, then sealed again under the same state for the next
// request, or, when step completes the form, replaced by a fresh
// single-use continue state whose resume sees event.prompt.
// formID must match the suspended Action's form.
func (e *Engine) AdvancePrompt(ctx context.Context, tenantID, state, formID string, b PromptBinding, step PromptStep) (next string, err error) {
	if state == "" || len(state) > 512 {
		return "", ErrInvalidContinue
	}
	reset := IsResetState(state)
	if reset && (b.TicketHash == "" || b.PageCookie == "") || !reset && (b.Session == nil || b.Session.ID == "" || b.Session.TenantID != tenantID) {
		return "", ErrInvalidContinue
	}
	binding, label := "", continueLabel
	var parts func(hash string) []string
	if reset {
		binding, label = resetBinding(b.PageCookie), resetContinueLabel
		parts = func(hash string) []string {
			return []string{tenantID, hash, b.TicketHash, secrets.HashToken(b.PageCookie), b.Origin}
		}
	} else {
		binding = b.Session.ID
		parts = func(hash string) []string { return []string{tenantID, hash, b.Session.ID, b.Origin} }
	}
	// The state is consumed atomically, the step runs outside any
	// transaction (its flows write executions and may call the Management
	// API, which must not wait on a held lock), then the next state is
	// stored. A failed step restores the consumed state, so the user can
	// retry; a concurrent request for the same state finds it consumed.
	c, err := e.Store.Actions().ConsumeContinue(ctx, tenantID, secrets.HashToken(state), binding, e.now())
	if err != nil || c.SessionID != binding {
		return "", ErrInvalidContinue
	}
	restore := func() {
		if err := e.Store.Actions().CreateContinue(context.WithoutCancel(ctx), c); err != nil {
			e.log().WarnContext(ctx, "restore form state", "tenant", tenantID)
		}
	}
	plain, err := keys.OpenBound(e.Secrets, label, parts(c.StateHash), c.Sealed)
	if err != nil {
		return "", ErrInvalidContinue
	}
	// Both payload kinds are decoded generically so the prompt can be
	// replaced without knowing the rest of the payload.
	var payload map[string]json.RawMessage
	if json.Unmarshal(plain, &payload) != nil {
		return "", ErrInvalidContinue
	}
	var prompt PromptState
	if json.Unmarshal(payload["Prompt"], &prompt) != nil || prompt.FormID == "" {
		return "", ErrInvalidContinue
	}
	if prompt.FormID != formID {
		restore()
		return "", ErrPromptFormMismatch
	}
	if !reset {
		var in struct {
			Session *store.LoginSession
			User    *store.User
		}
		if json.Unmarshal(payload["Input"], &in) != nil || in.Session == nil || in.Session.ID != b.Session.ID || in.User == nil || in.User.UserID != b.Session.UserID {
			return "", ErrInvalidContinue
		}
	}
	result, err := step(ctx, &prompt, promptContext(payload["Input"]))
	if err != nil {
		restore()
		return "", err
	}
	newState := state
	if result != nil {
		// The form is complete: a fresh state resumes the Action once.
		delete(payload, "Prompt")
		var in map[string]json.RawMessage
		if json.Unmarshal(payload["Input"], &in) != nil {
			return "", ErrInvalidContinue
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return "", err
		}
		in["Prompt"] = raw
		if payload["Input"], err = json.Marshal(in); err != nil {
			return "", err
		}
		newState = secrets.RandomString(43)
		if reset {
			newState = resetStatePrefix + newState
		}
	} else {
		raw, err := json.Marshal(prompt)
		if err != nil {
			return "", err
		}
		payload["Prompt"] = raw
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	hash := secrets.HashToken(newState)
	sealed, err := keys.SealBound(e.Secrets, label, parts(hash), out)
	if err != nil {
		return "", err
	}
	now := e.now()
	if err := e.Store.Actions().CreateContinue(ctx, &store.ContinueState{TenantID: tenantID, StateHash: hash, SessionID: binding, Sealed: sealed, CreatedAt: now, ExpiresAt: now.Add(continueLifetime)}); err != nil {
		return "", err
	}
	return newState, nil
}

// promptContext is the forms {{context.*}} data from the suspended flow's
// input: user, organization, client, tenant, transaction, custom domain.
func promptContext(raw json.RawMessage) map[string]any {
	var in struct {
		User         *store.User
		Client       *store.Client
		Organization *store.Organization
		Tenant       tenant.Resolved
		Transaction  TransactionInfo
		Request      RequestInfo
	}
	if json.Unmarshal(raw, &in) != nil {
		return map[string]any{}
	}
	out := map[string]any{"tenant": map[string]any{"name": ""}}
	if in.Tenant.Tenant != nil {
		out["tenant"] = map[string]any{"name": in.Tenant.Tenant.Name}
	}
	if u := userEvent(in.User, nil); u != nil {
		if in.User.LastPasswordReset != nil {
			u["last_password_reset"] = rfc3339(*in.User.LastPasswordReset)
		}
		out["user"] = u
	}
	if in.Client != nil {
		out["client"] = map[string]any{"client_id": in.Client.ClientID, "name": in.Client.Name}
	}
	if in.Organization != nil {
		out["organization"] = organizationEvent(in.Organization)
	}
	out["transaction"] = map[string]any{"state": in.Transaction.State, "correlation_id": in.Request.CorrelationID}
	return out
}
