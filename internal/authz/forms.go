package authz

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/forms"
	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

// formsPath is where api.prompt.render sends the user (FF-4).
const formsPath = "/u/forms/"

const maxFormBody = 128 << 10

// ResetPromptBinding returns the reset ticket hash and page cookie of a
// suspended password-reset-post-challenge flow's form request; the login
// package provides it.
type ResetPromptBinding func(r *http.Request) (ticketHash, pageCookie string, ok bool)

// Form serves GET and POST /u/forms/{form_id}?state=…: the form a
// post-login or password-reset-post-challenge Action rendered with
// api.prompt.render (Plan 38b). The journey lives in the suspended flow's
// sealed state, bound to the session (or reset page) and origin; the
// state is the form's CSRF token. When the form ends, a fresh single-use
// state resumes the Action at /continue with event.prompt.
func (h *Handlers) Form(w http.ResponseWriter, r *http.Request, formID string) {
	invalid := func() { httpx.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid form state") }
	res, ok := tenant.FromContext(r.Context())
	if !ok || h.Actions == nil || h.Forms == nil || h.Forms.Flows == nil {
		invalid()
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		invalid()
		return
	}
	body := url.Values{}
	if r.Method == http.MethodPost {
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if ct != "application/x-www-form-urlencoded" {
			invalid()
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
		if err := r.ParseForm(); err != nil {
			invalid()
			return
		}
		body = r.PostForm
	}
	state := query.Get("state")
	if r.Method == http.MethodPost {
		// A submission carries its state in the body only.
		if len(body["state"]) != 1 || (state != "" && state != body.Get("state")) {
			invalid()
			return
		}
		state = body.Get("state")
	}
	if state == "" || len(state) > 512 {
		invalid()
		return
	}
	binding := actions.PromptBinding{Origin: res.Origin()}
	if actions.IsResetState(state) {
		if h.ResetPromptBinding == nil {
			invalid()
			return
		}
		binding.TicketHash, binding.PageCookie, ok = h.ResetPromptBinding(r)
		if !ok {
			invalid()
			return
		}
	} else {
		if c, e := r.Cookie(continueSelectorCookie(state)); e == nil {
			*r = *r.WithContext(context.WithValue(r.Context(), pendingSelectorKey{}, c.Value))
		}
		sess, err := h.continueSession(r.Context(), r, res)
		if err != nil || sess == nil {
			invalid()
			return
		}
		binding.Session = sess
	}
	repo, err := store.FormsFlows(r.Context(), h.Store)
	if err != nil {
		h.formFailed(w, r, res, err)
		return
	}
	stored, err := repo.GetForm(r.Context(), res.Tenant.ID, formID)
	if errors.Is(err, store.ErrNotFound) {
		invalid()
		return
	}
	if err != nil {
		h.formFailed(w, r, res, err)
		return
	}
	def, err := forms.Parse(stored)
	if err != nil {
		h.formFailed(w, r, res, err)
		return
	}
	nav := navigation(body.Get("nav"))
	var journey *forms.Journey
	var outcome *forms.Outcome
	next, err := h.Actions.AdvancePrompt(r.Context(), res.Tenant.ID, state, formID, binding, func(ctx context.Context, p *actions.PromptState, formCtx map[string]any) (*actions.PromptResult, error) {
		var err error
		if len(p.Journey) == 0 {
			journey, outcome, err = h.Forms.Begin(ctx, res.Tenant.ID, def, forms.Prefill{Fields: p.Fields, Vars: p.Vars, Context: formCtx, JourneyID: "jrn_" + secrets.RandomString(22)})
		} else if journey, err = forms.DecodeJourney(p.Journey); err == nil {
			journey.Context = formCtx
			if r.Method == http.MethodPost && !journey.Done {
				outcome, err = h.Forms.Submit(ctx, res.Tenant.ID, def, journey, nav, body)
			} else {
				outcome = &forms.Outcome{Step: def.Nodes[journey.Node], Ending: journey.Done}
			}
		}
		if err != nil {
			return nil, err
		}
		if outcome.Ending {
			return &actions.PromptResult{ID: formID, Fields: journey.Fields, Vars: journey.Vars}, nil
		}
		journey.Context = nil // rebuilt from the sealed input on each request
		p.Journey, err = journey.Encode()
		return nil, err
	})
	switch {
	case errors.Is(err, actions.ErrInvalidContinue), errors.Is(err, actions.ErrPromptFormMismatch):
		invalid()
		return
	case err != nil:
		h.formFailed(w, r, res, err)
		return
	}
	if outcome.Ending {
		// The fresh state resumes the Action once; a pending login's selector
		// follows it to /continue.
		if !actions.IsResetState(state) {
			if c, e := r.Cookie(continueSelectorCookie(state)); e == nil {
				http.SetCookie(w, &http.Cookie{Name: continueSelectorCookie(next), Value: c.Value, Path: "/continue", MaxAge: c.MaxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
				http.SetCookie(w, &http.Cookie{Name: c.Name, Path: strings.TrimSuffix(formsPath, "/"), MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
			}
		}
		if r.Method == http.MethodPost {
			ui.RenderFormContinue(w, i18n.ForRequest(res.Tenant, r, ""), res.Origin()+"/continue?"+url.Values{"state": {next}}.Encode())
		} else {
			redirect(w, r, "/continue?"+url.Values{"state": {next}}.Encode())
		}
		return
	}
	l := i18n.ForRequest(res.Tenant, r, "")
	view := forms.View(def, journey, outcome, forms.ViewOptions{Language: l.Lang(), Localizer: l, State: next, Action: formsPath + url.PathEscape(formID)})
	t := ui.RequestTenant(r, res.Tenant, l)
	status := http.StatusOK
	if len(outcome.Errors) > 0 || outcome.FormError != "" {
		status = http.StatusBadRequest
	}
	ui.RenderFormStep(w, status, t, view)
}

func navigation(v string) forms.Navigation {
	kind, comp, _ := strings.Cut(v, ":")
	switch kind {
	case "previous":
		return forms.Previous()
	case "jump":
		return forms.Jump(comp)
	case "resend":
		return forms.Resend(comp)
	}
	return forms.Next()
}

func (h *Handlers) formFailed(w http.ResponseWriter, r *http.Request, res tenant.Resolved, err error) {
	if errors.Is(err, forms.ErrJourney) {
		h.log().WarnContext(r.Context(), "form cannot continue", "tenant", res.Tenant.ID, "err", err)
	} else {
		h.log().ErrorContext(r.Context(), "form page", "tenant", res.Tenant.ID, "err", err)
	}
	view := ui.RequestTenant(r, res.Tenant, i18n.ForRequest(res.Tenant, r, ""))
	ui.RenderError(w, http.StatusInternalServerError, view, view.L.T(i18n.KeyErrServer))
}
