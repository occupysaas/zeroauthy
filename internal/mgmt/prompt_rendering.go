package mgmt

import (
	"encoding/json"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/acul"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"net/http"
	"strings"
)

var errRenderingUnavailable = &Error{Status: 501, Code: "not_implemented", Message: "The storage backend does not support prompt renderings"}
var errRenderingPair = &Error{Status: 404, Code: "not_found", Message: "The prompt/screen pair does not exist"}

func (h *Handlers) renderings(w http.ResponseWriter, r *http.Request) (store.PromptRenderings, bool) {
	repo, err := store.RenderingStore(r.Context(), h.Store)
	if err != nil {
		h.renderingFail(w, r, err)
		return nil, false
	}
	return repo, true
}
func (h *Handlers) renderingFail(w http.ResponseWriter, r *http.Request, err error) {
	var typed *Error
	switch {
	case errors.As(err, &typed):
		Fail(w, typed)
	case errors.Is(err, store.ErrPromptRenderingsUnavailable):
		Fail(w, errRenderingUnavailable)
	default:
		Fail(w, internalError(h, r, "prompt renderings", err))
	}
}
func renderingDefault(tid, prompt, screen string) *store.PromptRendering {
	return &store.PromptRendering{TenantID: tid, Prompt: prompt, Screen: screen, Config: json.RawMessage(`{"rendering_mode":"standard","context_configuration":[],"default_head_tags_disabled":false,"use_page_template":false,"head_tags":[],"filters":null}`)}
}
func renderingView(v *store.PromptRendering) map[string]any {
	var out map[string]any
	_ = json.Unmarshal(v.Config, &out)
	if out == nil {
		out = map[string]any{}
	}
	out["tenant"] = v.TenantID
	out["prompt"] = v.Prompt
	out["screen"] = v.Screen
	return out
}
func (h *Handlers) GetRendering(w http.ResponseWriter, r *http.Request, prompt mgmtapi.PromptGroupNameEnum, screen mgmtapi.ScreenGroupNameEnum) {
	repo, ok := h.renderings(w, r)
	if !ok {
		return
	}
	p, s := string(prompt), string(screen)
	if !knownRenderingPair(p, s) {
		Fail(w, errRenderingPair)
		return
	}
	v, err := repo.Get(r.Context(), resolved(r).ID, p, s)
	if errors.Is(err, store.ErrNotFound) {
		v = renderingDefault(resolved(r).ID, p, s)
	} else if err != nil {
		h.renderingFail(w, r, err)
		return
	}
	writeJSON(w, 200, renderingView(v))
}

var renderingFields = map[string]bool{"rendering_mode": true, "context_configuration": true, "default_head_tags_disabled": true, "use_page_template": true, "head_tags": true, "filters": true}

// mergeRendering replaces each supplied configuration field, preserving omitted fields.
func (h *Handlers) mergeRendering(r *http.Request, repo store.PromptRenderings, p, s string, patch map[string]json.RawMessage) (*store.PromptRendering, error) {
	if !knownRenderingPair(p, s) {
		return nil, errRenderingPair
	}
	cur, err := repo.Get(r.Context(), resolved(r).ID, p, s)
	if errors.Is(err, store.ErrNotFound) {
		cur = renderingDefault(resolved(r).ID, p, s)
	} else if err != nil {
		return nil, err
	}
	var merged map[string]json.RawMessage
	if err := json.Unmarshal(cur.Config, &merged); err != nil {
		return nil, err
	}
	for k, v := range patch {
		if !renderingFields[k] {
			return nil, badBody("unknown rendering property")
		}
		merged[k] = v
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	if _, err = acul.Parse(p, s, raw); err != nil {
		// Parse names the field and rule, never a submitted value.
		return nil, badBody("invalid rendering configuration: %s", err.Error())
	}
	cur.Config = raw
	cur.UpdatedAt = h.now()
	return cur, nil
}
func renderingBody(r *http.Request) (map[string]json.RawMessage, error) {
	raw, err := readBodyRaw(r)
	if err != nil {
		return nil, err
	}
	var b map[string]json.RawMessage
	if json.Unmarshal(raw, &b) != nil || b == nil {
		return nil, badBody("the body must be a JSON object")
	}
	return b, nil
}
func (h *Handlers) PatchRendering(w http.ResponseWriter, r *http.Request, prompt mgmtapi.PromptGroupNameEnum, screen mgmtapi.ScreenGroupNameEnum) {
	repo, ok := h.renderings(w, r)
	if !ok {
		return
	}
	b, err := renderingBody(r)
	if err != nil {
		Fail(w, err)
		return
	}
	v, err := h.mergeRendering(r, repo, string(prompt), string(screen), b)
	if err == nil {
		err = repo.Put(r.Context(), v)
	}
	if err != nil {
		h.renderingFail(w, r, err)
		return
	}
	logDetails(r, "update prompt rendering", "prompt", v.Prompt, "screen", v.Screen)
	writeJSON(w, 200, renderingView(v))
}
func (h *Handlers) PatchBulkRendering(w http.ResponseWriter, r *http.Request) {
	repo, ok := h.renderings(w, r)
	if !ok {
		return
	}
	b, err := renderingBody(r)
	if err != nil {
		Fail(w, err)
		return
	}
	var configs []map[string]json.RawMessage
	if len(b) != 1 || json.Unmarshal(b["configs"], &configs) != nil || configs == nil || len(configs) > 100 {
		Fail(w, badBody("configs must be an array of at most 100 configurations"))
		return
	}
	rows := make([]*store.PromptRendering, 0, len(configs))
	seen := map[string]bool{}
	for _, patch := range configs {
		var p, s string
		if json.Unmarshal(patch["prompt"], &p) != nil || json.Unmarshal(patch["screen"], &s) != nil {
			Fail(w, badBody("prompt and screen are required"))
			return
		}
		key := p + "/" + s
		if seen[key] {
			Fail(w, badBody("duplicate prompt/screen pair"))
			return
		}
		seen[key] = true
		delete(patch, "prompt")
		delete(patch, "screen")
		v, e := h.mergeRendering(r, repo, p, s, patch)
		if e != nil {
			h.renderingFail(w, r, e)
			return
		}
		rows = append(rows, v)
	}
	if err = repo.PutMany(r.Context(), rows); err != nil {
		h.renderingFail(w, r, err)
		return
	}
	out := make([]map[string]any, len(rows))
	for i, v := range rows {
		out[i] = renderingView(v)
	}
	logDetails(r, "update prompt renderings", "count", len(rows))
	writeJSON(w, 200, map[string]any{"configs": out})
}
func (h *Handlers) GetAllRendering(w http.ResponseWriter, r *http.Request, _ mgmtapi.GetAllRenderingParams) {
	repo, ok := h.renderings(w, r)
	if !ok {
		return
	}
	page, perPage, totals, err := Page(r)
	if err != nil {
		Fail(w, err)
		return
	}
	fields, include, err := Fields(r)
	if err != nil {
		Fail(w, err)
		return
	}
	q := r.URL.Query()
	f := store.RenderingFilter{Prompt: q.Get("prompt"), Screen: q.Get("screen"), RenderingMode: q.Get("rendering_mode")}
	if f.RenderingMode != "" && f.RenderingMode != "standard" && f.RenderingMode != "advanced" {
		Fail(w, badQuery("invalid rendering_mode"))
		return
	}
	rows, n, err := repo.List(r.Context(), resolved(r).ID, f, page, perPage)
	if err != nil {
		h.renderingFail(w, r, err)
		return
	}
	out := make([]map[string]any, len(rows))
	for i, v := range rows {
		out[i] = Project(renderingView(v), fields, include)
	}
	WritePage(w, "configs", out, page, perPage, n, totals)
}

// knownRenderingPair also accepts configurations for documented screens that
// have no built-in page/text catalog (LR44-1). Unknown cross-prompt pairs fail.
func knownRenderingPair(prompt, screen string) bool {
	if !mgmtapi.PromptGroupNameEnum(prompt).Valid() || !mgmtapi.ScreenGroupNameEnum(screen).Valid() {
		return false
	}
	if i18n.KnownScreen(prompt, screen) {
		return true
	}
	for _, prefix := range []string{"reset-password-mfa-", "mfa-push-", "mfa-phone-", "mfa-sms-", "mfa-voice-", "mfa-recovery-code-", "brute-force-protection-unblock"} {
		if strings.HasPrefix(screen, prefix) {
			group := strings.TrimSuffix(prefix, "-")
			switch prefix {
			case "reset-password-mfa-":
				group = "reset-password"
			case "brute-force-protection-unblock":
				group = "brute-force-protection"
			}
			return prompt == group
		}
	}
	pairs := map[string]string{
		"accept-invitation": "invitation", "redeem-ticket": "common", "confirmation": "confirmation",
		"customized-consent": "customized-consent", "pending-consent": "consent",
		"email-identifier-challenge": "email-identifier-challenge", "email-otp-challenge": "email-otp-challenge",
		"interstitial-captcha": "captcha", "login-email-verification": "login-email-verification",
		"logout-aborted": "logout", "logout-complete": "logout", "mfa-country-codes": "mfa",
		"phone-identifier-challenge": "phone-identifier-challenge", "phone-identifier-enrollment": "phone-identifier-enrollment",
	}
	return pairs[screen] == prompt
}
