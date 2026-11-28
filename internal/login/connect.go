package login

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tokenvault"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

// ConnectStart serves GET /connect?ticket=… (Plan 43): it uses the connect
// session's ticket once and sends the browser to the provider.
func (h *Handlers) ConnectStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	res, ok := tenant.FromContext(r.Context())
	if !ok || h.Connect == nil {
		http.NotFound(w, r)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	ticket := q.Get("ticket")
	*r = *r.WithContext(logscrub.WithCredentials(logscrub.WithValues(r.Context(), ticket), ticket))
	if err != nil || len(q["ticket"]) != 1 {
		h.connectFailure(w, r, res, tokenvault.ErrSession)
		return
	}
	started, err := h.Connect.Start(r.Context(), res.Tenant.ID, res.Origin(), ticket)
	if err != nil {
		h.connectFailure(w, r, res, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: started.CookieName, Value: started.CookieValue, Path: federation.CallbackPath, Expires: started.ExpiresAt,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, started.URL, http.StatusSeeOther)
}

// connectCallback finishes a provider callback that belongs to a connect
// session and returns the browser to the application.
func (h *Handlers) connectCallback(w http.ResponseWriter, r *http.Request, res tenant.Resolved, params federation.CallbackParams) {
	name := tokenvault.CookieName(params.State)
	c, err := r.Cookie(name)
	value := ""
	if err == nil {
		value = c.Value
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: federation.CallbackPath, MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	redirect, err := h.Connect.Callback(r.Context(), res.Tenant.ID, res.Origin(), params, value, func(values ...string) {
		*r = *r.WithContext(logscrub.WithCredentials(logscrub.WithValues(r.Context(), values...), values...))
	})
	if err != nil {
		h.connectFailure(w, r, res, err)
		return
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func (h *Handlers) connectFailure(w http.ResponseWriter, r *http.Request, res tenant.Resolved, err error) {
	l := i18n.ForRequest(res.Tenant, r, "")
	status := http.StatusBadRequest
	if !errors.Is(err, tokenvault.ErrSession) && !errors.Is(err, federation.ErrConnectUnsupported) {
		h.log().ErrorContext(r.Context(), "connect account", "tenant", res.Tenant.ID, "err", err)
		status = http.StatusInternalServerError
	}
	ui.RenderError(w, status, ui.RequestTenant(r, res.Tenant, l), l.T(i18n.KeyErrServer))
}
