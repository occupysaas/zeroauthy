// internal/authz/handlers.go
package authz

import (
	"context"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/claims"
	"github.com/zeroauthy/zeroauthy/internal/forms"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/access"
	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/cimd"
	"github.com/zeroauthy/zeroauthy/internal/compat"
	"github.com/zeroauthy/zeroauthy/internal/connrules"
	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/mfa"
	"github.com/zeroauthy/zeroauthy/internal/orglogin"
	"github.com/zeroauthy/zeroauthy/internal/passkey"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/session"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

const (
	// TxnCookiePrefix + transaction ID names the cookie binding a login
	// transaction to the browser that started it.
	TxnCookiePrefix = "za_txn_"
	TxnLifetime     = 15 * time.Minute
	CodeLifetime    = 60 * time.Second
)

// SAMLResponder completes and fails SAML IdP transactions (Plan 37a). It is
// internal/samlidp; binding is the opaque Request.SAML value.
type SAMLResponder interface {
	Respond(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, binding, orgID string, sess *store.LoginSession, eff *actions.Effects)
	Fail(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, binding, code, description string)
}

type Handlers struct {
	Compat compat.Switches
	// CIMD resolves Client ID Metadata Document URLs used as client_id
	// (Plan 41b); nil accepts none.
	CIMD *cimd.Registrar
	// SAML completes samlp transactions; nil disables the SAML IdP.
	SAML SAMLResponder
	// Passkeys decides post-MFA enrollment prompts.
	Passkeys *passkey.Service
	MFA      *mfa.Service
	Store    store.Store
	Sessions *session.Manager
	Log      *slog.Logger
	Now      func() time.Time

	// Actions runs post-login flows; nil runs none.
	Actions *actions.Engine
	// Wrapper seals the flow's effects on consent transactions, codes and
	// device approvals; it is required with Actions.
	Wrapper keys.Wrapper
	// TrustProxyHeaders is server.trust_proxy_headers, for event.request.ip.
	TrustProxyHeaders bool
	// ResetContinue resumes a suspended password-reset-post-challenge flow
	// (the hosted reset page); nil refuses reset states.
	ResetContinue func(w http.ResponseWriter, r *http.Request, state string, req actions.RequestInfo)
	// Forms runs the forms api.prompt.render shows (Plan 38b); nil refuses
	// form pages. ResetPromptBinding identifies a reset flow's form page.
	Forms              *forms.Runner
	ResetPromptBinding ResetPromptBinding
}

func (h *Handlers) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h *Handlers) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

// ConsentView describes the consent page of a transaction.
type ConsentView struct {
	Confirmation   bool     // the confirmation variant; otherwise consent
	ThirdParty     bool     // show the external-application notice
	CallbackDomain string   // host of redirect_uri, or its scheme for custom schemes
	APIName        string   // the API's name (identifier when unnamed); empty without an audience
	Scopes         []string // labels: scope names, or descriptions per use_scope_descriptions_for_consent
	RedirectURI    string
	Device         bool // a device authorization; CallbackDomain and RedirectURI are empty
}

// renderPageError shows e on the error page of an /authorize request that
// cannot be redirected: a store failure is a 500 page, anything else a 400
// invalid-request page.
func renderPageError(w http.ResponseWriter, view ui.Tenant, e *Error) {
	if e.Code == "server_error" {
		ui.RenderErrorDetail(w, http.StatusInternalServerError, view, view.L.T(i18n.KeyErrServer), "")
		return
	}
	ui.RenderErrorDetail(w, http.StatusBadRequest, view, view.L.T(i18n.KeyErrInvalidRequest), e.Description)
}

// Authorize implements GET and POST /authorize.
func (h *Handlers) Authorize(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	res, ok := tenant.FromContext(ctx)
	if !ok {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	q, ok := authorizeParams(w, r)
	if !ok {
		return
	}
	view := ui.RequestTenant(r, res.Tenant, i18n.ForRequest(res.Tenant, r, q.Get("ui_locales")))
	req := ParseRequest(q)
	if q.Has("request_uri") {
		pushed, perr := h.resolvePushed(ctx, res.Tenant, q)
		if perr != nil {
			renderPageError(w, view, perr)
			return
		}
		if pushed != nil {
			req = *pushed
			view = ui.RequestTenant(r, res.Tenant, i18n.ForRequest(res.Tenant, r, req.UILocales))
		}
	}
	// A Client ID Metadata Document URL names its client (Plan 41b, LR41b-6).
	if id, err := h.CIMD.Resolve(ctx, res.Tenant, req.ClientID); err != nil {
		h.log().InfoContext(ctx, "client metadata document unusable", "tenant", res.Tenant.ID, "client_id", req.ClientID, "err", err)
		renderPageError(w, view, &Error{"invalid_client", "the client metadata document is unavailable or invalid"})
		return
	} else {
		req.ClientID = id
	}
	// Register request credentials before organization policy or later outcomes
	// can record already-resolved names that happen to contain their values.
	values := []string{req.Invitation}
	for name, fields := range q {
		// The request object is masked by value: the key name request also
		// names unrelated log fields.
		if logscrub.SensitiveKey(name) || name == "request_uri" || name == "request" {
			values = append(values, fields...)
		}
	}
	if cookie, err := r.Cookie(session.CookieName); err == nil {
		values = append(values, cookie.Value)
	}
	ctx = logscrub.WithCredentials(ctx, values...)
	*r = *r.WithContext(ctx)
	// Its failure is delivered by ValidateRequest.
	if ApplyRequestObject(ctx, h.Store, res.Tenant, res.Issuer(), h.now(), h.log(), &req) == nil && req.Signed && req.Invitation != "" {
		// An invitation ticket carried only inside the signed object was not
		// known when the masks above were built.
		ctx = logscrub.WithCredentials(ctx, req.Invitation)
		*r = *r.WithContext(ctx)
	}
	req.IgnoreClaimsParameter = h.Compat.IgnoreClaimsParameter
	req.OptionalRedirectURI = h.Compat.OptionalRedirectURI
	h.authorizeRequest(w, r, res, view, req)
}

// AuthorizeSAML runs a SAML IdP request (Plan 37a) through the authorization
// flow. req carries the client, the validated ACS as RedirectURI and the
// server-only SAML binding; the response is the SAML responder's, never a code.
func (h *Handlers) AuthorizeSAML(w http.ResponseWriter, r *http.Request, req Request) {
	res, ok := tenant.FromContext(r.Context())
	if !ok || req.SAML == "" || h.SAML == nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	view := ui.RequestTenant(r, res.Tenant, i18n.ForRequest(res.Tenant, r, req.UILocales))
	h.authorizeRequest(w, r, res, view, req)
}

func (h *Handlers) authorizeRequest(w http.ResponseWriter, r *http.Request, res tenant.Resolved, view ui.Tenant, req Request) {
	ctx := r.Context()
	client, verr, redirectable := validateRequestOn(ctx, h.Store, res, &req, true)
	if verr != nil {
		if !redirectable {
			renderPageError(w, view, verr)
			return
		}
		h.deny(w, r, res, client, req, verr)
		return
	}
	// Observe only the actual resolved and validated request (including PAR).
	// A silent request cannot continue on a hosted screen. Completion is marked
	// only after issuance; every other returned outcome is a silent refusal.
	if slices.Contains(req.Prompts(), "none") {
		outcome := &silentAuthorizationOutcome{}
		*r = *r.WithContext(context.WithValue(r.Context(), silentAuthorizationKey{}, outcome))
		defer func() {
			if outcome.completed {
				return
			}
			event := logs.FromRequest(r)
			event.Type, event.ClientID, event.ClientName = "fsa", client.ClientID, client.Name
			event.OrganizationID, event.Audience, event.Scope = req.OrgID, req.Audience, req.Scope
			logs.RecordEvent(r.Context(), logs.RecorderFromContext(r.Context()), event)
		}()
	}
	fr := flowReq{Request: req}

	sess, err := h.ActiveSession(ctx, r, res)
	if err != nil {
		h.log().ErrorContext(ctx, "load session", "tenant", res.Tenant.ID, "err", err)
		h.deny(w, r, res, client, req, errServer())
		return
	}
	if sess != nil {
		*r = *r.WithContext(logs.WithEvent(r.Context(), logs.Event{UserID: sess.UserID, Connection: sess.Connection}))
	}
	// A reusable session still passes organization connection and membership
	// checks below before it can satisfy this authorization request.
	login := h.needsLogin(req, sess) || req.invitationBinding[orglogin.InvitationIDParam] != ""
	if !login {
		login, err = h.connectionDisabled(r, res, client, sess)
		if err != nil {
			h.log().ErrorContext(ctx, "load session connection", "tenant", res.Tenant.ID, "err", err)
			h.deny(w, r, res, client, req, errServer())
			return
		}
	}
	if login {
		if slices.Contains(req.Prompts(), "none") {
			h.deny(w, r, res, client, req, errLoginRequired())
			return
		}
		h.startLogin(w, r, res, client, fr)
		return
	}
	if hosted, e := h.organizationSession(w, r, res, client, &fr, sess); e != nil {
		h.deny(w, r, res, client, req, e)
		return
	} else if hosted {
		frParams := fr.params()
		frParams["za_org_session"] = sess.ID
		h.startTxn(w, r, res, client, fr, frParams, "/u/login")
		return
	}
	h.finish(w, r, res, client, fr, sess, nil, false, false)
}

// maxAuthorizeFormBytes bounds a POST /authorize body.
const maxAuthorizeFormBytes = 64 << 10

// authorizeParams returns the authorization request parameters: the query
// of a GET, or the form-encoded body of a POST (OpenID Connect Core
// §3.1.2.1; the query of a POST is not read). For GET the generated
// wrapper has already refused repeated parameters; for POST the same rule
// is applied here. On failure the JSON error has been written.
func authorizeParams(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if r.Method != http.MethodPost {
		return r.URL.Query(), true
	}
	fail := func(d string) (url.Values, bool) {
		httpx.WriteError(w, http.StatusBadRequest, "invalid_request", d)
		return nil, false
	}
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/x-www-form-urlencoded" {
		return fail("Content-Type must be application/x-www-form-urlencoded")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthorizeFormBytes)
	if err := r.ParseForm(); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			httpx.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "the request body exceeds 64 KB")
			return nil, false
		}
		return fail("malformed form body")
	}
	for _, name := range append([]string{"request_uri", "request"}, paramNames...) {
		if len(r.PostForm[name]) > 1 {
			return fail("parameter " + strconv.Quote(name) + " is repeated")
		}
	}
	return r.PostForm, true
}

// ActiveSession returns the browser's session for res, or nil when there is
// none or its user is missing or blocked.
func (h *Handlers) ActiveSession(ctx context.Context, r *http.Request, res tenant.Resolved) (*store.LoginSession, error) {
	sess, err := h.Sessions.Current(ctx, r, res.Tenant)
	if err != nil || sess == nil {
		return nil, err
	}
	// A session outlives its user: a blocked or deleted user must log in
	// again (and be refused there) rather than receive a code.
	u, err := h.Store.Users().Get(ctx, res.Tenant.ID, sess.UserID)
	switch {
	case errors.Is(err, store.ErrNotFound) || (err == nil && u.Blocked):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return sess, nil
}

func (h *Handlers) needsLogin(req Request, sess *store.LoginSession) bool {
	if sess == nil || slices.Contains(req.Prompts(), "login") {
		return true
	}
	if req.Connection != "" && sess.Connection != req.Connection {
		return true
	}
	// Documented: with connection=email|sms the existing session is not
	// reused; the user is prompted (prompt=none: login_required).
	if connrules.IsPasswordless(req.Connection) {
		return true
	}
	if maxAge, ok := req.MaxAgeSeconds(); ok && (maxAge == 0 || h.now().Sub(sess.AuthenticatedAt) > time.Duration(maxAge)*time.Second) {
		return true
	}
	return false
}

// connectionDisabled reports whether the session's connection is missing or
// not enabled for the client, in which case the session must not be reused.
func (h *Handlers) connectionDisabled(r *http.Request, res tenant.Resolved, client *store.Client, sess *store.LoginSession) (bool, error) {
	conn, err := h.Store.Connections().GetByName(r.Context(), res.Tenant.ID, sess.Connection)
	if errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	*r = *r.WithContext(logs.WithEvent(r.Context(), logs.Event{Connection: conn.Name, ConnectionID: conn.ID, Strategy: conn.Strategy, StrategyType: logs.StrategyType(conn.Strategy)}))
	return !access.ConnectionUsable(client, conn), nil
}

// startLogin stores the request in a transaction bound to this browser and
// sends the user to the hosted login (or signup) page.
func (h *Handlers) startLogin(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, fr flowReq) {
	params := fr.params()
	var kept []string
	for _, p := range fr.Prompts() {
		if p != "login" { // satisfied by this login
			kept = append(kept, p)
		}
	}
	if len(kept) > 0 {
		params["prompt"] = strings.Join(kept, " ")
	} else {
		delete(params, "prompt")
	}
	page := "/u/login"
	if fr.ScreenHint == "signup" && fr.OrgMode != OrgPromptBefore {
		page = "/u/signup"
	}
	h.startTxn(w, r, res, client, fr, params, page)
}

// startConsent sends an authenticated user to the consent page. The
// post-login effects eff (nil when no flow ran) travel sealed in the
// transaction, so accepting consent does not run the flow again.
func (h *Handlers) startConsent(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, fr flowReq, sess *store.LoginSession, eff *actions.Effects) {
	params := fr.params()
	params[ParamStage] = stageConsent
	if completed, _ := r.Context().Value(mfaCompletedKey{}).(string); completed == sess.ID {
		params["za_mfa_satisfied"] = sess.MFAAt.Format(time.RFC3339Nano)
		if factor, _ := r.Context().Value(mfaEnrollmentCompletedKey{}).(string); factor != "" {
			params["za_mfa_enrollment_factor"] = factor
		}
	}
	params[sessionKey] = sess.ID
	params["za_log_executions"] = strings.Join(logs.Enrich(r.Context(), logs.Event{}).ExecutionIDs, ",")
	var prepare func(string, map[string]string) error
	if eff != nil {
		prepare = func(txnID string, params map[string]string) error {
			sealed, err := h.sealConsent(res.Tenant.ID, txnID, sess.ID, client.ClientID, eff)
			params[effectsKey] = sealed
			return err
		}
	}
	h.startTxnWith(w, r, res, client, fr, params, "/u/consent", prepare)
}

// invalidTxn shows the generic error page for a transaction used at the
// wrong step.
func (h *Handlers) invalidTxn(w http.ResponseWriter, r *http.Request, res tenant.Resolved, txn *store.AuthTransaction) {
	view := ui.RequestTenant(r, res.Tenant, i18n.ForRequest(res.Tenant, r, txn.Params["ui_locales"]))
	ui.RenderErrorDetail(w, http.StatusBadRequest, view, view.L.T(i18n.KeyErrInvalidRequest), view.L.T(i18n.KeyErrSessionExpired))
}

// startTxn stores params in a transaction bound to this browser and
// redirects to page.
func (h *Handlers) startTxn(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, fr flowReq, params map[string]string, page string) {
	h.startTxnWith(w, r, res, client, fr, params, page, nil)
}

// startTxnWith is startTxn with createTxn's prepare.
func (h *Handlers) startTxnWith(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, fr flowReq, params map[string]string, page string,
	prepare func(string, map[string]string) error) {
	if p, _ := r.Context().Value(pendingLoginKey{}).(*pendingLogin); p != nil {
		params[pendingRootParam] = p.Transaction.ID
	}
	if choice, ok := r.Context().Value(rememberChoiceKey{}).(rememberChoice); ok {
		params["za_remember_epoch"] = strconv.Itoa(choice.Epoch)
		params["za_remember_user"] = choice.UserID
	}
	txn, err := h.createTxn(w, r, res, client.ClientID, params, "/u", prepare)
	if err != nil {
		h.log().ErrorContext(r.Context(), "create login transaction", "tenant", res.Tenant.ID, "err", err)
		h.refuse(w, r, res, client, fr, errServer())
		return
	}
	redirect(w, r, page+"?"+url.Values{"state": {txn.ID}}.Encode())
}

// Resume finishes a login transaction for an authenticated session. The
// login pages call it after a successful login or signup.
func (h *Handlers) Resume(w http.ResponseWriter, r *http.Request, res tenant.Resolved, txn *store.AuthTransaction, sess *store.LoginSession) {
	// Only a login transaction resumes: consent and the device pages have
	// their own steps.
	if txn.Params[ParamStage] != "" {
		h.invalidTxn(w, r, res, txn)
		return
	}
	fr := flowFromParams(txn.Params)
	client, verr, redirectable := h.validateFlow(r.Context(), res, &fr)
	if verr != nil {
		// The application (or the device code) changed while the user was
		// logging in.
		if !redirectable {
			h.flowError(w, r, res, fr, verr)
			return
		}
		h.refuse(w, r, res, client, fr, verr)
		return
	}
	p, err := h.pendingLogin(r.Context(), r, res)
	if err != nil {
		h.invalidTxn(w, r, res, txn)
		return
	}
	if p == nil || p.Transaction.ID != txn.ID {
		if txn.Params[orglogin.InvitationIDParam] != "" {
			*r = *r.WithContext(context.WithValue(r.Context(), completionTxnKey{}, txn))
		} else {
			h.EndTxn(w, r, res, txn)
		}
	}
	if txn.Params[orglogin.InvitationIDParam] != "" {
		current, e := h.Store.AuthTransactions().Get(r.Context(), res.Tenant.ID, txn.ID)
		if e == nil {
			_, e = orglogin.PreviewInvitation(r.Context(), h.Store, current, sess, h.now())
		}
		if e != nil {
			description := "the invitation can no longer be accepted"
			if errors.Is(e, orglogin.ErrInvitationIdentity) {
				description = e.Error()
			}
			h.refuse(w, r, res, client, fr, errAccessDenied(description))
			return
		}
	}
	hint, _ := r.Context().Value(passkeyLoginKey{}).(PasskeyLoginHint)
	hint.Fresh = true
	*r = *r.WithContext(context.WithValue(r.Context(), passkeyLoginKey{}, hint))
	// The login or signup page was just shown, so no confirmation (D-0027).
	h.finish(w, r, res, client, fr, sess, nil, false, true)
}

func (h *Handlers) issueCode(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, req Request, sess *store.LoginSession, scopes []string, eff *actions.Effects) {
	h.approve(w, r, res, client, flowReq{Request: req}, sess, scopes, eff)
}

func (h *Handlers) createCode(ctx context.Context, res tenant.Resolved, client *store.Client, req Request, sess *store.LoginSession, scopes []string, eff *actions.Effects) (string, error) {
	now := h.now()
	code := secrets.RandomString(43)
	sealed, err := h.sealFor(res.Tenant.ID, actions.SealCode, secrets.HashToken(code), eff)
	if err != nil {
		return "", err
	}
	connectionID := ""
	if req.OrgID != "" {
		conn, e := h.Store.Connections().GetByName(ctx, res.Tenant.ID, sess.Connection)
		if e != nil {
			return "", e
		}
		connectionID = conn.ID
	}
	ac := &store.AuthCode{
		UserInfoClaims: claims.RequestedUserInfoSessionClaims(req.Claims),
		DPoPJKT:        req.DPoPJKT,
		OrganizationID: req.OrgID, OrganizationConnectionID: connectionID,
		ActionEffects:       sealed,
		Origin:              res.Origin(),
		TenantID:            res.Tenant.ID,
		CodeHash:            secrets.HashToken(code),
		ClientID:            client.ClientID,
		RedirectURI:         req.RedirectURI,
		UserID:              sess.UserID,
		SessionID:           sess.ID,
		Scopes:              scopes,
		Audience:            req.Audience,
		Nonce:               req.Nonce,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		AuthTime:            sess.AuthenticatedAt,
		MFAAt:               sess.MFAAt,
		ExpiresAt:           now.Add(CodeLifetime),
		CreatedAt:           now,
	}
	if !sess.MFAAt.IsZero() {
		ac.ACR = requestedACR(req, res.Tenant)
	}

	if err := h.Store.AuthCodes().Create(ctx, ac); err != nil {
		return "", err
	}
	if err := h.Sessions.AddClientOrganization(ctx, sess, client, req.OrgID); err != nil {
		return "", err
	}
	return code, nil
}

// deny delivers an /authorize error, or shows it on an error page when
// the client's redirection_policy protects it (D-0027). Flows that may be
// device flows use refuse.
func (h *Handlers) deny(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, req Request, e *Error) {
	if access.ShowErrorPage(client) {
		view := ui.RequestTenant(r, res.Tenant, i18n.ForRequest(res.Tenant, r, req.UILocales))
		if req.OrgID != "" {
			if org, err := h.Store.Organizations().Get(r.Context(), res.Tenant.ID, req.OrgID); err == nil {
				view = ui.WithOrganization(view, org)
			}
		}
		if e.Code == "server_error" {
			renderPageError(w, view, e)
			return
		}
		ui.RenderErrorDetail(w, http.StatusBadRequest, view, view.L.T(i18n.KeyErrAccessDenied), e.Description)
		return
	}
	if req.SAML != "" && h.SAML != nil {
		h.SAML.Fail(w, r, res, client, req.SAML, e.Code, e.Description)
		return
	}
	writeResponse(w, r, req, errorParams(e, req.State))
}

// accessInput loads what access.Decide needs for an interactive or device request.
// audienceKey is the audience a user grant is stored under.
func (h *Handlers) accessInput(ctx context.Context, res tenant.Resolved, client *store.Client, fr flowReq, userID string) (access.Input, string, error) {
	req := fr.Request
	in := access.Input{
		Flow: access.Interactive, Client: client, Scopes: req.Scopes(), Prompts: req.Prompts(),
		RedirectURI: req.RedirectURI, TenantSkipConfirmation: res.Tenant.SkipNonVerifiableCallbackURIConfirmationPrompt,
	}
	if fr.backchannel() {
		in.Flow = access.Device
	}
	audienceKey := res.Issuer() + "userinfo" // O2
	if req.Audience != "" {
		var rs *store.ResourceServer
		var err error
		if mfa.APIAudience(ctx, h.Store, res.Tenant.ID, req.Audience) {
			rs = mfa.APIResourceServer(res.Tenant.ID, req.Audience)
		} else {
			rs, err = h.Store.ResourceServers().GetByIdentifier(ctx, res.Tenant.ID, req.Audience)
		}
		if err != nil {
			return in, "", err
		}
		in.API, audienceKey = rs, rs.Identifier
		g, err := store.FindEffectiveClientGrant(ctx, h.Store, client, rs.Identifier, store.SubjectTypeUser)
		switch {
		case err == nil:
			in.ClientGrant = g
		case !errors.Is(err, store.ErrNotFound):
			return in, "", err
		}
	}
	ug, err := h.Store.UserGrants().Find(ctx, res.Tenant.ID, client.ClientID, userID, audienceKey)
	switch {
	case err == nil:
		in.UserGrant = ug
	case !errors.Is(err, store.ErrNotFound):
		return in, "", err
	}
	return in, audienceKey, nil
}

// finish runs the post-login flow and the access decision for an
// authenticated request: it approves it, sends the browser to the consent
// page, or refuses it. carried are the effects of a flow that already ran
// for this request (accepting consent); nil runs the flow, before consent
// (D-0053), so the consent page lists the scopes after the Actions'
// target-scope edits. accepted means the user just accepted the consent
// page for this request; screenShown means a login or signup page was shown
// in this transaction.
func (h *Handlers) finish(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, fr flowReq, sess *store.LoginSession, carried *actions.Effects, accepted, screenShown bool) {
	if fr.ciba() {
		// The approval page is the consent; existing grants are not checked
		// and none is stored (Auth0).
		accepted, screenShown = true, true
	}
	if hosted, e := h.organizationSession(w, r, res, client, &fr, sess); e != nil {
		h.refuse(w, r, res, client, fr, e)
		return
	} else if hosted {
		params := fr.params()
		params["za_org_session"] = sess.ID
		h.startTxn(w, r, res, client, fr, params, "/u/login")
		return
	}
	ctx := r.Context()
	in, audienceKey, err := h.accessInput(ctx, res, client, fr, sess.UserID)
	if err != nil {
		h.log().ErrorContext(ctx, "load access decision input", "tenant", res.Tenant.ID, "err", err)
		h.refuse(w, r, res, client, fr, errServer())
		return
	}
	in.ScreenShown = screenShown || accepted
	eff := carried
	if eff == nil {
		// A request the API's policy refuses is refused before any Action
		// runs; prompt=none's consent_required waits for the target scopes.
		if d := access.Decide(in); d.Err != nil && d.Err.Code != "consent_required" {
			h.refuse(w, r, res, client, fr, &Error{d.Err.Code, d.Err.Description})
			return
		}
		var ok bool
		if eff, ok = h.postLogin(w, r, res, client, fr, sess, in, in.ScreenShown); !ok {
			return
		}
	}
	authorized := in.Scopes
	if eff != nil && eff.Target != nil {
		in.Scopes = eff.Target.Scopes
	}
	d := access.Decide(in)
	if d.Err != nil {
		h.refuse(w, r, res, client, fr, &Error{d.Err.Code, d.Err.Description})
		return
	}
	if h.requireMFA(w, r, res, client, fr, sess, eff) {
		return
	}
	if h.requirePasskeyPrompt(w, r, res, client, fr, sess, eff) {
		return
	}
	switch {
	case (d.Consent || d.Confirmation) && !accepted:
		h.startConsent(w, r, res, client, fr, sess, eff)
		return
	case d.Consent && fr.ciba():
	case d.Consent: // accepted
		r = r.WithContext(context.WithValue(r.Context(), consentScopesKey{}, append([]string(nil), d.Scopes...)))
		now := h.now()
		existing := []string(nil)
		if in.UserGrant != nil {
			existing = in.UserGrant.Scopes
		}
		r = r.WithContext(context.WithValue(r.Context(), consentGrantKey{}, &store.UserGrant{
			TenantID: res.Tenant.ID, ID: "ugr_" + secrets.RandomString(24), ClientID: client.ClientID, UserID: sess.UserID,
			Audience: audienceKey, Scopes: access.GrantScopes(existing, d.Scopes), CreatedAt: now, UpdatedAt: now,
		}))
	}
	if eff != nil && eff.Target != nil {
		// The refresh family's ceiling is the issued (edited, consented)
		// set without the Actions' target additions (spec §7); the code
		// and its tokens carry the edited set.
		if ceiling := actions.CeilingOf(d.Scopes, authorized); !slices.Equal(ceiling, d.Scopes) {
			edited := *eff
			edited.Ceiling = append([]string{}, ceiling...)
			eff = &edited
		}
	}
	h.approve(w, r, res, client, fr, sess, d.Scopes, eff)
}

// Consent finishes a consent-page transaction. Declining is access_denied
// (a denied code for the device flow).
func (h *Handlers) Consent(w http.ResponseWriter, r *http.Request, res tenant.Resolved, txn *store.AuthTransaction, sess *store.LoginSession, accepted bool) {
	ctx := r.Context()
	if txn.Params[ParamStage] != stageConsent {
		h.invalidTxn(w, r, res, txn)
		return
	}
	h.EndTxn(w, r, res, txn)
	fr := flowFromParams(txn.Params)
	client, verr, redirectable := h.validateFlow(ctx, res, &fr)
	if verr != nil {
		if !redirectable {
			h.flowError(w, r, res, fr, verr)
			return
		}
		h.refuse(w, r, res, client, fr, verr)
		return
	}
	if !accepted {
		h.refuse(w, r, res, client, fr, errUserDeclined())
		return
	}
	// Login freshness (prompt=login, max_age, connection) was settled before
	// this transaction began, so it is not checked again. The session must be
	// the one the page was shown for, and its connection must still be usable.
	login := sess.ID != txn.Params[sessionKey]
	if !login {
		var err error
		if login, err = h.connectionDisabled(r, res, client, sess); err != nil {
			h.log().ErrorContext(ctx, "load session connection", "tenant", res.Tenant.ID, "err", err)
			h.refuse(w, r, res, client, fr, errServer())
			return
		}
	}
	if login {
		// A new login runs the post-login flow again.
		h.startLogin(w, r, res, client, fr)
		return
	}
	eff, err := h.consentEffects(res.Tenant.ID, txn)
	if err != nil {
		h.log().ErrorContext(ctx, "open Action effects", "tenant", res.Tenant.ID, "err", err)
		h.refuse(w, r, res, client, fr, errServer())
		return
	}
	for _, id := range strings.Split(txn.Params["za_log_executions"], ",") {
		logs.AddExecution(r.Context(), id)
	}
	if txn.Params["za_mfa_satisfied"] != "" && txn.Params["za_mfa_satisfied"] == sess.MFAAt.Format(time.RFC3339Nano) {
		r = r.WithContext(context.WithValue(r.Context(), mfaCompletedKey{}, sess.ID))
		if factor := txn.Params["za_mfa_enrollment_factor"]; factor != "" {
			r = r.WithContext(context.WithValue(r.Context(), mfaEnrollmentCompletedKey{}, factor))
		}
	}
	h.finish(w, r, res, client, fr, sess, eff, true, true)
}

// ConsentView describes the page for txn. It returns an error when the
// request is no longer valid; the caller shows the generic error page.
func (h *Handlers) ConsentView(ctx context.Context, res tenant.Resolved, txn *store.AuthTransaction, sess *store.LoginSession) (*ConsentView, error) {
	if txn.Params[ParamStage] != stageConsent {
		return nil, errors.New("not a consent transaction")
	}
	fr := flowFromParams(txn.Params)
	client, verr, _ := h.validateFlow(ctx, res, &fr)
	if verr != nil {
		return nil, errors.New(verr.Description)
	}
	in, _, err := h.accessInput(ctx, res, client, fr, sess.UserID)
	if err != nil {
		return nil, err
	}
	// The page lists the scopes left after the Actions' target-scope edits
	// and policy filtering; accessToken.addScope results are not shown.
	eff, err := h.consentEffects(res.Tenant.ID, txn)
	if err != nil {
		return nil, err
	}
	if eff != nil && eff.Target != nil {
		in.Scopes = eff.Target.Scopes
	}
	d := access.Decide(in)
	if d.Err != nil {
		return nil, errors.New(d.Err.Description)
	}
	v := &ConsentView{ThirdParty: !client.IsFirstParty, Device: fr.device()}
	if !v.Device { // the device flow has no confirmation variant and no callback
		v.Confirmation, v.RedirectURI = !d.Consent, fr.RedirectURI
		if u, err := url.Parse(fr.RedirectURI); err == nil {
			v.CallbackDomain = u.Hostname()
			if v.CallbackDomain == "" {
				v.CallbackDomain = u.Scheme + ":"
			}
		}
	}
	if in.API != nil {
		v.APIName = in.API.Name
		if v.APIName == "" {
			v.APIName = in.API.Identifier
		}
	}
	for _, s := range d.Scopes {
		label := s
		if res.Tenant.UseScopeDescriptionsForConsent && in.API != nil {
			if i := slices.IndexFunc(in.API.Scopes, func(d store.Scope) bool { return d.Value == s }); i >= 0 && in.API.Scopes[i].Description != "" {
				label = in.API.Scopes[i].Description
			}
		}
		v.Scopes = append(v.Scopes, label)
	}
	return v, nil
}

type silentAuthorizationKey struct{}
type silentAuthorizationOutcome struct{ completed bool }

// Deny answers an authorization request with an error, at its redirect_uri
// (or the error page when the client shows one). Passwordless verification
// uses it for wrong or used codes and links.
func (h *Handlers) Deny(w http.ResponseWriter, r *http.Request, res tenant.Resolved, client *store.Client, req Request, code, description string) {
	h.deny(w, r, res, client, req, &Error{Code: code, Description: description})
}
