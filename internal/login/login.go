// Package login serves the hosted login and signup pages (/u/*).
package login

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/access"
	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/authz"
	"github.com/zeroauthy/zeroauthy/internal/customdb"
	"github.com/zeroauthy/zeroauthy/internal/dbconn"
	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/hostedlogin"
	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/identity"
	"github.com/zeroauthy/zeroauthy/internal/logout"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/mfa"
	"github.com/zeroauthy/zeroauthy/internal/orglogin"
	"github.com/zeroauthy/zeroauthy/internal/passkey"
	"github.com/zeroauthy/zeroauthy/internal/passwordless"
	"github.com/zeroauthy/zeroauthy/internal/protection"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/session"
	"github.com/zeroauthy/zeroauthy/internal/signupactions"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tokenvault"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

const maxFormBytes = 16 << 10

var errTxn = errors.New("login: invalid or expired transaction")
var errOrganizationConnection = errors.New("login: connection is not enabled for the organization")

type Handlers struct {
	Logout *logout.Service
	// Passkeys owns hosted ceremony verification; nil hides the option.
	Passkeys   *passkey.Service
	MFA        *mfa.Service
	Recorder   logs.Recorder
	Actions    *actions.Engine
	Protection *protection.Service
	Store      store.Store
	Sessions   *session.Manager
	Authz      *authz.Handlers
	Database   *identity.Database
	Resets     *dbconn.Handlers // nil disables the hosted password reset pages
	// Federation runs social and OIDC login (Plan 24); nil offers none.
	Federation *federation.FlowService
	// Connect runs Token Vault connect sessions (Plan 43); nil disables /connect.
	Connect *tokenvault.Service
	// AD checks ad connection credentials through the AD/LDAP Connector
	// (Plan 38a); nil leaves ad connections unusable.
	AD ADAuthenticator
	// Verification sends the verification email after a signup; nil sends
	// none.
	Verification *VerificationMailer
	// Passwordless serves the hosted passwordless prompt (Plan 34); nil
	// offers no email or sms connection.
	Passwordless *passwordless.Service
	// Device code entry limits (/activate). Each counts misses; a code
	// that is found refunds its attempt.
	DeviceTxnThrottle    *identity.Throttle // key: transaction ID
	DeviceIPThrottle     *identity.Throttle // key: identity.IPThrottleKey(tenant, httpx.IPBucket(ip)); nil = off
	DeviceTenantThrottle *identity.Throttle // key: tenant ID; nil = off
	TrustProxyHeaders    bool
	Log                  *slog.Logger
	Now                  func() time.Time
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

// flow is a validated login transaction and the connection it uses.
type flow struct {
	res  tenant.Resolved
	view ui.Tenant
	txn  *store.AuthTransaction
	conn *store.Connection
	// clientName is the application's name, or its client ID when it has none.
	clientName string
	config     *store.HostedLoginConfig
	org        OrgContext
}

// loadTxn validates the transaction named by state: it must exist in this
// tenant, be unexpired, and be bound to this browser's za_txn cookie. The
// returned flow has no connection.
func (h *Handlers) loadTxn(r *http.Request, state string) (*flow, error) {
	ctx := r.Context()
	res, ok := tenant.FromContext(ctx)
	if !ok || state == "" {
		return nil, errTxn
	}
	txn, err := h.Store.AuthTransactions().Get(ctx, res.Tenant.ID, state)
	if err != nil || res.CheckOrigin(txn.Origin) != nil {
		return nil, errTxn
	}
	c, err := r.Cookie(authz.TxnCookiePrefix + txn.ID)
	if err != nil || subtle.ConstantTimeCompare([]byte(secrets.HashToken(c.Value)), []byte(txn.CookieHash)) != 1 {
		return nil, errTxn
	}
	if !h.now().Before(txn.ExpiresAt) {
		return nil, errTxn
	}
	return h.flowForTxn(r, res, txn)
}

// flowForTxn rechecks current presentation, client and organization policy for
// a trusted transaction whose origin, browser binding and expiry are validated.
func (h *Handlers) flowForTxn(r *http.Request, res tenant.Resolved, txn *store.AuthTransaction) (*flow, error) {
	ctx := r.Context()
	var err error
	config := hostedlogin.Configuration(ctx)
	if config == nil && !res.Tenant.Reserved {
		config, err = (hostedlogin.Service{Store: h.Store}).LoadForRequest(r, res.Tenant.ID)
		if err != nil {
			return nil, err
		}
	}
	viewRequest := r
	if config != nil {
		res.Tenant = hostedlogin.LocalizedTenant(res.Tenant, config)
		viewRequest = r.WithContext(hostedlogin.WithConfiguration(ctx, config))
	}
	// Resolve attribution before continuing authentication writes.
	clientName, named := txn.ClientID, false
	if client, err := h.Store.Clients().Get(store.WithReplicaReads(ctx), res.Tenant.ID, txn.ClientID); err == nil {
		ctx = events.Enrich(events.WithContext(ctx, events.FromRequest(r)), client, nil)
		*r = *r.WithContext(ctx)
		if client.Name != "" {
			clientName, named = client.Name, true
		}
	}
	l := i18n.ForRequest(res.Tenant, r, txn.Params["ui_locales"]).WithVar("clientName", clientName)
	if r.Method == http.MethodPost && txn.HostedState.FormLanguage != "" {
		l = i18n.New(res.Tenant, txn.HostedState.FormLanguage).WithVar("clientName", clientName)
	}
	f := &flow{res: res, view: ui.RequestTenant(viewRequest, res.Tenant, l), txn: txn, clientName: clientName, config: config}
	if txn.Params[store.TxnParamOrgMode] != "" {
		client, e := h.Store.Clients().Get(ctx, res.Tenant.ID, txn.ClientID)
		if e != nil {
			return f, e
		}
		if e := authz.CheckOrganizationBinding(ctx, h.Store, res.Tenant, client, txn.Params); e != nil {
			return f, errTxn
		}
	}
	f.view.HasClientName = named
	f.org, err = orglogin.Load(ctx, h.Store, res.Tenant.ID, txn.Params)
	if err != nil {
		return f, err
	}
	*r = *r.WithContext(customdb.WithOrganization(r.Context(), f.org.Org))
	f.view = ui.WithOrganization(f.view, f.org.Org)
	if f.org.Org != nil && txn.Params["connection"] != "" {
		conn, e := h.Store.Connections().GetByName(ctx, res.Tenant.ID, txn.Params["connection"])
		if errors.Is(e, store.ErrNotFound) {
			return f, errOrganizationConnection
		}
		if e != nil {
			return f, e
		}
		if _, ok := f.org.Connections[conn.ID]; !ok {
			return f, errOrganizationConnection
		}
	}
	f.view.Advanced = h.aculRenderer(r, f)
	return f, nil
}

// load is loadTxn plus the connection the transaction uses. The flow is
// returned with the error so the error page keeps the transaction's
// language; conn is nil in that case.
func (h *Handlers) load(r *http.Request, state string) (*flow, error) {
	f, err := h.loadTxn(r, state)
	if err != nil {
		return f, err
	}
	f.conn, err = h.connection(r.Context(), f.res.Tenant.ID, f.txn)
	if err == nil {
		*r = *r.WithContext(events.Enrich(r.Context(), nil, f.conn))
	}
	return f, err
}

var errNoConnection = errors.New("login: no enabled connection")

// connection picks the requested connection, or the first database
// connection enabled for the client, by name in byte order. The store lists
// connections case-insensitively (the Management API's order), so the order
// is fixed here: which connection a tenant's login uses must not depend on it.
func (h *Handlers) connection(ctx context.Context, tenantID string, txn *store.AuthTransaction) (*store.Connection, error) {
	client, err := h.Store.Clients().Get(store.WithReplicaReads(ctx), tenantID, txn.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errNoConnection
	}
	if err != nil {
		return nil, err
	}
	conns, _, err := h.Store.Connections().List(ctx, tenantID, store.ConnectionFilter{}, store.Page{})
	if err != nil {
		return nil, err
	}
	oc, err := orglogin.Load(ctx, h.Store, tenantID, txn.Params)
	if err != nil {
		return nil, err
	}
	conns = EligibleConnections(conns, oc)
	conns = slices.SortedFunc(slices.Values(conns), func(a, b *store.Connection) int { return strings.Compare(a.Name, b.Name) })
	if txn.Params[store.TxnParamOrgMode] == string(authz.OrgPromptBefore) {
		return nil, errNoConnection
	}
	want := txn.Params["connection"]
	// An ad connection chosen by home realm discovery (Plan 38a).
	if id := txn.HostedState.ConnectionID; id != "" {
		for _, c := range conns {
			if c.ID == id && c.Strategy == store.StrategyAD && access.ConnectionUsable(client, c) {
				return c, nil
			}
		}
	}
	for _, c := range conns {
		if c.Strategy != store.StrategyDatabase || !access.ConnectionUsable(client, c) {
			continue
		}
		if want == "" || c.Name == want {
			return c, nil
		}
	}
	// ad connections take a username and password like a database: when
	// requested by name, or when the application has no database.
	for _, c := range conns {
		if c.Strategy == store.StrategyAD && access.ConnectionUsable(client, c) && (want == "" || c.Name == want) {
			return c, nil
		}
	}
	return nil, errNoConnection
}

// fail renders an error page. f is the verified flow when there is one,
// so the page keeps the transaction's language; otherwise the language
// comes from the request alone.
func (h *Handlers) fail(w http.ResponseWriter, r *http.Request, err error, f *flow) {
	view := ui.Tenant{}
	if f != nil {
		view = f.view
	} else if res, ok := tenant.FromContext(r.Context()); ok {
		view = ui.RequestTenant(r, res.Tenant, i18n.ForRequest(res.Tenant, r, ""))
	}
	switch {
	case errors.Is(err, store.ErrPhoneUnavailable):
		http.Error(w, "phone_unavailable", http.StatusNotImplemented)
	case errors.Is(err, errOrganizationConnection) && f != nil:
		h.Authz.RejectOrganizationConnection(w, r, f.res, f.txn)
	case errors.Is(err, errTxn):
		ui.RenderError(w, http.StatusBadRequest, view, view.L.T(i18n.KeyErrSessionExpired))
	case errors.Is(err, errNoConnection):
		ui.RenderError(w, http.StatusBadRequest, view, view.L.T(i18n.KeyErrNoConnection))
	default:
		h.log().ErrorContext(r.Context(), "login page", "err", err)
		ui.RenderError(w, http.StatusInternalServerError, view, view.L.T(i18n.KeyErrServer))
	}
}

func signupURL(f *flow) string {
	if f.conn != nil && f.conn.Strategy == store.StrategyAD {
		return "" // users come from the directory
	}
	if !organizationSignupAllowed(f) {
		return ""
	}
	return "/u/signup?" + url.Values{"state": {f.txn.ID}}.Encode()
}

// forgotURL links the login page to the forgot-password page, or is empty
// when password resets are not served.
func (h *Handlers) forgotURL(f *flow) string {
	if h.Resets == nil {
		return ""
	}
	if f.conn != nil && f.conn.Strategy == store.StrategyAD {
		// Directory passwords change through the Management API (LR38a-12).
		return ""
	}
	return "/u/reset-password/request?" + url.Values{"state": {f.txn.ID}}.Encode()
}

func (h *Handlers) LoginPage(w http.ResponseWriter, r *http.Request) {
	f, err := h.loadTxn(r, r.URL.Query().Get("state"))
	if err != nil {
		h.fail(w, r, err, f)
		return
	}
	if h.organizationStep(w, r, f) {
		return
	}
	if f.txn.Params[store.TxnParamOrgMode] == string(authz.OrgFixed) && f.txn.Params["za_org_session"] != "" {
		sess, e := h.Authz.FlowSession(r.Context(), r, f.res)
		if e != nil {
			h.fail(w, r, e, f)
			return
		}
		if sess != nil && sess.ID == f.txn.Params["za_org_session"] {
			h.Authz.Resume(w, r, f.res, f.txn, sess)
			return
		}
	}
	if ok, err := h.passwordlessFlow(r, f); err != nil {
		h.fail(w, r, err, f)
		return
	} else if ok {
		h.passwordlessPage(w, r, f)
		return
	}
	// An explicitly selected federated connection goes straight to the
	// provider, unless a challenge is due: then the page is shown first.
	// Identifier-first transactions start at the identifier step; nothing has
	// been submitted there yet, so they bypass the page the same way.
	if step := f.txn.HostedState.Step; step == "" || step == "identifier" {
		if conn := h.explicitSocial(r, f); conn != nil {
			if c, err := h.prepareCaptcha(r, f.res, &f.view, "login", f.txn.ID); err == nil && c == nil {
				h.startSocial(w, r, f, conn)
				return
			}
		}
	}
	f.conn, err = h.connection(r.Context(), f.res.Tenant.ID, f.txn)
	if err == nil && f.txn.HostedState.Step == "" && h.Federation != nil &&
		federation.KerberosRedirect(f.res.Tenant, f.conn, f.res.Host, httpx.ClientIP(r, h.TrustProxyHeaders)) {
		// Windows integrated authentication at the AD/LDAP Connector.
		h.startSocial(w, r, f, f.conn)
		return
	}
	if errors.Is(err, errNoConnection) {
		if h.homeRealmAvailable(r, f) {
			h.renderIdentifier(w, r, http.StatusOK, f, h.stageData(f, f.txn.Params["login_hint"]))
			return
		}
		if buttons := h.socialButtons(r, f); len(buttons) > 0 {
			h.renderSocialOnly(w, r, http.StatusOK, f, buttons, "")
			return
		}
	}
	if err != nil {
		h.fail(w, r, err, f)
		return
	}
	switch f.txn.HostedState.Step {
	case "identifier":
		h.renderIdentifier(w, r, http.StatusOK, f, h.stageData(f, f.txn.Params["login_hint"]))
		return
	case "password":
		http.Redirect(w, r, passwordLocation(f), http.StatusSeeOther)
		return
	case "authenticating":
		h.fail(w, r, errTxn, f)
		return
	}
	if !h.captchaPage(w, r, f, "login") {
		return
	}
	h.renderLoginStage(w, r, http.StatusOK, f, ui.LoginData{
		State: f.txn.ID, CSRF: f.txn.CSRFToken, Login: f.txn.Params["login_hint"], SignupURL: signupURL(f),
		ForgotURL: h.forgotURL(f), RedirectURI: f.txn.Params["redirect_uri"],
	})
}

// postedTxn parses a form POST and checks its transaction and CSRF token.
func (h *Handlers) postedTxn(w http.ResponseWriter, r *http.Request) (*flow, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		h.fail(w, r, errTxn, nil)
		return nil, false
	}
	h.maskRequest(r)
	f, err := h.loadTxn(r, r.PostForm.Get("state"))
	if err != nil {
		h.fail(w, r, err, f)
		return nil, false
	}
	if !formAuthentic(r, f) {
		h.fail(w, r, errTxn, f)
		return nil, false
	}
	return f, true
}

// postedFlow is postedTxn plus the transaction's connection.
func (h *Handlers) postedFlow(w http.ResponseWriter, r *http.Request) (*flow, bool) {
	f, ok := h.postedTxn(w, r)
	if !ok {
		return nil, false
	}
	var err error
	if f.conn, err = h.connection(r.Context(), f.res.Tenant.ID, f.txn); err != nil {
		h.fail(w, r, err, f)
		return nil, false
	}
	return f, true
}

func (h *Handlers) LoginSubmit(w http.ResponseWriter, r *http.Request) {
	f, ok := h.postedTxn(w, r)
	if !ok {
		return
	}
	if h.organizationStep(w, r, f) {
		return
	}
	if ok, err := h.passwordlessFlow(r, f); err != nil {
		h.fail(w, r, err, f)
		return
	} else if ok {
		h.passwordlessIdentifierPost(w, r, f)
		return
	}
	var err error
	f.conn, err = h.connection(r.Context(), f.res.Tenant.ID, f.txn)
	if err != nil && !(errors.Is(err, errNoConnection) && h.homeRealmAvailable(r, f)) {
		h.fail(w, r, err, f)
		return
	}
	if f.txn.HostedState.Step == "identifier" {
		h.identifierPost(w, r, f)
		return
	}
	if f.txn.HostedState.Step != "" {
		h.fail(w, r, errTxn, f)
		return
	}
	if !h.guardHostedForm(w, r, f, "login", "login", func(status int, message string) {
		data := h.stageData(f, r.PostForm.Get("username")).LoginData
		data.Error = message
		h.renderLoginStage(w, r, status, f, data)
	}) {
		return
	}
	h.authenticateLogin(w, r, f, r.PostForm.Get("username"))
}

func (h *Handlers) authenticateLogin(w http.ResponseWriter, r *http.Request, f *flow, login string) {
	if f.conn.Strategy == store.StrategyAD {
		h.adLogin(w, r, f, login)
		return
	}
	h.withFlowEvent(r, f)
	*r = *r.WithContext(logscrub.WithCredentials(r.Context(), identity.EffectivePassword(f.conn, r.PostForm.Get("password"))))
	ctx := r.Context()
	data := ui.LoginData{State: f.txn.ID, CSRF: f.txn.CSRFToken, Login: login, SignupURL: signupURL(f), ForgotURL: h.forgotURL(f), RedirectURI: f.txn.Params["redirect_uri"]}

	svc := h.protectionService()
	decision, err := svc.Begin(ctx, protection.Attempt{Tenant: f.res.Tenant, Connection: f.conn, Identifier: login, IP: httpx.ClientIP(r, h.TrustProxyHeaders), Flow: "login"})
	if err != nil {
		h.fail(w, r, err, f)
		return
	}
	if !decision.Allowed {
		data.Error = f.view.L.T(i18n.KeyTooManyAttempts)
		h.renderLoginStage(w, r, http.StatusTooManyRequests, f, data)
		return
	}

	attemptID := secrets.RandomString(32)
	if err := h.submitCaptcha(r, f.res, &f.view, "login", f.txn.ID, attemptID); err != nil {
		if finishErr := svc.Finish(ctx, decision.Receipt, "refund"); finishErr != nil {
			h.fail(w, r, finishErr, f)
			return
		}
		status, key := captchaFailure(err)
		data.Error = f.view.L.T(key)
		h.renderLoginStage(w, r, status, f, data)
		return
	}

	var commit func(context.Context, store.Store, *store.User) error
	var breachErr error
	var breachHit bool
	user, err := h.Database.LoginWithCheckAndCommit(ctx, f.conn, login, r.PostForm.Get("password"), func(ctx context.Context) error {
		breachHit, breachErr = svc.CheckPasswordForUserResult(ctx, f.res.Tenant, "login", identity.EffectivePassword(f.conn, r.PostForm.Get("password")), decision.SubjectID)
		return breachErr
	}, commit)
	if breachHit {
		h.event(r, f, "pwd_leak", &store.User{UserID: decision.SubjectID})
	}
	outcome := protection.CredentialOutcome(err)
	if breachErr != nil {
		// Credentials were proved before the policy refusal.
		outcome = "success"
	}
	if finishErr := svc.Finish(ctx, decision.Receipt, outcome); finishErr != nil {
		h.fail(w, r, finishErr, f)
		return
	}
	riskErr := err
	if breachErr != nil {
		riskErr = breachErr
	}
	if err := h.recordFailure(r, f.res, "login", attemptID, riskErr); err != nil {
		h.fail(w, r, err, f)
		return
	}
	// Refresh widget state after a failure may cross the local risk threshold.
	if riskErr != nil {
		if !h.captchaPage(w, r, f, "login") {
			return
		}
	}

	if breachErr != nil {
		status, key := breachFailure(breachErr, http.StatusUnauthorized)
		data.Error = f.view.L.T(key)
		h.renderLoginStage(w, r, status, f, data)
		return
	}
	if err != nil {
		code := "f"
		if errors.Is(err, identity.ErrInvalidCredentials) {
			code = "fu"
			if identity.IsCustom(f.conn) {
				code = "f"
			}
			if decision.SubjectID != "" {
				code = "fp"
			}
		}
		h.event(r, f, code, &store.User{UserID: decision.SubjectID})
	}
	var ue *identity.UnauthorizedError
	switch {
	case errors.Is(err, identity.ErrInvalidCredentials):
		h.log().InfoContext(ctx, "login failed", "tenant", f.res.Tenant.ID, "connection", f.conn.Name)
		data.Error = f.view.L.T(i18n.KeyWrongCredentials)
		h.renderLoginStage(w, r, http.StatusUnauthorized, f, data)
		return
	case errors.Is(err, identity.ErrPasswordChangeRequired):
		h.log().InfoContext(ctx, "login failed: password change required", "tenant", f.res.Tenant.ID, "connection", f.conn.Name)
		data.Error = f.view.L.T(i18n.KeyPasswordChangeRequired)
		h.renderLoginStage(w, r, http.StatusForbidden, f, data)
		return
	case errors.Is(err, identity.ErrUserBlocked):
		data.Error = f.view.L.T(i18n.KeyUserBlocked)
		h.renderLoginStage(w, r, http.StatusForbidden, f, data)
		return
	case errors.As(err, &ue):
		// A custom database script refused the user with a message meant
		// for them (D-0023); the attempt still counts.
		data.Error = ue.Message
		h.renderLoginStage(w, r, http.StatusUnauthorized, f, data)
		return
	case err != nil:
		// A failure the script raised counts as a failed attempt; one that
		// kept the script from answering does not (D-0023).
		h.fail(w, r, err, f)
		return
	}
	if f.txn.Params[orglogin.InvitationIDParam] != "" {
		h.sendSignupVerification(f, user)
	}
	h.complete(w, r, f, user)
}

func (h *Handlers) SignupPage(w http.ResponseWriter, r *http.Request) {
	f, err := h.load(r, r.URL.Query().Get("state"))
	if err != nil {
		h.fail(w, r, err, f)
		return
	}
	if h.signupStagePage(w, r, f) {
		return
	}

	if !organizationSignupAllowed(f) {
		ui.RenderError(w, http.StatusForbidden, f.view, f.view.L.T(i18n.KeyErrSignupDisabled))
		return
	}
	if !h.captchaPage(w, r, f, "signup") {
		return
	}
	h.renderSignup(w, r, http.StatusOK, f, ui.SignupData{
		State: f.txn.ID, CSRF: f.txn.CSRFToken, Email: f.txn.Params["login_hint"],
		RequiresUsername: f.conn.RequiresUsername, LoginURL: "/u/login?" + url.Values{"state": {f.txn.ID}}.Encode(),
		RedirectURI: f.txn.Params["redirect_uri"],
	})
}

func (h *Handlers) SignupSubmit(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/u/signup/identifier" {
		h.SignupIdentifierPost(w, r)
		return
	}
	if r.URL.Path == "/u/signup/passkey" {
		h.SignupPasskeyPost(w, r)
		return
	}

	f, ok := h.postedFlow(w, r)
	if !ok {
		return
	}
	if !h.signupPasswordGate(w, r, f) {
		return
	}

	*r = *r.WithContext(logscrub.WithCredentials(r.Context(), identity.EffectivePassword(f.conn, r.PostForm.Get("password"))))
	h.withFlowEvent(r, f)
	code := "fs"
	var eventUser *store.User
	defer func() { h.event(r, f, code, eventUser) }()
	if !organizationSignupAllowed(f) {
		ui.RenderError(w, http.StatusForbidden, f.view, f.view.L.T(i18n.KeyErrSignupDisabled))
		return
	}
	email, username := r.PostForm.Get("email"), r.PostForm.Get("username")
	data := ui.SignupData{
		State: f.txn.ID, CSRF: f.txn.CSRFToken, Email: email, Username: username,
		RequiresUsername: f.conn.RequiresUsername, LoginURL: "/u/login?" + url.Values{"state": {f.txn.ID}}.Encode(),
		RedirectURI: f.txn.Params["redirect_uri"],
	}
	if !h.guardHostedForm(w, r, f, signupPrompt(f), signupPrompt(f), func(status int, message string) { data.Error = message; h.renderSignup(w, r, status, f, data) }) {
		return
	}
	// Missing required fields are malformed forms, not registration attempts.
	// Nonempty passwords still reach policy validation after the reservation.
	var malformed error
	switch {
	case store.PhoneSignupStatus(f.conn) == "not_allowed" && r.PostForm.Get("phone_number") != "":
		malformed = &identity.PolicyError{Reason: "Phone number is not allowed at signup"}
	case store.PhoneSignupStatus(f.conn) == "required" && r.PostForm.Get("phone_number") == "":
		malformed = &identity.PolicyError{Reason: "Phone number is required"}
	case strings.TrimSpace(email) == "" && !store.PhoneIdentifierActive(f.conn):
		malformed = identity.CheckEmail("")
	case r.PostForm.Get("password") == "":
		malformed = identity.CheckPassword(f.conn, identity.Person{}, "", nil)
	case f.conn.RequiresUsername && strings.TrimSpace(username) == "":
		malformed = identity.CheckUsername(f.conn, "")
	}
	if malformed != nil {
		var pe *identity.PolicyError
		if errors.As(malformed, &pe) {
			data.Error = policyMessage(f.view.L, pe)
		} else {
			h.fail(w, r, malformed, f)
			return
		}
		h.renderSignup(w, r, http.StatusBadRequest, f, data)
		return
	}
	var credit *store.MFAChallenge
	if f.txn.HostedState.Step == signupPasswordStep {
		var err error
		credit, err = h.peekSignupAdmission(r, f)
		if err != nil {
			h.fail(w, r, err, f)
			return
		}
	}
	svc := h.protectionService()
	decision, err := svc.Begin(r.Context(), protection.Attempt{Tenant: f.res.Tenant, Connection: f.conn, Identifier: email, IP: httpx.ClientIP(r, h.TrustProxyHeaders), Flow: "signup", RegistrationAdmitted: credit != nil})
	if err != nil {
		h.fail(w, r, err, f)
		return
	}
	if !decision.Allowed {
		data.Error = f.view.L.T(i18n.KeyTooManyAttempts)
		h.renderSignup(w, r, http.StatusTooManyRequests, f, data)
		return
	}
	attemptID := secrets.RandomString(32)
	if err := h.submitCaptcha(r, f.res, &f.view, "signup", f.txn.ID, attemptID); err != nil {
		if finishErr := svc.Finish(r.Context(), decision.Receipt, "refund"); finishErr != nil {
			h.fail(w, r, finishErr, f)
			return
		}
		status, key := captchaFailure(err)
		data.Error = f.view.L.T(key)
		h.renderSignup(w, r, status, f, data)
		return
	}

	if credit != nil {
		admitted, err := h.consumeSignupAdmission(r, f, credit)
		if err != nil {
			h.fail(w, r, err, f)
			return
		}
		if !admitted {
			// A concurrent attempt spent this credit after our initial policy check.
			// Reserve normally before any password or breached-password work.
			if err := svc.Finish(r.Context(), decision.Receipt, "refund"); err != nil {
				h.fail(w, r, err, f)
				return
			}
			decision, err = svc.Begin(r.Context(), protection.Attempt{Tenant: f.res.Tenant, Connection: f.conn, Identifier: email, IP: httpx.ClientIP(r, h.TrustProxyHeaders), Flow: "signup"})
			if err != nil {
				h.fail(w, r, err, f)
				return
			}
			if !decision.Allowed {
				data.Error = f.view.L.T(i18n.KeyTooManyAttempts)
				h.renderSignup(w, r, 429, f, data)
				return
			}
		}
	}

	// Registration spends its token regardless of the credential outcome.
	if err := svc.Finish(r.Context(), decision.Receipt, "failure"); err != nil {
		h.fail(w, r, err, f)
		return
	}

	hit, checkErr := svc.CheckPasswordForUserResult(r.Context(), f.res.Tenant, "pre-user-registration", identity.EffectivePassword(f.conn, r.PostForm.Get("password")), "")
	if hit {
		h.event(r, f, "signup_pwd_leak", nil)
	}
	if err := checkErr; err != nil {
		if riskErr := h.recordFailure(r, f.res, "signup", attemptID, err); riskErr != nil {
			h.fail(w, r, riskErr, f)
			return
		}
		if !h.captchaPage(w, r, f, "signup") {
			return
		}
		status, key := breachFailure(err, http.StatusBadRequest)
		data.Error = f.view.L.T(key)
		h.renderSignup(w, r, status, f, data)
		return
	}
	callbacks, ok := h.signupCallbacks(w, r, f)
	if !ok {
		return
	}

	emailCodeVerified, phoneVerified := false, false
	if f.txn.HostedState.Step == signupPasswordStep {
		draft, e := h.loadSignupDraft(r, f)
		if e != nil {
			h.fail(w, r, errTxn, f)
			return
		}
		emailCodeVerified = draft.User.EmailVerified
		phoneVerified = draft.User.PhoneVerified
	}
	phoneNumber := r.PostForm.Get("phone_number")
	type signupCode struct{ identifier, field string }
	var proofs []signupCode
	if !emailCodeVerified && email != "" && h.codeTemplateEnabled(r.Context(), f.res.Tenant.ID, "verify_email_by_code") {
		proofs = append(proofs, signupCode{email, "email_code"})
	}
	if !phoneVerified && store.PhoneIdentifierActive(f.conn) && store.PhoneSignupVerification(f.conn) && phoneNumber != "" {
		proofs = append(proofs, signupCode{phoneNumber, "phone_code"})
	}
	missing := false
	for _, proof := range proofs {
		if r.PostForm.Get(proof.field) == "" {
			missing = true
			if e := h.sendIdentifierCode(r.Context(), f.res.Tenant.ID, f.conn.ID, proof.identifier, "signup", ""); e != nil {
				if errors.Is(e, store.ErrPhoneUnavailable) {
					h.fail(w, r, e, f)
					return
				}
				data.Error = f.view.L.T(i18n.KeyPhoneUnableSend)
			}
		}
	}
	if missing {
		if data.Error == "" {
			data.Error = f.view.L.T(i18n.KeyPhoneEnterCodes)
		}
		h.renderSignup(w, r, 200, f, data)
		return
	}
	for _, proof := range proofs {
		if _, e := h.consumeIdentifierCode(r.Context(), f.res.Tenant.ID, f.conn.ID, proof.identifier, "signup", r.PostForm.Get(proof.field)); e != nil {
			data.Error = f.view.L.T(i18n.KeyPhoneInvalidCode)
			h.renderSignup(w, r, 400, f, data)
			return
		}
		if proof.field == "email_code" {
			emailCodeVerified = true
		} else {
			phoneVerified = true
		}
	}
	user, err := h.Database.Signup(r.Context(), f.conn, identity.SignupInput{
		EmailVerified: emailCodeVerified, PhoneNumber: phoneNumber, PhoneVerified: phoneVerified, ClientID: f.txn.ClientID, Email: email, Username: username, Password: r.PostForm.Get("password"), Actions: callbacks,
	})
	if riskErr := h.recordFailure(r, f.res, "signup", attemptID, err); riskErr != nil {
		h.fail(w, r, riskErr, f)
		return
	}
	if err != nil {
		if !h.captchaPage(w, r, f, "signup") {
			return
		}
	}
	var pe *identity.PolicyError
	var ue *identity.UnauthorizedError
	var denied *identity.ErrSignupDenied
	var failed *identity.ErrSignupActionFailed
	switch {
	case errors.As(err, &denied):
		data.Error = denied.Description
		h.renderSignup(w, r, http.StatusBadRequest, f, data)
		return
	case errors.As(err, &failed):
		ui.RenderErrorReference(w, http.StatusBadRequest, f.view, f.view.L.T(i18n.KeyErrServer), failed.ExecutionID)
		return
	case errors.As(err, &ue):
		data.Error = ue.Message
		h.renderSignup(w, r, http.StatusUnauthorized, f, data)
		return
	case errors.As(err, &pe):
		data.Error = policyMessage(f.view.L, pe)
		h.renderSignup(w, r, http.StatusBadRequest, f, data)
		return
	case errors.Is(err, identity.ErrUserExists):
		data.Error = f.view.L.T(i18n.KeyEmailInUse)
		h.renderSignup(w, r, http.StatusBadRequest, f, data)
		return
	case errors.Is(err, identity.ErrSignupDisabled):
		ui.RenderError(w, http.StatusForbidden, f.view, f.view.L.T(i18n.KeyErrSignupDisabled))
		return
	case err != nil:
		h.fail(w, r, err, f)
		return
	}
	code = "ss"
	eventUser = user
	h.sendSignupVerification(f, user)
	h.complete(w, r, f, user)
}

// complete records first-factor evidence and hands back to /authorize.
func (h *Handlers) complete(w http.ResponseWriter, r *http.Request, f *flow, user *store.User) {
	h.completeWithMethods(w, r, f, user, store.AuthMethod{Name: firstFactorMethod(f.conn)})
}

func firstFactorMethod(conn *store.Connection) string {
	if conn.Strategy == "email" || conn.Strategy == "sms" {
		return conn.Strategy
	}
	return "pwd"
}

func (h *Handlers) completeWithMethods(w http.ResponseWriter, r *http.Request, f *flow, user *store.User, methods ...store.AuthMethod) {
	*r = *r.WithContext(logs.WithEvent(r.Context(), logs.Event{UserID: user.UserID, UserName: passwordless.MaskIdentifier(f.conn.Strategy, user.Name)}))
	sess, err := h.Authz.BeginLogin(w, r, f.res, f.txn, user, f.conn.Name, methods...)
	if err != nil {
		if h.Authz.HandleLoginAdmissionError(w, r, f.res, err) {
			return
		}
		h.fail(w, r, err, f)
		return
	}
	h.Authz.Resume(w, r, f.res, f.txn, sess)
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// policyMessage is the text shown for a rejected signup or new password.
func policyMessage(l *i18n.Localizer, pe *identity.PolicyError) string {
	if pe.Key != "" {
		return policyText(l, pe)
	}
	return capitalize(pe.Reason) + "."
}

// passwordPolicyKeys are the messages Auth0's password-policy-not-conformant
// key stands for: the complexity messages. History, dictionary and personal
// data have their own.
var passwordPolicyKeys = []string{
	i18n.KeyPasswordTooShort, i18n.KeyPasswordTooLong, i18n.KeyPasswordClasses, i18n.KeyPasswordTypes,
	i18n.KeyPasswordIdentical, i18n.KeyPasswordSequential,
}

// policyText localizes a keyed policy error. A password policy message uses
// the tenant's custom text for Auth0's password-policy-not-conformant key
// when the language has one, and its own zeroauthy key otherwise.
func policyText(l *i18n.Localizer, pe *identity.PolicyError) string {
	if slices.Contains(passwordPolicyKeys, pe.Key) && l.HasCustom(i18n.KeyPasswordPolicyAlias) {
		return l.T(i18n.KeyPasswordPolicyAlias, pe.Vars...)
	}
	return l.T(pe.Key, pe.Vars...)
}

func (h *Handlers) protectionService() *protection.Service {
	if h.Protection != nil {
		return h.Protection
	}
	return &protection.Service{Store: h.Store, Now: h.Now, Log: h.Log, Recorder: h.Recorder}
}

// These availability/error choices are local A5 compatibility fallbacks.
func breachFailure(err error, status int) (int, string) {
	if errors.Is(err, protection.ErrPasswordLeaked) {
		return status, i18n.KeyPasswordLeaked
	}
	return http.StatusServiceUnavailable, i18n.KeyBreachUnavailable
}

func (h *Handlers) signupCallbacks(w http.ResponseWriter, r *http.Request, f *flow) (identity.SignupActions, bool) {
	var callbacks identity.SignupActions
	if h.Actions != nil {
		client, err := h.Store.Clients().Get(r.Context(), f.res.Tenant.ID, f.txn.ClientID)
		if err != nil {
			h.fail(w, r, err, f)
			return callbacks, false
		}
		body := map[string]any{}
		for k, v := range r.PostForm {
			if k == "csrf" || k == "state" || strings.HasPrefix(k, "za_") || strings.HasPrefix(k, "ulp-") {
				continue
			}
			if r.URL.Path == "/u/signup/passkey" {
				allowed := false
				for _, field := range signupProfileFields {
					if k == field {
						allowed = true
						break
					}
				}
				if !allowed {
					continue
				}
			}
			if len(v) == 1 {
				body[k] = v[0]
			} else {
				body[k] = v
			}
		}
		// Use only the fields admitted by the hosted form, including earlier steps.
		for k, v := range f.txn.HostedState.PromptFields {
			body[k] = v
		}
		input := signupactions.Input(r, f.res, client, f.conn, body, h.TrustProxyHeaders)
		p := f.txn.Params
		input = signupactions.WithOrganization(input, f.org.Org)
		input.Transaction = &actions.TransactionInfo{ID: f.txn.ID, Locale: f.view.L.Lang(), Protocol: actions.ProtocolOIDCBasicProfile, RedirectURI: p["redirect_uri"], RequestedScopes: strings.Fields(p["scope"]), ResponseMode: p["response_mode"], ResponseType: p["response_type"], State: p["state"], UILocales: p["ui_locales"], Prompt: p["prompt"], LoginHint: p["login_hint"], ACRValues: p["acr_values"]}
		callbacks = signupactions.Callbacks(h.Store, h.Actions, input)
	} else {
		callbacks = signupactions.Callbacks(h.Store, nil, actions.RegistrationInput{Tenant: f.res})
	}
	callbacks.Commit = func(ctx context.Context, tx store.Store, u *store.User) error {
		oc, e := orglogin.Load(ctx, tx, f.res.Tenant.ID, f.txn.Params)
		if e != nil {
			return e
		}
		if oc.Org != nil {
			link, e := tx.Organizations().GetConnection(ctx, oc.Org.TenantID, oc.Org.ID, f.conn.ID)
			if e != nil {
				return e
			}
			if (link.IsEnabledSet && !link.IsEnabled) || !link.IsSignupEnabled || (!link.AssignMembershipOnLogin && f.txn.Params[orglogin.InvitationIDParam] == "") {
				return identity.ErrSignupDisabled
			}
		}
		if oc.Org != nil {
			if err := orglogin.CheckMemberClient(ctx, tx, f.res.Tenant.ID, oc.Org.ID, f.txn.ClientID); err != nil {
				return err
			}
		}
		if f.txn.Params[orglogin.InvitationIDParam] != "" {
			cur, err := tx.AuthTransactions().Get(ctx, f.res.Tenant.ID, f.txn.ID)
			if err != nil {
				return err
			}
			cur.Params[orglogin.InvitationSignupParam] = "1"
			return orglogin.SaveInvitationTransaction(ctx, tx, cur, h.now())
		}
		return nil
	}

	return callbacks, true
}
