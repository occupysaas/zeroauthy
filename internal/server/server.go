// Package server assembles zeroauthy's HTTP handler.
package server

import (
	"context"
	"encoding/json"
	"github.com/zeroauthy/zeroauthy/internal/adhub"
	"github.com/zeroauthy/zeroauthy/internal/domaincheck"
	"github.com/zeroauthy/zeroauthy/internal/flows"
	"github.com/zeroauthy/zeroauthy/internal/forms"
	"github.com/zeroauthy/zeroauthy/internal/noderunner"
	"github.com/zeroauthy/zeroauthy/internal/samlidp"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/zeroauthy/zeroauthy/api"
	"github.com/zeroauthy/zeroauthy/console"
	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/authz"
	"github.com/zeroauthy/zeroauthy/internal/buildinfo"
	"github.com/zeroauthy/zeroauthy/internal/cimd"
	"github.com/zeroauthy/zeroauthy/internal/compat"
	"github.com/zeroauthy/zeroauthy/internal/customdb"
	"github.com/zeroauthy/zeroauthy/internal/customdomain"
	"github.com/zeroauthy/zeroauthy/internal/dbconn"
	"github.com/zeroauthy/zeroauthy/internal/dcr"
	"github.com/zeroauthy/zeroauthy/internal/dirsync"
	"github.com/zeroauthy/zeroauthy/internal/dpop"
	"github.com/zeroauthy/zeroauthy/internal/email"
	"github.com/zeroauthy/zeroauthy/internal/email/providers"
	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/gen/authapi"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/identity"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/login"
	"github.com/zeroauthy/zeroauthy/internal/logout"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/mfa"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/myaccount"
	"github.com/zeroauthy/zeroauthy/internal/myorg"
	"github.com/zeroauthy/zeroauthy/internal/netacl"
	"github.com/zeroauthy/zeroauthy/internal/oauth"
	"github.com/zeroauthy/zeroauthy/internal/oidc"
	"github.com/zeroauthy/zeroauthy/internal/passkey"
	"github.com/zeroauthy/zeroauthy/internal/passwordless"
	"github.com/zeroauthy/zeroauthy/internal/phone"
	"github.com/zeroauthy/zeroauthy/internal/protection"
	"github.com/zeroauthy/zeroauthy/internal/ratelimit"
	"github.com/zeroauthy/zeroauthy/internal/scim"
	"github.com/zeroauthy/zeroauthy/internal/selfservice"
	"github.com/zeroauthy/zeroauthy/internal/session"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tokenvault"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

type Deps struct {
	// Updates reports a newer zeroauthy release for the console's notice
	// (GET /api/system/version); nil when update_check is off.
	Updates mgmt.UpdateSource
	// HostingDomainsToken enables GET /api/system/hosting/domains for a
	// hosting provider (hosting.domains_token); "" leaves it off.
	HostingDomainsToken string
	// HostingManaged: the hosting provider attaches tenant domains.
	HostingManaged bool
	// CNAMETarget overrides where the console tells customers to point a
	// domain's CNAME (server.domain_check.cname_target).
	CNAMETarget string
	// Schema reports the SQL schema state on /readyz; nil for stores
	// without migrations.
	Schema func(context.Context) (store.SchemaStatus, error)
	Logout *logout.Service
	Compat compat.Switches
	MFA    *mfa.Service
	// Passkeys is shared by hosted and native ceremony consumers.
	Passkeys *passkey.Service
	// LogsConfig carries the secure stream defaults and deployment opt-ins.
	LogsConfig     logs.Config
	EventsConfig   events.Config
	EventDeliverer mgmt.EventDeliverer

	Recorder   logs.Recorder
	Protection *protection.Service

	Store        store.Store
	Keys         *keys.Manager
	Resolver     *tenant.Resolver
	Sessions     *session.Manager
	Log          *slog.Logger
	Mailer       email.Mailer
	EmailService *email.Service

	// JobNotify wakes the job workers after a job is stored; nil does
	// nothing.
	JobNotify func()

	// ExportKey signs the download links of user exports (derived from the
	// master key, mgmt.ExportLinkInfo); nil gives exports no links.
	ExportKey []byte

	// DomainCheckKey answers the domain status probe on every tenant host
	// (domaincheck.Path), and DomainChecker runs the console's probes; nil
	// leaves the probe route unserved and domain status unavailable.
	DomainCheckKey []byte
	DomainChecker  *domaincheck.Checker

	// Wrapper opens sealed client secrets at the token endpoint. It must be
	// the master key wrapper the seed and the Management API seal with.
	Wrapper keys.Wrapper

	// Scripts runs custom database scripts; nil makes customized
	// connections fail.
	Scripts                            *customdb.Client
	TrustedJA3Header, TrustedJA4Header string
	// NetworkACLs enforces tenant network ACLs (Plan 38c); nil builds one
	// from Store and the proxy and fingerprint settings.
	NetworkACLs       *netacl.Enforcer
	TrustProxyHeaders bool

	// Domains admits API custom domains and private origin aliases ahead of
	// tenant resolution and constrains legacy forwarded-header trust; nil
	// serves no custom domains.
	Domains *customdomain.Service

	// OrgDomainDNS verifies My Organization domains (Plan 42b Phase B,
	// LR42b-16); nil answers 503 to verification.
	OrgDomainDNS myorg.TXTResolver

	// BaseDomain is server.base_domain, and SystemHost the system tenant's
	// canonical host (tenant.SystemHost). They name the tenants'
	// Management API identifiers, the operator-token issuer and the only
	// origin CORS allows on /api/v2 and /api/system.
	BaseDomain          string
	SystemHost          string
	RestrictSharedRPIDs bool

	// Console is the built admin console; nil means the embedded one.
	Console fs.FS

	// Device code entry limits; see login.Handlers. The IP and tenant
	// throttles may be nil (off).
	DeviceTxnThrottle    *identity.Throttle
	DeviceIPThrottle     *identity.Throttle
	DeviceTenantThrottle *identity.Throttle

	// Federation runs social and OIDC login (Plan 24); nil offers none.
	Federation *federation.FlowService
	// AD serves ad connections (Plan 38a); nil leaves them unavailable.
	AD *adhub.Service
	// CIMD fetches and registers Client ID Metadata Document clients (Plan
	// 41b); nil uses the production outbound policy.
	CIMD *cimd.Registrar

	// Actions runs post-login and credentials-exchange flows (Plan 27);
	// nil runs none. Its effects are sealed with Wrapper.
	Actions *actions.Engine

	// Phone routes SMS and voice messages to the tenant's providers and
	// phone Actions (Plan 34); passwordless, MFA and phone reset send
	// through it. nil sends none.
	Phone *phone.Dispatcher

	// RateLimit limits every tenant Authentication API route per tenant,
	// client IP and endpoint group; nil limits nothing.
	RateLimit *ratelimit.Middleware

	// LegacySecretSlots caps concurrent legacy client secret checks in
	// this process; nil gets the default cap.
	LegacySecretSlots *ratelimit.Semaphore

	// Auth0RefreshErrorStatus opts into Auth0's 403 for unusable refresh
	// tokens (compatibility.auth0_refresh_error_status).
	Auth0RefreshErrorStatus bool
}

// authGroup is the rate-limit group of a tenant Authentication API path.
func authGroup(path string) ratelimit.Group {
	switch {
	case path == "/oauth/token":
		return ratelimit.GroupToken
	case path == "/authorize" || strings.HasPrefix(path, "/authorize/"):
		return ratelimit.GroupAuthorize
	case path == "/userinfo":
		return ratelimit.GroupUserinfo
	case strings.HasPrefix(path, "/.well-known/"):
		return ratelimit.GroupDiscovery
	}
	return ratelimit.GroupOther
}

// authAPI adapts the handler groups to the generated ServerInterface.
// The var _ assertion fails to compile when api/authentication.yaml gains
// an operation that has no forwarding method here.
type authAPI struct {
	oidc   *oidc.Handlers
	oauth  *oauth.Handlers
	authz  *authz.Handlers
	dbconn *dbconn.Handlers
	saml   *samlidp.Handler
	login  *login.Handlers

	passwordless *passwordless.Handlers
	ad           *adhub.Service
	dcr          *dcr.Handler
}

func (a authAPI) Discovery(w http.ResponseWriter, r *http.Request) { a.oidc.Discovery(w, r) }
func (a authAPI) Jwks(w http.ResponseWriter, r *http.Request)      { a.oidc.Jwks(w, r) }
func (a authAPI) PasskeyRegister(w http.ResponseWriter, r *http.Request) {
	a.oauth.PasskeyRegister(w, r)
}
func (a authAPI) PasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	a.oauth.PasskeyChallenge(w, r)
}
func (a authAPI) PasskeyAppleAssociation(w http.ResponseWriter, r *http.Request) {
	a.oauth.Passkeys.WellKnown(w, r)
}
func (a authAPI) PasskeyAndroidAssociation(w http.ResponseWriter, r *http.Request) {
	a.oauth.Passkeys.WellKnown(w, r)
}
func (a authAPI) OauthToken(w http.ResponseWriter, r *http.Request, _ authapi.OauthTokenParams) {
	a.oauth.OauthToken(w, r)
}

func (a authAPI) GlobalTokenRevocation(w http.ResponseWriter, r *http.Request, name string) {
	a.oauth.GlobalTokenRevocation(w, r, name)
}

// BcAuthorize starts a CIBA request (Plan 41c).
func (a authAPI) BcAuthorize(w http.ResponseWriter, r *http.Request) { a.oauth.BcAuthorize(w, r) }

func (a authAPI) OauthRevoke(w http.ResponseWriter, r *http.Request) { a.oauth.OauthRevoke(w, r) }
func (a authAPI) OauthPar(w http.ResponseWriter, r *http.Request, _ authapi.OauthParParams) {
	a.oauth.OauthPar(w, r)
}

// OidcRegister is Dynamic Client Registration (Plan 41b).
func (a authAPI) OidcRegister(w http.ResponseWriter, r *http.Request) { a.dcr.ServeHTTP(w, r) }
func (a authAPI) OauthDeviceCode(w http.ResponseWriter, r *http.Request) {
	a.oauth.OauthDeviceCode(w, r)
}
func (a authAPI) Userinfo(w http.ResponseWriter, r *http.Request)     { a.oidc.Userinfo(w, r) }
func (a authAPI) UserinfoPost(w http.ResponseWriter, r *http.Request) { a.oidc.Userinfo(w, r) }

func (a authAPI) DbconnectionsSignup(w http.ResponseWriter, r *http.Request) { a.dbconn.Signup(w, r) }
func (a authAPI) DbconnectionsChangePassword(w http.ResponseWriter, r *http.Request) {
	a.dbconn.ChangePassword(w, r)
}

func (a authAPI) Authorize(w http.ResponseWriter, r *http.Request, _ authapi.AuthorizeParams) {
	a.authz.Authorize(w, r)
}

func (a authAPI) AuthorizePost(w http.ResponseWriter, r *http.Request) { a.authz.Authorize(w, r) }

func (a authAPI) Logout(w http.ResponseWriter, r *http.Request, _ authapi.LogoutParams) {
	a.oidc.Logout(w, r)
}

func (a authAPI) OidcLogout(w http.ResponseWriter, r *http.Request, _ authapi.OidcLogoutParams) {
	a.oidc.OidcLogout(w, r)
}
func (a authAPI) OidcLogoutPost(w http.ResponseWriter, r *http.Request) { a.oidc.OidcLogout(w, r) }

var _ authapi.ServerInterface = authAPI{}

func New(d Deps) http.Handler {
	cimdRegistrar := d.CIMD
	if cimdRegistrar == nil {
		cimdRegistrar = &cimd.Registrar{Store: d.Store, Fetcher: cimd.NewFetcher(federation.NetworkPolicy{})}
	}
	if d.Recorder == nil {
		d.Recorder = logs.Nop
	}
	if d.EmailService == nil {
		renderer, _ := email.NewRenderer()
		d.EmailService = &email.Service{Recorder: d.Recorder, Store: d.Store, Wrapper: d.Wrapper, Renderer: renderer, Providers: &providers.Factory{}, Fallback: d.Mailer, DefaultFrom: "zeroauthy@localhost"}
	}
	if d.EmailService.Recorder == nil {
		d.EmailService.Recorder = d.Recorder
	}
	if d.Actions != nil {
		d.Actions.InvitationEmail = d.EmailService
	}
	if d.LegacySecretSlots == nil {
		d.LegacySecretSlots = ratelimit.NewSecretVerifications(0)
	}
	if d.Logout != nil && d.Sessions != nil {
		sessions := *d.Sessions
		previous := sessions.OnEnd
		sessions.OnEnd = func(ctx context.Context, tx store.Store, ended *store.LoginSession) error {
			if previous != nil {
				if err := previous(ctx, tx, ended); err != nil {
					return err
				}
			}
			why := logout.RPLogout
			if session.EndReason(ctx) == string(logout.SessionRevoked) {
				why = logout.SessionRevoked
			}
			return d.Logout.WithStore(tx).SessionsEnded(ctx, ended.TenantID, []*store.LoginSession{ended}, why)
		}
		d.Sessions = &sessions
	}
	r := chi.NewRouter()
	r.Use(middleware.RequestID, requestLog(d.Log), recoverer(d.Log))

	// AD/LDAP Connector forwarding between replicas (Plan 38a) answers on
	// any host; requests are authenticated per connection.
	if d.AD != nil && d.AD.Hub != nil {
		r.Post(adhub.ForwardPath, d.AD.Hub.ServeForward)
	}
	// Operational endpoints answer on any host.
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	// Readiness reports the release and, on SQL stores, the schema state, so
	// an unattended rolling upgrade can confirm each instance.
	r.Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		type schemaView struct {
			Version int64 `json:"version"`
			Latest  int64 `json:"latest"`
			Floor   int64 `json:"floor"`
		}
		out := struct {
			Status  string      `json:"status"`
			Version string      `json:"version"`
			Schema  *schemaView `json:"schema,omitempty"`
		}{Status: "ok", Version: buildinfo.Version}
		unavailable := func() {
			httpx.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		}
		if err := d.Store.Ping(ctx); err != nil {
			unavailable()
			return
		}
		if d.Schema != nil {
			st, err := d.Schema(ctx)
			if err != nil {
				unavailable()
				return
			}
			out.Schema = &schemaView{Version: st.Version, Latest: st.Latest, Floor: st.Floor}
		}
		httpx.WriteJSON(w, http.StatusOK, out)
	})
	r.Get("/openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(api.AuthenticationYAML)
	})
	r.Get("/docs", serveDocs)

	az := &authz.Handlers{CIMD: cimdRegistrar, Compat: d.Compat, Passkeys: d.Passkeys, MFA: d.MFA, Store: d.Store, Sessions: d.Sessions, Log: d.Log,
		Actions: d.Actions, Wrapper: d.Wrapper, TrustProxyHeaders: d.TrustProxyHeaders}
	samlIdP := &samlidp.Handler{Store: d.Store, Keys: d.Keys, Sessions: d.Sessions, Wrapper: d.Wrapper, Authz: az, Log: d.Log}
	az.SAML = samlIdP
	db := &identity.Database{Store: d.Store, Scripts: d.Scripts, Log: d.Log}
	// One mailer sends every verification email: after a signup (API and
	// hosted page) and for the Management API's verify_email.
	verification := &login.VerificationMailer{Recorder: d.Recorder, Store: d.Store, Mailer: d.Mailer, Email: d.EmailService, BaseDomain: d.BaseDomain, Log: d.Log}
	// All password flows use the store-backed policy service. Reset send
	// budgets also remain shared across independently constructed servers.
	sharedProtection := d.Protection
	if sharedProtection == nil {
		sharedProtection = &protection.Service{Store: d.Store, Log: d.Log}
	}
	sharedProtection.Recorder = d.Recorder
	if sharedProtection.Notifier == nil && d.EmailService != nil {
		sharedProtection.Notifier = d.EmailService
	}
	dbconnHandlers := &dbconn.Handlers{
		Recorder: d.Recorder,
		Store:    d.Store, Database: db, Actions: d.Actions,
		Protection: sharedProtection, TrustProxyHeaders: d.TrustProxyHeaders, Log: d.Log,
		Mailer:       d.Mailer,
		Email:        d.EmailService,
		Verification: verification,
	}
	var vault *tokenvault.Service
	if d.Federation != nil && d.Federation.Providers != nil {
		vault = &tokenvault.Service{Store: d.Store, Federation: d.Federation, Wrapper: d.Wrapper, Log: d.Log}
	}
	lg := &login.Handlers{
		Connect:  vault,
		Logout:   d.Logout,
		MFA:      d.MFA,
		Passkeys: d.Passkeys,
		Recorder: d.Recorder,
		Store:    d.Store, Sessions: d.Sessions, Authz: az,
		Database:          db,
		Actions:           d.Actions,
		Resets:            dbconnHandlers,
		Federation:        d.Federation,
		AD:                adAuthenticator(d.AD),
		Verification:      verification,
		Protection:        sharedProtection,
		DeviceTxnThrottle: d.DeviceTxnThrottle, DeviceIPThrottle: d.DeviceIPThrottle, DeviceTenantThrottle: d.DeviceTenantThrottle,
		TrustProxyHeaders: d.TrustProxyHeaders, Log: d.Log,
	}
	az.ResetContinue = lg.ResetContinue
	az.ResetPromptBinding = lg.ResetPromptBinding
	// Forms and Flows (Plan 38b): the engine's Management access is set
	// once the Management handlers exist (below).
	flowEngine := &flows.Engine{Store: d.Store, Wrapper: d.Wrapper, Mailer: flowMailer{d.EmailService}, Log: d.Log}
	if d.Phone != nil {
		flowEngine.Texter = flowTexter{d.Phone}
	}
	az.Forms = &forms.Runner{Flows: flowEngine, Captcha: forms.RecaptchaVerifier("", nil)}
	pwl := &passwordless.Service{Store: d.Store, Wrapper: d.Wrapper, Email: d.EmailService, Protection: sharedProtection,
		Actions: d.Actions, Database: db, Recorder: d.Recorder, Log: d.Log}
	if d.Phone != nil {
		pwl.SMS = d.Phone
	}
	lg.Passwordless = pwl

	// Inbound SCIM 2.0 (Plan 37c): deletes go through the Management API's
	// user deletion (events, logout), wired once mh exists.
	var scimDelete func(*http.Request, string) error
	scimHandler := &scim.Handler{Store: d.Store, Log: d.Log,
		DeleteUser: func(r *http.Request, id string) error { return scimDelete(r, id) },
		EndSessions: func(ctx context.Context, tx store.Store, tid, uid string) error {
			if d.Logout == nil {
				_, err := tx.Sessions().DeleteByUser(ctx, tid, uid)
				return err
			}
			return d.Logout.WithStore(tx).EndUserSessions(ctx, tid, uid, logout.SessionRevoked)
		}}

	// The self-service SSO assistant (Plan 37c Phase B) writes through the
	// Management API's handlers, wired once mh exists.
	assistant := &selfservice.Handler{Store: d.Store, Log: d.Log}
	// Writes is set once the Management API handlers exist (below).
	myOrg := &myorg.Handlers{Store: d.Store, Keys: d.Keys, Wrapper: d.Wrapper, Actions: d.Actions, DNS: d.OrgDomainDNS, Log: d.Log}

	acls := d.NetworkACLs
	if acls == nil {
		acls = &netacl.Enforcer{Store: d.Store, TrustProxy: d.TrustProxyHeaders, JA3Header: d.TrustedJA3Header, JA4Header: d.TrustedJA4Header, Log: d.Log}
	}

	// Authentication API: every route is tenant-scoped.
	r.Group(func(tr chi.Router) {
		// The limiter runs right after tenant resolution, ahead of any
		// other store work (CORS origin lookups included).
		limit := d.RateLimit.Handler(func(r *http.Request) (string, string, ratelimit.Group, bool) {
			res, ok := tenant.FromContext(r.Context())
			if !ok {
				return "", "", "", false
			}
			return res.Tenant.ID, httpx.ClientIP(r, d.TrustProxyHeaders), authGroup(r.URL.Path), true
		})
		// Tenant network ACLs run first after resolution (Plan 38c).
		tr.Use(d.Resolver.Middleware, acls.Middleware, limit, cors(d.Store), hostedPresentation(d.Store), func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := actions.WithSecurityContext(r.Context(), actions.SecurityContext(r, d.TrustedJA3Header, d.TrustedJA4Header))
				next.ServeHTTP(w, r.WithContext(logs.WithRecorder(ctx, d.Recorder)))
			})
		})
		proofService := &dpop.Service{Store: d.Store, Wrapper: d.Wrapper}
		authapi.HandlerWithOptions(authAPI{
			ad:   d.AD,
			dcr:  dcr.NewHandler(d.Store, d.Wrapper, d.Log),
			oidc: &oidc.Handlers{UpstreamLogout: lg.UpstreamLogout, Wrapper: d.Wrapper, Compat: d.Compat, DPoP: proofService, Keys: d.Keys, Store: d.Store, Sessions: d.Sessions, Log: d.Log},
			oauth: &oauth.Handlers{CIBA: oauth.NewCIBAService(d.EmailService, nil), CIMD: cimdRegistrar, Compat: d.Compat, Logout: d.Logout,
				DPoP:       proofService,
				Federation: d.Federation, TokenVault: vault,
				MFA:      d.MFA,
				Passkeys: d.Passkeys,
				Recorder: d.Recorder,
				Store:    d.Store, Log: d.Log, Minter: &oauth.Minter{Keys: d.Keys}, Wrapper: d.Wrapper,
				LegacySecretSlots:       d.LegacySecretSlots,
				Auth0RefreshErrorStatus: d.Auth0RefreshErrorStatus,
				BaseDomain:              d.BaseDomain,
				Database:                db,
				Protection:              sharedProtection,
				TrustProxyHeaders:       d.TrustProxyHeaders,
				Actions:                 d.Actions,
				Passwordless:            pwl,
			},
			authz:        az,
			saml:         samlIdP,
			login:        lg,
			dbconn:       dbconnHandlers,
			passwordless: &passwordless.Handlers{Service: pwl, Authz: az, Sessions: d.Sessions, TrustProxyHeaders: d.TrustProxyHeaders, Log: d.Log},
		}, authapi.ChiServerOptions{
			BaseRouter: tr,
			ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
				httpx.WriteError(w, http.StatusBadRequest, "invalid_request", err.Error())
			},
		})
		preflight := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
		tr.Options("/oauth/token", preflight)
		tr.Options("/oauth/revoke", preflight)
		tr.Options("/oauth/device/code", preflight)
		tr.Options("/userinfo", preflight)
		tr.Options("/dbconnections/signup", preflight)
		tr.Options("/dbconnections/change_password", preflight)
		tr.Options("/passwordless/start", preflight)
		tr.Options("/passkey/register", preflight)
		tr.Options("/passkey/challenge", preflight)
		tr.Get("/continue", az.Continue)
		if len(d.DomainCheckKey) > 0 {
			tr.Get(domaincheck.Path, domaincheck.Handler(d.DomainCheckKey).ServeHTTP)
		}
		tr.Post("/continue", az.Continue)
		formPage := func(w http.ResponseWriter, r *http.Request) { az.Form(w, r, chi.URLParam(r, "form")) }
		tr.Get("/u/forms/{form}", formPage)
		tr.Post("/u/forms/{form}", formPage)
		for _, path := range []string{"/u/mfa-detect-browser-capabilities", "/u/mfa-webauthn-platform-enrollment", "/u/mfa-webauthn-platform-challenge", "/u/mfa-webauthn-roaming-enrollment", "/u/mfa-webauthn-roaming-challenge", "/u/mfa-webauthn-change-key-nickname", "/u/mfa-webauthn-enrollment-success", "/u/mfa-phone-enrollment", "/u/mfa-sms-challenge", "/u/mfa-voice-challenge", "/u/mfa", "/u/mfa-otp-enrollment", "/u/mfa-otp-challenge", "/u/mfa-email-challenge", "/u/mfa-recovery-code-enrollment", "/u/mfa-recovery-code-challenge"} {
			tr.Get(path, lg.MFAPage)
			tr.Post(path, lg.MFASubmit)
		}
		tr.Get("/u/mfa-enroll-ticket", lg.MFATicket)
		tr.Get("/u/assets/providers/{file}", ui.ProviderAsset)
		tr.Get("/u/icons/{name}", lg.ConnectionIcon)
		tr.Get("/u/login", lg.LoginPage)
		tr.Post("/u/login", lg.LoginSubmit)
		for _, path := range []string{"/u/login-passwordless-email-code", "/u/login-passwordless-sms-otp"} {
			tr.Get(path, lg.PasswordlessCodePage)
			tr.Post(path, lg.PasswordlessCodeSubmit)
		}
		tr.Get("/u/login/password", lg.LoginPasswordGet)
		tr.Post("/u/login/password", lg.LoginPasswordPost)
		tr.Post("/u/login/identifier", lg.LoginIdentifierResetPost)
		tr.Post("/u/login/passkey", lg.LoginPasskeyPost)
		tr.Get("/u/passkey-enrollment", lg.PasskeyEnrollmentPage)
		tr.Post("/u/passkey-enrollment", lg.PasskeyEnrollmentPost)
		tr.Get("/u/passkey-enrollment-local", lg.PasskeyEnrollmentPage)
		tr.Post("/u/passkey-enrollment-local", lg.PasskeyEnrollmentPost)
		tr.Post("/u/login/social", lg.SocialStart)
		tr.Get("/login/callback", lg.SocialCallback)
		tr.Get(tokenvault.ConnectPath, lg.ConnectStart)
		tr.Mount("/scim/v2/connections/{connection_id}", scimHandler.Routes())
		tr.Mount(myaccount.Path, (&myaccount.Handlers{Store: d.Store, Keys: d.Keys, Wrapper: d.Wrapper, MFA: d.MFA, Passkeys: d.Passkeys, Protection: sharedProtection, Logout: d.Logout, Actions: d.Actions, TokenVault: vault, TrustProxyHeaders: d.TrustProxyHeaders, Log: d.Log}).Routes())
		tr.Mount(myorg.Path, myOrg.Routes())
		// The assistant answers GET and POST only.
		tr.Get(selfservice.Path, assistant.ServeHTTP)
		tr.Post(selfservice.Path, assistant.ServeHTTP)
		if d.Federation != nil && d.Federation.Providers != nil {
			// Google Workspace directory provisioning consent (Plan 37c Phase C).
			consent := &dirsync.Consent{Store: d.Store, Wrapper: d.Wrapper, Providers: d.Federation.Providers, Log: d.Log}
			tr.Get(dirsync.ConsentPath, consent.ServeHTTP)
			tr.Get(dirsync.CallbackPath, consent.ServeHTTP)
		}
		tr.Post("/login/callback", lg.SocialCallback)
		tr.Get("/u/consent", lg.ConsentPage)
		tr.Post("/u/consent", lg.ConsentSubmit)
		tr.Get("/u/signup", lg.SignupPage)
		tr.Post("/u/signup", lg.SignupSubmit)
		tr.Get("/u/signup/identifier", lg.SignupPage)
		tr.Post("/u/signup/identifier", lg.SignupIdentifierPost)
		tr.Get("/u/signup/passkey", lg.SignupPage)
		tr.Post("/u/signup/passkey", lg.SignupPasskeyPost)
		tr.Get("/u/signup/password", lg.SignupPage)
		tr.Post("/u/signup/password", lg.SignupSubmit)
		tr.Get("/u/reset-password/request", lg.ResetRequestPage)
		tr.Post("/u/reset-password/request", lg.ResetRequestSubmit)
		tr.Get("/u/reset-password", lg.ResetPasswordPage)
		tr.Post("/u/reset-password", lg.ResetPasswordSubmit)
		// Management API ticket links (U6).
		tr.Get("/u/reset-verify", lg.ResetVerify)
		tr.Get("/u/email-verification", lg.EmailVerificationPage)
		// CIBA approval pages (Plan 41c), at Auth0's path.
		tr.Get("/bc-verify", lg.CIBAVerify)
		tr.Post("/bc-verify", lg.CIBAVerifySubmit)
		tr.Get("/bc-verify/approved", lg.CIBAApproved)
		tr.Get("/bc-verify/denied", lg.CIBADenied)
		// Device flow pages, at the paths observed on Auth0.
		tr.Get("/activate", lg.Activate)
		tr.Post("/activate", lg.ActivateSubmit)
		tr.Get("/device/confirmation", lg.DeviceConfirmPage)
		tr.Post("/device/confirmation", lg.DeviceConfirmSubmit)
		tr.Get("/device/success", lg.DeviceSuccess)
		tr.Get("/device/denied", lg.DeviceDenied)
	})

	// The Management API, on every host of every tenant, and the system
	// API, on the system tenant only, share one router built from
	// api/management.yaml. Its middlewares run for every request, preflights
	// and unknown paths included; CORS runs before authentication so that
	// preflights need no token.
	auth := mgmt.Auth(mgmt.Config{Store: d.Store, Keys: d.Keys, BaseDomain: d.BaseDomain, SystemHost: d.SystemHost, Log: d.Log})
	systemOrigin := ""
	if d.SystemHost != "" {
		systemOrigin = "https://" + tenant.NormalizeHost(d.SystemHost)
	}
	mr := chi.NewRouter()
	var samlMetadata func(context.Context, string) ([]byte, error)
	if d.Federation != nil && d.Federation.Providers != nil {
		samlMetadata = d.Federation.Providers.FetchSAMLMetadata
	}
	mh := &mgmt.Handlers{
		NetworkACLsChanged: acls.Invalidate,
		TokenVault:         vault,
		CIMD:               cimdRegistrar,
		Logout:             d.Logout,
		AD:                 adConnections(d.AD),
		SAMLMetadata:       samlMetadata,
		LogsConfig:         d.LogsConfig,
		EventsConfig:       d.EventsConfig,
		EventDeliverer:     d.EventDeliverer,
		Actions:            d.Actions,
		Recorder:           d.Recorder,
		Store:              d.Store, Wrapper: d.Wrapper, BaseDomain: d.BaseDomain, SystemHost: d.SystemHost, Log: d.Log,
		Scripts: d.Scripts, Keys: d.Keys, Verification: verification, Notify: d.JobNotify, EmailService: d.EmailService,
		Passwordless:           pwl,
		PhoneDispatcher:        d.Phone,
		TrustProxyHeaders:      d.TrustProxyHeaders,
		BreachCheckerAvailable: sharedProtection.BreachChecker != nil,
		Protection:             sharedProtection,
		Domains:                d.Domains,
		RestrictSharedRPIDs:    d.RestrictSharedRPIDs,
		HostingTokenHash:       mgmt.HostingTokenHash(d.HostingDomainsToken),
		HostingManaged:         d.HostingManaged,
		CNAMETarget:            d.CNAMETarget,
	}
	// A nil *Checker in the interface would compare non-nil and panic.
	if d.DomainChecker != nil {
		mh.DomainChecker = d.DomainChecker
	}
	mh.Updates = d.Updates
	scimDelete = mh.SCIMDeleteUser
	flowEngine.Management = inProcessManagement(d.Store, mh)
	assistant.Writes = mh
	myOrg.Writes = mh
	mr.Use(d.Resolver.Middleware, acls.Middleware, systemOnly, mgmtCORS(systemOrigin), auth, mh.LogMiddleware, operatorOnly)
	if len(d.ExportKey) > 0 {
		mh.Export = &mgmt.ExportLink{Key: d.ExportKey}
	}
	mgmtapi.HandlerWithOptions(mgmtAPI{h: mh}, mgmtapi.ChiServerOptions{
		BaseRouter: mr,
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.URL.Path == "/api/v2/events" || r.URL.Path == "/api/v2/event-streams" || strings.HasPrefix(r.URL.Path, "/api/v2/event-streams/") {
				mgmt.WriteError(w, http.StatusBadRequest, "invalid_request", "Invalid event stream query")
				return
			}
			mgmt.WriteError(w, http.StatusBadRequest, "invalid_query_string", "Query validation error: "+err.Error())
		},
	})
	// Checkpoint mode ignores typed page/projection/query parameters. Bind the
	// raw query here so generated page binding cannot reject ignored values.
	mr.Get("/api/v2/logs", func(w http.ResponseWriter, r *http.Request) {
		scopedAll(w, r, mh.ListLogs, "read:logs")
	})
	// The console's new-version notice (operators with Admin Tenant access).
	mr.Get("/api/system/version", mh.GetVersion)
	// Minimal operator read; kernel self-test status has no tenant data.
	mr.Get("/api/system/runner-sandbox", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(noderunner.SandboxStatus())
	})
	mr.NotFound(mgmtNotFound)
	mr.MethodNotAllowed(mgmtNotFound)
	// mr routes on the full path, independently of r.
	own := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mr.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, nil)))
	})
	r.Handle("/api/v2/*", own)
	// The hosting provider's domain list takes hosting.domains_token, not an
	// operator token, so it sits outside mr's auth chain (system host only).
	// Unlike other /api/system routes it takes a bearer secret without an
	// operator session, so it is rate limited like the Authentication API.
	hostingLimit := d.RateLimit.Handler(func(r *http.Request) (string, string, ratelimit.Group, bool) {
		res, ok := tenant.FromContext(r.Context())
		if !ok {
			return "", "", "", false
		}
		return res.Tenant.ID, httpx.ClientIP(r, d.TrustProxyHeaders), ratelimit.GroupOther, true
	})
	r.With(d.Resolver.Middleware, acls.Middleware, hostingLimit, systemOnly).Get("/api/system/hosting/domains", mh.HostingDomains)
	r.Handle("/api/system/*", own)
	r.Handle("/api/console/*", own)

	// Export downloads (D-0044): a signed link, no token, on any tenant host.
	r.Group(func(er chi.Router) {
		er.Use(d.Resolver.Middleware, acls.Middleware)
		er.Get("/export/{job}/{file}", mh.DownloadExport)
	})

	// The console, on the system host only.
	files := d.Console
	if files == nil {
		files = console.Files()
	}
	r.Group(func(ar chi.Router) {
		ar.Use(d.Resolver.Middleware)
		a := admin{files: files, baseDomain: tenant.NormalizeHost(d.BaseDomain), systemHost: tenant.NormalizeHost(d.SystemHost)}
		ar.Method(http.MethodGet, "/admin", a)
		ar.Method(http.MethodGet, "/admin/*", a)
		ar.Method(http.MethodHead, "/admin/*", a)
	})
	if d.Domains != nil {
		// Admission precedes everything, logging included, so proxy keys and
		// spoofed forwarding headers never reach a handler or a log line.
		// Operational endpoints answer on any host and never consult the
		// registry, so liveness survives a store outage.
		admitted := d.Domains.Middleware(r)
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/healthz" || req.URL.Path == "/readyz" || req.URL.Path == adhub.ForwardPath {
				r.ServeHTTP(w, req)
				return
			}
			admitted.ServeHTTP(w, req)
		})
	}
	return r
}

func mgmtNotFound(w http.ResponseWriter, _ *http.Request) {
	mgmt.WriteError(w, http.StatusNotFound, "", "Not Found")
}

func isSystemAPI(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/system/") }

// systemOnly answers 404 to the system API on every tenant but the system
// tenant.
func systemOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isSystemAPI(r) && !strings.HasPrefix(r.URL.Path, "/api/console/") {
			next.ServeHTTP(w, r)
			return
		}
		if res, ok := tenant.FromContext(r.Context()); !ok || !res.Tenant.Reserved || res.Tenant.Name != tenant.SystemName {
			mgmtNotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// operatorOnly refuses every caller but an operator on the system API.
func operatorOnly(next http.Handler) http.Handler {
	operators := mgmt.RequireOperator(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isSystemAPI(r) || strings.HasPrefix(r.URL.Path, "/api/console/") {
			operators.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a authAPI) SamlpSPMetadata(w http.ResponseWriter, r *http.Request, p authapi.SamlpSPMetadataParams) {
	a.login.SAMLSPMetadata(w, r, p.Connection)
}
func (a authAPI) SamlpSPLogout(w http.ResponseWriter, r *http.Request, p authapi.SamlpSPLogoutParams) {
	a.login.SAMLSPLogout(w, r, p.Connection)
}
func (a authAPI) SamlpSPLogoutPost(w http.ResponseWriter, r *http.Request, p authapi.SamlpSPLogoutPostParams) {
	a.login.SAMLSPLogout(w, r, p.Connection)
}
func (a authAPI) SamlpIdPMetadata(w http.ResponseWriter, r *http.Request, clientID string) {
	a.saml.Metadata(w, r, clientID)
}
func (a authAPI) SamlpSSO(w http.ResponseWriter, r *http.Request, clientID string, p authapi.SamlpSSOParams) {
	a.saml.SSO(w, r, clientID, deref(p.Connection), deref(p.Organization))
}
func (a authAPI) SamlpSSOPost(w http.ResponseWriter, r *http.Request, clientID string, p authapi.SamlpSSOPostParams) {
	a.saml.SSO(w, r, clientID, deref(p.Connection), deref(p.Organization))
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
func (a authAPI) SamlpIdPLogout(w http.ResponseWriter, r *http.Request, clientID string, _ authapi.SamlpIdPLogoutParams) {
	a.saml.Logout(w, r, clientID)
}
func (a authAPI) SamlpIdPLogoutPost(w http.ResponseWriter, r *http.Request, clientID string) {
	a.saml.Logout(w, r, clientID)
}

// WS-Federation routes (Plan 37b).
func wsfedParams(wa, realm, reply, ctx, whr, fresh *string) samlidp.WSFedParams {
	return samlidp.WSFedParams{Action: deref(wa), Realm: deref(realm), Reply: deref(reply), Context: deref(ctx), HomeRealm: deref(whr), Fresh: deref(fresh)}
}
func (a authAPI) WsfedSignIn(w http.ResponseWriter, r *http.Request, p authapi.WsfedSignInParams) {
	a.saml.WSFed(w, r, "", wsfedParams((*string)(p.Wa), p.Wtrealm, p.Wreply, p.Wctx, p.Whr, p.Wfresh))
}
func (a authAPI) WsfedClientSignIn(w http.ResponseWriter, r *http.Request, clientID string, p authapi.WsfedClientSignInParams) {
	a.saml.WSFed(w, r, clientID, wsfedParams((*string)(p.Wa), p.Wtrealm, p.Wreply, p.Wctx, p.Whr, p.Wfresh))
}
func (a authAPI) WsfedMetadata(w http.ResponseWriter, r *http.Request) {
	a.saml.WSFedMetadata(w, r, "")
}
func (a authAPI) WsfedClientMetadata(w http.ResponseWriter, r *http.Request, clientID string) {
	a.saml.WSFedMetadata(w, r, clientID)
}

// AD/LDAP Connector routes (Plan 38a). Until the handlers land these answer
// 501 so the generated router compiles and the contract is routable.
func adNotImplemented(w http.ResponseWriter) {
	httpx.WriteError(w, http.StatusNotImplemented, "not_implemented", "AD/LDAP connections are not implemented yet")
}

// AdConnectorLatencyTest answers the connector's start-up latency test
// (latency_test.js); without a 2xx the connector exits.
func (authAPI) AdConnectorLatencyTest(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("OK"))
}
func (a authAPI) AdHub(w http.ResponseWriter, r *http.Request) {
	if a.ad == nil || a.ad.Hub == nil {
		adNotImplemented(w)
		return
	}
	a.ad.Hub.ServeHTTP(w, r)
}
func (a authAPI) AdTicketInfo(w http.ResponseWriter, r *http.Request, ticket string) {
	if a.ad == nil {
		adNotImplemented(w)
		return
	}
	a.ad.TicketInfo(w, r, ticket)
}
func (a authAPI) AdTicketConfigure(w http.ResponseWriter, r *http.Request, ticket string) {
	if a.ad == nil {
		adNotImplemented(w)
		return
	}
	a.ad.TicketConfigure(w, r, ticket)
}

// adConnections keeps a nil service a nil interface.
func adConnections(s *adhub.Service) mgmt.ADConnections {
	if s == nil {
		return nil
	}
	return s
}

// adAuthenticator keeps a nil service a nil interface.
func adAuthenticator(s *adhub.Service) login.ADAuthenticator {
	if s == nil {
		return nil
	}
	return s
}
