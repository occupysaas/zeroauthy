// Package ui renders zeroauthy's hosted pages. Templates are embedded,
// original work, and every response carries a nonce-based CSP.
package ui

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"github.com/zeroauthy/zeroauthy/internal/customdomain"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/hostedlogin"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

//go:embed templates/*.html
var files embed.FS

//go:embed webauthn.js
var webAuthnScript string

var funcs = template.FuncMap{
	// t renders a catalog key: {{t .Tenant.L "login.login.title" "name" "value"}}.
	"t": func(l *i18n.Localizer, key string, kv ...string) template.HTML { return renderText(l.T(key, kv...)) },
}

func parsePage(names ...string) *template.Template {
	names = append(names, "templates/captcha.html", "templates/social.html")
	return template.Must(template.New("").Funcs(funcs).ParseFS(files, names...))
}

var (
	pages = map[string]*template.Template{
		"organization-selection":   parsePage("templates/layout.html", "templates/organization-selection.html"),
		"organization-picker":      parsePage("templates/layout.html", "templates/organization-picker.html"),
		"login":                    parsePage("templates/layout.html", "templates/login.html"),
		"login_id":                 parsePage("templates/layout.html", "templates/login_id.html"),
		"login_password":           parsePage("templates/layout.html", "templates/login_password.html"),
		"signup":                   parsePage("templates/layout.html", "templates/signup.html"),
		"signup-id":                parsePage("templates/layout.html", "templates/signup_id.html"),
		"signup-password":          parsePage("templates/layout.html", "templates/signup_password.html"),
		"passkey-enrollment-local": parsePage("templates/layout.html", "templates/passkey_enrollment.html"),
		"passkey-enrollment":       parsePage("templates/layout.html", "templates/passkey_enrollment.html"),
		"consent":                  parsePage("templates/layout.html", "templates/consent.html"),
		"error":                    parsePage("templates/layout.html", "templates/error.html"),
		"logout_confirm":           parsePage("templates/layout.html", "templates/logout_confirm.html"),
		"logged_out":               parsePage("templates/layout.html", "templates/logged_out.html"),
		"reset_request":            parsePage("templates/layout.html", "templates/reset_request.html"),
		"reset_email_sent":         parsePage("templates/layout.html", "templates/reset_email_sent.html"),
		"reset_password":           parsePage("templates/layout.html", "templates/reset_password.html"),
		"reset_success":            parsePage("templates/layout.html", "templates/reset_success.html"),
		"reset_error":              parsePage("templates/layout.html", "templates/reset_error.html"),
		"email_verification":       parsePage("templates/layout.html", "templates/email_verification.html"),
		"device_code":              parsePage("templates/layout.html", "templates/device_code.html"),
		"device_confirm":           parsePage("templates/layout.html", "templates/device_confirm.html"),
		"device_result":            parsePage("templates/layout.html", "templates/device_result.html"),
		"ciba_confirm":             parsePage("templates/layout.html", "templates/ciba_confirm.html"),
		"ciba_result":              parsePage("templates/layout.html", "templates/ciba_result.html"),
		"passwordless_link":        parsePage("templates/layout.html", "templates/passwordless_link.html"),
		"form_step":                parsePage("templates/layout.html", "templates/form_step.html"),
	}
	formPost   = parsePage("templates/form_post.html")
	formGet    = parsePage("templates/form_get.html")
	webMessage = parsePage("templates/web_message.html")
)

// Tenant is the branding and language of a hosted page.
type Tenant struct {
	// Advanced, when set by the login layer, may render the page as an ACUL
	// host page instead (Plan 44).
	Advanced AdvancedRenderer
	// ScreenContext is an optional authorized snapshot for advanced presentation.
	ScreenContext *ScreenView
	screenTenant  map[string]any

	Organization *store.Organization
	Captcha      *Captcha
	SupportEmail string
	SupportURL   string
	Name         string
	LogoURL      string
	PrimaryColor string
	L            *i18n.Localizer // nil renders English
	// HasClientName selects the login and signup subtitle that names the
	// application; without it the subtitle names only the tenant, so a
	// client ID is never shown to end users.
	HasClientName                           bool
	FaviconURL, FontURL, BackgroundImageURL string
	ThemeCSS                                template.CSS
	SocialButtonsTop                        bool
	config                                  *store.HostedLoginConfig
	renderContext                           context.Context
	Partials                                PartialSlots
	partialOrigins                          []string
	warnings                                *[]string
	// CustomDomain is the public custom domain of the request, or nil.
	CustomDomain *customdomain.PublicDomain
}

type PartialSlots struct{ FormContentStart, FormContentEnd, FormFooterStart, FormFooterEnd, SecondaryActionsStart, SecondaryActionsEnd template.HTML }

// ApplyPartials accepts only the output of the restricted partial renderer.
func ApplyPartials(t *Tenant, out hostedlogin.PartialOutput) {
	t.Partials = PartialSlots{template.HTML(out.Slots["form-content-start"]), template.HTML(out.Slots["form-content-end"]), template.HTML(out.Slots["form-footer-start"]), template.HTML(out.Slots["form-footer-end"]), template.HTML(out.Slots["secondary-actions-start"]), template.HTML(out.Slots["secondary-actions-end"])}
	t.partialOrigins = append([]string(nil), out.AssetOrigins...)
}

// TenantView builds the page branding and language for a tenant.
func TenantView(t *store.Tenant, l *i18n.Localizer) Tenant {
	name := t.FriendlyName
	if name == "" {
		name = t.Name
	}
	return Tenant{screenTenant: map[string]any{"name": t.Name, "friendly_name": t.FriendlyName, "logo_url": t.Branding.LogoURL, "enabled_locales": t.EnabledLocales}, SupportEmail: t.SupportEmail, SupportURL: t.SupportURL, Name: name, LogoURL: t.Branding.LogoURL, PrimaryColor: t.Branding.PrimaryColor, L: l}
}

// RequestTenant adds the request's hosted presentation snapshot. A malformed
// stored theme keeps the built-in presentation and original functional widget.
func RequestTenant(r *http.Request, t *store.Tenant, l *i18n.Localizer) Tenant {
	view := TenantView(t, l)
	view.CustomDomain = customdomain.PublicDomainFromContext(r.Context())
	c := hostedlogin.Configuration(r.Context())
	if c == nil || t.Reserved {
		return view
	}
	view.config = c
	view.renderContext = r.Context()
	theme, err := hostedlogin.ResolveTheme(c)
	if err != nil {
		slog.WarnContext(r.Context(), "hosted theme fallback", "tenant", t.ID)
		return view
	}
	view.LogoURL, view.PrimaryColor = theme.LogoURL, theme.PrimaryColor
	view.FaviconURL, view.FontURL, view.BackgroundImageURL = theme.FaviconURL, theme.FontURL, theme.BackgroundImageURL
	view.SocialButtonsTop = theme.SocialButtonsLayout == "top"
	view.ThemeCSS = template.CSS(theme.CSS()) // only fixed properties with typed, validated values
	return view
}

// WithOrganization applies only the organization's validated branding overrides.
func WithOrganization(view Tenant, org *store.Organization) Tenant {
	view.Organization = org
	if org == nil {
		return view
	}
	c := view.config
	if c == nil {
		c = &store.HostedLoginConfig{Branding: map[string]any{"logo_url": view.LogoURL, "colors": map[string]any{"primary": view.PrimaryColor}}}
	}
	theme, err := hostedlogin.ResolveTheme(c, hostedlogin.NewContext(org).Organization)
	if err != nil {
		return view
	}
	view.LogoURL, view.PrimaryColor = theme.LogoURL, theme.PrimaryColor
	view.FaviconURL, view.FontURL, view.BackgroundImageURL = theme.FaviconURL, theme.FontURL, theme.BackgroundImageURL
	view.SocialButtonsTop = theme.SocialButtonsLayout == "top"
	view.ThemeCSS = template.CSS(theme.CSS())
	return view
}

type LoginData struct {
	State, CSRF, Login string
	// Social are the federated connections offered as buttons; NoPassword
	// hides the username/password form (an application with no database
	// connection).
	Social         []SocialButton
	NoPassword     bool
	SignupURL      string // empty hides the signup link
	ForgotURL      string // empty hides the forgot-password link
	Error          string
	RedirectURI    string // the client's callback; its origin is allowed as form-action
	HostedRevision *int64
}

// SocialButton is one federated connection choice: Label is the display
// name (or the connection name). Icon is a validated HTTPS URL or a built-in
// same-origin provider asset; the translated label remains the accessible name.
type SocialButton struct {
	Connection, Label, Icon string
}

// WebAuthnData is public ceremony configuration; JSON encoding escapes HTML.
type WebAuthnData struct {
	Enrollment  string          `json:"enrollment,omitempty"`
	MFA         bool            `json:"mfa,omitempty"`
	Operation   string          `json:"operation,omitempty"`
	ChallengeID string          `json:"challenge_id"`
	PublicKey   json.RawMessage `json:"publicKey"`
	Mediation   string          `json:"mediation"`
}

type LoginStageData struct {
	Passkey *WebAuthnData
	LoginData
	Revision int64
}

func RenderLoginIdentifier(w http.ResponseWriter, status int, t Tenant, d LoginStageData) {
	render(w, status, "login_id", t, d, formActionFor(d.RedirectURI))
}
func RenderLoginPassword(w http.ResponseWriter, status int, t Tenant, d LoginStageData) {
	render(w, status, "login_password", t, d, formActionFor(d.RedirectURI))
}

type SignupData struct {
	EnrollmentKind, EnrollmentAction string
	Profile                          map[string]string
	Passkey                          *WebAuthnData
	EmailCodeEnabled                 bool
	PhoneEnabled                     bool
	PhoneNumber                      string
	State, CSRF, Email, Username     string
	RequiresUsername                 bool
	LoginURL                         string
	Error                            string
	RedirectURI                      string // the client's callback; its origin is allowed as form-action
	HostedRevision                   *int64
}

type page struct {
	Tenant         Tenant
	Nonce          string
	Data           any
	WebAuthnScript template.JS
}

func RenderLogin(w http.ResponseWriter, status int, t Tenant, d LoginData) {
	render(w, status, "login", t, d, formActionFor(d.RedirectURI))
}

func RenderSignup(w http.ResponseWriter, status int, t Tenant, d SignupData) {
	render(w, status, "signup", t, d, formActionFor(d.RedirectURI))
}

func RenderSignupStage(w http.ResponseWriter, status int, stage string, t Tenant, d SignupData) {
	render(w, status, stage, t, d, formActionFor(d.RedirectURI))
}

type errorData struct{ Message, Detail, Reference string }

func RenderError(w http.ResponseWriter, status int, t Tenant, message string) {
	RenderErrorDetail(w, status, t, message, "")
}

// RenderErrorReference shows message with reference, an ID the user can
// report (such as an Actions execution ID); an empty reference shows none.
func RenderErrorReference(w http.ResponseWriter, status int, t Tenant, message, reference string) {
	render(w, status, "error", t, errorData{Message: message, Reference: reference}, "'self'")
}

// RenderErrorDetail shows a localized message and an optional technical
// detail (OAuth error descriptions stay English).
func RenderErrorDetail(w http.ResponseWriter, status int, t Tenant, message, detail string) {
	render(w, status, "error", t, errorData{Message: message, Detail: detail}, "'self'")
}

// formActionFor returns the form-action source list for a page whose form
// submission ends in a redirect to redirectURI. Browsers apply form-action to
// the whole redirect chain, so the client's origin must be allowed or the
// final hop back to the application is blocked.
func formActionFor(redirectURI string) string {
	if o := origin(redirectURI); o != "'none'" {
		return "'self' " + o
	}
	if s := customScheme(redirectURI); s != "" {
		return "'self' " + s
	}
	return "'self'"
}

var (
	schemeSyntax = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)
	// Schemes that execute or expose content and must never become a
	// form-action source.
	dangerousSchemes = []string{"javascript", "data", "vbscript", "file", "blob", "about", "filesystem"}
)

// customScheme returns the "<scheme>:" CSP source for a native-app
// redirect_uri (RFC 8252 private-use scheme), or "" for http(s), relative
// or malformed URIs.
func customScheme(redirectURI string) string {
	i := strings.IndexByte(redirectURI, ':')
	if i <= 0 {
		return ""
	}
	s := redirectURI[:i]
	if !schemeSyntax.MatchString(s) || s == "http" || s == "https" || slices.Contains(dangerousSchemes, s) {
		return ""
	}
	return s + ":"
}

func render(w http.ResponseWriter, status int, name string, t Tenant, data any, formAction string) {
	t = WithOrganization(t, t.Organization)
	if t.L == nil {
		t.L = i18n.Default()
	}
	// An advanced (ACUL) rendering, when the login layer selected one for this
	// request, replaces the standard page (Plan 44).
	if t.Advanced != nil && t.Advanced(w, status, name, t, data) {
		return
	}
	nonce := newNonce()
	t.Partials = PartialSlots{
		template.HTML(hostedlogin.NonceStyles(string(t.Partials.FormContentStart), nonce)), template.HTML(hostedlogin.NonceStyles(string(t.Partials.FormContentEnd), nonce)),
		template.HTML(hostedlogin.NonceStyles(string(t.Partials.FormFooterStart), nonce)), template.HTML(hostedlogin.NonceStyles(string(t.Partials.FormFooterEnd), nonce)),
		template.HTML(hostedlogin.NonceStyles(string(t.Partials.SecondaryActionsStart), nonce)), template.HTML(hostedlogin.NonceStyles(string(t.Partials.SecondaryActionsEnd), nonce)),
	}
	var buf bytes.Buffer
	if err := pages[name].ExecuteTemplate(&buf, "layout", page{Tenant: t, Nonce: nonce, Data: data, WebAuthnScript: template.JS(webAuthnScript)}); err != nil {
		slog.Error("render page", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if buf.Len() > 512<<10 {
		t.L = t.L.WithoutCustom()
		buf.Reset()
		if err := pages[name].ExecuteTemplate(&buf, "layout", page{Tenant: t, Nonce: nonce, Data: data, WebAuthnScript: template.JS(webAuthnScript)}); err != nil || buf.Len() > 512<<10 {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		slog.Warn("hosted text fallback", "page", name)
		if t.warnings != nil {
			*t.warnings = append(*t.warnings, "Oversized custom text was replaced by built-in copy.")
		}
	}
	body := buf.String()
	imageOrigins := append([]string(nil), t.partialOrigins...)
	if d, ok := data.(OrganizationData); ok {
		for _, o := range d.Orgs {
			if o.Branding != nil && o.Branding.LogoURL != nil {
				if origin := hostedlogin.AssetOrigin(*o.Branding.LogoURL); origin != "" && !slices.Contains(imageOrigins, origin) {
					imageOrigins = append(imageOrigins, origin)
				}
			}
		}
	}
	if t.config != nil && t.config.Template != nil {
		_, head, hasHead := strings.Cut(body, "<head>")
		head, _, hasHeadEnd := strings.Cut(head, "</head>")
		_, widget, hasBody := strings.Cut(body, "<body>")
		widget, _, hasBodyEnd := strings.Cut(widget, "</body>")
		if hasHead && hasHeadEnd && hasBody && hasBodyEnd {
			if out, origins, err := applyPageTemplate(t, name, nonce, head, widget); err == nil {
				body = out
				for _, origin := range origins {
					if !slices.Contains(imageOrigins, origin) {
						imageOrigins = append(imageOrigins, origin)
					}
				}
			}
		}
	}
	setHeaders(w, nonce, "'none'", formAction)
	if t.config != nil || t.Organization != nil {
		for _, asset := range []string{t.LogoURL, t.FaviconURL, t.BackgroundImageURL} {
			if o := hostedlogin.AssetOrigin(asset); o != "" && !slices.Contains(imageOrigins, o) {
				imageOrigins = append(imageOrigins, o)
			}
		}
		// Keep configured pages restricted to the exact presentation assets,
		// including resolved remote icons from every social-button view model.
		var social []SocialButton
		switch d := data.(type) {
		case LoginData:
			social = d.Social
		case LoginStageData:
			social = d.Social
		case PasswordlessData:
			social = d.Social
		}
		for _, button := range social {
			if origin := hostedlogin.AssetOrigin(button.Icon); origin != "" && !slices.Contains(imageOrigins, origin) {
				imageOrigins = append(imageOrigins, origin)
			}
		}
		images := "'self'"
		if len(imageOrigins) > 0 {
			images += " " + strings.Join(imageOrigins, " ")
		}
		csp := strings.Replace(w.Header().Get("Content-Security-Policy"), "img-src 'self' https:", "img-src "+images, 1)
		if o := hostedlogin.AssetOrigin(t.FontURL); o != "" {
			csp += "; font-src " + o
		}
		w.Header().Set("Content-Security-Policy", csp)
	}
	captchaHeaders(w, t.Captcha)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// RenderFormPost writes the OAuth 2.0 Form Post Response Mode page in the
// language of l (nil renders English).
func RenderFormPost(w http.ResponseWriter, l *i18n.Localizer, action string, params url.Values) {
	if l == nil {
		l = i18n.Default()
	}
	nonce := newNonce()
	setHeaders(w, nonce, "'none'", origin(action))
	write(w, http.StatusOK, formPost, "form_post.html", map[string]any{"Action": action, "Params": params, "Nonce": nonce, "L": l})
}

// RenderFormGet hands a browser on to action with params by an
// auto-submitted GET form. A social choice is a form POST, and browsers apply
// the login page's form-action policy to its redirects; this page ends that
// navigation and allows only action's origin (Plan 24).
func RenderFormGet(w http.ResponseWriter, l *i18n.Localizer, action string, params url.Values) {
	if l == nil {
		l = i18n.Default()
	}
	nonce := newNonce()
	setHeaders(w, nonce, "'none'", origin(action))
	write(w, http.StatusOK, formGet, "form_get.html", map[string]any{"Action": action, "Params": params, "Nonce": nonce, "L": l})
}

// RenderWebMessage writes the Web Message Response Mode page, which posts
// the authorization response to targetOrigin from a popup or iframe.
func RenderWebMessage(w http.ResponseWriter, targetOrigin string, response map[string]string) {
	// The origin is used as a CSP source and as the postMessage target, so
	// only a strict scheme://host[:port] is accepted. Anything else (e.g. "*")
	// would leak the response or widen the CSP.
	if !validOrigin(targetOrigin) {
		slog.Error("refusing web_message: invalid target origin", "origin", targetOrigin)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce := newNonce()
	setHeaders(w, nonce, targetOrigin, "'none'")
	write(w, http.StatusOK, webMessage, "web_message.html", map[string]any{"Origin": targetOrigin, "Response": response, "Nonce": nonce})
}

func newNonce() string { return secrets.RandomString(22) }

func promptForPage(page string) (string, string) {
	if strings.HasPrefix(page, "mfa_") {
		return MFAScreen(page)
	}
	switch page {
	case "passkey-enrollment", "passkey-enrollment-local":
		return "passkeys", page
	case "login_id":
		return "login-id", "login-id"
	case "login_password":
		return "login-password", "login-password"
	case "reset_request":
		return "reset-password", "reset-password-request"
	case "reset_email_sent":
		return "reset-password", "reset-password-email"
	case "reset_password":
		return "reset-password", "reset-password"
	case "reset_success":
		return "reset-password", "reset-password-success"
	case "reset_error":
		return "reset-password", "reset-password-error"
	case "email_verification":
		return "email-verification", "email-verification-result"
	case "logout_confirm":
		return "logout", "logout"
	case "device_code":
		return "device-flow", "device-code-activation"
	case "device_confirm":
		return "device-flow", "device-code-confirmation"
	}
	return page, page
}

// setHeaders applies the shared security headers. frameAncestors is a CSP
// source ("'none'" or an origin); formAction likewise.
func setHeaders(w http.ResponseWriter, nonce, frameAncestors, formAction string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; "+
		"img-src 'self' https:; form-action "+formAction+"; frame-ancestors "+frameAncestors+"; base-uri 'none'")
	if frameAncestors == "'none'" {
		h.Set("X-Frame-Options", "DENY")
	}
}

func write(w http.ResponseWriter, status int, t *template.Template, name string, data any) {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		slog.Error("render page", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// origin returns scheme://host[:port] of u, or "'none'" if u is not an
// absolute URL with a valid origin.
func origin(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Scheme == "" || p.Host == "" {
		return "'none'"
	}
	o := p.Scheme + "://" + p.Host
	if !validOrigin(o) {
		return "'none'"
	}
	return o
}

var (
	dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$`)
	portNum  = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// validOrigin reports whether s is exactly http or https, followed by a DNS
// name, an IPv4 literal, or a bracketed IPv6 literal, with an optional port
// from 0 to 65535. Paths, queries, userinfo, wildcards and CSP delimiters are
// rejected.
func validOrigin(s string) bool {
	var rest string
	switch {
	case strings.HasPrefix(s, "https://"):
		rest = s[len("https://"):]
	case strings.HasPrefix(s, "http://"):
		rest = s[len("http://"):]
	default:
		return false
	}

	host, port := rest, ""
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return false
		}
		inner := rest[1:end]
		if ip := net.ParseIP(inner); ip == nil || !strings.Contains(inner, ":") {
			return false
		}
		host, port = rest[:end+1], rest[end+1:]
	} else if i := strings.IndexByte(rest, ':'); i >= 0 {
		host, port = rest[:i], rest[i:]
	}

	if port != "" {
		if !strings.HasPrefix(port, ":") || !portNum.MatchString(port[1:]) {
			return false
		}
		if n, err := strconv.Atoi(port[1:]); err != nil || n > 65535 {
			return false
		}
	}
	if strings.HasPrefix(host, "[") {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// RenderLoggedOut writes the page shown after a logout with nowhere to
// return to.
func RenderLoggedOut(w http.ResponseWriter, t Tenant) {
	render(w, http.StatusOK, "logged_out", t, nil, "'none'")
}

// LogoutConfirmData is the logout confirmation page.
type LogoutConfirmData struct {
	CSRF   string
	Fields url.Values // the logout request, posted again on confirmation
	// RedirectURI is where the browser goes after logout; its origin is
	// allowed as a form-action (D-0010).
	RedirectURI string
}

// RenderLogoutConfirm asks the user to confirm an RP-initiated logout.
func RenderLogoutConfirm(w http.ResponseWriter, t Tenant, d LogoutConfirmData) {
	render(w, http.StatusOK, "logout_confirm", t, d, formActionFor(d.RedirectURI))
}

// ResetRequestData is the forgot-password page (screen reset-password-request).
type ResetRequestData struct {
	PhoneEnabled       bool
	PhoneNumber        string
	CodeEntry          bool
	State, CSRF, Email string
	LoginURL           string
	RedirectURI        string // the client's callback; its origin is allowed as form-action
	Error              string
}

// ResetFormData is the new-password form (screen reset-password).
type ResetFormData struct {
	Ticket, CSRF string
	Error        string
	RedirectURI  string // validated Action result URL; its origin is allowed as form-action
}

// ResetErrorData is a localized reset-password-error screen.
type ResetErrorData struct {
	Title, Description string
}

// RenderResetRequest asks for the email address to send a reset link to.
func RenderResetRequest(w http.ResponseWriter, status int, t Tenant, d ResetRequestData) {
	render(w, status, "reset_request", t, d, formActionFor(d.RedirectURI))
}

// RenderResetEmailSent tells the user to check their email. It never says
// whether the address belongs to an account.
func RenderResetEmailSent(w http.ResponseWriter, t Tenant) {
	render(w, http.StatusOK, "reset_email_sent", t, nil, "'none'")
}

// RenderResetForm asks for the new password. The form posts back to this
// origin, where success renders or redirects to the validated Action result URL.
func RenderResetForm(w http.ResponseWriter, status int, t Tenant, d ResetFormData) {
	render(w, status, "reset_password", t, d, formActionFor(d.RedirectURI))
}

// RenderResetSuccess confirms the password change.
func RenderResetSuccess(w http.ResponseWriter, t Tenant) {
	render(w, http.StatusOK, "reset_success", t, nil, "'none'")
}

// RenderResetError explains why a reset link cannot be used.
func RenderResetError(w http.ResponseWriter, status int, t Tenant, d ResetErrorData) {
	render(w, status, "reset_error", t, d, "'none'")
}

// EmailVerificationData is the localized result of opening an email
// verification link.
type EmailVerificationData struct {
	Title, Description string
	Success            bool
}

// RenderEmailVerification shows the result of an email verification link.
func RenderEmailVerification(w http.ResponseWriter, status int, t Tenant, d EmailVerificationData) {
	render(w, status, "email_verification", t, d, "'none'")
}

// ConsentData is the consent or confirmation page of a transaction.
type ConsentData struct {
	State, CSRF    string
	Confirmation   bool
	ThirdParty     bool
	CallbackDomain string
	APIName        string
	Scopes         []string
	RedirectURI    string // its origin is allowed as form-action
	// Device marks a device flow: there is no callback domain to name.
	Device bool
}

// RenderConsent shows the consent or confirmation page of a transaction.
func RenderConsent(w http.ResponseWriter, status int, t Tenant, d ConsentData) {
	render(w, status, "consent", t, d, formActionFor(d.RedirectURI))
}

// DeviceCodeData is the device code entry page (screen
// device-code-activation). ErrorKey is a catalog key, or "" for no error.
type DeviceCodeData struct{ State, CSRF, UserCode, ErrorKey string }

// DeviceConfirmData is the device confirmation page (screen
// device-code-confirmation). UserCode is the formatted code. ClientName is
// shown outside the tenant's overridable text, so custom text cannot hide
// which application asks for access.
type DeviceConfirmData struct{ State, CSRF, UserCode, ClientName string }

// RenderDeviceCode asks for the code a device shows.
func RenderDeviceCode(w http.ResponseWriter, status int, t Tenant, d DeviceCodeData) {
	render(w, status, "device_code", t, d, "'self'")
}

// RenderDeviceConfirm asks the user to confirm the device's code.
func RenderDeviceConfirm(w http.ResponseWriter, t Tenant, d DeviceConfirmData) {
	render(w, http.StatusOK, "device_confirm", t, d, "'self'")
}

// CIBAConfirmData is the CIBA approval page (Plan 41c).
type CIBAConfirmData struct {
	State, CSRF, ClientName, BindingMessage string
	Scopes                                  []string
}

// RenderCIBAConfirm asks the user to approve a backchannel request.
func RenderCIBAConfirm(w http.ResponseWriter, t Tenant, d CIBAConfirmData) {
	render(w, http.StatusOK, "ciba_confirm", t, d, "'self'")
}

// RenderCIBAResult tells the user the request was approved or denied.
func RenderCIBAResult(w http.ResponseWriter, t Tenant, approved bool) {
	render(w, http.StatusOK, "ciba_result", t, struct{ Approved bool }{approved}, "'none'")
}

// RenderDeviceResult tells the user whether the device was given access.
func RenderDeviceResult(w http.ResponseWriter, t Tenant, allowed bool) {
	render(w, http.StatusOK, "device_result", t, allowed, "'none'")
}

// customDomainVars is the template context of a public custom domain: its
// name and metadata. Origin aliases, proofs, keys and certificates never
// appear; canonical hosts get an empty object.
func customDomainVars(pd *customdomain.PublicDomain) map[string]any {
	if pd == nil {
		return map[string]any{}
	}
	return map[string]any{"domain": pd.Domain, "domain_metadata": pd.Metadata}
}

type OrganizationData struct {
	Email, Name, Personal bool
	RedirectURI           string // validated callback; browsers check form-action across redirects
	State, CSRF, Error    string
	Revision              int64
	Orgs                  []store.Organization
}

func RenderOrganization(w http.ResponseWriter, status int, t Tenant, d OrganizationData, screen string) {
	render(w, status, screen, t, d, formActionFor(d.RedirectURI))
}

// PasswordlessLinkData is the magic-link confirmation page
// (login-passwordless-email-link text). The page posts the link token back
// so that link scanners, which only GET, never consume it (D-0060 P3).
// Identifier is the email address or phone number the sign-in is for.
type PasswordlessLinkData struct{ Code, StateToken, Identifier, RedirectURI string }

// RenderPasswordlessLink asks the user to confirm a magic-link sign-in.
func RenderPasswordlessLink(w http.ResponseWriter, t Tenant, d PasswordlessLinkData) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	render(w, http.StatusOK, "passwordless_link", t, d, formActionFor(d.RedirectURI))
}

// AdvancedRenderer renders page as an ACUL host page and reports whether it
// did; false means the standard page is rendered (Plan 44).
type AdvancedRenderer func(w http.ResponseWriter, status int, page string, t Tenant, data any) bool

// PageTemplate returns the tenant's Plan 22 page template as a function of
// the head and body fragments, or nil when the tenant has none.
func PageTemplate(t Tenant, page, nonce string) func(head, widget string) (string, error) {
	if t.config == nil || t.config.Template == nil {
		return nil
	}
	return func(head, widget string) (string, error) {
		out, _, err := applyPageTemplate(t, page, nonce, head, widget)
		return out, err
	}
}

// applyPageTemplate renders the tenant's page template around head and
// widget; on failure it logs, records the console warning and returns the
// error so the caller keeps its own page.
func applyPageTemplate(t Tenant, name, nonce, head, widget string) (string, []string, error) {
	ctx := t.renderContext
	if ctx == nil {
		ctx = context.Background()
	}
	prompt, screen := promptForPage(name)
	out, err := (hostedlogin.Renderer{}).Render(ctx, hostedlogin.RenderInput{Source: *t.config.Template, Head: head, Widget: widget, Nonce: nonce, Variables: map[string]any{
		"organization": hostedlogin.NewContext(t.Organization).Variables()["organization"],
		"application":  map[string]any{"name": t.L.ApplicationName()},
		"tenant":       map[string]any{"name": t.Name, "support_email": t.SupportEmail, "support_url": t.SupportURL},
		"prompt":       map[string]any{"name": prompt, "screen": map[string]any{"name": screen, "text": t.L.ScreenText(prompt, screen)}}, "locale": map[string]any{"language": t.L.Lang()},
		"branding":      map[string]any{"logo_url": t.LogoURL, "primary_color": t.PrimaryColor},
		"custom_domain": customDomainVars(t.CustomDomain),
		"transaction":   TransactionVariables(t),
	}})
	if err != nil {
		slog.WarnContext(ctx, "hosted template fallback", "tenant", t.config.TenantID)
		if t.warnings != nil {
			*t.warnings = append(*t.warnings, "The page template could not be rendered; the built-in page is shown.")
		}
		return "", nil, err
	}
	return out.HTML, out.AssetOrigins, nil
}

// TransactionVariables projects the admitted request host only. Canonical hosts
// have no custom domain; domain metadata and routing state remain private here.
func TransactionVariables(t Tenant) map[string]any {
	v := map[string]any{}
	if t.CustomDomain != nil {
		v["custom_domain"] = map[string]any{"domain": t.CustomDomain.Domain}
	}
	return v
}
