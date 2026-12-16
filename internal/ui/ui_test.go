package ui

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

var nonceAttr = regexp.MustCompile(`nonce="([^"]+)"`)

func checkNonce(t *testing.T, csp, body string) {
	t.Helper()
	m := nonceAttr.FindAllStringSubmatch(body, -1)
	if len(m) == 0 {
		t.Fatal("no nonce attribute in body")
	}
	for _, x := range m {
		if !strings.Contains(csp, "'nonce-"+x[1]+"'") {
			t.Fatalf("nonce %q not in CSP %q", x[1], csp)
		}
	}
}

func TestRenderLogin(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderLogin(rec, 200, Tenant{Name: "Acme", PrimaryColor: "#112233", LogoURL: "https://cdn.acme.test/l.png"}, LoginData{
		State: "st", CSRF: "cs", Login: `"><script>alert(1)</script>`, SignupURL: "/u/signup?state=st", Error: "Nope",
	})
	body, h := rec.Body.String(), rec.Header()
	for _, want := range []string{`name="state" value="st"`, `name="csrf" value="cs"`, `id="username"`, `id="password"`,
		`type="submit"`, "Acme", "#112233", "https://cdn.acme.test/l.png", "/u/signup?state=st", "Nope"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatal("login hint not escaped")
	}
	csp := h.Get("Content-Security-Policy")
	checkNonce(t, csp, body)
	nonce := nonceAttr.FindStringSubmatch(body)[1]
	wantCSP := "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; img-src 'self' https:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	if csp != wantCSP {
		t.Fatalf("CSP=%q want %q", csp, wantCSP)
	}

	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "form-action 'self'", "img-src 'self' https:"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "no-store" || h.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("headers = %v", h)
	}
}

// An error names the fields it concerns, and empty required fields are
// caught by the browser where they are.
func TestRenderLoginErrorIsTiedToFields(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderLogin(rec, 400, Tenant{Name: "Acme"}, LoginData{State: "st", CSRF: "cs", Error: "Nope"})
	body := rec.Body.String()
	if !strings.Contains(body, `<p id="za-error" class="alert" role="alert">Nope</p>`) {
		t.Fatal("error has no id")
	}
	for _, id := range []string{"username", "password"} {
		field := regexp.MustCompile(`<input id="` + id + `"[^>]*>`).FindString(body)
		if !strings.Contains(field, `aria-invalid="true"`) || !strings.Contains(field, `aria-describedby="za-error"`) {
			t.Errorf("%s = %s", id, field)
		}
	}
	if strings.Contains(body, "novalidate") {
		t.Error("login form skips the browser's required-field check")
	}

	rec = httptest.NewRecorder()
	RenderLogin(rec, 200, Tenant{Name: "Acme"}, LoginData{State: "st", CSRF: "cs"})
	if body := rec.Body.String(); strings.Contains(body, `aria-invalid="true"`) || strings.Contains(body, `id="za-error"`) {
		t.Error("fields marked invalid without an error")
	}
}

func TestRenderLoginWithoutSignup(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderLogin(rec, 200, Tenant{Name: "Acme"}, LoginData{State: "st", CSRF: "cs"})
	if strings.Contains(rec.Body.String(), "/u/signup") {
		t.Fatal("signup link shown without SignupURL")
	}
}

func TestRenderSignupAndError(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderSignup(rec, 400, Tenant{Name: "Acme"}, SignupData{State: "st", CSRF: "cs", Email: "a@b.test", RequiresUsername: true, LoginURL: "/u/login?state=st", Error: "Too short"})
	body := rec.Body.String()
	for _, want := range []string{`id="email"`, `id="username"`, `id="password"`, "Too short", "/u/login?state=st"} {
		if !strings.Contains(body, want) {
			t.Errorf("signup lacks %q", want)
		}
	}
	if rec.Code != 400 {
		t.Errorf("status %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	RenderError(rec, 400, Tenant{Name: "Acme"}, "Something <b>bad</b>")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "Something &lt;b&gt;bad&lt;/b&gt;") {
		t.Fatalf("error page = %d %s", rec.Code, rec.Body)
	}
}

func TestRenderFormPost(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderFormPost(rec, nil, "https://app.test/cb?x=1", url.Values{"code": {"abc"}, "state": {`"><x`}})
	body, csp := rec.Body.String(), rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{`method="post"`, `action="https://app.test/cb?x=1"`, `name="code" value="abc"`, `value="&#34;&gt;&lt;x"`} {
		if !strings.Contains(body, want) {
			t.Errorf("form_post lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, `value=""><x`) {
		t.Fatal("form_post value not escaped")
	}
	checkNonce(t, csp, body)
	if !strings.Contains(csp, "form-action https://app.test") {
		t.Errorf("CSP %q does not allow posting to the client", csp)
	}
}

func TestRenderWebMessage(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderWebMessage(rec, "https://app.test", map[string]string{"code": "abc", "state": "</script><script>alert(1)"})
	body, h := rec.Body.String(), rec.Header()
	if strings.Contains(body, "</script><script>alert(1)") {
		t.Fatal("response not escaped in script context")
	}
	// html/template escapes "/" inside JS strings, so match the host only.
	for _, want := range []string{"authorization_response", "postMessage", "app.test"} {
		if !strings.Contains(body, want) {
			t.Errorf("web_message lacks %q:\n%s", want, body)
		}
	}
	csp := h.Get("Content-Security-Policy")
	checkNonce(t, csp, body)
	if !strings.Contains(csp, "frame-ancestors https://app.test") || h.Get("X-Frame-Options") != "" {
		t.Errorf("web_message must be frameable by its origin only: csp=%q xfo=%q", csp, h.Get("X-Frame-Options"))
	}
}

func TestRenderWebMessageRefusesBadOrigins(t *testing.T) {
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	for _, bad := range []string{
		"*", "", "https://a.test https:", "https://a.test;script-src *", "https://a.test/path",
		"https://a.test;script-src", "https://a.test,*", "https://*", "javascript://x", "https://a.test:99999999",
	} {
		rec := httptest.NewRecorder()
		RenderWebMessage(rec, bad, map[string]string{"code": "abc"})
		body := rec.Body.String()
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("origin %q: status %d, want 500", bad, rec.Code)
		}
		if strings.Contains(body, "postMessage") {
			t.Errorf("origin %q: page rendered", bad)
		}
		if rec.Header().Get("Content-Security-Policy") != "" || rec.Header().Get("X-Frame-Options") != "" {
			t.Errorf("origin %q: security headers set on refused response", bad)
		}
	}
}

func TestRenderWebMessageAcceptsGoodOrigins(t *testing.T) {
	for _, good := range []string{"https://app.test", "http://localhost:3000", "https://[::1]:8443", "https://127.0.0.1:3443"} {
		rec := httptest.NewRecorder()
		RenderWebMessage(rec, good, map[string]string{"code": "abc"})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "postMessage") {
			t.Errorf("origin %q: status %d, want 200 with page", good, rec.Code)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors "+good) {
			t.Errorf("origin %q: CSP %q", good, csp)
		}
	}
}

func TestRenderLoginNeutralisesHostileStyleAndHref(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderLogin(rec, 200, Tenant{Name: "Acme", PrimaryColor: "red;}body{display:none}"}, LoginData{
		State: "st", CSRF: "cs", SignupURL: "javascript:alert(1)",
	})
	body := rec.Body.String()
	if strings.Contains(body, "red;}body{display:none}") {
		t.Fatal("hostile primary color emitted raw")
	}
	if !strings.Contains(body, "ZgotmplZ") {
		t.Error("hostile primary color not replaced with ZgotmplZ")
	}
	if strings.Contains(body, `href="javascript:alert(1)"`) {
		t.Fatal("javascript: signup URL emitted as href")
	}
}

func TestRenderFormPostRejectsBadActionOrigin(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderFormPost(rec, nil, "https://a.test;script-src/cb", url.Values{"code": {"abc"}})
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'none'") {
		t.Errorf("CSP %q does not refuse form-action for an invalid origin", csp)
	}
}

func TestFormPagesAllowRedirectOriginInFormAction(t *testing.T) {
	for redirect, want := range map[string]string{
		"https://app.test;script-src/cb":         "form-action 'self';",
		"https://app.test\r\nscript-src:evil/cb": "form-action 'self';",
		"https://app.test:3443/cb?x=1":           "form-action 'self' https://app.test:3443;",
		"com.example.app://cb":                   "form-action 'self' com.example.app:;",
		"com.example.app:/oauth2redirect":        "form-action 'self' com.example.app:;",
		"java script:foo":                        "form-action 'self';",
		"a;b:/x":                                 "form-action 'self';",
		"1abc:/x":                                "form-action 'self';",
		"javascript:alert(1)":                    "form-action 'self';",
		"":                                       "form-action 'self';",
	} {
		rec := httptest.NewRecorder()
		RenderLogin(rec, 200, Tenant{Name: "Acme"}, LoginData{State: "st", CSRF: "cs", RedirectURI: redirect})
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, want) {
			t.Errorf("login with redirect %q: CSP %q lacks %q", redirect, csp, want)
		}
		rec = httptest.NewRecorder()
		RenderSignup(rec, 200, Tenant{Name: "Acme"}, SignupData{State: "st", CSRF: "cs", RedirectURI: redirect})
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, want) {
			t.Errorf("signup with redirect %q: CSP %q lacks %q", redirect, csp, want)
		}
		for _, page := range []string{"mfa_otp_enroll", "mfa_otp_challenge", "mfa_email_challenge", "mfa_recovery_enroll", "mfa_recovery_challenge"} {
			rec = httptest.NewRecorder()
			RenderMFA(rec, 200, Tenant{Name: "Acme"}, page, MFAData{State: "st", CSRF: "cs", RedirectURI: redirect})
			if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, want) {
				t.Errorf("%s with redirect %q: CSP %q lacks %q", page, redirect, csp, want)
			}
		}

	}
}

func TestRenderLoggedOut(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderLoggedOut(rec, Tenant{Name: "Acme"})
	csp := rec.Header().Get("Content-Security-Policy")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "logged out") ||
		!strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "form-action 'none'") {
		t.Fatalf("logged-out page = %d %q %s", rec.Code, csp, rec.Body)
	}
}

func TestRenderLogoutConfirm(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderLogoutConfirm(rec, Tenant{Name: "Acme"}, LogoutConfirmData{
		CSRF:        "tok",
		Fields:      url.Values{"state": {`"><script>alert(1)</script>`}, "client_id": {"spa"}},
		RedirectURI: "https://app.acme.test/bye",
	})
	body, csp := rec.Body.String(), rec.Header().Get("Content-Security-Policy")
	if rec.Code != 200 || !strings.Contains(body, `name="csrf" value="tok"`) || !strings.Contains(body, `name="client_id" value="spa"`) ||
		strings.Contains(body, "<script>alert(1)") || !strings.Contains(csp, "form-action 'self' https://app.acme.test;") {
		t.Fatalf("confirmation page = %d %q\n%s", rec.Code, csp, body)
	}
}

func frenchTenant() *store.Tenant {
	return &store.Tenant{Name: "acme", EnabledLocales: []string{"en", "fr"}, CustomText: store.CustomText{
		"login": {"fr": {"login": {"title": "Connexion", "buttonText": "Continuer"}}},
	}}
}

func TestRenderLoginLocalized(t *testing.T) {
	tn := frenchTenant()
	rec := httptest.NewRecorder()
	RenderLogin(rec, 200, TenantView(tn, i18n.New(tn, "fr")), LoginData{State: "st", CSRF: "cs"})
	body := rec.Body.String()
	for _, want := range []string{`<html lang="fr" dir="ltr">`, "Connexion", "Continuer", "Adresse e-mail ou nom d"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
}

func TestRTLDirection(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderLoggedOut(rec, TenantView(&store.Tenant{Name: "acme"}, i18n.New(nil, "ar")))
	if !strings.Contains(rec.Body.String(), `<html lang="ar" dir="rtl">`) {
		t.Fatalf("body = %s", rec.Body)
	}
}

func TestCustomTextIsEscaped(t *testing.T) {
	tn := &store.Tenant{Name: `<b>acme</b>`, CustomText: store.CustomText{
		"login": {"en": {"login": {"title": `<script>alert(1)</script> ${companyName}`}}},
	}}
	rec := httptest.NewRecorder()
	RenderLogin(rec, 200, TenantView(tn, i18n.New(tn, "en")), LoginData{State: "st", CSRF: "cs"})
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)") || strings.Contains(body, "<b>acme</b>") {
		t.Fatalf("custom text or variable not escaped:\n%s", body)
	}
}

func TestRenderErrorDetail(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderErrorDetail(rec, 400, Tenant{Name: "Acme"}, "Localized message", "redirect_uri is not registered")
	body := rec.Body.String()
	if rec.Code != 400 || !strings.Contains(body, "Localized message") || !strings.Contains(body, "redirect_uri is not registered") {
		t.Fatalf("got %d %s", rec.Code, body)
	}
}

func TestLogoAltTextUsesScreenKeys(t *testing.T) {
	tn := &store.Tenant{Name: "acme", Branding: store.Branding{LogoURL: "https://cdn.acme.test/l.png"}, CustomText: store.CustomText{
		"login":  {"en": {"login": {"logoAltText": "Acme login logo", "forgotPasswordText": "IGNORED-AUTH0-KEY"}}},
		"signup": {"en": {"signup": {"logoAltText": "Acme signup logo"}}},
	}}
	view := TenantView(tn, i18n.New(tn, "en"))
	rec := httptest.NewRecorder()
	RenderLogin(rec, 200, view, LoginData{State: "st", CSRF: "cs"})
	if body := rec.Body.String(); !strings.Contains(body, `alt="Acme login logo"`) || strings.Contains(body, "IGNORED-AUTH0-KEY") {
		t.Errorf("login logo alt or ignored key wrong:\n%s", body)
	}
	rec = httptest.NewRecorder()
	RenderSignup(rec, 200, view, SignupData{State: "st", CSRF: "cs"})
	if !strings.Contains(rec.Body.String(), `alt="Acme signup logo"`) {
		t.Errorf("signup logo alt:\n%s", rec.Body)
	}
	// Other pages keep the layout default, the company name.
	rec = httptest.NewRecorder()
	RenderLoggedOut(rec, view)
	if !strings.Contains(rec.Body.String(), `alt="acme"`) {
		t.Errorf("default logo alt:\n%s", rec.Body)
	}
}

func TestSubtitleDependsOnClientName(t *testing.T) {
	tn := &store.Tenant{Name: "acme"}
	named := TenantView(tn, i18n.New(tn, "en").WithVar("clientName", "Shop"))
	named.HasClientName = true
	unnamed := TenantView(tn, i18n.New(tn, "en").WithVar("clientName", "spa-client-id"))
	for _, tc := range []struct {
		view       Tenant
		login, sig string
	}{
		{named, "Sign in to acme to continue to Shop.", "Sign up for acme to continue to Shop."},
		{unnamed, "Sign in to acme to continue.", "Sign up for acme to continue."},
	} {
		rec := httptest.NewRecorder()
		RenderLogin(rec, 200, tc.view, LoginData{State: "st", CSRF: "cs"})
		if body := rec.Body.String(); !strings.Contains(body, tc.login) || strings.Contains(body, "spa-client-id") {
			t.Errorf("login subtitle, want %q:\n%s", tc.login, body)
		}
		rec = httptest.NewRecorder()
		RenderSignup(rec, 200, tc.view, SignupData{State: "st", CSRF: "cs"})
		if body := rec.Body.String(); !strings.Contains(body, tc.sig) || strings.Contains(body, "spa-client-id") {
			t.Errorf("signup subtitle, want %q:\n%s", tc.sig, body)
		}
	}
}

func TestRenderConsent(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderConsent(rec, http.StatusOK, Tenant{Name: "Acme"}, ConsentData{
		State: "st", CSRF: "tok", ThirdParty: true, CallbackDomain: "partner.example", APIName: "Things API",
		Scopes: []string{"read:things", "<script>"}, RedirectURI: "https://partner.example/cb",
	})
	body := rec.Body.String()
	for _, want := range []string{`name="state" value="st"`, `name="csrf" value="tok"`, `value="accept"`, `value="decline"`,
		"read:things", "&lt;script&gt;", "partner.example", "Things API"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://partner.example") {
		t.Errorf("CSP = %q", csp)
	}
}

func TestRenderConsentConfirmation(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderConsent(rec, http.StatusOK, Tenant{Name: "Acme"}, ConsentData{State: "st", CSRF: "tok", Confirmation: true, CallbackDomain: "localhost"})
	body := rec.Body.String()
	if strings.Contains(body, "<ul") || !strings.Contains(body, "localhost") {
		t.Errorf("confirmation page: %s", body)
	}
}

// A third-party device application has no callback domain to name.
func TestRenderConsentDevice(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderConsent(rec, http.StatusOK, Tenant{Name: "Acme"}, ConsentData{State: "st", CSRF: "tok", ThirdParty: true, Device: true, Scopes: []string{"openid"}})
	body := rec.Body.String()
	l := i18n.Default()
	if !strings.Contains(body, l.T("zeroauthy.consent.externalDeviceApp")) || strings.Contains(body, "sent to") {
		t.Errorf("device consent page: %s", body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self';") {
		t.Errorf("CSP = %q", csp)
	}
}

func TestRenderDevicePages(t *testing.T) {
	l := i18n.Default()
	rec := httptest.NewRecorder()
	RenderDeviceCode(rec, http.StatusBadRequest, Tenant{Name: "Acme"}, DeviceCodeData{State: "st", CSRF: "tok", UserCode: "<x>", ErrorKey: i18n.KeyDeviceNoCode})
	body := rec.Body.String()
	for _, want := range []string{`name="state" value="st"`, `name="csrf" value="tok"`, `action="/activate"`, "&lt;x&gt;", l.T(i18n.KeyDeviceNoCode)} {
		if !strings.Contains(body, want) {
			t.Errorf("entry page lacks %q:\n%s", want, body)
		}
	}
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	RenderDeviceConfirm(rec, Tenant{Name: "Acme"}, DeviceConfirmData{State: "st", CSRF: "tok", UserCode: "BCDF-GHJK", ClientName: "<TV>"})
	body = rec.Body.String()
	for _, want := range []string{`name="state" value="st"`, `name="csrf" value="tok"`, `action="/device/confirmation"`, "BCDF-GHJK", `<strong class="client">&lt;TV&gt;</strong>`, `value="confirm"`, `value="cancel"`} {
		if !strings.Contains(body, want) {
			t.Errorf("confirm page lacks %q:\n%s", want, body)
		}
	}

	for allowed, key := range map[bool]string{true: "device-flow.device-code-activation-allowed.eventTitle", false: "device-flow.device-code-activation-denied.eventTitle"} {
		rec = httptest.NewRecorder()
		RenderDeviceResult(rec, Tenant{Name: "Acme"}, allowed)
		if !strings.Contains(rec.Body.String(), l.T(key)) || strings.Contains(rec.Body.String(), "<form") {
			t.Errorf("result page (allowed=%v): %s", allowed, rec.Body)
		}
	}
}

func TestRenderEmailVerification(t *testing.T) {
	rec := httptest.NewRecorder()
	RenderEmailVerification(rec, 200, Tenant{Name: "Acme"}, EmailVerificationData{Title: "Email Verified", Description: "<b>ok</b>", Success: true})
	body := rec.Body.String()
	if !strings.Contains(body, "Email Verified") || !strings.Contains(body, `role="status"`) || !strings.Contains(body, "&lt;b&gt;ok&lt;/b&gt;") {
		t.Fatalf("body = %s", body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'none'") {
		t.Errorf("csp = %q", csp)
	}
	rec = httptest.NewRecorder()
	RenderEmailVerification(rec, 400, Tenant{Name: "Acme"}, EmailVerificationData{Title: "Error", Description: "nope"})
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), `role="alert"`) {
		t.Fatalf("error page = %d %s", rec.Code, rec.Body)
	}
}

func TestTenantSupportLinks(t *testing.T) {
	tn := &store.Tenant{FriendlyName: `<b>Company</b>`, SupportEmail: `help@example.test`, SupportURL: `https://help.example.test/?q="<script>`}
	rec := httptest.NewRecorder()
	RenderLogin(rec, 200, TenantView(tn, nil), LoginData{})
	body := rec.Body.String()
	if !strings.Contains(body, `href="mailto:help@example.test"`) || !strings.Contains(body, `href="https://help.example.test/`) || strings.Contains(body, `<b>Company</b>`) || strings.Contains(body, `<script>`) {
		t.Fatalf("unsafe or missing links: %s", body)
	}
	tn.SupportURL = `javascript:alert(1)`
	rec = httptest.NewRecorder()
	RenderLogin(rec, 200, TenantView(tn, nil), LoginData{})
	if strings.Contains(rec.Body.String(), `href="javascript:`) {
		t.Fatal("executable support link")
	}
}
