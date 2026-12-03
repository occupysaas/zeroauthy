package ui

import (
	"encoding/base64"
	"maps"
	"net/url"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/hostedlogin"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
)

// ScreenView is the public presentation snapshot of an already-authorized
// standard page. It performs no lookups and grants no access. Optional records
// are populated by the caller from the same authorized flow used by the page.
// ACUL projects an explicit allowlist from these maps; never marshal ScreenView
// itself into a hosted page. In particular, metadata requires configuration.
type ScreenView struct {
	Prompt, Screen, State, Locale      string
	Client, Organization, Tenant, User map[string]any
	Connection                         map[string]any
	AlternateConnections               []map[string]any
	Links                              map[string]string
	Data                               map[string]any
	Texts                              map[string]string
	Captcha                            *Captcha
	Errors                             []ScreenError
	SubmittedFormData                  map[string]any
	AuthorizationParams                map[string]string
	Branding, CustomDomain             map[string]any
	CountryCodes                       any
}
type ScreenError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
}

// NewScreenView adapts each standard render model to the SDK wire names.
// Source for field names: auth0/universal-login auth0-acul-js-v1.11.0,
// packages/auth0-acul-js/src/interfaces/models/*.ts and interfaces/screens/*.ts.
// No SDK implementation code is used here. CSRF, hashes, cookies and submitted
// passwords/OTP values are deliberately not copied from page data.
func NewScreenView(page string, t Tenant, data any) ScreenView {
	v := ScreenView{}
	if t.ScreenContext != nil {
		v = *t.ScreenContext
	}
	v.Prompt, v.Screen = promptForPage(page)
	v.Locale = t.L.Lang()
	v.Links = map[string]string{}
	v.Data = map[string]any{}
	v.Captcha = t.Captcha
	v.Tenant = t.screenTenant
	if v.Tenant == nil {
		v.Tenant = map[string]any{"name": t.Name, "friendly_name": t.Name, "logo_url": t.LogoURL, "enabled_locales": []string{"en"}}
	}
	if v.Client == nil {
		v.Client = map[string]any{"id": "", "name": t.L.ApplicationName()}
	}
	if t.Organization != nil {
		v.Organization = hostedlogin.NewContext(t.Organization).Variables()["organization"].(map[string]any)
	}
	v.CustomDomain = customDomainVars(t.CustomDomain)
	if t.config != nil {
		v.Branding = map[string]any{"settings": t.config.Branding}
		if theme := t.config.Themes[t.config.DefaultThemeID]; theme != nil {
			v.Branding["themes"] = map[string]any{"default": theme}
		}
	}
	if v.Branding == nil {
		v.Branding = map[string]any{"settings": map[string]any{"logo_url": t.LogoURL, "colors": map[string]any{"primary": t.PrimaryColor}}}
	}
	var message string
	login := func(d LoginData) {
		v.State = d.State
		message = d.Error
		v.Data["username"] = d.Login
		putLink(v.Links, "signup", d.SignupURL)
		putLink(v.Links, "reset_password", d.ForgotURL)
		// Preserve the caller's authorized connection snapshot and add only the
		// resolved presentation icon. Copy maps before updating the snapshot.
		connections := append([]map[string]any(nil), v.AlternateConnections...)
		for _, b := range d.Social {
			index := -1
			for i, conn := range connections {
				if conn["name"] == b.Connection {
					index = i
					break
				}
			}
			if index < 0 {
				connections = append(connections, map[string]any{"name": b.Connection})
				index = len(connections) - 1
			}
			conn := maps.Clone(connections[index])
			opts, _ := conn["options"].(map[string]any)
			opts = maps.Clone(opts)
			if opts == nil {
				opts = map[string]any{}
			}
			if b.Icon != "" {
				opts["icon_url"] = b.Icon
			}
			if len(opts) > 0 {
				conn["options"] = opts
			}
			connections[index] = conn
		}
		v.AlternateConnections = connections
	}
	passkey := func(d *WebAuthnData) {
		if d != nil {
			v.Data["passkey"] = map[string]any{"public_key": d.PublicKey}
		}
	}
	switch d := data.(type) {
	case LoginData:
		login(d)
	case LoginStageData:
		login(d.LoginData)
		passkey(d.Passkey)
		if page == "login_password" {
			putLink(v.Links, "edit_identifier", "/u/login?"+url.Values{"state": {v.State}}.Encode())
		}
	case SignupData:
		v.State = d.State
		message = d.Error
		v.Data["email"] = d.Email
		v.Data["username"] = d.Username
		v.Data["phone_number"] = d.PhoneNumber
		putLink(v.Links, "login", d.LoginURL)
		passkey(d.Passkey)
	case PasswordlessData:
		v.Prompt = "login-passwordless"
		v.Screen = "login-passwordless-email-code"
		if d.SMS {
			v.Screen = "login-passwordless-sms-otp"
		}
		v.State = d.State
		message = d.Error
		v.Data["username"] = d.Identifier
	case MFAData:
		v.Prompt, v.Screen = MFAScreen(page)
		if d.WebAuthnPrompt != "" {
			v.Prompt = d.WebAuthnPrompt
		}
		if d.WebAuthnScreen != "" {
			v.Screen = d.WebAuthnScreen
		}
		v.State = d.State
		message = d.Error
		putLink(v.Links, "try_another_method", d.AnotherURL)
		v.Data["showRememberDevice"] = d.AllowRemember
		if d.PhoneNumber != "" {
			v.Data["phoneNumber"] = d.PhoneNumber
		}
		if len(d.PhoneMethods) > 0 {
			v.Data["phone_methods"] = d.PhoneMethods
		}
		if len(d.Options) > 0 {
			options := []map[string]any{}
			for _, o := range d.Options {
				options = append(options, map[string]any{"type": o.Factor, "name": o.Label})
			}
			v.Data["options"] = options
		}
		if v.Screen == "mfa-otp-enrollment-qr" && d.QR != "" {
			v.Data["qr_code"] = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(d.QR))
		}
		if v.Screen == "mfa-otp-enrollment-code" {
			v.Data["text_code"] = d.Secret
		}
		if v.Screen == "mfa-recovery-code-enrollment" {
			v.Data["textCode"] = d.RecoveryCode
		}
		passkey(d.Passkey)
	case ResetRequestData:
		v.State = d.State
		message = d.Error
		v.Data["email"] = d.Email
		v.Data["phone_number"] = d.PhoneNumber
		putLink(v.Links, "back_to_login", d.LoginURL)
	case ResetFormData:
		v.State = d.Ticket
		message = d.Error
	case ResetErrorData:
		v.Data["title"] = d.Title
		v.Data["description"] = d.Description
	case EmailVerificationData:
		v.Data["success"] = d.Success
		v.Data["title"] = d.Title
		v.Data["description"] = d.Description
	case ConsentData:
		v.State = d.State
		scopes := []map[string]any{}
		for _, s := range d.Scopes {
			scopes = append(scopes, map[string]any{"value": s})
		}
		v.Data["scopes"] = scopes
		v.Data["hideScopes"] = len(d.Scopes) == 0
	case DeviceCodeData:
		v.State = d.State
		v.Data["text_code"] = d.UserCode
		if d.ErrorKey != "" {
			message = t.L.T(d.ErrorKey)
		}
	case DeviceConfirmData:
		v.State = d.State
		v.Data["text_code"] = d.UserCode
	case OrganizationData:
		v.Prompt = "organizations"
		v.State = d.State
		message = d.Error
		v.Data["show_organization_name"] = d.Name
		v.Data["show_email"] = d.Email
		v.Data["show_personal_account"] = d.Personal
		if len(d.Orgs) > 0 {
			orgs := []any{}
			for i := range d.Orgs {
				orgs = append(orgs, hostedlogin.NewContext(&d.Orgs[i]).Variables()["organization"])
			}
			v.Data["organizations"] = orgs
		}
	case LogoutConfirmData: // request parameters and CSRF are not public context
	case bool:
		if page == "device_result" {
			v.Prompt = "device-flow"
			v.Screen = "device-code-activation-denied"
			if d {
				v.Screen = "device-code-activation-allowed"
			}
		}
	}
	if page == "logged_out" {
		v.Prompt = "logout"
		v.Screen = "logout-complete"
	}
	if page == "passkey-enrollment" || page == "passkey-enrollment-local" {
		v.Prompt = "passkeys"
	}
	v.Texts = t.L.ScreenText(v.Prompt, v.Screen)
	if message != "" {
		v.Errors = []ScreenError{screenError(t.L, v.Prompt, v.Screen, message)}
	}
	return v
}
func putLink(m map[string]string, k, v string) {
	if v != "" {
		m[k] = v
	}
}

// Standard handlers currently pass localized messages. Prefer their stable
// error keys, then screen-local error keys; unknown messages retain a stable
// generic code. Callers with an explicit key can populate ScreenView.Errors.
func screenError(l *i18n.Localizer, prompt, screen, message string) ScreenError {
	keys := []string{i18n.KeyWrongCredentials, i18n.KeyUserBlocked, i18n.KeyPasswordChangeRequired, i18n.KeyInvalidIdentifier, i18n.KeyEmailInUse, i18n.KeyInvalidUsername, i18n.KeyTooManyAttempts, i18n.KeyHostedFormChanged, i18n.KeyHostedFieldsInvalid}
	for _, k := range i18n.EnglishKeys() {
		if strings.HasPrefix(k, prompt+"."+screen+".") {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		if l.T(k) == message {
			parts := strings.SplitN(k, ".", 3)
			if len(parts) == 3 {
				return ScreenError{Code: parts[2], Message: message}
			}
		}
	}
	return ScreenError{Code: "invalid-request", Message: message}
}
