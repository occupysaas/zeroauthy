package acul

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

// These snapshots exercise the standard page data adapters, not synthetic
// independently assembled ACUL-only page models.
func TestContextSnapshots(t *testing.T) {
	for _, tc := range []struct {
		page string
		data any
	}{
		{"login_id", ui.LoginStageData{LoginData: ui.LoginData{State: "state", SignupURL: "/u/signup", ForgotURL: "/u/reset-password/request"}}},
		{"login_password", ui.LoginStageData{LoginData: ui.LoginData{State: "state", Login: "person@example.test"}}},
		{"signup", ui.SignupData{State: "state", Email: "person@example.test", LoginURL: "/u/login"}},
		{"mfa_otp_challenge", ui.MFAData{State: "state", AllowRemember: true, AnotherURL: "/u/mfa"}},
		{"reset_password", ui.ResetFormData{Ticket: "ticket"}},
		{"consent", ui.ConsentData{State: "state", Scopes: []string{"openid", "profile"}}},
		{"organization-selection", ui.OrganizationData{State: "state", Name: true, Email: true}},
	} {
		t.Run(tc.page, func(t *testing.T) {
			v := ui.NewScreenView(tc.page, ui.Tenant{Name: "Example", L: i18n.Default()}, tc.data)
			ctx, err := BuildContext(v, &Config{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.MarshalIndent(ctx, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile("testdata/context-" + tc.page + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(string(got)) != strings.TrimSpace(string(want)) {
				t.Fatalf("context snapshot:\n%s", got)
			}
			// Each opt-in is compared to a hand-authored overlay, for every
			// family, so an item cannot silently drag another optional field in.
			for item, overlay := range readOptionalSnapshots(t) {
				t.Run(item, func(t *testing.T) {
					input := withContextOptions(v)
					actual, err := BuildContext(input, &Config{Context: []string{item}})
					if err != nil {
						t.Fatal(err)
					}
					var expected map[string]any
					if err := json.Unmarshal(want, &expected); err != nil {
						t.Fatal(err)
					}
					expected["client"] = map[string]any{"id": "client", "name": "App"}
					expected["organization"] = map[string]any{"id": "org", "name": "example"}
					expected["user"] = map[string]any{"id": "user", "email": "person@example.test"}
					mergeSnapshot(expected, overlay)
					if !reflect.DeepEqual(actual, expected) {
						a, _ := json.MarshalIndent(actual, "", "  ")
						e, _ := json.MarshalIndent(expected, "", "  ")
						t.Fatalf("got:\n%s\nwant:\n%s", a, e)
					}
				})
			}

		})
	}
}
func TestContextOptIn(t *testing.T) {
	v := ui.NewScreenView("login_password", ui.Tenant{Name: "Example"}, ui.LoginStageData{LoginData: ui.LoginData{State: "state"}})
	v = withContextOptions(v)
	baseline, err := BuildContext(v, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(baseline)
	if strings.Contains(string(b), "metadata") || strings.Contains(string(b), "untrusted_data") || strings.Contains(string(b), "logo_uri") || strings.Contains(string(b), "never") {
		t.Fatalf("unexpected optional data: %s", b)
	}
	items := append(append([]string{}, contextStatic...), "client.metadata.brand", "organization.metadata.brand", "transaction.custom_domain.domain_metadata.brand", "user.user_metadata.color", "user.app_metadata.role", "untrusted_data.authorization_params.ext-brand")
	for _, item := range items {
		t.Run(item, func(t *testing.T) {
			ctx, err := BuildContext(v, &Config{Context: []string{item}})
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(ctx)
			if strings.Contains(string(b), "never") || strings.Contains(string(b), "hidden") {
				t.Fatalf("secret or unselected field: %s", b)
			}
			if item != "experiment" && lookup(ctx, strings.Split(item, ".")) == nil {
				t.Fatalf("missing configured item %s: %s", item, b)
			}
		})
	}
	ctx, err := BuildContext(v, &Config{Context: items})
	if err != nil {
		t.Fatal(err)
	}
	// The returned tree must not alias presentation data or mutate future pages.
	ctx["client"].(map[string]any)["name"] = "changed"
	if v.Client["name"] != "App" {
		t.Fatal("context aliases input")
	}
}
func lookup(m map[string]any, path []string) any {
	var v any = m
	for _, k := range path {
		x, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = x[k]
	}
	return v
}
func TestContextEscaping(t *testing.T) {
	dangerous := "</script><script>alert(1)</script><!--\u2028\u2029&"
	v := ui.NewScreenView("login", ui.Tenant{Name: "Example"}, ui.LoginData{})
	v.Client = map[string]any{"id": "client", "name": dangerous}
	v.User = map[string]any{"id": "user", "user_metadata": map[string]any{"color": dangerous}}
	ctx, err := BuildContext(v, &Config{Context: []string{"user.user_metadata.color"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := MarshalContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"<", ">", "&", "\u2028", "\u2029"} {
		if strings.Contains(string(b), s) {
			t.Fatalf("active character %q in %s", s, b)
		}
	}
	var round map[string]any
	if err := json.Unmarshal(b, &round); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ctx, round) {
		t.Fatal("escaping changed values")
	}
}
func TestContextErrors(t *testing.T) {
	for _, lang := range []string{"en", "fr"} {
		l := i18n.New(nil, lang)
		v := ui.NewScreenView("login_password", ui.Tenant{L: l}, ui.LoginStageData{LoginData: ui.LoginData{Error: l.T(i18n.KeyWrongCredentials)}})
		ctx, err := BuildContext(v, &Config{})
		if err != nil {
			t.Fatal(err)
		}
		errors := ctx["transaction"].(map[string]any)["errors"].([]any)
		if errors[0].(map[string]any)["code"] != "wrong-credentials" {
			t.Fatalf("wrong code: %v", errors)
		}
	}
}
func TestContextRejectsInvalidValues(t *testing.T) {
	v := ui.NewScreenView("login", ui.Tenant{}, ui.LoginData{})
	v.Data["bad"] = make(chan int)
	if _, err := BuildContext(v, &Config{}); err == nil {
		t.Fatal("non-JSON data accepted")
	}
	if _, err := MarshalContext(map[string]any{"huge": strings.Repeat("a", 512<<10)}); err == nil {
		t.Fatal("oversized context accepted")
	}
}

func TestContextConnectionProjection(t *testing.T) {
	v := ui.NewScreenView("login", ui.Tenant{}, ui.LoginData{})
	v.Connection = map[string]any{"name": "Database", "strategy": "auth0", "configuration": "never", "options": map[string]any{"client_secret": "never", "signup_enabled": true, "validation": map[string]any{"username": map[string]any{"min_length": 3, "max_length": 50, "secret": "never"}}, "authentication_methods": map[string]any{"password": map[string]any{"enabled": true, "policy": "good", "min_length": 8, "secret": "never"}}}}
	v.AlternateConnections = []map[string]any{{"name": "Social", "strategy": "google-oauth2", "metadata": map[string]any{"secret": "never"}}}
	ctx, err := BuildContext(v, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ctx)
	if strings.Contains(string(b), "never") || !strings.Contains(string(b), `"min_length":8`) || !strings.Contains(string(b), `"strategy":"google-oauth2"`) {
		t.Fatalf("projection: %s", b)
	}
}
func TestContextInvalidOptIn(t *testing.T) {
	v := ui.NewScreenView("login", ui.Tenant{}, ui.LoginData{})
	v.Client = map[string]any{"client_secret": "never"}
	if _, err := BuildContext(v, &Config{Context: []string{"client.client_secret"}}); err == nil {
		t.Fatal("invalid config widened projection")
	}
}

func withContextOptions(v ui.ScreenView) ui.ScreenView {
	v.Client = map[string]any{"id": "client", "name": "App", "logo_uri": "https://img.test/logo", "description": "App description", "metadata": map[string]any{"brand": "blue", "private": "hidden"}, "client_secret": "never"}
	v.Organization = map[string]any{"id": "org", "name": "example", "display_name": "Example", "branding": map[string]any{"logo_url": "https://img.test/org"}, "metadata": map[string]any{"brand": "blue"}}
	v.User = map[string]any{"id": "user", "email": "person@example.test", "user_metadata": map[string]any{"color": "blue", "private": "hidden"}, "app_metadata": map[string]any{"role": "reader"}, "organizations": []any{map[string]any{"id": "org", "name": "example", "secret": "never"}}, "password_hash": "never"}
	v.Tenant = map[string]any{"name": "example", "friendly_name": "Example", "logo_url": "https://img.test/tenant", "enabled_locales": []string{"en"}}
	v.Texts = map[string]string{"title": "Welcome"}
	v.Branding = map[string]any{"settings": map[string]any{"logo_url": "https://img.test/logo"}, "themes": map[string]any{"default": map[string]any{"colors": map[string]any{"primary": "blue"}}}}
	v.CountryCodes = map[string]any{"available": []any{map[string]any{"code": "US", "label": "United States", "dial_code": "+1"}}}
	v.CustomDomain = map[string]any{"domain": "login.example.test", "domain_metadata": map[string]any{"brand": "blue"}}
	v.AuthorizationParams = map[string]string{"login_hint": "person@example.test", "screen_hint": "signup", "ui_locales": "en", "ext-brand": "blue", "client_secret": "never"}
	v.SubmittedFormData = map[string]any{"username": "person@example.test", "password": "never", "code": "never", "csrf": "never", "access_token": "never", "ulp_color": "blue"}

	return v
}

func readOptionalSnapshots(t *testing.T) map[string]map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/context-options.json")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
func mergeSnapshot(dst, src map[string]any) {
	for k, v := range src {
		if m, ok := v.(map[string]any); ok {
			d, ok := dst[k].(map[string]any)
			if !ok {
				d = map[string]any{}
				dst[k] = d
			}
			mergeSnapshot(d, m)
		} else {
			dst[k] = v
		}
	}
}

func TestSocialConnectionIconContext(t *testing.T) {
	for _, preserve := range []bool{false, true} {
		tenant := ui.Tenant{}
		if preserve {
			tenant.ScreenContext = &ui.ScreenView{AlternateConnections: []map[string]any{{"name": "google", "strategy": "google-oauth2", "options": map[string]any{"client_secret": "never"}}}}
		}
		v := ui.NewScreenView("login", tenant, ui.LoginData{Social: []ui.SocialButton{{Connection: "google", Label: "Google", Icon: "/u/assets/providers/google-oauth2.svg?v=abc123"}}})
		ctx, err := BuildContext(v, &Config{})
		if err != nil {
			t.Fatal(err)
		}
		connections := ctx["transaction"].(map[string]any)["alternate_connections"].([]any)
		options, ok := connections[0].(map[string]any)["options"].(map[string]any)
		if !ok || options["icon_url"] != "/u/assets/providers/google-oauth2.svg?v=abc123" {
			t.Fatalf("icon missing: %+v", connections)
		}
		b, _ := json.Marshal(ctx)
		if strings.Contains(string(b), "never") {
			t.Fatal("secret leaked")
		}
	}
}
