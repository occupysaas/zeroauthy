package ui

import (
	"github.com/zeroauthy/zeroauthy/internal/hostedlogin"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSocialButtonsLayout(t *testing.T) {
	for _, layout := range []string{"", "top", "bottom"} {
		t.Run(layout, func(t *testing.T) {
			cfg := &store.HostedLoginConfig{DefaultThemeID: "theme", Themes: map[string]map[string]any{"theme": {"widget": map[string]any{}}}}
			if layout != "" {
				cfg.Themes["theme"]["widget"].(map[string]any)["social_buttons_layout"] = layout
			}
			req := httptest.NewRequest("GET", "https://tenant.test/u/login", nil)
			req = req.WithContext(hostedlogin.WithConfiguration(req.Context(), cfg))
			view := RequestTenant(req, &store.Tenant{Name: "Tenant"}, i18n.Default())
			data := LoginData{State: "state", CSRF: "csrf", Social: []SocialButton{{Connection: "social", Label: "Provider"}}}
			for _, identifier := range []bool{false, true} {
				w := httptest.NewRecorder()
				if identifier {
					RenderLoginIdentifier(w, 200, view, LoginStageData{LoginData: data})
				} else {
					RenderLogin(w, 200, view, data)
				}
				body := w.Body.String()
				button, field := strings.Index(body, `value="social"`), strings.Index(body, `<label for="username">`)
				if button < 0 || field < 0 || (button < field) != (layout == "top") || strings.Count(body, `value="social"`) != 1 {
					t.Fatalf("layout %q identifier=%v positions=%d,%d", layout, identifier, button, field)
				}
			}
		})
	}
}

func TestSecondaryActionSlots(t *testing.T) {
	for _, screen := range []string{"login", "login-id", "login-password", "signup"} {
		t.Run(screen, func(t *testing.T) {
			cfg := &store.HostedLoginConfig{Partials: map[string]map[string]map[string]string{screen: {screen: {"secondary-actions-start": `<p>SECONDARY_START</p>`, "secondary-actions-end": `<p>SECONDARY_END</p>`}}}}
			preview, err := Preview(t.Context(), cfg, screen, "en")
			if err != nil {
				t.Fatal(err)
			}
			start, end := strings.Index(preview.HTML, "SECONDARY_START"), strings.Index(preview.HTML, "SECONDARY_END")
			if start < 0 || end <= start {
				t.Fatalf("slots missing: %s", preview.HTML)
			}
		})
	}
}

func TestSecondarySlotsStylesAndAssets(t *testing.T) {
	slots := map[string]string{"secondary-actions-start": `<style>.za-decoration { color: #123456; }</style><img src="https://images.example.test/logo.png" alt="Extra"><p>{{ transaction.custom_domain.domain }}</p>`}
	out, err := hostedlogin.RenderPartials(t.Context(), slots, map[string]any{"transaction": map[string]any{"custom_domain": map[string]any{"domain": "<id.example.test>"}}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	view := Tenant{Name: "Tenant", config: &store.HostedLoginConfig{}}
	ApplyPartials(&view, out)
	w := httptest.NewRecorder()
	RenderLogin(w, 200, view, LoginData{})
	body, csp := w.Body.String(), w.Header().Get("Content-Security-Policy")
	if !strings.Contains(body, "&lt;id.example.test&gt;") || !strings.Contains(csp, "https://images.example.test") {
		t.Fatalf("secondary output or CSP missing")
	}
	for _, part := range strings.Split(body, `<style nonce="`)[1:] {
		nonce, _, _ := strings.Cut(part, `"`)
		if !strings.Contains(csp, "'nonce-"+nonce+"'") {
			t.Fatal("secondary style nonce missing from CSP")
		}
	}
}
