package ui

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSocialIconCSPPreservesConfiguredOriginNarrowing(t *testing.T) {
	for _, icon := range []string{"", "/u/assets/providers/github.svg?v=abc123", "https://cdn.example/x.png"} {
		for _, page := range []string{"login", "login_id", "passwordless_identifier"} {
			t.Run(page+"/"+icon, func(t *testing.T) {
				view := brandedView(t, `<html><head>{% auth0:head %}</head><body>{% auth0:widget %}</body></html>`)
				var social []SocialButton
				if icon != "" {
					social = []SocialButton{{Connection: "github", Label: "GitHub", Icon: icon}}
				}
				var data any
				switch page {
				case "login":
					data = LoginData{Social: social}
				case "login_id":
					data = LoginStageData{LoginData: LoginData{Social: social}}
				case "passwordless_identifier":
					data = PasswordlessData{Social: social}
				}
				w := httptest.NewRecorder()
				render(w, 200, page, view, data, "'self'")
				if w.Code != 200 {
					t.Fatalf("render status=%d", w.Code)
				}
				want := "img-src 'self' https://assets.test"
				if icon == "https://cdn.example/x.png" {
					want += " https://cdn.example"
				}
				if got := imageDirective(t, w.Header().Get("Content-Security-Policy")); got != want {
					t.Fatalf("image policy=%q, want %q", got, want)
				}
			})
		}
	}
}

func TestSocialIconCSPDefaultAllowsSelfAndHTTPS(t *testing.T) {
	w := httptest.NewRecorder()
	RenderLogin(w, 200, Tenant{}, LoginData{})
	if got := imageDirective(t, w.Header().Get("Content-Security-Policy")); got != "img-src 'self' https:" {
		t.Fatalf("default image policy=%q", got)
	}
}

func imageDirective(t *testing.T, csp string) string {
	t.Helper()
	for _, directive := range strings.Split(csp, ";") {
		if strings.HasPrefix(strings.TrimSpace(directive), "img-src ") {
			return strings.TrimSpace(directive)
		}
	}
	t.Fatal("missing img-src directive")
	return ""
}
