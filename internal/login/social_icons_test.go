package login

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

func TestIconForPrefersValidIconURL(t *testing.T) {
	for _, tc := range []struct {
		strategy string
		icon     any
		want     string
	}{
		{"google-oauth2", "https://cdn.example/x.png", "https://cdn.example/x.png"},
		{"google-oauth2", "http://cdn.example/x.png", "/u/assets/providers/google-oauth2.svg?v=abc123"},
		{"google-oauth2", "javascript:alert(1)", "/u/assets/providers/google-oauth2.svg?v=abc123"},
		{"google-oauth2", "//cdn.example/x.png", "/u/assets/providers/google-oauth2.svg?v=abc123"},
		{"google-oauth2", "not a url", "/u/assets/providers/google-oauth2.svg?v=abc123"},
		{"google-oauth2", "https:opaque", "/u/assets/providers/google-oauth2.svg?v=abc123"},
		{"google-oauth2", "https:///x.png", "/u/assets/providers/google-oauth2.svg?v=abc123"},
		{"google-oauth2", 42, "/u/assets/providers/google-oauth2.svg?v=abc123"},
		{"google-oauth2", nil, "/u/assets/providers/google-oauth2.svg?v=abc123"},
		{"samlp", nil, "/u/assets/providers/generic-saml.svg?v=abc123"},
		{"unknown", nil, "/u/assets/providers/generic-oauth2.svg?v=abc123"},
	} {
		t.Run(tc.strategy+"/"+tc.want+"/"+stringifyIcon(tc.icon), func(t *testing.T) {
			c := &store.Connection{Strategy: tc.strategy, Extra: map[string]any{"icon_url": tc.icon}}
			got := IconFor(c, "abc123")
			if got != tc.want {
				t.Fatalf("IconFor = %q, want %q", got, tc.want)
			}
			// Pin the rendered sink as well: unsafe connection options cannot reach src.
			w := httptest.NewRecorder()
			ui.RenderLogin(w, 200, ui.Tenant{}, ui.LoginData{Social: []ui.SocialButton{{Connection: "google", Label: "Google", Icon: got}}})
			if !strings.Contains(w.Body.String(), `src="`+tc.want+`" alt="" width="20" height="20"`) {
				t.Fatal("resolved icon missing from login page")
			}
		})
	}
}
func stringifyIcon(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return "non-string"
}

func TestSocialPageUsesResolvedIcons(t *testing.T) {
	s := newSocialEnv(t)
	for _, icon := range []string{"", "http://cdn.example/x.png", "javascript:alert(1)", "//cdn.example/x.png", "not a url", "https://cdn.example/x.png"} {
		t.Run(icon, func(t *testing.T) {
			c, err := s.st.Connections().Get(context.Background(), s.tenant.ID, "con_google")
			if err != nil {
				t.Fatal(err)
			}
			c.Extra["icon_url"] = icon
			if err := s.st.Connections().Update(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			b := s.browser("acme.example.test")
			location := s.authorizeTo(t, b, "spa")
			page := b.do(t, "GET", strings.TrimPrefix(location, "https://acme.example.test"), nil)
			want := `src="/u/assets/providers/google-oauth2.svg?v=`
			if icon == "https://cdn.example/x.png" {
				want = `src="https://cdn.example/x.png"`
			}
			if page.Code != 200 || !strings.Contains(page.Body.String(), want) {
				t.Fatalf("login lacks resolved icon %q (status=%d)", want, page.Code)
			}
			if icon != "" && icon != "https://cdn.example/x.png" && strings.Contains(page.Body.String(), `src="`+icon+`"`) {
				t.Fatal("invalid icon URL reached img src")
			}
		})
	}
}
