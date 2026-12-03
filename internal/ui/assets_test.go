package ui

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/zeroauthy/zeroauthy/internal/ui/assets/providers"
)

func TestProviderAssetServesEmbeddedSVG(t *testing.T) {
	for _, name := range []string{"github.svg", "../manifest.json", "nope.svg", "manifest.json", "../github.svg"} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/u/assets/providers/ignored", nil)
			route := chi.NewRouteContext()
			route.URLParams.Add("file", name)
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
			w := httptest.NewRecorder()
			ProviderAsset(w, r)
			if name != "github.svg" {
				if w.Code != 404 {
					t.Fatalf("status=%d", w.Code)
				}
				return
			}
			if w.Code != 200 {
				t.Fatalf("status=%d", w.Code)
			}
			for k, want := range map[string]string{"Content-Type": "image/svg+xml", "X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=31536000, immutable"} {
				if got := w.Header().Get(k); got != want {
					t.Errorf("%s=%q want %q", k, got, want)
				}
			}
			want, err := providers.FS.ReadFile("github.svg")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(w.Body.Bytes(), want) {
				t.Fatal("body differs from embedded SVG")
			}
		})
	}
}

func TestLoginPageShowsLogoBeforeText(t *testing.T) {
	for _, noPassword := range []bool{false, true} {
		w := httptest.NewRecorder()
		RenderLogin(w, 200, Tenant{}, LoginData{NoPassword: noPassword, Social: []SocialButton{{Connection: "google", Label: "Google", Icon: "/u/assets/providers/google-oauth2.svg?v=abc123"}}})
		if !strings.Contains(w.Body.String(), `<img src="/u/assets/providers/google-oauth2.svg?v=abc123" alt="" width="20" height="20">Continue with Google`) {
			t.Fatalf("noPassword=%v: missing decorative logo before translated text", noPassword)
		}
	}
}

func TestPreviewIncludesProviderLogo(t *testing.T) {
	for _, screen := range []string{"login", "login-id"} {
		out, err := Preview(context.Background(), nil, screen, "en")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.HTML, `<img src="data:image/svg+xml;base64,`) || !strings.Contains(out.HTML, `alt="" width="20" height="20"`) {
			t.Fatalf("%s preview lacks embedded decorative provider logo", screen)
		}
	}
	// Only exact built-in asset paths can be embedded; tenant-supplied images stay blocked.
	out := restrictPreview(`<html><head></head><body><img src="https://cdn.test/x.png"><img src="/u/assets/providers/../github.svg"><img src="/u/assets/providers/nope.svg"><img src="data:image/svg+xml,untrusted"></body></html>`)
	if strings.Contains(out, "<img") {
		t.Fatal("preview retained untrusted image")
	}
}
