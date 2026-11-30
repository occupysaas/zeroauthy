package httpx

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHSTS(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	cases := []struct {
		name  string
		cfg   HSTSConfig
		tls   bool
		proto string
		want  string
	}{
		{name: "terminated TLS", tls: true, want: "max-age=31536000"},
		{name: "plain HTTP", want: ""},
		{name: "behind proxy without opt-in", proto: "https", want: ""},
		{name: "behind proxy with opt-in", cfg: HSTSConfig{Proxied: true}, proto: "https", want: "max-age=31536000"},
		{name: "opt-in on terminated TLS", cfg: HSTSConfig{Proxied: true}, tls: true, want: "max-age=31536000"},
		{name: "subdomains", cfg: HSTSConfig{IncludeSubDomains: true}, tls: true, want: "max-age=31536000; includeSubDomains"},
		{name: "preload", cfg: HSTSConfig{IncludeSubDomains: true, Preload: true}, tls: true, want: "max-age=31536000; includeSubDomains; preload"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if tc.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			w := httptest.NewRecorder()
			HSTS(tc.cfg, ok).ServeHTTP(w, r)
			if got := w.Header().Get("Strict-Transport-Security"); got != tc.want {
				t.Fatalf("Strict-Transport-Security = %q, want %q", got, tc.want)
			}
		})
	}
}

// A handler that sets its own policy (for example a stricter one) keeps it.
func TestHSTSKeepsHandlerValue(t *testing.T) {
	h := HSTS(HSTSConfig{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if got := w.Header().Get("Strict-Transport-Security"); got != "max-age=63072000" {
		t.Fatalf("got %q", got)
	}
}
