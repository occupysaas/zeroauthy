package app

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/config"
)

// The listener zeroauthy serves sends HSTS on the TLS it terminates, and on
// proxied plain HTTP only when the operator opts in (LR45a-6).
func TestListenerHSTS(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})
	for _, tc := range []struct {
		name string
		srv  config.Server
		tls  bool
		want string
	}{
		{name: "terminated", tls: true, want: "max-age=31536000"},
		{name: "proxied default", want: ""},
		{name: "proxied opt-in", srv: config.Server{HSTS: true}, want: "max-age=31536000"},
		{name: "subdomains preload", srv: config.Server{HSTSIncludeSubdomains: true, HSTSPreload: true}, tls: true, want: "max-age=31536000; includeSubDomains; preload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &App{cfg: &config.Config{Server: tc.srv}, handler: ok}
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			w := httptest.NewRecorder()
			a.httpServer().Handler.ServeHTTP(w, r)
			if got := w.Header().Get("Strict-Transport-Security"); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
