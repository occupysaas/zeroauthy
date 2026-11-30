package httpx

import "net/http"

// HSTSConfig selects where Strict-Transport-Security is sent (LR45a-6).
type HSTSConfig struct {
	// Proxied also sends the header on requests zeroauthy did not
	// terminate, for deployments behind a TLS-terminating proxy that
	// leaves the policy to zeroauthy. Browsers ignore the header over
	// plain HTTP (RFC 6797 §8.1), so it needs no proxy-header trust.
	Proxied bool
	// IncludeSubDomains and Preload add those directives; both are opt-in
	// because they bind every subdomain of the host for a year.
	IncludeSubDomains bool
	Preload           bool
}

func (c HSTSConfig) value() string {
	v := "max-age=31536000"
	if c.IncludeSubDomains {
		v += "; includeSubDomains"
	}
	if c.Preload {
		v += "; preload"
	}
	return v
}

// HSTS sets Strict-Transport-Security on responses to requests that arrived
// over TLS zeroauthy terminated, and on every response when cfg.Proxied is
// set. A handler that sets its own value overrides it.
func HSTS(cfg HSTSConfig, next http.Handler) http.Handler {
	value := cfg.value()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil || cfg.Proxied {
			w.Header().Set("Strict-Transport-Security", value)
		}
		next.ServeHTTP(w, r)
	})
}
