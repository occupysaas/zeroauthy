package server

import (
	"net/http"
	"slices"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/myaccount"
	"github.com/zeroauthy/zeroauthy/internal/myorg"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// cors applies CORS. Public metadata is readable from any origin. The
// token, device code, revoke, userinfo, dbconnections and passwordless start endpoints, and the My Account API (Plan 42a),
// accept an origin only if one of the tenant's clients lists it in
// allowed_origins or web_origins. Runs after tenant resolution.
func cors(st store.Store) func(http.Handler) http.Handler {
	index := newOriginIndex(st)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			myAccount := strings.HasPrefix(r.URL.Path, myaccount.Path+"/") || strings.HasPrefix(r.URL.Path, myorg.Path+"/")
			switch {
			case myAccount:
			case r.URL.Path == "/.well-known/openid-configuration", r.URL.Path == "/.well-known/jwks.json":
				w.Header().Set("Access-Control-Allow-Origin", "*")
				next.ServeHTTP(w, r)
				return
			case slices.Contains(corsPaths, r.URL.Path):
			default:
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Add("Vary", "Origin")
			origin := r.Header.Get("Origin")
			if origin == "" {
				next.ServeHTTP(w, r)
				return
			}
			res, ok := tenant.FromContext(r.Context())
			if !ok || !index.allowed(r, res.Tenant.ID, origin) {
				if r.Method == http.MethodOptions {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				next.ServeHTTP(w, r) // no CORS headers: the browser blocks the response
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			methods := "GET, POST"
			if myAccount {
				methods = "GET, POST, PATCH, DELETE"
				w.Header().Set("Access-Control-Expose-Headers", "Location, x-correlation-id")
			} else {
				w.Header().Set("Access-Control-Expose-Headers", "DPoP-Nonce")
			}
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", methods)
				if h := r.Header.Get("Access-Control-Request-Headers"); h != "" {
					w.Header().Set("Access-Control-Allow-Headers", h)
				}
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// corsPaths are the Authentication API endpoints with client-origin CORS.
var corsPaths = []string{"/oauth/token", "/oauth/device/code", "/oauth/revoke", "/userinfo", "/dbconnections/signup", "/dbconnections/change_password", "/passwordless/start", "/passkey/register", "/passkey/challenge"}

func originAllowed(r *http.Request, st store.Store, tenantID, origin string) bool {
	clients, _, err := st.Clients().List(r.Context(), tenantID, store.ClientFilter{}, store.Page{})
	if err != nil {
		return false
	}
	for _, c := range clients {
		if slices.Contains(c.AllowedOrigins, origin) || slices.Contains(c.WebOrigins, origin) {
			return true
		}
	}
	return false
}

// mgmtCORS applies CORS to the Management and system APIs: only the system
// host's origin (the console) is allowed, on every tenant (design §6).
// A preflight from any other origin is 403; other requests from it get no
// CORS headers, so the browser blocks the response.
func mgmtCORS(systemOrigin string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Vary", "Origin")
			origin := r.Header.Get("Origin")
			if origin == "" {
				next.ServeHTTP(w, r)
				return
			}
			preflight := r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
			if systemOrigin == "" || origin != systemOrigin {
				if preflight {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			if preflight {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
