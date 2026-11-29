package netacl

import "strings"

// ScopeOf classifies a tenant request path (spec §4, N6): the Management
// API is /api/v2/, Dynamic Client Registration is /oidc/register, SCIM is
// covered only by the tenant scope, and every other tenant endpoint
// belongs to the Authentication API.
func ScopeOf(path string) Scope {
	switch {
	case strings.HasPrefix(path, "/api/v2/"):
		return ScopeManagement
	case path == "/oidc/register" || strings.HasPrefix(path, "/oidc/register/"):
		return ScopeDCR
	case strings.HasPrefix(path, "/scim/"):
		return ScopeOther
	}
	return ScopeAuthentication
}

// Exempt reports the operational endpoints no ACL applies to, so load
// balancer health checks keep working (LR38c-12).
func Exempt(path string) bool { return path == "/healthz" || path == "/readyz" }
