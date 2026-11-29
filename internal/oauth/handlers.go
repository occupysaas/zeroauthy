// internal/oauth/handlers.go

// Package oauth implements the OAuth 2.0 endpoints of the Authentication
// API.
package oauth

import (
	"github.com/zeroauthy/zeroauthy/internal/cimd"
	"github.com/zeroauthy/zeroauthy/internal/compat"
	"github.com/zeroauthy/zeroauthy/internal/dpop"
	"log/slog"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/identity"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/logout"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/mfa"
	"github.com/zeroauthy/zeroauthy/internal/passkey"
	"github.com/zeroauthy/zeroauthy/internal/passwordless"
	"github.com/zeroauthy/zeroauthy/internal/protection"
	"github.com/zeroauthy/zeroauthy/internal/ratelimit"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tokenvault"
)

type Handlers struct {
	// CIBA serves /bc-authorize (Plan 41c); nil answers server_error.
	CIBA *CIBAService
	// CIMD resolves Client ID Metadata Document URLs used as client_id
	// (Plan 41b); nil accepts none.
	CIMD       *cimd.Registrar
	Logout     *logout.Service
	Compat     compat.Switches
	DPoP       *dpop.Service
	Federation *federation.FlowService
	// TokenVault serves the federated connection access token grant
	// (Plan 43); nil answers unsupported_grant_type.
	TokenVault *tokenvault.Service
	// Passkeys supplies hosted and native first-factor ceremonies.
	Passkeys   *passkey.Service
	MFA        *mfa.Service
	Recorder   logs.Recorder
	Protection *protection.Service
	Store      store.Store
	Log        *slog.Logger
	Now        func() time.Time

	// BaseDomain is server.base_domain; it names each tenant's Management
	// API identifier (tenant.ManagementAPIIdentifier).
	BaseDomain string

	Minter *Minter

	// Wrapper opens sealed client secrets (D-0038). Nil makes every
	// sealed secret fail to authenticate; legacy hashes still work.
	Wrapper keys.Wrapper

	// LegacySecretSlots caps concurrent legacy (argon2id) client secret
	// verifications in this process; nil is unlimited.
	LegacySecretSlots *ratelimit.Semaphore

	// Auth0RefreshErrorStatus answers an unusable refresh token with
	// Auth0's 403 instead of the 400 that RFC 6749 and OIDC conformance
	// require (compatibility.auth0_refresh_error_status; D-0061).
	Auth0RefreshErrorStatus bool

	// Database and Protection serve the password grants.
	// The throttles are the hosted login's, so both paths share limits.
	Database          *identity.Database
	TrustProxyHeaders bool

	// Actions runs post-login and credentials-exchange flows; nil runs
	// none. Sealed effects on codes and device approvals open with Wrapper.
	Actions *actions.Engine

	// Passwordless serves /passwordless/start and the passwordless OTP
	// grant (Plan 34); nil answers server_error.
	Passwordless *passwordless.Service
}

func (h *Handlers) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handlers) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func (h *Handlers) protectionService() *protection.Service {
	if h.Protection != nil {
		return h.Protection
	}
	return &protection.Service{Store: h.Store, Now: h.Now, Log: h.Log, Recorder: h.Recorder}
}
