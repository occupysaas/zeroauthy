// Package oidc serves OpenID Connect metadata (discovery, JWKS), /userinfo and the logout endpoints.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/zeroauthy/zeroauthy/internal/compat"
	"github.com/zeroauthy/zeroauthy/internal/dpop"
	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/session"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tenantrules"
)

// Metadata is cacheable briefly: keys are pre-published as "next" before
// they sign anything, so a short cache never hides a signing key.
const metadataCacheControl = "public, max-age=300"

type Handlers struct {
	// UpstreamLogout continues a logout at the session's SAML IdP (Plan 37a);
	// it reports whether it answered the request.
	UpstreamLogout func(w http.ResponseWriter, r *http.Request, res tenant.Resolved, ended *store.LoginSession, returnTo string) bool
	Wrapper        keys.Wrapper
	Compat         compat.Switches
	DPoP           *dpop.Service
	Keys           *keys.Manager
	Store          store.Store
	Sessions       *session.Manager
	Log            *slog.Logger
	Now            func() time.Time
}

func (h *Handlers) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// Configuration is OpenID Provider metadata (OpenID Connect Discovery 1.0
// §3). It lists only what this server implements.
type Configuration struct {
	BackchannelLogoutSupported         bool     `json:"backchannel_logout_supported,omitempty"`
	BackchannelLogoutSessionSupported  bool     `json:"backchannel_logout_session_supported,omitempty"`
	ACRValuesSupported                 []string `json:"acr_values_supported"`
	ClaimsParameterSupported           *bool    `json:"claims_parameter_supported,omitempty"`
	DPoPSigningAlgValuesSupported      []string `json:"dpop_signing_alg_values_supported,omitempty"`
	Issuer                             string   `json:"issuer"`
	AuthorizationEndpoint              string   `json:"authorization_endpoint"`
	TokenEndpoint                      string   `json:"token_endpoint"`
	RevocationEndpoint                 string   `json:"revocation_endpoint"`
	DeviceAuthorizationEndpoint        string   `json:"device_authorization_endpoint,omitempty"`
	PushedAuthorizationRequestEndpoint string   `json:"pushed_authorization_request_endpoint,omitempty"`
	// The CIBA members (Plan 41c), present when the store holds CIBA requests.
	BackchannelAuthenticationEndpoint                         string   `json:"backchannel_authentication_endpoint,omitempty"`
	BackchannelTokenDeliveryModesSupported                    []string `json:"backchannel_token_delivery_modes_supported,omitempty"`
	BackchannelUserCodeParameterSupported                     *bool    `json:"backchannel_user_code_parameter_supported,omitempty"`
	BackchannelAuthenticationRequestSigningAlgValuesSupported []string `json:"backchannel_authentication_request_signing_alg_values_supported,omitempty"`
	// RegistrationEndpoint is /oidc/register when the tenant enables
	// Dynamic Client Registration (Plan 41b).
	RegistrationEndpoint string `json:"registration_endpoint,omitempty"`
	// ClientIDMetadataDocumentSupported is true when the tenant accepts
	// Client ID Metadata Document URLs as client_id (Plan 41b).
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported,omitempty"`
	// RequestURIParameterSupported is always false (D-0030): request_uri is
	// accepted only from /oauth/par. OIDC Discovery defaults it to true.
	RequestURIParameterSupported bool `json:"request_uri_parameter_supported"`
	// RequestParameterSupported is true when signed request objects (JAR)
	// are processed, which needs client_credentials.v1 (D-0035, D-0063).
	RequestParameterSupported bool `json:"request_parameter_supported"`
	// RequestObjectSigningAlgValuesSupported are the JAR algorithms
	// (clientcred.Verify), present only with request object support.
	RequestObjectSigningAlgValuesSupported []string `json:"request_object_signing_alg_values_supported,omitempty"`
	UserinfoEndpoint                       string   `json:"userinfo_endpoint"`
	JWKSURI                                string   `json:"jwks_uri"`
	EndSessionEndpoint                     string   `json:"end_session_endpoint,omitempty"`
	ResponseTypesSupported                 []string `json:"response_types_supported"`
	ResponseModesSupported                 []string `json:"response_modes_supported"`
	SubjectTypesSupported                  []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported       []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported      []string `json:"token_endpoint_auth_methods_supported"`
	// TokenEndpointAuthSigningAlgValuesSupported are the private_key_jwt
	// assertion algorithms (clientcred.Verify), present only with
	// private_key_jwt.
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	ScopesSupported                            []string `json:"scopes_supported"`
	ClaimsSupported                            []string `json:"claims_supported"`
}

func (h *Handlers) Discovery(w http.ResponseWriter, r *http.Request) {
	res, ok := tenant.FromContext(r.Context())
	if !ok {
		httpx.WriteError(w, http.StatusInternalServerError, "server_error", "internal error")
		return
	}
	base := strings.TrimSuffix(res.Issuer(), "/")
	w.Header().Set("Cache-Control", metadataCacheControl)
	cfg := Configuration{
		ACRValuesSupported:                tenantrules.ACRValuesSupported(res.Tenant),
		Issuer:                            res.Issuer(),
		AuthorizationEndpoint:             base + "/authorize",
		TokenEndpoint:                     base + "/oauth/token",
		RevocationEndpoint:                base + "/oauth/revoke",
		DeviceAuthorizationEndpoint:       base + "/oauth/device/code",
		UserinfoEndpoint:                  base + "/userinfo",
		JWKSURI:                           base + "/.well-known/jwks.json",
		EndSessionEndpoint:                base + "/oidc/logout",
		ResponseTypesSupported:            []string{"code"},
		ResponseModesSupported:            []string{"query", "fragment", "form_post", "web_message"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"HS256", "RS256", "PS256"},
		TokenEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post", "none"},
		GrantTypesSupported:               []string{"authorization_code", "client_credentials", "refresh_token", "password", "http://auth0.com/oauth/grant-type/password-realm", "urn:ietf:params:oauth:grant-type:device_code"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		ScopesSupported:                   []string{"openid", "profile", "email", "address", "phone", "offline_access"},
		ClaimsSupported: []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "acr", "amr", "nonce", "sid", "at_hash",
			"name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at", "email", "email_verified", "phone_number", "phone_number_verified", "address"},
	}
	if !tenantrules.RPLogoutDiscovery(res.Tenant) {
		cfg.EndSessionEndpoint = ""
	}
	if h.Store != nil && store.CheckOIDCLogoutSupport(r.Context(), h.Store) == nil {
		cfg.BackchannelLogoutSupported = true
		cfg.BackchannelLogoutSessionSupported = true
		// The global token revocation endpoint is per connection
		// (.../connection/{connectionName}): a template is not a URL, so
		// discovery does not list it (D-0080, maintainer 2026-11-22).
	}
	if !h.Compat.IgnoreClaimsParameter {
		yes := true
		cfg.ClaimsParameterSupported = &yes
	}
	// Without client_credentials.v1 private_key_jwt and JAR are unavailable
	// (spec §7).
	if h.Store != nil && store.ClientCredentialsAvailable(r.Context(), h.Store) {
		cfg.TokenEndpointAuthMethodsSupported = []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "none"}
		cfg.TokenEndpointAuthSigningAlgValuesSupported = []string{"RS256", "RS384", "PS256"}
		cfg.RequestParameterSupported = true
		cfg.RequestObjectSigningAlgValuesSupported = []string{"RS256", "RS384", "PS256"}
	}
	if res.Tenant.PushedAuthorizationRequestsSupported {
		cfg.PushedAuthorizationRequestEndpoint = base + "/oauth/par" // P8
	}
	if tenantrules.DynamicClientRegistration(res.Tenant) {
		cfg.RegistrationEndpoint = base + "/oidc/register"
	}
	cfg.ClientIDMetadataDocumentSupported = tenantrules.ClientIDMetadataDocuments(res.Tenant)
	if h.Store != nil {
		if _, err := store.CIBA(r.Context(), h.Store); err == nil {
			no := false
			cfg.BackchannelAuthenticationEndpoint = base + "/bc-authorize"
			cfg.BackchannelTokenDeliveryModesSupported = []string{"poll"}
			cfg.BackchannelUserCodeParameterSupported = &no
			cfg.BackchannelAuthenticationRequestSigningAlgValuesSupported = cfg.RequestObjectSigningAlgValuesSupported
		}
	}
	if h.Store != nil && store.CheckRefreshTokensIISupport(r.Context(), h.Store) == nil {
		cfg.DPoPSigningAlgValuesSupported = []string{"ES256", "RS256"}
	}
	httpx.WriteJSON(w, http.StatusOK, cfg)
}

func (h *Handlers) Jwks(w http.ResponseWriter, r *http.Request) {
	res, ok := tenant.FromContext(r.Context())
	if !ok {
		httpx.WriteError(w, http.StatusInternalServerError, "server_error", "internal error")
		return
	}
	set, err := h.Keys.JWKS(r.Context(), res.Tenant.ID)
	if err != nil {
		h.log().ErrorContext(r.Context(), "load JWKS", "tenant", res.Tenant.ID, "err", err)
		httpx.WriteError(w, http.StatusInternalServerError, "server_error", "internal error")
		return
	}
	if custom, err := h.publishedCustomKeys(r.Context(), res); err != nil {
		h.log().ErrorContext(r.Context(), "load custom JWKS", "tenant", res.Tenant.ID, "err", err)
		httpx.WriteError(w, http.StatusInternalServerError, "server_error", "internal error")
		return
	} else {
		set.Keys = append(set.Keys, custom...)
	}
	w.Header().Set("Cache-Control", metadataCacheControl)
	httpx.WriteJSON(w, http.StatusOK, set)
}

func (h *Handlers) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

// PublishCustomJWKSMetadata is the custom-domain domain_metadata key that
// publishes the tenant's custom public signing keys on that host (Plan 45c
// item 3, LR45c-2).
const PublishCustomJWKSMetadata = "zeroauthy_publish_custom_jwks"

// publishedCustomKeys returns the tenant's custom public signing keys when
// the request's host is one of its custom domains marked to publish them.
// They are listed after the managed keys and only published: zeroauthy
// never verifies tokens with them.
func (h *Handlers) publishedCustomKeys(ctx context.Context, res tenant.Resolved) ([]jose.JSONWebKey, error) {
	if h.Store == nil {
		return nil, nil
	}
	domains, err := h.Store.CustomDomains().List(ctx, res.Tenant.ID)
	if err != nil {
		return nil, err
	}
	marked := false
	for _, d := range domains {
		if strings.EqualFold(d.Domain, res.Host) && d.DomainMetadata[PublishCustomJWKSMetadata] == "true" {
			marked = true
			break
		}
	}
	if !marked {
		return nil, nil
	}
	set, err := h.Store.CustomSigningKeys().Get(store.WithReplicaReads(ctx), res.Tenant.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var custom jose.JSONWebKeySet
	if err := json.Unmarshal(set.JWKS, &custom); err != nil {
		return nil, err
	}
	out := make([]jose.JSONWebKey, 0, len(custom.Keys))
	for _, k := range custom.Keys {
		if k.IsPublic() && k.Valid() {
			out = append(out, k)
		}
	}
	return out, nil
}
