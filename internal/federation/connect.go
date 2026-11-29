package federation

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/connrules"
	"github.com/zeroauthy/zeroauthy/internal/federation/providers"
	"github.com/zeroauthy/zeroauthy/internal/federation/rules"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Token Vault (Plan 43, D-0110): the connected-accounts flow reuses the
// strategy adapters and the callback path, but no login transaction,
// identity or session is involved.

var (
	// ErrConnectUnsupported: the connection's strategy cannot connect
	// accounts, or connected_accounts.active is off.
	ErrConnectUnsupported = errors.New("federation: connection does not support connected accounts")
	// ErrProviderRefused: the provider answered invalid_grant to a refresh.
	ErrProviderRefused = errors.New("federation: provider refused the refresh token")
)

// GoogleRevocationURL is Google's RFC 7009 endpoint (it publishes no
// discovery entry for it in the fixed configuration zeroauthy uses).
const GoogleRevocationURL = "https://oauth2.googleapis.com/revoke"

// ConnectStrategy reports whether a strategy supports connected accounts
// (LR43-5): the OAuth 2.0 authorization-code strategies.
func ConnectStrategy(strategy string) bool {
	return rules.ConnectedAccountsStrategy(strategy)
}

// ConnectedAccountsActive reports the connection's connected_accounts.active.
func ConnectedAccountsActive(conn *store.Connection) bool {
	spec := connrules.FromConnection(conn)
	v, _ := spec.ConnectedAccounts["active"].(bool)
	return v && ConnectStrategy(conn.Strategy)
}

// AllowMissingUserID reports connected_accounts.allow_missing_user_id.
func AllowMissingUserID(conn *store.Connection) bool {
	v, _ := connrules.FromConnection(conn).ConnectedAccounts["allow_missing_user_id"].(bool)
	return v
}

// ConnectTarget is a connection resolved for the Token Vault: its
// configuration, current endpoints and opened credentials. Credentials are
// sensitive; a target lives only for one request.
type ConnectTarget struct {
	Connection *store.Connection
	Config     Config
	Endpoints  Endpoints
	Issuer     string
	// RevocationURL is the provider's RFC 7009 endpoint, or empty.
	RevocationURL string
	Key           CacheKey
	ClientSecret  string
}

// Secret returns the target's sensitive values, for log scrubbing.
func (t *ConnectTarget) Secret() []string { return []string{t.ClientSecret} }

// ResolveConnect resolves conn for connecting accounts, refreshing and
// revoking provider tokens. Discovery is bounded and cached.
func (s *FlowService) ResolveConnect(ctx context.Context, conn *store.Connection) (*ConnectTarget, error) {
	if conn == nil || !ConnectedAccountsActive(conn) {
		return nil, ErrConnectUnsupported
	}
	return s.resolveConnect(ctx, conn)
}

// ResolveRevoke resolves conn to revoke a provider token, also when
// connected_accounts.active was turned off (T11).
func (s *FlowService) ResolveRevoke(ctx context.Context, conn *store.Connection) (*ConnectTarget, error) {
	if conn == nil || !ConnectStrategy(conn.Strategy) {
		return nil, ErrConnectUnsupported
	}
	return s.resolveConnect(ctx, conn)
}

// ParseConnect returns the connection's own provider scopes.
func (s *FlowService) ParseConnect(conn *store.Connection) ([]string, error) {
	cfg, err := ParseConfig(*connrules.FromConnection(conn))
	if err != nil {
		return nil, err
	}
	return cfg.Scopes, nil
}

func (s *FlowService) resolveConnect(ctx context.Context, conn *store.Connection) (*ConnectTarget, error) {
	if err := RequireMicrosoftConnection(ctx, s.Store, conn); err != nil {
		return nil, err
	}
	if err := RequireGitHubConnection(ctx, s.Store, conn); err != nil {
		return nil, err
	}
	if err := RequireSocialConnection(ctx, s.Store, conn); err != nil {
		return nil, err
	}
	cfg, err := ParseConfig(*connrules.FromConnection(conn))
	if err != nil || cfg.OAuth1 != nil || cfg.SAML != nil || cfg.ADFS != nil || cfg.Channel == "front_channel" {
		return nil, ErrConnectUnsupported
	}
	if !cfg.Secretless() && len(conn.FederationSecretsSealed) == 0 {
		return nil, ErrConnectionUnusable
	}
	if cfg.Strategy == StrategyOAuth2 {
		if err := s.Providers.scriptsReady(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrConnectionUnusable, err)
		}
	}
	t := &ConnectTarget{Connection: conn, Config: cfg, Key: CacheKey{TenantID: conn.TenantID, ConnectionID: conn.ID, Revision: conn.FederationRevision}}
	switch cfg.Strategy {
	case StrategyGoogle:
		t.Endpoints, t.Issuer = s.Providers.google()
		t.RevocationURL = GoogleRevocationURL
		if s.Providers.googleFix != nil {
			t.RevocationURL = s.Providers.googleFix.RevocationURL
		}
	case StrategyGitHub:
		t.Endpoints, _ = s.Providers.github()
	case StrategyOAuth2:
		t.Endpoints = Endpoints{AuthorizationURL: cfg.AuthorizationURL, TokenURL: cfg.TokenURL, TokenAuthMethod: authPost}
	case StrategyWindowsLive, StrategyWAAD, StrategyOIDC, StrategyOkta:
		var meta Metadata
		if cfg.Strategy == StrategyOIDC || cfg.Strategy == StrategyOkta {
			meta, err = s.Providers.ResolveEnterpriseMetadata(ctx, t.Key, cfg)
		} else {
			meta, err = s.Providers.DiscoverMicrosoft(ctx, t.Key, cfg)
		}
		if err != nil {
			return nil, err
		}
		if cfg.Issuer == "" && (cfg.Strategy == StrategyOIDC || cfg.Strategy == StrategyOkta || cfg.Strategy == StrategyWAAD && !cfg.MicrosoftMultiTenant) {
			rev, err := PinIssuer(ctx, s.Store, conn.TenantID, conn.ID, conn.FederationRevision, meta.Issuer)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrAttemptStale, err)
			}
			t.Config.Revision, t.Config.Issuer, t.Key.Revision = rev, meta.Issuer, rev
		}
		t.Issuer, t.Endpoints, t.RevocationURL = meta.Issuer, meta.Endpoints(), meta.RevocationEndpoint
	default:
		if t.Endpoints, err = s.Providers.SocialEndpoints(cfg, ""); err != nil {
			return nil, err
		}
	}
	if len(conn.FederationSecretsSealed) > 0 {
		creds, err := OpenCredentials(s.Wrapper, conn.TenantID, conn.ID, conn.FederationSecretsSealed)
		if err != nil {
			return nil, fmt.Errorf("%w: credentials", ErrConnectionUnusable)
		}
		t.ClientSecret = creds.ClientSecret
	}
	return t, nil
}

// ConnectProof is the sealed state of a connect session's upstream request.
type ConnectProof struct {
	Verifier  string    `json:"v"`
	Nonce     string    `json:"n"`
	Endpoints Endpoints `json:"e"`
	Issuer    string    `json:"i,omitempty"`
	Revision  int64     `json:"r"`
}

// connectParams are the authorization_params forwarded upstream.
var connectParams = []string{"acr_values", "audience", "resource", "display", "id_token_hint", "login_hint", "max_age", "prompt", "ui_locales"}

// ConnectAuthorizationURL builds the provider redirect for a connect
// session: the connection's scopes plus scopes, offline access, and the
// allowed authorization params.
func (s *FlowService) ConnectAuthorizationURL(t *ConnectTarget, callback, state string, scopes []string, params map[string]string) (string, ConnectProof, error) {
	proof := ConnectProof{Verifier: randomToken(), Nonce: randomToken(), Endpoints: t.Endpoints, Issuer: t.Issuer, Revision: t.Key.Revision}
	cfg := t.Config
	cfg.Scopes = unionScopes(cfg.Scopes, scopes)
	sum := sha256.Sum256([]byte(proof.Verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if t.Endpoints.PKCEMethod == "plain" {
		challenge = proof.Verifier
	}
	raw, err := s.Providers.For(cfg).AuthorizationURL(StartInput{Config: cfg, Endpoints: t.Endpoints, CallbackURL: callback,
		State: state, Nonce: proof.Nonce, CodeChallenge: challenge, LoginHint: params["login_hint"]})
	if err != nil {
		return "", ConnectProof{}, err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", ConnectProof{}, err
	}
	q := u.Query()
	if cfg.Strategy == StrategyGoogle {
		// Google returns a refresh token only for offline access.
		q.Set("access_type", "offline")
		q.Set("prompt", "consent")
	}
	for _, k := range connectParams {
		if v, ok := params[k]; ok && v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), proof, nil
}

// ConnectExchange redeems the provider's code once for a connect session
// and returns the validated upstream profile and tokens.
func (s *FlowService) ConnectExchange(ctx context.Context, t *ConnectTarget, proof ConnectProof, callback, code string, scopes []string) (ProviderResult, error) {
	if proof.Revision != t.Key.Revision {
		return ProviderResult{}, ErrAttemptStale
	}
	cfg := t.Config
	cfg.Scopes = unionScopes(cfg.Scopes, scopes)
	conn := t.Connection
	in := ExchangeInput{
		ClientAssertion: func(aud string) (string, error) {
			return ClientAssertion(ctx, s.Store, s.Wrapper, conn, cfg, aud, s.now())
		},
		Config: cfg, Cache: t.Key, Endpoints: proof.Endpoints, Issuer: proof.Issuer, CallbackURL: callback,
		Code: code, CodeVerifier: proof.Verifier, Nonce: proof.Nonce, ClientSecret: t.ClientSecret, Now: s.now(),
	}
	return s.Providers.For(cfg).Exchange(ctx, in)
}

// RefreshProviderToken redeems a stored provider refresh token at the
// provider's token endpoint once. invalid_grant is ErrProviderRefused.
func (s *FlowService) RefreshProviderToken(ctx context.Context, t *ConnectTarget, refreshToken string) (TokenSet, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	status, body, err := s.tokenPost(ctx, t, t.Endpoints.TokenURL, form)
	if err != nil {
		return TokenSet{}, err
	}
	if status != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && e.Error == "invalid_grant" {
			return TokenSet{}, ErrProviderRefused
		}
		return TokenSet{}, fmt.Errorf("%w: token endpoint status %d", ErrProviderResponse, status)
	}
	return parseTokenResponse(body, s.now())
}

// RevokeProviderToken revokes a provider token with RFC 7009 when the
// provider publishes a revocation endpoint (best effort; ruled 2026-11-28).
// It reports false when the provider has no endpoint.
func (s *FlowService) RevokeProviderToken(ctx context.Context, t *ConnectTarget, token, hint string) (bool, error) {
	if t.RevocationURL == "" || token == "" {
		return false, nil
	}
	if err := s.Providers.policy.CheckEndpoint(t.RevocationURL); err != nil {
		return false, fmt.Errorf("%w: revocation endpoint refused", ErrProviderResponse)
	}
	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	status, _, err := s.tokenPost(ctx, t, t.RevocationURL, form)
	if err != nil {
		return true, err
	}
	if status != http.StatusOK {
		return true, fmt.Errorf("%w: revocation endpoint status %d", ErrProviderResponse, status)
	}
	return true, nil
}

// tokenPost sends form to endpoint with the connection's client
// authentication and returns the status and the bounded body.
func (s *FlowService) tokenPost(ctx context.Context, t *ConnectTarget, endpoint string, form url.Values) (int, []byte, error) {
	u, err := url.Parse(endpoint)
	if err != nil || endpoint == "" {
		return 0, nil, fmt.Errorf("%w: token endpoint", ErrInvalidConfig)
	}
	query := u.Query()
	method := t.Endpoints.TokenAuthMethod
	if method == "" {
		method = authPost
	}
	switch method {
	case authPost:
		form.Set("client_id", t.Config.ClientID)
		form.Set("client_secret", t.ClientSecret)
	case authBasic:
	case "private_key_jwt":
		aud := t.Issuer
		if t.Config.AssertionAud == "token_endpoint" {
			aud = t.Endpoints.TokenURL
		}
		assertion, err := ClientAssertion(ctx, s.Store, s.Wrapper, t.Connection, t.Config, aud, s.now())
		if err != nil {
			return 0, nil, err
		}
		form.Set("client_id", t.Config.ClientID)
		form.Set("client_assertion_type", assertionType)
		form.Set("client_assertion", assertion)
	case providers.AuthQuery:
		query.Set("client_id", t.Config.ClientID)
		query.Set("client_secret", t.ClientSecret)
	default:
		return 0, nil, fmt.Errorf("%w: unsupported client authentication", ErrInvalidConfig)
	}
	u.RawQuery = query.Encode()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: token endpoint", ErrInvalidConfig)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if method == authBasic {
		req.SetBasicAuth(url.QueryEscape(t.Config.ClientID), url.QueryEscape(t.ClientSecret))
	}
	resp, err := s.Providers.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: token request: %w", ErrProviderResponse, redact(err))
	}
	body, err := readAll(resp)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: token response: %w", ErrProviderResponse, redact(err))
	}
	return resp.StatusCode, body, nil
}

func unionScopes(base, extra []string) []string {
	out := slices.Clone(base)
	for _, s := range extra {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
