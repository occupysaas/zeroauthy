package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/zeroauthy/zeroauthy/internal/gen/authapi"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tokenvault"
)

// Token Vault exchange (Plan 43, D-0110).
const (
	TokenTypeRefresh        = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeAccess         = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeFederatedToken = "http://auth0.com/oauth/token-type/federated-connection-access-token"
)

func unauthorizedVault(desc string) *Error {
	return &Error{Status: http.StatusUnauthorized, Code: "unauthorized", Description: desc}
}

// federatedConnectionAccess trades the user's zeroauthy refresh or access
// token for the provider access token of a connected account. The grant is
// in the client's grant_types (checked by token()); the client must be
// first-party (LR43-2).
func (h *Handlers) federatedConnectionAccess(ctx context.Context, res tenant.Resolved, c *store.Client, form url.Values) (response *authapi.TokenResponse, failure *Error) {
	subject := form.Get("subject_token")
	ctx = logscrub.WithCredentials(logscrub.WithValues(ctx, subject), subject)
	var userID string
	// seta/feta carry the client, connection and user only (spec §4, T10).
	defer func() {
		code := "seta"
		if failure != nil {
			code = "feta"
		}
		var conn *store.Connection
		if name := form.Get("connection"); name != "" && len(name) <= 128 {
			conn, _ = h.Store.Connections().GetByName(ctx, res.Tenant.ID, name)
		}
		h.event(ctx, res, c, code, conn, userID)
	}()
	if h.TokenVault == nil {
		return nil, unsupportedGrantType("the Token Vault is not available")
	}
	if !c.IsFirstParty {
		return nil, unauthorizedClient("the federated connection access token grant is for first-party applications")
	}
	switch {
	case subject == "":
		return nil, invalidRequest("subject_token is required")
	case form.Get("connection") == "":
		return nil, invalidRequest("connection is required")
	case form.Get("requested_token_type") != TokenTypeFederatedToken:
		return nil, invalidRequest("requested_token_type must be " + TokenTypeFederatedToken)
	}
	switch form.Get("subject_token_type") {
	case TokenTypeRefresh:
		rt, err := h.Store.RefreshTokens().GetByTokenHash(ctx, res.Tenant.ID, secrets.HashToken(subject))
		if errors.Is(err, store.ErrNotFound) || err == nil && (rt.ClientID != c.ClientID || rt.RevokedAt != nil || res.CheckOrigin(rt.Origin) != nil || refreshExpired(rt, h.now().UTC())) {
			return nil, invalidGrant("the subject token is invalid")
		}
		if err != nil {
			h.log().ErrorContext(ctx, "token vault: load refresh token", "tenant", res.Tenant.ID, "err", err)
			return nil, serverError()
		}
		if rt.Rotating {
			// LR43-3, T2: never consumed.
			return nil, invalidRequest("the Token Vault does not support rotating refresh tokens")
		}
		userID = rt.UserID
	case TokenTypeAccess:
		var oerr *Error
		if userID, oerr = h.vaultAccessSubject(ctx, res, c, subject); oerr != nil {
			return nil, oerr
		}
	default:
		return nil, invalidRequest("subject_token_type must be a refresh token or access token type")
	}
	u, err := h.Store.Users().Get(ctx, res.Tenant.ID, userID)
	if errors.Is(err, store.ErrNotFound) || err == nil && u.Blocked {
		return nil, invalidGrant("the subject token is invalid")
	}
	if err != nil {
		return nil, serverError()
	}
	var scopes []string
	if v := strings.TrimSpace(form.Get("scope")); v != "" {
		scopes = strings.Fields(v)
	}
	out, err := h.TokenVault.Exchange(ctx, tokenvault.ExchangeRequest{TenantID: res.Tenant.ID, UserID: userID, Connection: form.Get("connection"), LoginHint: form.Get("login_hint"), Scopes: scopes})
	switch {
	case errors.Is(err, tokenvault.ErrNoAccount):
		return nil, unauthorizedVault("no connected account for this connection")
	case errors.Is(err, tokenvault.ErrInvalidScope):
		return nil, invalidScope("the requested scope was not granted for the connected account")
	case err != nil:
		h.log().ErrorContext(ctx, "token vault exchange", "tenant", res.Tenant.ID, "client_id", c.ClientID, "connection", form.Get("connection"), "err", err)
		return nil, serverError()
	}
	issued, bearer := TokenTypeFederatedToken, "Bearer"
	resp := &authapi.TokenResponse{AccessToken: out.AccessToken, TokenType: bearer, IssuedTokenType: &issued}
	if out.Scope != "" {
		resp.Scope = &out.Scope
	}
	resp.ExpiresIn = int(out.ExpiresIn)
	return resp, nil
}

// vaultAccessSubject verifies an access token this tenant issued to c for
// one of its APIs other than the Management and My Account APIs (LR43-7)
// and returns its user.
func (h *Handlers) vaultAccessSubject(ctx context.Context, res tenant.Resolved, c *store.Client, raw string) (string, *Error) {
	bad := invalidGrant("the subject token is invalid")
	if h.Minter == nil || h.Minter.Keys == nil {
		return "", serverError()
	}
	var std jwt.Claims
	var extra struct {
		AZP      string         `json:"azp"`
		ClientID string         `json:"client_id"`
		Grant    string         `json:"gty"`
		Scope    *string        `json:"scope"`
		CNF      map[string]any `json:"cnf"`
	}
	if h.Minter.Keys.Verify(ctx, res.Tenant.ID, raw, &std, &extra) != nil || std.Expiry == nil || std.Subject == "" ||
		std.ValidateWithLeeway(jwt.Expected{Issuer: res.Issuer(), Time: h.now()}, 0) != nil {
		return "", bad
	}
	client := extra.AZP
	if client == "" {
		client = extra.ClientID
	}
	if client != c.ClientID || extra.Grant == "client-credentials" || strings.HasSuffix(std.Subject, "@clients") || extra.Scope == nil || len(extra.CNF) > 0 {
		return "", bad
	}
	for _, aud := range std.Audience {
		rs, err := h.Store.ResourceServers().GetByIdentifier(ctx, res.Tenant.ID, aud)
		if err == nil && !rs.IsSystem {
			return std.Subject, nil
		}
	}
	return "", bad
}
