// Package tokenvault implements Auth0's Token Vault (Plan 43, D-0110):
// connected accounts through the My Account API, the sealed provider
// tokens, their refresh, and revocation. Provider tokens, connect codes,
// tickets and auth_session values are never logged.
package tokenvault

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/authz"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// SessionLifetime is how long a connect session lasts (T4).
const SessionLifetime = 300 * time.Second

// ConnectPath is the tenant-host path the browser opens with ?ticket=.
const ConnectPath = "/connect"

// CookiePrefix names the connect attempt cookie on the callback path.
const CookiePrefix = "za_connect_"

const (
	proofLabel  = "zeroauthy/tokenvault-connect-proof/v1"
	resultLabel = "zeroauthy/tokenvault-connect-result/v1"
	tokensLabel = "zeroauthy/tokenvault-tokens/v1"
)

// Errors map to My Account problems.
var (
	// ErrInvalid is a 400: a malformed or inconsistent request.
	ErrInvalid = errors.New("tokenvault: invalid request")
	// ErrSession is a 400: an unknown, expired, spent or mismatched
	// connect session, ticket or code.
	ErrSession = errors.New("tokenvault: the connect session is invalid")
	// ErrOwnedElsewhere is a 409 (LR43-4).
	ErrOwnedElsewhere = errors.New("tokenvault: the account is connected to another user")
	// ErrNotFound is a 404.
	ErrNotFound = errors.New("tokenvault: connected account not found")
)

// Service runs the connected-accounts flow.
type Service struct {
	Store      store.Store
	Federation *federation.FlowService
	Wrapper    keys.Wrapper
	Now        func() time.Time
	Log        *slog.Logger

	locks accountLocks
	// beforeWrite runs before a refreshed token is stored (tests).
	beforeWrite func()
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Service) repo(ctx context.Context) (store.TokenVaultStore, error) {
	return store.TokenVault(ctx, s.Store)
}

// Tokens is the sealed provider token set of a connected account.
type Tokens struct {
	AccessToken  string    `json:"a"`
	RefreshToken string    `json:"r,omitempty"`
	TokenType    string    `json:"t,omitempty"`
	Scope        string    `json:"s,omitempty"`
	ExpiresAt    time.Time `json:"e,omitzero"`
}

func (t Tokens) values() []string { return []string{t.AccessToken, t.RefreshToken} }

// sealTokens binds the token set to the tenant, connection and account key
// (stable across reconnects, which keep the account's ID).
func (s *Service) sealTokens(a *store.ConnectedAccount, t Tokens) ([]byte, error) {
	plain, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	return keys.SealBound(s.Wrapper, tokensLabel, []string{a.TenantID, a.ConnectionID, store.ConnectedAccountKey(a.Subject, a.UserID)}, plain)
}

// OpenTokens opens an account's provider tokens.
func (s *Service) OpenTokens(a *store.ConnectedAccount) (Tokens, error) {
	var t Tokens
	plain, err := keys.OpenBound(s.Wrapper, tokensLabel, []string{a.TenantID, a.ConnectionID, store.ConnectedAccountKey(a.Subject, a.UserID)}, a.SealedTokens)
	if err != nil {
		return t, err
	}
	return t, json.Unmarshal(plain, &t)
}

// ConnectRequest is POST /me/v1/connected-accounts/connect.
type ConnectRequest struct {
	Tenant              *store.Tenant
	Origin              string
	UserID              string
	Client              *store.Client
	Connection          string
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Scopes              []string
	AuthorizationParams map[string]any
}

// Connected is the connect response.
type Connected struct {
	ConnectURI, AuthSession, Ticket string
	ExpiresIn                       int
}

// Connect starts a connect session.
func (s *Service) Connect(ctx context.Context, in ConnectRequest) (*Connected, error) {
	repo, err := s.repo(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := s.Store.Connections().GetByName(ctx, in.Tenant.ID, in.Connection)
	if errors.Is(err, store.ErrNotFound) {
		return nil, invalid("connection %q does not exist", in.Connection)
	}
	if err != nil {
		return nil, err
	}
	if !federation.ConnectedAccountsActive(conn) {
		return nil, invalid("connection %q does not have connected accounts enabled", in.Connection)
	}
	if !slices.Contains(conn.EnabledClients, in.Client.ClientID) {
		return nil, invalid("connection %q is not enabled for the application", in.Connection)
	}
	if !authz.AllowedURL(in.Client.Callbacks, in.RedirectURI) {
		return nil, invalid("redirect_uri is not an allowed callback URL of the application")
	}
	if (in.CodeChallenge == "") != (in.CodeChallengeMethod == "") || in.CodeChallengeMethod != "" && in.CodeChallengeMethod != "S256" {
		return nil, invalid("code_challenge requires code_challenge_method S256")
	}
	params, err := json.Marshal(in.AuthorizationParams)
	if err != nil || len(in.AuthorizationParams) == 0 {
		params = nil
	}
	session, ticket := secrets.RandomString(43), secrets.RandomString(43)
	now := s.now()
	c := &store.ConnectSession{
		TenantID: in.Tenant.ID, SessionHash: secrets.HashToken(session), TicketHash: secrets.HashToken(ticket),
		UserID: in.UserID, ClientID: in.Client.ClientID, ConnectionID: conn.ID, Revision: conn.FederationRevision,
		Origin: in.Origin, RedirectURI: in.RedirectURI, AppState: in.State, CodeChallenge: in.CodeChallenge,
		Scopes: in.Scopes, AuthorizationParams: params, Status: store.ConnectPending,
		ExpiresAt: now.Add(SessionLifetime), CreatedAt: now,
	}
	if err := repo.CreateConnectSession(ctx, c); err != nil {
		return nil, err
	}
	return &Connected{ConnectURI: strings.TrimSuffix(in.Origin, "/") + ConnectPath, AuthSession: session, Ticket: ticket, ExpiresIn: int(SessionLifetime / time.Second)}, nil
}

// Started is the provider redirect of a used ticket; set the cookie on
// federation.CallbackPath until ExpiresAt.
type Started struct {
	URL, CookieName, CookieValue string
	ExpiresAt                    time.Time
}

// Start uses a ticket once and returns the provider redirect.
func (s *Service) Start(ctx context.Context, tenantID, origin, ticket string) (*Started, error) {
	repo, err := s.repo(ctx)
	if err != nil {
		return nil, err
	}
	if ticket == "" || len(ticket) > 128 {
		return nil, ErrSession
	}
	c, err := repo.GetConnectSessionBy(ctx, tenantID, "ticket", secrets.HashToken(ticket))
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrSession
	}
	if err != nil {
		return nil, err
	}
	if c.Status != store.ConnectPending || !s.now().Before(c.ExpiresAt) || c.Origin != origin {
		return nil, ErrSession
	}
	conn, err := s.Store.Connections().Get(ctx, tenantID, c.ConnectionID)
	if err != nil || conn.FederationRevision != c.Revision {
		return nil, ErrSession
	}
	t, err := s.Federation.ResolveConnect(ctx, conn)
	if err != nil {
		return nil, err
	}
	var params map[string]string
	if len(c.AuthorizationParams) > 0 {
		var raw map[string]any
		_ = json.Unmarshal(c.AuthorizationParams, &raw)
		params = map[string]string{}
		for k, v := range raw {
			switch x := v.(type) {
			case string:
				params[k] = x
			case float64:
				params[k] = strconv.FormatInt(int64(x), 10)
			}
		}
	}
	state, cookie := secrets.RandomString(43), secrets.RandomString(43)
	callback := strings.TrimSuffix(origin, "/") + federation.CallbackPath
	u, proof, err := s.Federation.ConnectAuthorizationURL(t, callback, state, c.Scopes, params)
	if err != nil {
		return nil, err
	}
	plain, _ := json.Marshal(proof)
	sealed, err := keys.SealBound(s.Wrapper, proofLabel, []string{tenantID, c.SessionHash}, plain)
	if err != nil {
		return nil, err
	}
	next := c.Clone()
	next.Status, next.StateHash, next.CookieHash, next.SealedProof = store.ConnectStarted, federation.StateHash(state), federation.CookieHash(cookie), sealed
	// Resolving may pin the issuer, which bumps the revision once.
	next.Revision = t.Key.Revision
	if err := repo.AdvanceConnectSession(ctx, store.ConnectPending, next); err != nil {
		if errors.Is(err, store.ErrAlreadyUsed) {
			return nil, ErrSession
		}
		return nil, err
	}
	return &Started{URL: u, CookieName: CookieName(state), CookieValue: cookie, ExpiresAt: c.ExpiresAt}, nil
}

// CookieName is the connect attempt cookie of an upstream state.
func CookieName(state string) string { return CookiePrefix + federation.StateHash(state)[:16] }

// Owns reports whether an upstream state belongs to a connect session, so
// /login/callback hands it to Callback.
func (s *Service) Owns(ctx context.Context, tenantID, state string) bool {
	repo, err := s.repo(ctx)
	if err != nil || state == "" {
		return false
	}
	_, err = repo.GetConnectSessionBy(ctx, tenantID, "state", federation.StateHash(state))
	return err == nil
}

type result struct {
	Subject string   `json:"sub"`
	Email   string   `json:"email,omitempty"`
	Tokens  Tokens   `json:"tokens"`
	Granted []string `json:"granted,omitempty"`
}

// Callback finishes the provider round trip and returns the application
// redirect: redirect_uri with connect_code and state, or with an error.
// sensitive receives the provider values to scrub from request logs.
func (s *Service) Callback(ctx context.Context, tenantID, origin string, p federation.CallbackParams, cookieValue string, sensitive func(...string)) (string, error) {
	repo, err := s.repo(ctx)
	if err != nil {
		return "", err
	}
	c, err := repo.GetConnectSessionBy(ctx, tenantID, "state", federation.StateHash(p.State))
	if err != nil {
		return "", ErrSession
	}
	if c.Status != store.ConnectStarted || cookieValue == "" || subtle.ConstantTimeCompare([]byte(federation.CookieHash(cookieValue)), []byte(c.CookieHash)) != 1 ||
		c.Origin != origin || !s.now().Before(c.ExpiresAt) || p.FormPost || p.IDToken != "" || p.SAMLResponse != "" || p.WResult != "" {
		return "", ErrSession
	}
	back := func(q url.Values) (string, error) {
		u, err := url.Parse(c.RedirectURI)
		if err != nil {
			return "", ErrSession
		}
		v := u.Query()
		for k, vs := range q {
			v[k] = vs
		}
		if c.AppState != "" {
			v.Set("state", c.AppState)
		}
		u.RawQuery = v.Encode()
		return u.String(), nil
	}
	fail := func(code, desc string) (string, error) {
		done := c.Clone()
		done.Status = store.ConnectDone
		if err := repo.AdvanceConnectSession(ctx, store.ConnectStarted, done); err != nil {
			return "", ErrSession
		}
		return back(url.Values{"error": {code}, "error_description": {desc}})
	}
	if p.Error != "" {
		return fail("access_denied", "The user did not connect the account.")
	}
	conn, err := s.Store.Connections().Get(ctx, tenantID, c.ConnectionID)
	if err != nil || conn.FederationRevision != c.Revision {
		return fail("invalid_request", "The connection changed during the request.")
	}
	t, err := s.Federation.ResolveConnect(ctx, conn)
	if err != nil {
		return fail("invalid_request", "The connection cannot connect accounts.")
	}
	sensitive(append(t.Secret(), p.Code)...)
	plain, err := keys.OpenBound(s.Wrapper, proofLabel, []string{tenantID, c.SessionHash}, c.SealedProof)
	var proof federation.ConnectProof
	if err != nil || json.Unmarshal(plain, &proof) != nil {
		return "", ErrSession
	}
	callback := strings.TrimSuffix(origin, "/") + federation.CallbackPath
	res, err := s.Federation.ConnectExchange(ctx, t, proof, callback, p.Code, c.Scopes)
	if err != nil {
		s.log().WarnContext(ctx, "connected account exchange failed", "tenant", tenantID, "connection", conn.Name, "err", err)
		return fail("server_error", "The provider did not complete the connection.")
	}
	sensitive(res.Tokens.AccessToken, res.Tokens.RefreshToken, res.Tokens.IDToken)
	email := ""
	if res.Profile.Email != nil {
		email = *res.Profile.Email
	}
	r := result{Subject: res.Profile.Subject, Email: email, Tokens: Tokens{AccessToken: res.Tokens.AccessToken, RefreshToken: res.Tokens.RefreshToken,
		TokenType: res.Tokens.TokenType, Scope: res.Tokens.Scope, ExpiresAt: res.Tokens.ExpiresAt}}
	if res.Tokens.Scope != "" {
		r.Granted = strings.Fields(strings.ReplaceAll(res.Tokens.Scope, ",", " "))
	} else {
		r.Granted = unionScopes(t.Config.Scopes, c.Scopes)
	}
	if r.Tokens.AccessToken == "" {
		return fail("server_error", "The provider returned no access token.")
	}
	raw, _ := json.Marshal(r)
	sealed, err := keys.SealBound(s.Wrapper, resultLabel, []string{tenantID, c.SessionHash}, raw)
	if err != nil {
		return "", err
	}
	code := secrets.RandomString(32)
	next := c.Clone()
	next.Status, next.CodeHash, next.SealedResult, next.SealedProof = store.ConnectReturned, secrets.HashToken(code), sealed, nil
	if err := repo.AdvanceConnectSession(ctx, store.ConnectStarted, next); err != nil {
		return "", ErrSession
	}
	return back(url.Values{"connect_code": {code}})
}

// CompleteRequest is POST /me/v1/connected-accounts/complete.
type CompleteRequest struct {
	TenantID, UserID, ClientID string
	AuthSession, ConnectCode   string
	RedirectURI, CodeVerifier  string
}

// Complete stores the connected account of a returned session. Every
// mismatch spends nothing but answers ErrSession; a match spends the
// session before the account is written.
func (s *Service) Complete(ctx context.Context, in CompleteRequest) (*store.ConnectedAccount, error) {
	repo, err := s.repo(ctx)
	if err != nil {
		return nil, err
	}
	if in.AuthSession == "" || in.ConnectCode == "" {
		return nil, ErrSession
	}
	c, err := repo.GetConnectSession(ctx, in.TenantID, secrets.HashToken(in.AuthSession))
	if err != nil {
		return nil, ErrSession
	}
	if c.Status != store.ConnectReturned || c.UserID != in.UserID || c.ClientID != in.ClientID || !s.now().Before(c.ExpiresAt) ||
		subtle.ConstantTimeCompare([]byte(secrets.HashToken(in.ConnectCode)), []byte(c.CodeHash)) != 1 || in.RedirectURI != c.RedirectURI {
		return nil, ErrSession
	}
	if c.CodeChallenge != "" {
		sum := sha256.Sum256([]byte(in.CodeVerifier))
		if in.CodeVerifier == "" || subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(c.CodeChallenge)) != 1 {
			return nil, ErrSession
		}
	}
	done := c.Clone()
	done.Status, done.SealedResult = store.ConnectDone, nil
	if err := repo.AdvanceConnectSession(ctx, store.ConnectReturned, done); err != nil {
		return nil, ErrSession
	}
	plain, err := keys.OpenBound(s.Wrapper, resultLabel, []string{in.TenantID, c.SessionHash}, c.SealedResult)
	var r result
	if err != nil || json.Unmarshal(plain, &r) != nil {
		return nil, ErrSession
	}
	conn, err := s.Store.Connections().Get(ctx, in.TenantID, c.ConnectionID)
	if err != nil {
		return nil, ErrSession
	}
	if r.Subject == "" && !federation.AllowMissingUserID(conn) {
		return nil, invalid("the provider returned no user ID")
	}
	now := s.now()
	a := &store.ConnectedAccount{TenantID: in.TenantID, ID: "cac_" + secrets.RandomString(22), UserID: in.UserID, ConnectionID: conn.ID,
		Subject: r.Subject, Email: r.Email, Scopes: r.Granted, Status: store.ConnectedAccountActive, CreatedAt: now, UpdatedAt: now}
	tokens := r.Tokens
	// Reconnecting the same upstream account adds its scopes and keeps a
	// refresh token the provider did not send again (T5).
	if prev := s.existing(ctx, repo, a); prev != nil {
		if prev.UserID != a.UserID {
			return nil, ErrOwnedElsewhere
		}
		a.Scopes = unionScopes(prev.Scopes, a.Scopes)
		if tokens.RefreshToken == "" {
			if old, err := s.OpenTokens(prev); err == nil {
				tokens.RefreshToken = old.RefreshToken
			}
		}
	}
	if a.SealedTokens, err = s.sealTokens(a, tokens); err != nil {
		return nil, err
	}
	saved, err := repo.SaveConnectedAccount(ctx, a)
	if errors.Is(err, store.ErrConflict) {
		return nil, ErrOwnedElsewhere
	}
	return saved, err
}

// existing finds the stored account with a's key, across users.
func (s *Service) existing(ctx context.Context, repo store.TokenVaultStore, a *store.ConnectedAccount) *store.ConnectedAccount {
	list, err := repo.ListConnectedAccountsByConnection(ctx, a.TenantID, a.ConnectionID)
	if err != nil {
		return nil
	}
	want := store.ConnectedAccountKey(a.Subject, a.UserID)
	for _, cur := range list {
		if store.ConnectedAccountKey(cur.Subject, cur.UserID) == want {
			return cur
		}
	}
	return nil
}

func invalid(format string, args ...any) error {
	return &InvalidError{msg: fmt.Sprintf(format, args...)}
}

// InvalidError is an ErrInvalid with a safe message.
type InvalidError struct{ msg string }

func (e *InvalidError) Error() string        { return e.msg }
func (e *InvalidError) Is(target error) bool { return target == ErrInvalid }

func unionScopes(base, extra []string) []string {
	out := slices.Clone(base)
	for _, s := range extra {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
