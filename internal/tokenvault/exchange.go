package tokenvault

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// RefreshWindow: a provider token expiring sooner is refreshed first.
const RefreshWindow = 60 * time.Second

var (
	// ErrNoAccount is the exchange's 401: no usable connected account.
	ErrNoAccount = errors.New("tokenvault: no connected account matches")
	// ErrInvalidScope is a requested scope outside the granted ones (400).
	ErrInvalidScope = errors.New("tokenvault: scope is not granted")
)

// ExchangeRequest selects a user's connected account of a connection.
type ExchangeRequest struct {
	TenantID, UserID, Connection string
	// LoginHint selects by upstream user ID or email among several.
	LoginHint string
	// Scopes, when set, must be a subset of the granted scopes (LR43-1).
	Scopes []string
}

// Exchanged is a provider access token for the exchange response.
type Exchanged struct {
	AccessToken string
	Scope       string
	// ExpiresIn is the remaining lifetime in seconds; 0 when unknown.
	ExpiresIn int64
}

// accountLocks serialises refreshes of one account in this process, so
// concurrent exchanges refresh once; the version compare-and-swap covers
// other replicas.
type accountLocks struct {
	mu    sync.Mutex
	locks map[string]*refLock
}

type refLock struct {
	sync.Mutex
	n int
}

func (l *accountLocks) lock(k string) func() {
	l.mu.Lock()
	if l.locks == nil {
		l.locks = map[string]*refLock{}
	}
	m := l.locks[k]
	if m == nil {
		m = &refLock{}
		l.locks[k] = m
	}
	m.n++
	l.mu.Unlock()
	m.Lock()
	return func() {
		m.Unlock()
		l.mu.Lock()
		if m.n--; m.n == 0 {
			delete(l.locks, k)
		}
		l.mu.Unlock()
	}
}

// Exchange returns a fresh provider access token of the user's connected
// account, refreshing it with the stored refresh token when it expires
// within RefreshWindow. No zeroauthy token is issued.
func (s *Service) Exchange(ctx context.Context, in ExchangeRequest) (*Exchanged, error) {
	repo, err := s.repo(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := s.Store.Connections().GetByName(ctx, in.TenantID, in.Connection)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNoAccount
	}
	if err != nil {
		return nil, err
	}
	if !federation.ConnectedAccountsActive(conn) {
		return nil, ErrNoAccount // T11: kept, but exchanges are refused
	}
	list, err := repo.ListConnectedAccounts(ctx, in.TenantID, store.ConnectedAccountFilter{UserID: in.UserID, ConnectionIDs: []string{conn.ID}})
	if err != nil {
		return nil, err
	}
	a := pick(list, in.LoginHint)
	if a == nil {
		return nil, ErrNoAccount
	}
	for _, sc := range in.Scopes {
		if !slices.Contains(a.Scopes, sc) {
			return nil, ErrInvalidScope
		}
	}
	scope := strings.Join(a.Scopes, " ")
	if len(in.Scopes) > 0 {
		scope = strings.Join(in.Scopes, " ")
	}
	unlock := s.locks.lock(a.TenantID + "\x00" + a.ID)
	defer unlock()
	// Re-read under the lock: an exchange that waited sees the refresh.
	if a, err = repo.GetConnectedAccount(ctx, a.TenantID, a.ID); errors.Is(err, store.ErrNotFound) {
		return nil, ErrNoAccount
	} else if err != nil {
		return nil, err
	}
	tokens, err := s.usable(ctx, repo, conn, a)
	if err != nil {
		return nil, err
	}
	out := &Exchanged{AccessToken: tokens.AccessToken, Scope: scope}
	if !tokens.ExpiresAt.IsZero() {
		out.ExpiresIn = int64(tokens.ExpiresAt.Sub(s.now()) / time.Second)
	}
	return out, nil
}

// pick chooses the account: by login_hint (subject or email) when given,
// else the newest.
func pick(list []*store.ConnectedAccount, hint string) *store.ConnectedAccount {
	if hint == "" {
		if len(list) == 0 {
			return nil
		}
		return list[0]
	}
	for _, a := range list {
		if a.Subject == hint || a.Email != "" && strings.EqualFold(a.Email, hint) {
			return a
		}
	}
	return nil
}

// usable returns a's tokens, refreshed when they expire within the window.
func (s *Service) usable(ctx context.Context, repo store.TokenVaultStore, conn *store.Connection, a *store.ConnectedAccount) (Tokens, error) {
	if a.Status != store.ConnectedAccountActive {
		return Tokens{}, ErrNoAccount
	}
	tokens, err := s.OpenTokens(a)
	if err != nil {
		return Tokens{}, err
	}
	ctx = logscrub.WithCredentials(logscrub.WithValues(ctx, tokens.values()...), tokens.values()...)
	if tokens.ExpiresAt.IsZero() || tokens.ExpiresAt.After(s.now().Add(RefreshWindow)) {
		return tokens, nil
	}
	if tokens.RefreshToken == "" {
		return Tokens{}, ErrNoAccount
	}
	t, err := s.Federation.ResolveConnect(ctx, conn)
	if err != nil {
		return Tokens{}, err
	}
	fresh, err := s.Federation.RefreshProviderToken(ctx, t, tokens.RefreshToken)
	if errors.Is(err, federation.ErrProviderRefused) {
		// T9: the account stays, unavailable until connected again.
		if _, err := repo.UpdateConnectedAccountTokens(ctx, a.TenantID, a.ID, a.Version, a.SealedTokens, store.ConnectedAccountUnavailable, s.now()); err != nil && !errors.Is(err, store.ErrConflict) {
			return Tokens{}, err
		}
		return Tokens{}, ErrNoAccount
	}
	if err != nil {
		return Tokens{}, err
	}
	next := Tokens{AccessToken: fresh.AccessToken, RefreshToken: fresh.RefreshToken, TokenType: fresh.TokenType, Scope: fresh.Scope, ExpiresAt: fresh.ExpiresAt}
	if next.RefreshToken == "" {
		next.RefreshToken = tokens.RefreshToken
	}
	if next.Scope == "" {
		next.Scope = tokens.Scope
	}
	sealed, err := s.sealTokens(a, next)
	if err != nil {
		return Tokens{}, err
	}
	if s.beforeWrite != nil {
		s.beforeWrite()
	}
	if _, err := repo.UpdateConnectedAccountTokens(ctx, a.TenantID, a.ID, a.Version, sealed, store.ConnectedAccountActive, s.now()); errors.Is(err, store.ErrConflict) {
		// Another replica refreshed first: use what it stored.
		cur, err := repo.GetConnectedAccount(ctx, a.TenantID, a.ID)
		if err != nil {
			return Tokens{}, ErrNoAccount
		}
		if cur.Status != store.ConnectedAccountActive {
			return Tokens{}, ErrNoAccount
		}
		return s.OpenTokens(cur)
	} else if err != nil {
		return Tokens{}, err
	}
	return next, nil
}
