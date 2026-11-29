package tokenvault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Account is a connected account as the APIs show it.
type Account struct {
	*store.ConnectedAccount
	Connection *store.Connection
}

// Page is a newest-first page of accounts; Next is the opaque cursor of
// the following page, empty on the last.
type Page struct {
	Accounts []Account
	Next     string
}

// ErrCursor is a malformed from cursor (400).
var ErrCursor = errors.New("tokenvault: malformed cursor")

type cursor struct {
	C int64  `json:"c"`
	I string `json:"i"`
}

func encodeCursor(a *store.ConnectedAccount) string {
	b, _ := json.Marshal(cursor{C: a.CreatedAt.UnixMicro(), I: a.ID})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(v string) (*store.ConnectedAccountCursor, error) {
	if v == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	var c cursor
	if err != nil || len(v) > 512 || json.Unmarshal(b, &c) != nil || c.I == "" {
		return nil, ErrCursor
	}
	return &store.ConnectedAccountCursor{CreatedAt: time.UnixMicro(c.C).UTC(), ID: c.I}, nil
}

// List lists a user's accounts, optionally of the named connections.
func (s *Service) List(ctx context.Context, tenantID, userID string, connections []string, from string, take int) (*Page, error) {
	repo, err := s.repo(ctx)
	if err != nil {
		return nil, err
	}
	after, err := decodeCursor(from)
	if err != nil {
		return nil, err
	}
	f := store.ConnectedAccountFilter{UserID: userID, After: after, Limit: take + 1}
	for _, name := range connections {
		c, err := s.Store.Connections().GetByName(ctx, tenantID, name)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		f.ConnectionIDs = append(f.ConnectionIDs, c.ID)
	}
	if len(connections) > 0 && len(f.ConnectionIDs) == 0 {
		return &Page{}, nil
	}
	list, err := repo.ListConnectedAccounts(ctx, tenantID, f)
	if err != nil {
		return nil, err
	}
	out := &Page{}
	if len(list) > take {
		list = list[:take]
		out.Next = encodeCursor(list[len(list)-1])
	}
	conns := map[string]*store.Connection{}
	for _, a := range list {
		c, ok := conns[a.ConnectionID]
		if !ok {
			if c, err = s.Store.Connections().Get(ctx, tenantID, a.ConnectionID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			conns[a.ConnectionID] = c
		}
		if c == nil {
			continue
		}
		out.Accounts = append(out.Accounts, Account{ConnectedAccount: a, Connection: c})
	}
	return out, nil
}

// ConnectionChoice is a connection that can connect accounts.
type ConnectionChoice struct {
	Name, Strategy string
	Scopes         []string
}

// Connections lists the tenant's connections with connected accounts active
// and enabled for clientID, by name.
func (s *Service) Connections(ctx context.Context, tenantID, clientID string) ([]ConnectionChoice, error) {
	conns, _, err := s.Store.Connections().List(ctx, tenantID, store.ConnectionFilter{}, store.Page{Limit: 1000})
	if err != nil {
		return nil, err
	}
	var out []ConnectionChoice
	for _, c := range conns {
		if !federation.ConnectedAccountsActive(c) || !contains(c.EnabledClients, clientID) {
			continue
		}
		choice := ConnectionChoice{Name: c.Name, Strategy: c.Strategy}
		if t, err := s.Federation.ParseConnect(c); err == nil {
			choice.Scopes = t
		}
		out = append(out, choice)
	}
	return out, nil
}

// Delete disconnects a user's account: deleted at once, then the provider
// token revoked best effort (ruled 2026-11-28).
func (s *Service) Delete(ctx context.Context, tenantID, userID, id string) error {
	repo, err := s.repo(ctx)
	if err != nil {
		return err
	}
	a, err := repo.GetConnectedAccount(ctx, tenantID, id)
	if errors.Is(err, store.ErrNotFound) || err == nil && a.UserID != userID {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := repo.DeleteConnectedAccount(ctx, tenantID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	s.Revoke(ctx, a)
	return nil
}

// Revoke revokes an account's provider token upstream, best effort: the
// refresh token when there is one, else the access token. Failures are
// logged without token values.
func (s *Service) Revoke(ctx context.Context, a *store.ConnectedAccount) {
	s.revoke(ctx, a, nil)
}

// revoke uses conn, a snapshot taken before the connection was deleted,
// or the stored connection when conn is nil.
func (s *Service) revoke(ctx context.Context, a *store.ConnectedAccount, conn *store.Connection) {
	tokens, err := s.OpenTokens(a)
	if err != nil {
		return
	}
	ctx = logscrub.WithCredentials(logscrub.WithValues(ctx, tokens.values()...), tokens.values()...)
	if conn == nil {
		if conn, err = s.Store.Connections().Get(ctx, a.TenantID, a.ConnectionID); err != nil {
			return
		}
	}
	t, err := s.Federation.ResolveRevoke(ctx, conn)
	if err != nil {
		return
	}
	token, hint := tokens.RefreshToken, "refresh_token"
	if token == "" {
		token, hint = tokens.AccessToken, "access_token"
	}
	if _, err := s.Federation.RevokeProviderToken(ctx, t, token, hint); err != nil {
		s.log().WarnContext(ctx, "connected account revocation failed", "tenant", a.TenantID, "connection", conn.Name, "err", err)
	}
}

// RevokeAll revokes the provider tokens of accounts deleted with their user
// or connection. conns holds connection snapshots taken before a
// connection was deleted; others are read from the store.
func (s *Service) RevokeAll(ctx context.Context, accounts []*store.ConnectedAccount, conns map[string]*store.Connection) {
	for _, a := range accounts {
		s.revoke(ctx, a, conns[a.ConnectionID])
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
