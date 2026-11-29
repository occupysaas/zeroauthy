package store

import (
	"context"
	"errors"
	"slices"
	"time"
)

// ErrTokenVaultUnavailable reports a storage plugin without the
// token_vault.v1 capability (Plan 43): it cannot store connected accounts.
var ErrTokenVaultUnavailable = errors.New("store: token_vault.v1 unavailable")

// ConnectedAccountStatus is a connected account's state.
type ConnectedAccountStatus string

const (
	ConnectedAccountActive ConnectedAccountStatus = "active"
	// ConnectedAccountUnavailable: the provider refused the stored refresh
	// token (invalid_grant); exchanges answer 401 until the user connects
	// the account again (T9).
	ConnectedAccountUnavailable ConnectedAccountStatus = "unavailable"
)

// ConnectedAccount is an external account a user connected through the My
// Account API (Plan 43, D-0110). It is not a login identity.
type ConnectedAccount struct {
	TenantID, ID, UserID, ConnectionID string
	// Subject is the upstream user ID; empty only when the connection
	// allows a missing user ID (then at most one per user and connection).
	Subject string
	// Email is the upstream email, for login_hint selection; may be empty.
	Email  string
	Scopes []string
	// SealedTokens is the provider token set sealed with the master key,
	// bound to the tenant and account ID.
	SealedTokens []byte
	// Version increments on every token write (compare-and-swap).
	Version   int64
	Status    ConnectedAccountStatus
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Clone returns a deep copy.
func (a *ConnectedAccount) Clone() *ConnectedAccount {
	if a == nil {
		return nil
	}
	out := *a
	out.Scopes = slices.Clone(a.Scopes)
	out.SealedTokens = slices.Clone(a.SealedTokens)
	return &out
}

// ConnectedAccountKey is the uniqueness key of an account within its
// connection: the upstream subject, or the user when the subject is
// missing.
func ConnectedAccountKey(subject, userID string) string {
	if subject == "" {
		return "u:" + userID
	}
	return "s:" + subject
}

// ConnectSessionStatus is a connect session's state.
type ConnectSessionStatus string

const (
	// ConnectPending: created by /connect, the ticket not yet used.
	ConnectPending ConnectSessionStatus = "pending"
	// ConnectStarted: the browser opened the ticket and went upstream.
	ConnectStarted ConnectSessionStatus = "started"
	// ConnectReturned: the provider answered; the result waits sealed for
	// /complete with the connect code.
	ConnectReturned ConnectSessionStatus = "returned"
	// ConnectDone: completed, failed or abandoned; never usable again.
	ConnectDone ConnectSessionStatus = "done"
)

// ConnectSession is one Connected Accounts flow. Only hashes of the
// auth_session, ticket, upstream state, cookie and connect code are stored.
type ConnectSession struct {
	TenantID    string
	SessionHash string
	TicketHash  string
	// StateHash and CookieHash are set when the ticket is used.
	StateHash  string
	CookieHash string
	// CodeHash is set when the provider answers.
	CodeHash                       string
	UserID, ClientID, ConnectionID string
	// Revision is the connection's FederationRevision at start.
	Revision      int64
	Origin        string
	RedirectURI   string
	AppState      string
	CodeChallenge string
	Scopes        []string
	// AuthorizationParams is the JSON object forwarded to the provider.
	AuthorizationParams []byte
	// SealedProof holds the upstream PKCE verifier, nonce and endpoints;
	// SealedResult the provider's subject and tokens. Both sealed, bound to
	// the tenant and SessionHash.
	SealedProof  []byte
	SealedResult []byte
	Status       ConnectSessionStatus
	ExpiresAt    time.Time
	CreatedAt    time.Time
}

// Clone returns a deep copy.
func (c *ConnectSession) Clone() *ConnectSession {
	if c == nil {
		return nil
	}
	out := *c
	out.Scopes = slices.Clone(c.Scopes)
	out.AuthorizationParams = slices.Clone(c.AuthorizationParams)
	out.SealedProof = slices.Clone(c.SealedProof)
	out.SealedResult = slices.Clone(c.SealedResult)
	return &out
}

// ConnectedAccountCursor positions a newest-first listing after an item.
type ConnectedAccountCursor struct {
	CreatedAt time.Time
	ID        string
}

// ConnectedAccountFilter selects a user's accounts.
type ConnectedAccountFilter struct {
	UserID string
	// ConnectionIDs, when not empty, keeps those connections only.
	ConnectionIDs []string
	After         *ConnectedAccountCursor
	Limit         int
}

// TokenVaultStore stores connected accounts and connect sessions
// (token_vault.v1). Deleting a user, a connection or a tenant deletes their
// accounts and sessions.
type TokenVaultStore interface {
	// CreateConnectSession returns ErrConflict when SessionHash or
	// TicketHash exists in the tenant.
	CreateConnectSession(ctx context.Context, c *ConnectSession) error
	GetConnectSession(ctx context.Context, tenantID, sessionHash string) (*ConnectSession, error)
	// GetConnectSessionBy finds a session by "ticket", "state" or "code" hash.
	GetConnectSessionBy(ctx context.Context, tenantID, field, hash string) (*ConnectSession, error)
	// AdvanceConnectSession replaces the session when its stored status is
	// from; otherwise it returns ErrAlreadyUsed and changes nothing. The
	// replacement's StateHash or CodeHash may be new; ErrConflict when it
	// collides.
	AdvanceConnectSession(ctx context.Context, from ConnectSessionStatus, next *ConnectSession) error
	// DeleteExpiredConnectSessions removes, in every tenant, sessions whose
	// ExpiresAt is not after before, and returns how many.
	DeleteExpiredConnectSessions(ctx context.Context, before time.Time) (int, error)

	// SaveConnectedAccount creates the account or, when one exists for the
	// same (tenant, connection, ConnectedAccountKey), replaces its subject
	// data, scopes, tokens and status, keeping its ID and CreatedAt and
	// incrementing Version. An existing account of another user is
	// ErrConflict. It returns the stored account.
	SaveConnectedAccount(ctx context.Context, a *ConnectedAccount) (*ConnectedAccount, error)
	GetConnectedAccount(ctx context.Context, tenantID, id string) (*ConnectedAccount, error)
	// ListConnectedAccounts lists a user's accounts newest first
	// (CreatedAt, then ID, descending).
	ListConnectedAccounts(ctx context.Context, tenantID string, f ConnectedAccountFilter) ([]*ConnectedAccount, error)
	// UpdateConnectedAccountTokens writes sealed tokens and status when the
	// stored Version equals version, incrementing it; otherwise ErrConflict.
	UpdateConnectedAccountTokens(ctx context.Context, tenantID, id string, version int64, sealed []byte, status ConnectedAccountStatus, at time.Time) (*ConnectedAccount, error)
	// DeleteConnectedAccount deletes and returns the account.
	DeleteConnectedAccount(ctx context.Context, tenantID, id string) (*ConnectedAccount, error)
	// ListConnectedAccountsByConnection lists every account of a
	// connection (for revocation before the connection is deleted).
	ListConnectedAccountsByConnection(ctx context.Context, tenantID, connectionID string) ([]*ConnectedAccount, error)
}

// TokenVaultSupporter is implemented by stores that can tell whether they
// store connected accounts.
type TokenVaultSupporter interface {
	CheckTokenVaultSupport(context.Context) error
}

// TokenVault returns s's TokenVaultStore after checking the capability.
func TokenVault(ctx context.Context, s Store) (TokenVaultStore, error) {
	if capability, ok := s.(TokenVaultSupporter); ok {
		if err := capability.CheckTokenVaultSupport(ctx); err != nil {
			return nil, err
		}
	}
	repo, ok := s.(TokenVaultStore)
	if !ok {
		return nil, ErrTokenVaultUnavailable
	}
	return repo, nil
}

// SortConnectedAccounts orders accounts newest first, for drivers.
func SortConnectedAccounts(list []*ConnectedAccount) {
	slices.SortFunc(list, func(a, b *ConnectedAccount) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		switch {
		case a.ID > b.ID:
			return -1
		case a.ID < b.ID:
			return 1
		}
		return 0
	})
}

// ConnectedAccountAfter reports whether a sorts after the cursor in a
// newest-first listing.
func ConnectedAccountAfter(a *ConnectedAccount, c *ConnectedAccountCursor) bool {
	if c == nil {
		return true
	}
	if !a.CreatedAt.Equal(c.CreatedAt) {
		return a.CreatedAt.Before(c.CreatedAt)
	}
	return a.ID < c.ID
}
