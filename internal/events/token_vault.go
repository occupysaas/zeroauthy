package events

import (
	"context"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// token_vault.v1 (Plan 43): the Token Vault methods and capability pass
// through the wrapper, also on transaction stores.

func (s *capture) CheckTokenVaultSupport(ctx context.Context) error {
	_, err := store.TokenVault(ctx, s.Store)
	return err
}

func (s *capture) CreateConnectSession(ctx context.Context, c *store.ConnectSession) error {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return err
	}
	return repo.CreateConnectSession(ctx, c)
}

func (s *capture) GetConnectSession(ctx context.Context, tid, hash string) (*store.ConnectSession, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.GetConnectSession(ctx, tid, hash)
}

func (s *capture) GetConnectSessionBy(ctx context.Context, tid, field, hash string) (*store.ConnectSession, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.GetConnectSessionBy(ctx, tid, field, hash)
}

func (s *capture) AdvanceConnectSession(ctx context.Context, from store.ConnectSessionStatus, next *store.ConnectSession) error {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return err
	}
	return repo.AdvanceConnectSession(ctx, from, next)
}

func (s *capture) DeleteExpiredConnectSessions(ctx context.Context, before time.Time) (int, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return 0, err
	}
	return repo.DeleteExpiredConnectSessions(ctx, before)
}

func (s *capture) SaveConnectedAccount(ctx context.Context, a *store.ConnectedAccount) (*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.SaveConnectedAccount(ctx, a)
}

func (s *capture) GetConnectedAccount(ctx context.Context, tid, id string) (*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.GetConnectedAccount(ctx, tid, id)
}

func (s *capture) ListConnectedAccounts(ctx context.Context, tid string, f store.ConnectedAccountFilter) ([]*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.ListConnectedAccounts(ctx, tid, f)
}

func (s *capture) ListConnectedAccountsByConnection(ctx context.Context, tid, connectionID string) ([]*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.ListConnectedAccountsByConnection(ctx, tid, connectionID)
}

func (s *capture) UpdateConnectedAccountTokens(ctx context.Context, tid, id string, version int64, sealed []byte, st store.ConnectedAccountStatus, at time.Time) (*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.UpdateConnectedAccountTokens(ctx, tid, id, version, sealed, st, at)
}

func (s *capture) DeleteConnectedAccount(ctx context.Context, tid, id string) (*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.DeleteConnectedAccount(ctx, tid, id)
}
