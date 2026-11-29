package storeplugin

import (
	"context"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// token_vault.v1 (Plan 43): the Token Vault methods and capability pass
// through the wrapper, also on transaction stores.

func (s *opened) CheckTokenVaultSupport(ctx context.Context) error {
	_, err := store.TokenVault(ctx, s.Store)
	return err
}

func (s *opened) CreateConnectSession(ctx context.Context, c *store.ConnectSession) error {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return err
	}
	return repo.CreateConnectSession(ctx, c)
}

func (s *opened) GetConnectSession(ctx context.Context, tid, hash string) (*store.ConnectSession, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.GetConnectSession(ctx, tid, hash)
}

func (s *opened) GetConnectSessionBy(ctx context.Context, tid, field, hash string) (*store.ConnectSession, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.GetConnectSessionBy(ctx, tid, field, hash)
}

func (s *opened) AdvanceConnectSession(ctx context.Context, from store.ConnectSessionStatus, next *store.ConnectSession) error {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return err
	}
	return repo.AdvanceConnectSession(ctx, from, next)
}

func (s *opened) DeleteExpiredConnectSessions(ctx context.Context, before time.Time) (int, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return 0, err
	}
	return repo.DeleteExpiredConnectSessions(ctx, before)
}

func (s *opened) SaveConnectedAccount(ctx context.Context, a *store.ConnectedAccount) (*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.SaveConnectedAccount(ctx, a)
}

func (s *opened) GetConnectedAccount(ctx context.Context, tid, id string) (*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.GetConnectedAccount(ctx, tid, id)
}

func (s *opened) ListConnectedAccounts(ctx context.Context, tid string, f store.ConnectedAccountFilter) ([]*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.ListConnectedAccounts(ctx, tid, f)
}

func (s *opened) ListConnectedAccountsByConnection(ctx context.Context, tid, connectionID string) ([]*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.ListConnectedAccountsByConnection(ctx, tid, connectionID)
}

func (s *opened) UpdateConnectedAccountTokens(ctx context.Context, tid, id string, version int64, sealed []byte, st store.ConnectedAccountStatus, at time.Time) (*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.UpdateConnectedAccountTokens(ctx, tid, id, version, sealed, st, at)
}

func (s *opened) DeleteConnectedAccount(ctx context.Context, tid, id string) (*store.ConnectedAccount, error) {
	repo, err := store.TokenVault(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.DeleteConnectedAccount(ctx, tid, id)
}
