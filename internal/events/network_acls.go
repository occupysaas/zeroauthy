package events

import (
	"context"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// network_acls.v1 (Plan 38c): the network ACL methods and capability pass
// through the wrapper, also on transaction stores.

func (s *capture) CheckNetworkACLsSupport(ctx context.Context) error {
	_, err := store.NetworkACLs(ctx, s.Store)
	return err
}

func (s *capture) CreateNetworkACL(ctx context.Context, a *store.NetworkACL) error {
	repo, err := store.NetworkACLs(ctx, s.Store)
	if err != nil {
		return err
	}
	return repo.CreateNetworkACL(ctx, a)
}

func (s *capture) GetNetworkACL(ctx context.Context, tid, id string) (*store.NetworkACL, error) {
	repo, err := store.NetworkACLs(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.GetNetworkACL(ctx, tid, id)
}

func (s *capture) ListNetworkACLs(ctx context.Context, tid string) ([]*store.NetworkACL, error) {
	repo, err := store.NetworkACLs(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.ListNetworkACLs(ctx, tid)
}

func (s *capture) UpdateNetworkACL(ctx context.Context, a *store.NetworkACL) error {
	repo, err := store.NetworkACLs(ctx, s.Store)
	if err != nil {
		return err
	}
	return repo.UpdateNetworkACL(ctx, a)
}

func (s *capture) DeleteNetworkACL(ctx context.Context, tid, id string) error {
	repo, err := store.NetworkACLs(ctx, s.Store)
	if err != nil {
		return err
	}
	return repo.DeleteNetworkACL(ctx, tid, id)
}

func (s *capture) NetworkACLRevision(ctx context.Context, tid string) (int64, error) {
	repo, err := store.NetworkACLs(ctx, s.Store)
	if err != nil {
		return 0, err
	}
	return repo.NetworkACLRevision(ctx, tid)
}
