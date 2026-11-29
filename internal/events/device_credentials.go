package events

import (
	"context"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// device_credentials.v1 (Plan 38c): the network Credential methods and capability pass
// through the wrapper, also on transaction stores.

func (s *capture) CheckDeviceCredentialsSupport(ctx context.Context) error {
	_, err := store.DeviceCredentials(ctx, s.Store)
	return err
}

func (s *capture) CreateDeviceCredential(ctx context.Context, a *store.DeviceCredential) error {
	repo, err := store.DeviceCredentials(ctx, s.Store)
	if err != nil {
		return err
	}
	return repo.CreateDeviceCredential(ctx, a)
}

func (s *capture) GetDeviceCredential(ctx context.Context, tid, id string) (*store.DeviceCredential, error) {
	repo, err := store.DeviceCredentials(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.GetDeviceCredential(ctx, tid, id)
}

func (s *capture) ListDeviceCredentials(ctx context.Context, tid string) ([]*store.DeviceCredential, error) {
	repo, err := store.DeviceCredentials(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return repo.ListDeviceCredentials(ctx, tid)
}

func (s *capture) DeleteDeviceCredential(ctx context.Context, tid, id string) error {
	repo, err := store.DeviceCredentials(ctx, s.Store)
	if err != nil {
		return err
	}
	return repo.DeleteDeviceCredential(ctx, tid, id)
}
