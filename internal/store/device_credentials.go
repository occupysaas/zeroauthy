package store

import (
	"context"
	"errors"
)

// DeviceCredential is a stored public key. It is never an OAuth grant.
type DeviceCredential struct{ TenantID, ID, UserID, ClientID, DeviceID, DeviceName, Value string }

func (a *DeviceCredential) Clone() *DeviceCredential {
	if a == nil {
		return nil
	}
	b := *a
	return &b
}

// DeviceCredentialStore stores public keys, isolated by tenant.
type DeviceCredentialStore interface {
	CreateDeviceCredential(context.Context, *DeviceCredential) error
	GetDeviceCredential(context.Context, string, string) (*DeviceCredential, error)
	ListDeviceCredentials(context.Context, string) ([]*DeviceCredential, error)
	DeleteDeviceCredential(context.Context, string, string) error
}

var ErrDeviceCredentialsUnavailable = errors.New("store: device_credentials.v1 unavailable")

type DeviceCredentialsSupporter interface{ CheckDeviceCredentialsSupport(context.Context) error }

func DeviceCredentials(ctx context.Context, s Store) (DeviceCredentialStore, error) {
	if c, ok := s.(DeviceCredentialsSupporter); ok {
		if err := c.CheckDeviceCredentialsSupport(ctx); err != nil {
			return nil, err
		}
	}
	r, ok := s.(DeviceCredentialStore)
	if !ok {
		return nil, ErrDeviceCredentialsUnavailable
	}
	return r, nil
}
