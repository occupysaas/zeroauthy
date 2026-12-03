package store

import (
	"context"
	"errors"
	"slices"
	"time"
)

// ConnectionIcon is a tenant-owned raster image, addressed by its SHA-256 hash.
type ConnectionIcon struct {
	TenantID, ID, ContentType string
	Data                      []byte
	CreatedAt                 time.Time
}

func (v *ConnectionIcon) Clone() *ConnectionIcon {
	if v == nil {
		return nil
	}
	out := *v
	out.Data = slices.Clone(v.Data)
	return &out
}

type ConnectionIcons interface {
	Put(context.Context, *ConnectionIcon) error
	Get(context.Context, string, string) (*ConnectionIcon, error)
	Delete(context.Context, string, string) error
	Count(context.Context, string) (int, error)
	// ListOlderThan returns metadata only, oldest first, with a strict cutoff.
	ListOlderThan(context.Context, time.Time, int) ([]*ConnectionIcon, error)
}

var ErrConnectionIconsUnavailable = errors.New("store: connection icons unavailable")

type ConnectionIconsProvider interface{ ConnectionIcons() ConnectionIcons }
type ConnectionIconsSupporter interface{ CheckConnectionIconsSupport(context.Context) error }

func IconStore(ctx context.Context, s Store) (ConnectionIcons, error) {
	if c, ok := s.(ConnectionIconsSupporter); ok {
		if err := c.CheckConnectionIconsSupport(ctx); err != nil {
			return nil, err
		}
	}
	if p, ok := s.(ConnectionIconsProvider); ok {
		return p.ConnectionIcons(), nil
	}
	return nil, ErrConnectionIconsUnavailable
}

func ValidateConnectionIcon(v *ConnectionIcon) error {
	if v == nil || v.TenantID == "" || len(v.TenantID) > 64 || len(v.ID) != 64 || len(v.Data) == 0 || len(v.Data) > 262144 {
		return ErrInvalid
	}
	for _, c := range v.ID {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ErrInvalid
		}
	}
	switch v.ContentType {
	case "image/png", "image/jpeg", "image/webp":
		return nil
	}
	return ErrInvalid
}
