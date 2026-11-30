package store

import (
	"context"
	"errors"
	"slices"
	"time"
)

const TenantMasterKey = "tenant-master-key"
const CustomerRootKey = "customer-provided-root-key"

var ErrKeyHierarchyUnavailable = errors.New("store: key hierarchy unavailable")

// HierarchyKey contains only sealed key material. Revision is the CAS token.
// Slot enforces one active TMK and one pending/active customer root per tenant.
type HierarchyKey struct {
	TenantID, KID, Type, State, ParentKID string
	Wrapped, WrappingPrivate              []byte
	PublicKey                             string
	Revision                              int64
	CreatedAt, UpdatedAt                  time.Time
}

func (k *HierarchyKey) Clone() *HierarchyKey {
	if k == nil {
		return nil
	}
	n := *k
	n.Wrapped = slices.Clone(k.Wrapped)
	n.WrappingPrivate = slices.Clone(k.WrappingPrivate)
	return &n
}
func (k *HierarchyKey) Slot() string {
	if k.Type == TenantMasterKey && k.State == "active" {
		return "active"
	}
	if k.Type == CustomerRootKey && (k.State == "active" || k.State == "pre-activation") {
		return "current"
	}
	return k.KID
}
func (k *HierarchyKey) Validate() error {
	if k.TenantID == "" || len(k.TenantID) > 255 || k.KID == "" || len(k.KID) > 64 || (k.Type != TenantMasterKey && k.Type != CustomerRootKey) || len(k.ParentKID) > 64 {
		return ErrInvalid
	}
	switch k.State {
	case "pre-activation", "active", "deactivated", "destroyed":
	default:
		return ErrInvalid
	}
	return nil
}

type KeyHierarchyStore interface {
	CreateHierarchyKey(context.Context, *HierarchyKey) error
	GetHierarchyKey(context.Context, string, string) (*HierarchyKey, error)
	// Empty tenant lists all tenants, for operator rotation only.
	ListHierarchyKeys(context.Context, string) ([]*HierarchyKey, error)
	// CAS replaces an existing row only at expected revision, incrementing it.
	CompareAndSwapHierarchyKey(context.Context, *HierarchyKey, int64) error
}
type KeyHierarchySupporter interface{ CheckKeyHierarchySupport(context.Context) error }

func KeyHierarchy(ctx context.Context, s Store) (KeyHierarchyStore, error) {
	if c, ok := s.(KeyHierarchySupporter); ok {
		if err := c.CheckKeyHierarchySupport(ctx); err != nil {
			return nil, err
		}
	}
	r, ok := s.(KeyHierarchyStore)
	if !ok {
		return nil, ErrKeyHierarchyUnavailable
	}
	return r, nil
}
