package store

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

// MaxNetworkACLs is the per-tenant ACL limit (Plan 38c, LR38c-4).
const MaxNetworkACLs = 10

// ErrNetworkACLLimit is a create beyond MaxNetworkACLs.
var ErrNetworkACLLimit = errors.New("store: network ACL limit reached")

// ErrNetworkACLsUnavailable reports a storage plugin without network_acls.v1.
var ErrNetworkACLsUnavailable = errors.New("store: network ACLs unavailable")

// NetworkACL is a tenant access control list (Plan 38c, D-0250). Rule is
// the validated rule JSON; internal/netacl owns its shape.
type NetworkACL struct {
	TenantID    string
	ID          string
	Description string
	Active      bool
	Priority    int
	Rule        []byte
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Clone returns a deep copy.
func (a *NetworkACL) Clone() *NetworkACL {
	if a == nil {
		return nil
	}
	out := *a
	out.Rule = slices.Clone(a.Rule)
	return &out
}

// NetworkACLStore stores network ACLs. Every write increments the tenant's
// revision in the same transaction, so replicas can tell their compiled
// rules are stale.
type NetworkACLStore interface {
	// CreateNetworkACL stores a new ACL: ErrConflict when its ID or
	// priority is taken in the tenant, ErrNetworkACLLimit when the tenant
	// already has MaxNetworkACLs.
	CreateNetworkACL(ctx context.Context, a *NetworkACL) error
	GetNetworkACL(ctx context.Context, tenantID, id string) (*NetworkACL, error)
	// ListNetworkACLs lists the tenant's ACLs by priority, then ID.
	ListNetworkACLs(ctx context.Context, tenantID string) ([]*NetworkACL, error)
	// UpdateNetworkACL replaces an ACL's fields, keeping CreatedAt:
	// ErrNotFound, or ErrConflict when the priority belongs to another ACL.
	UpdateNetworkACL(ctx context.Context, a *NetworkACL) error
	// DeleteNetworkACL deletes an ACL or returns ErrNotFound.
	DeleteNetworkACL(ctx context.Context, tenantID, id string) error
	// NetworkACLRevision is the tenant's revision: 0 before any write.
	NetworkACLRevision(ctx context.Context, tenantID string) (int64, error)
}

// NetworkACLsSupporter is implemented by stores that can tell whether they
// store network ACLs.
type NetworkACLsSupporter interface {
	CheckNetworkACLsSupport(context.Context) error
}

// NetworkACLs returns s's NetworkACLStore after checking the capability.
func NetworkACLs(ctx context.Context, s Store) (NetworkACLStore, error) {
	if capability, ok := s.(NetworkACLsSupporter); ok {
		if err := capability.CheckNetworkACLsSupport(ctx); err != nil {
			return nil, err
		}
	}
	repo, ok := s.(NetworkACLStore)
	if !ok {
		return nil, ErrNetworkACLsUnavailable
	}
	return repo, nil
}

// SortNetworkACLs orders ACLs by priority, then ID, for drivers.
func SortNetworkACLs(list []*NetworkACL) {
	slices.SortFunc(list, func(a, b *NetworkACL) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), strings.Compare(a.ID, b.ID))
	})
}

// ClientRevisions is implemented by stores that count each tenant's client
// writes (Plan 45c): Clients().Create, Update and Delete increment the
// revision in the same transaction, so a cache of client data keyed by it
// is never stale. 0 before any write.
type ClientRevisions interface {
	ClientRevision(ctx context.Context, tenantID string) (int64, error)
}
