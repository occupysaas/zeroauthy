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

// SealedRecord is an opaque, ciphertext-bearing storage row for operator
// migration. Drivers preserve every other field and compare the complete old
// representation before replacing it. Kind and ID are driver-private cursors.
type SealedRecord struct {
	Kind, ID, TenantID string
	Data               []byte
}

// SealedRecordBatchBytes keeps JSON RPC batches below gRPC message limits.
const SealedRecordBatchBytes = 1 << 20

type SealedRecordStore interface {
	ListSealedRecords(context.Context, string, string, int) ([]SealedRecord, string, error)
	CompareAndSwapSealedRecord(context.Context, SealedRecord, []byte) error
}

// SealedRecordKind restricts operator traversal to ciphertext-bearing records.
// Public profiles, logs and arbitrary user metadata never enter the rewriter.
func SealedRecordKind(kind string) bool {
	switch kind {
	case "mfa_challenges", "challenges", "auth_transactions", "transactions", "auth_codes", "authCodes", "device_codes", "deviceCodes", "ciba_requests", "cibaRequests", "passwordless_codes", "passwordlessCodes", "directory_provisionings", "directoryProvisionings", "mfa_guardian", "tenants", "clients", "resource_servers", "resourceServers", "signing_keys", "signingKeys", "connections", "connection_keys", "connectionKeys", "actions", "action_versions", "actionVersions", "action_modules", "modules", "action_module_versions", "moduleVersions", "action_jobs", "actionJobs", "action_continues", "continues", "jobs", "email_providers", "emailProviders", "mfa_authenticators", "authenticators", "guardian_settings", "guardian", "phone_providers", "phoneProviders", "tls_assets", "tlsAssets", "flow_vault_connections", "flowVault", "connected_accounts", "connectedAccounts", "connect_sessions", "connectSessions", "federation_attempts", "fedAttempts", "federated_tokens", "fedTokens", "directory_admin_grants", "ad_provisionings", "adProvisionings", "organization_invitations", "orgInvitations", "log_streams", "logStreams", "event_streams", "eventStreams":
		return true
	}
	return false
}

// KeyHierarchyPager bounds deployment-wide rotation reads. Cursor is opaque to
// the caller and rows are stable under ciphertext/revision-only updates.
type KeyHierarchyPager interface {
	ListHierarchyKeysPage(context.Context, string, int) ([]*HierarchyKey, string, error)
}

// KeyHierarchyMaintenance selects only tenants with retired generations, so
// maintenance does not scan every tenant's encrypted application data.
type KeyHierarchyMaintenance interface {
	PendingKeyTenants(context.Context) ([]string, error)
}
