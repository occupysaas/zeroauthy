package seed

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/netacl"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// A seed network ACL (Plan 38c) is the Management API's create body.

type seedACL struct {
	Description *string         `json:"description"`
	Active      *bool           `json:"active"`
	Priority    *int            `json:"priority"`
	Rule        json.RawMessage `json:"rule"`
}

func parseSeedACL(entry map[string]any) (*netacl.ACL, error) {
	raw, err := json.Marshal(cloneYAMLMap(entry))
	if err != nil {
		return nil, err
	}
	var b seedACL
	if err := strictJSON(raw, &b); err != nil {
		return nil, errors.New("unknown or malformed property")
	}
	if b.Description == nil || b.Active == nil || len(b.Rule) == 0 {
		return nil, errors.New("description, active and rule are required")
	}
	rule, err := netacl.ParseRule(b.Rule)
	if err != nil {
		return nil, err
	}
	a := &netacl.ACL{Description: *b.Description, Active: *b.Active, Priority: netacl.DefaultPriority, Rule: rule}
	if b.Priority != nil {
		a.Priority = *b.Priority
	}
	if _, err := netacl.Validate(a); err != nil {
		return nil, err
	}
	return a, nil
}

func validateNetworkACLs(in *Tenant) error {
	if len(in.NetworkACLs) > store.MaxNetworkACLs {
		return fmt.Errorf("network ACLs: at most %d per tenant", store.MaxNetworkACLs)
	}
	seen := map[int]bool{}
	for i, entry := range in.NetworkACLs {
		a, err := parseSeedACL(entry)
		if err != nil {
			return fmt.Errorf("network ACL %d: %w", i+1, err)
		}
		if seen[a.Priority] {
			return fmt.Errorf("network ACL %d: priority %d is used twice", i+1, a.Priority)
		}
		seen[a.Priority] = true
	}
	return nil
}

// applyNetworkACLs creates the seed's ACLs whose priority is free, so
// runtime edits survive a restart.
func applyNetworkACLs(ctx context.Context, st store.Store, tid string, entries []map[string]any, now time.Time) error {
	if len(entries) == 0 {
		return nil
	}
	repo, err := store.NetworkACLs(ctx, st)
	if err != nil {
		return fmt.Errorf("network ACLs: %w", err)
	}
	rows, err := repo.ListNetworkACLs(ctx, tid)
	if err != nil {
		return err
	}
	taken := map[int]bool{}
	for _, r := range rows {
		taken[r.Priority] = true
	}
	for i, entry := range entries {
		a, err := parseSeedACL(entry)
		if err != nil {
			return fmt.Errorf("network ACL %d: %w", i+1, err)
		}
		if taken[a.Priority] {
			continue
		}
		rule, _ := json.Marshal(a.Rule)
		row := &store.NetworkACL{TenantID: tid, ID: seedUUID(), Description: a.Description, Active: a.Active, Priority: a.Priority, Rule: rule, CreatedAt: now, UpdatedAt: now}
		if err := repo.CreateNetworkACL(ctx, row); err != nil {
			return fmt.Errorf("network ACL %d: %w", i+1, err)
		}
	}
	return nil
}

func seedUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// strictJSON decodes raw into v, refusing unknown fields.
func strictJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
