package keys

import "context"

// SealWithAAD moves legacy direct-wrap callers onto versioned envelopes without
// changing their authenticated binding. Empty owner means deployment material,
// owned by the system tenant.
func SealWithAAD(w Wrapper, tenantID string, plain, aad []byte) ([]byte, error) {
	if tenantID == "" {
		if tw, ok := w.(*TenantWrapper); ok && tw.enabled {
			tn, err := tw.Store.Tenants().GetByName(context.Background(), "system")
			if err != nil {
				return nil, err
			}
			tenantID = tn.ID
		}
	}
	return sealTenant(w, tenantID, plain, aad)
}

// OpenWithAAD also opens the raw GCM form deployed before envelope migration.
func OpenWithAAD(w Wrapper, tenantID string, blob, aad []byte) ([]byte, error) {
	if _, err := parseEnvelope(blob); err != nil {
		return w.Unwrap(blob, aad)
	}
	if tenantID == "" {
		if tw, ok := w.(*TenantWrapper); ok && tw.enabled {
			tn, err := tw.Store.Tenants().GetByName(context.Background(), "system")
			if err != nil {
				return nil, err
			}
			tenantID = tn.ID
		}
	}
	return unsealTenant(w, tenantID, blob, aad)
}
