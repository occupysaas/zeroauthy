package keys

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/go-jose/go-jose/v4"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// VerificationKeys returns only managed current, next and previous keys.
// Custom public JWKS are intentionally not an authentication trust source.
func (m *Manager) VerificationKeys(ctx context.Context, tenantID string) (jose.JSONWebKeySet, error) {
	return publicKeySet(m.store.List(ctx, tenantID))
}

func publicKeySet(ks []*store.SigningKey, err error) (jose.JSONWebKeySet, error) {
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	for _, status := range []store.KeyStatus{store.KeyCurrent, store.KeyNext, store.KeyPrevious} {
		for _, k := range ks {
			if k.Status != status {
				continue
			}
			var jwk jose.JSONWebKey
			if err := json.Unmarshal(k.PublicJWK, &jwk); err != nil {
				return jose.JSONWebKeySet{}, fmt.Errorf("keys: stored JWK %s: %w", k.KID, err)
			}
			// Keys stored before C19 was resolved carry alg RS256; publish
			// them without it, as new keys are (see generateAt).
			jwk.Algorithm = ""
			set.Keys = append(set.Keys, jwk)
		}
	}
	return set, nil
}
