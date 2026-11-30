package keys

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// envelope is the stored form of an encrypted private key. A random data
// encryption key (DEK) encrypts the payload, and the Wrapper encrypts the
// DEK. Both layers are bound to the same AAD.
type envelope struct {
	Version int    `json:"v"`
	TMK     string `json:"tmk,omitempty"`
	// v2 prefixes the wrapped DEK with uint32(len(AAD)) || AAD for online
	// rewrap. Opening still verifies the caller-supplied binding at both layers.
	DEK []byte `json:"dek"` // wrapped DEK
	CT  []byte `json:"ct"`  // nonce || AES-256-GCM ciphertext under the DEK
}

func seal(w Wrapper, plaintext, aad []byte) ([]byte, error) {
	return sealVersion(w, plaintext, aad, 1, "")
}

func sealVersion(w Wrapper, plaintext, aad []byte, version int, kid string) ([]byte, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	aead, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	ct, err := gcmSeal(aead, plaintext, aad)
	if err != nil {
		return nil, err
	}
	wrapped, err := w.Wrap(dek, aad)
	if err != nil {
		return nil, err
	}
	if version == 2 {
		wrapped = append(binary.BigEndian.AppendUint32(nil, uint32(len(aad))), append(aad, wrapped...)...)
	}
	return json.Marshal(envelope{Version: version, TMK: kid, DEK: wrapped, CT: ct})
}

func unseal(w Wrapper, blob, aad []byte) ([]byte, error) {
	env, err := parseEnvelope(blob)
	if err != nil {
		return nil, err
	}
	if env.Version != 1 {
		return nil, fmt.Errorf("keys: unsupported envelope version %d", env.Version)
	}
	return openEnvelope(w, env, aad)
}
func parseEnvelope(blob []byte) (envelope, error) {
	var env envelope
	if err := json.Unmarshal(blob, &env); err != nil {
		return env, fmt.Errorf("keys: malformed envelope")
	}
	if env.Version != 1 && env.Version != 2 {
		return env, fmt.Errorf("keys: unsupported envelope version %d", env.Version)
	}
	return env, nil
}
func openEnvelope(w Wrapper, env envelope, aad []byte) ([]byte, error) {
	wrapped := env.DEK
	if env.Version == 2 {
		binding, ct, err := dekBinding(wrapped)
		if err != nil || !bytes.Equal(binding, aad) {
			return nil, errors.New("keys: envelope binding mismatch")
		}
		wrapped = ct
	}
	dek, err := w.Unwrap(wrapped, aad)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	return gcmOpen(aead, env.CT, aad)
}

func dekBinding(blob []byte) ([]byte, []byte, error) {
	if len(blob) < 4 {
		return nil, nil, errors.New("keys: malformed wrapped DEK")
	}
	n := uint64(binary.BigEndian.Uint32(blob))
	if n > uint64(len(blob)-4) || n > 1024*1024 {
		return nil, nil, errors.New("keys: malformed wrapped DEK")
	}
	return blob[4 : 4+int(n)], blob[4+int(n):], nil
}
