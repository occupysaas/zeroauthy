package keys

import (
	"context"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"time"
)

const CustomerWrappingAlgorithm = "CKM_RSA_AES_KEY_WRAP"

var ErrInvalidWrappedKey = errors.New("keys: invalid wrapped key material")
var ErrKeyType = errors.New("keys: unsupported key type")

func newKeyID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
func (w *TenantWrapper) CreateCustomerKey(ctx context.Context, t string) (*store.HierarchyKey, error) {
	r, err := store.KeyHierarchy(ctx, w.Store)
	if err != nil {
		return nil, err
	}
	id, err := newKeyID()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	k := &store.HierarchyKey{TenantID: t, KID: id, Type: store.CustomerRootKey, State: "pre-activation", ParentKID: w.CurrentKID, CreatedAt: now, UpdatedAt: now}
	if err = r.CreateHierarchyKey(ctx, k); err != nil {
		return nil, err
	}
	return r.GetHierarchyKey(ctx, t, id)
}
func (w *TenantWrapper) CustomerWrappingKey(ctx context.Context, t, id string) (string, error) {
	r, err := store.KeyHierarchy(ctx, w.Store)
	if err != nil {
		return "", err
	}
	k, err := r.GetHierarchyKey(ctx, t, id)
	if err != nil {
		return "", err
	}
	if k.Type != store.CustomerRootKey {
		return "", ErrKeyType
	}
	if k.State != "pre-activation" {
		return "", store.ErrConflict
	}
	private, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		return "", err
	}
	k.PublicKey = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	k.WrappingPrivate, err = w.roots[w.CurrentKID].Wrap(x509.MarshalPKCS1PrivateKey(private), wrappingAAD(k))
	if err != nil {
		return "", err
	}
	k.ParentKID = w.CurrentKID
	k.UpdatedAt = time.Now().UTC()
	if err = r.CompareAndSwapHierarchyKey(ctx, k, k.Revision); err != nil {
		return "", err
	}
	return k.PublicKey, nil
}

// ImportCustomerKey validates transport before taking a transaction. The key
// activation and every dependent TMK move commit together; replicas cannot
// observe an active customer root with native-wrapped tenant keys.
func (w *TenantWrapper) ImportCustomerKey(ctx context.Context, t, id string, transport []byte) (*store.HierarchyKey, error) {
	r, err := store.KeyHierarchy(ctx, w.Store)
	if err != nil {
		return nil, err
	}
	k, err := r.GetHierarchyKey(ctx, t, id)
	if err != nil {
		return nil, err
	}
	if k.Type != store.CustomerRootKey {
		return nil, ErrKeyType
	}
	if k.State != "pre-activation" || len(k.WrappingPrivate) == 0 {
		return nil, store.ErrConflict
	}
	root := w.roots[k.ParentKID]
	if root == nil {
		return nil, fmt.Errorf("keys: missing root %s", k.ParentKID)
	}
	der, err := root.Unwrap(k.WrappingPrivate, wrappingAAD(k))
	if err != nil {
		return nil, err
	}
	private, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, errors.New("keys: invalid wrapping key")
	}
	material, err := unwrapCustomer(private, transport)
	if err != nil {
		return nil, ErrInvalidWrappedKey
	}
	customer, err := NewLocalWrapper(material)
	if err != nil {
		return nil, ErrInvalidWrappedKey
	}
	err = w.Store.WithTx(ctx, func(tx store.Store) error {
		rr, err := store.KeyHierarchy(ctx, tx)
		if err != nil {
			return err
		}
		current, err := rr.GetHierarchyKey(ctx, t, id)
		if err != nil {
			return err
		}
		if current.Revision != k.Revision {
			return store.ErrConflict
		}
		rows, err := rr.ListHierarchyKeys(ctx, t)
		if err != nil {
			return err
		}
		for _, tmk := range rows {
			if tmk.Type != store.TenantMasterKey || tmk.State == "destroyed" {
				continue
			}
			old, err := w.rootFor(ctx, rr, t, tmk.ParentKID)
			if err != nil {
				return err
			}
			plain, err := old.Unwrap(tmk.Wrapped, hierarchyAAD(tmk))
			if err != nil {
				return err
			}
			tmk.Wrapped, err = customer.Wrap(plain, hierarchyAAD(tmk))
			if err != nil {
				return err
			}
			tmk.ParentKID = id
			tmk.UpdatedAt = time.Now().UTC()
			if err = rr.CompareAndSwapHierarchyKey(ctx, tmk, tmk.Revision); err != nil {
				return err
			}
		}
		current.State = "active"
		current.ParentKID = w.CurrentKID
		current.WrappingPrivate = nil
		current.PublicKey = ""
		current.Wrapped, err = w.roots[w.CurrentKID].Wrap(material, hierarchyAAD(current))
		if err != nil {
			return err
		}
		current.UpdatedAt = time.Now().UTC()
		return rr.CompareAndSwapHierarchyKey(ctx, current, current.Revision)
	})
	if err != nil {
		return nil, err
	}
	return r.GetHierarchyKey(ctx, t, id)
}

// PKCS#11 CKM_RSA_AES_KEY_WRAP transport: RSA-OAEP SHA-256/MGF1-SHA256
// encrypted ephemeral AES-256 key followed by RFC5649 padded AES key wrap.
// This API accepts exactly a 32-byte imported AES root (40-byte KWP payload).
func unwrapCustomer(private *rsa.PrivateKey, transport []byte) ([]byte, error) {
	size := private.Size()
	if len(transport) != size+40 {
		return nil, ErrInvalidWrappedKey
	}
	ephemeral, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, private, transport[:size], nil)
	if err != nil || len(ephemeral) != 32 {
		return nil, ErrInvalidWrappedKey
	}
	block, err := aes.NewCipher(ephemeral)
	if err != nil {
		return nil, ErrInvalidWrappedKey
	}
	a := append([]byte{}, transport[size:size+8]...)
	r := append([]byte{}, transport[size+8:]...)
	var b [16]byte
	for j := 5; j >= 0; j-- {
		for i := 4; i >= 1; i-- {
			binary.BigEndian.PutUint64(b[:8], binary.BigEndian.Uint64(a)^uint64(4*j+i))
			copy(b[8:], r[(i-1)*8:i*8])
			block.Decrypt(b[:], b[:])
			copy(a, b[:8])
			copy(r[(i-1)*8:i*8], b[8:])
		}
	}
	if subtle.ConstantTimeCompare(a, []byte{0xa6, 0x59, 0x59, 0xa6, 0, 0, 0, 32}) != 1 {
		return nil, ErrInvalidWrappedKey
	}
	return r, nil
}
