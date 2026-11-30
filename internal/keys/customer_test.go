package keys

import (
	"context"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"testing"
)

// Test-side PKCS#11 transport implementation: RSA-OAEP(SHA-256) || RFC5649.
func wrapCustomer(t *testing.T, public string, key []byte) []byte {
	t.Helper()
	p, _ := pem.Decode([]byte(public))
	if p == nil {
		t.Fatal("not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	aeskey := randomRoot(t)
	head, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub.(*rsa.PublicKey), aeskey, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(aeskey)
	a := []byte{0xa6, 0x59, 0x59, 0xa6, 0, 0, 0, 32}
	r := append([]byte{}, key...)
	for j := 0; j < 6; j++ {
		for i := 1; i <= 4; i++ {
			b := append(append([]byte{}, a...), r[(i-1)*8:i*8]...)
			block.Encrypt(b, b)
			copy(a, b[:8])
			counter := binary.BigEndian.Uint64(a) ^ uint64(4*j+i)
			binary.BigEndian.PutUint64(a, counter)
			copy(r[(i-1)*8:i*8], b[8:])
		}
	}
	return append(head, append(a, r...)...)
}
func TestCustomerImport(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	root := randomRoot(t)
	w, _ := NewTenantWrapper(ctx, s, root, nil)
	blob, err := SealClientSecret(w, "t", "c", "secret")
	if err != nil {
		t.Fatal(err)
	}
	k, err := w.CreateCustomerKey(ctx, "t")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.CreateCustomerKey(ctx, "t"); err != store.ErrConflict {
		t.Fatalf("duplicate: %v", err)
	}
	pub, err := w.CustomerWrappingKey(ctx, "t", k.KID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.ImportCustomerKey(ctx, "t", k.KID, []byte("invalid")); err == nil {
		t.Fatal("malformed import accepted")
	}
	transport := wrapCustomer(t, pub, randomRoot(t))
	for _, offset := range []int{0, len(transport) - 1} {
		bad := append([]byte{}, transport...)
		bad[offset] ^= 1
		if _, err = w.ImportCustomerKey(ctx, "t", k.KID, bad); err != ErrInvalidWrappedKey {
			t.Fatalf("tampered transport accepted: %v", err)
		}
	}
	k, err = w.ImportCustomerKey(ctx, "t", k.KID, transport)
	if err != nil || k.State != "active" {
		t.Fatalf("import: %v", err)
	}
	repo, _ := store.KeyHierarchy(ctx, s)
	rows, _ := repo.ListHierarchyKeys(ctx, "t")
	native, _ := NewLocalWrapper(root)
	for _, r := range rows {
		if r.Type == store.TenantMasterKey {
			if r.ParentKID != k.KID {
				t.Fatal("wrong parent")
			}
			if _, err = native.Unwrap(r.Wrapped, hierarchyAAD(r)); err == nil {
				t.Fatal("native root still unwraps TMK")
			}
		}
	}
	if got, err := OpenClientSecret(w, "t", "c", blob); err != nil || got != "secret" {
		t.Fatalf("after import: %q %v", got, err)
	}
}
