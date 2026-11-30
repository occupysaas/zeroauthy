package mgmt_test

import (
	"context"
	"crypto/rand"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"net/http"
	"testing"
)

func TestEncryptionKeysAPI(t *testing.T) {
	e := newClientsEnv(t)
	root := make([]byte, 32)
	rand.Read(root)
	w, err := keys.NewTenantWrapper(context.Background(), e.st, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.h.Wrapper = w
	rec, out := e.call(t, e.tn, m2mCaller("read:encryption_keys"), "GET", "/api/v2/keys/encryption?include_totals=true", nil, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetEncryptionKeys(w, r, mgmtapi.GetEncryptionKeysParams{})
	})
	if rec.Code != 200 {
		t.Fatalf("list %d %s", rec.Code, rec.Body.String())
	}
	if out.(map[string]any)["total"].(float64) != 3 {
		t.Fatalf("hierarchy %v", out)
	}
	rec, out = e.call(t, e.tn, m2mCaller("create:encryption_keys"), "POST", "/api/v2/keys/encryption", `{"type":"customer-provided-root-key"}`, e.h.PostEncryption)
	if rec.Code != 201 {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}
	kid := out.(map[string]any)["kid"].(string)
	rec, _ = e.call(t, e.tn, m2mCaller("create:encryption_keys"), "POST", "/api/v2/keys/encryption", `{"type":"customer-provided-root-key"}`, e.h.PostEncryption)
	if rec.Code != 409 {
		t.Fatalf("duplicate %d", rec.Code)
	}
	rec, out = e.call(t, e.tn, m2mCaller("create:encryption_keys"), "POST", "/api/v2/keys/encryption/"+kid+"/wrapping-key", nil, func(w http.ResponseWriter, r *http.Request) { e.h.PostEncryptionWrappingKey(w, r, kid) })
	if rec.Code != 201 || out.(map[string]any)["algorithm"] != "CKM_RSA_AES_KEY_WRAP" {
		t.Fatalf("wrapping %d %v", rec.Code, out)
	}
	rec, _ = e.call(t, e.tn, m2mCaller("update:encryption_keys"), "POST", "/api/v2/keys/encryption/"+kid, `{"wrapped_key":"invalid"}`, func(w http.ResponseWriter, r *http.Request) { e.h.PostEncryptionKey(w, r, kid) })
	if rec.Code != 400 {
		t.Fatalf("invalid %d", rec.Code)
	}
	rec, _ = e.call(t, e.tn, m2mCaller("create:encryption_keys"), "POST", "/api/v2/keys/encryption", `{"type":"customer-provided-root-key","private_key":"must reject"}`, e.h.PostEncryption)
	if rec.Code != 400 {
		t.Fatalf("unknown fields %d", rec.Code)
	}
}
func TestEncryptionKeysUnavailable(t *testing.T) {
	e := newClientsEnv(t)
	rec, _ := e.call(t, e.tn, m2mCaller("read:encryption_keys"), "GET", "/api/v2/keys/encryption", nil, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetEncryptionKeys(w, r, mgmtapi.GetEncryptionKeysParams{})
	})
	if rec.Code != 501 {
		t.Fatalf("missing hierarchy wrapper: %d", rec.Code)
	}
}

func TestEncryptionKeysFormBody(t *testing.T) {
	e := newClientsEnv(t)
	root := make([]byte, 32)
	rand.Read(root)
	tw, err := keys.NewTenantWrapper(context.Background(), e.st, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.h.Wrapper = tw
	header := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	for _, body := range []string{"type=customer-provided-root-key&type=customer-provided-root-key", "type=customer-provided-root-key&unexpected=value"} {
		rec, _ := e.callWith(t, e.tn, m2mCaller("create:encryption_keys"), "POST", "/api/v2/keys/encryption", body, header, e.h.PostEncryption)
		if rec.Code != 400 {
			t.Fatalf("invalid form %d", rec.Code)
		}
	}
	rec, _ := e.callWith(t, e.tn, m2mCaller("create:encryption_keys"), "POST", "/api/v2/keys/encryption", "type=customer-provided-root-key", header, e.h.PostEncryption)
	if rec.Code != 201 {
		t.Fatalf("form create %d %s", rec.Code, rec.Body)
	}
}
