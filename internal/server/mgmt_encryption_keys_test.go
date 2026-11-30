package server

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestEncryptionKeysExactScopes(t *testing.T) {
	seedText := strings.Replace(mgmtSeed, `"delete:connections"]`, `"delete:connections", "read:encryption_keys", "create:encryption_keys", "update:encryption_keys", "delete:encryption_keys"]`, 1)
	h, _ := newMgmtEnvSeed(t, seedText, func(d *Deps) {
		w, err := keys.NewTenantWrapper(context.Background(), d.Store, bytes.Repeat([]byte{5}, 32), nil)
		if err != nil {
			t.Fatal(err)
		}
		d.Wrapper = w
	})
	ops := []struct{ method, path, scope string }{{"GET", "keys/encryption", "read:encryption_keys"}, {"GET", "keys/encryption/missing", "read:encryption_keys"}, {"POST", "keys/encryption", "create:encryption_keys"}, {"POST", "keys/encryption/missing/wrapping-key", "create:encryption_keys"}, {"POST", "keys/encryption/missing", "update:encryption_keys"}, {"POST", "keys/encryption/rekey", "create:encryption_keys update:encryption_keys"}, {"DELETE", "keys/encryption/missing", "delete:encryption_keys"}}
	for _, scope := range []string{"read:encryption_keys", "create:encryption_keys", "update:encryption_keys", "delete:encryption_keys", "create:encryption_keys update:encryption_keys"} {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"admin"}, "client_secret": {"admin-s3cret"}, "audience": {acmeMgmtAPI}, "scope": {scope}}
		req := httptest.NewRequest("POST", "https://acme.example.test/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var body map[string]any
		json.Unmarshal(rec.Body.Bytes(), &body)
		token, _ := body["access_token"].(string)
		if rec.Code != 200 || token == "" {
			t.Fatalf("token %d %s", rec.Code, rec.Body)
		}
		for _, op := range ops {
			rec, _ := sendJSON(h, op.method, "https://acme.example.test/api/v2/"+op.path, token, map[string]any{})
			allowed := true
			for _, need := range strings.Fields(op.scope) {
				if !strings.Contains(" "+scope+" ", " "+need+" ") {
					allowed = false
				}
			}
			if !allowed && rec.Code != 403 {
				t.Errorf("%s authorized %s %s: %d", scope, op.method, op.path, rec.Code)
			}
			if allowed && (rec.Code == 401 || rec.Code == 403 || rec.Code == 501) {
				t.Errorf("%s refused %s %s: %d %s", scope, op.method, op.path, rec.Code, rec.Body)
			}
		}
	}
}
