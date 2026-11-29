package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// customJWKSEnv: tenant acme with one custom public key and two ready
// custom domains, one marked to publish it (Plan 45c item 3, LR45c-2).
func customJWKSEnv(t *testing.T) (http.Handler, *rsa.PrivateKey) {
	t.Helper()
	h, st := newMgmtEnv(t)
	ctx := context.Background()
	tn, err := st.Tenants().GetByName(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pub, _ := (jose.JSONWebKey{Key: &key.PublicKey, KeyID: "customer-key", Algorithm: "RS256", Use: "sig"}).MarshalJSON()
	if err := st.CustomSigningKeys().Replace(ctx, &store.CustomSigningKeySet{TenantID: tn.ID, JWKS: json.RawMessage(`{"keys":[` + string(pub) + `]}`)}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*store.CustomDomain{
		{TenantID: tn.ID, ID: "dom-marked", Domain: "login.customer.test", Status: "ready", DomainMetadata: map[string]string{"zeroauthy_publish_custom_jwks": "true"}},
		{TenantID: tn.ID, ID: "dom-plain", Domain: "plain.customer.test", Status: "ready"},
	} {
		if err := st.CustomDomains().Create(ctx, d); err != nil {
			t.Fatal(err)
		}
		if err := st.CustomDomains().PutHost(ctx, &store.HostBinding{Host: d.Domain, TenantID: tn.ID, DomainID: d.ID, Kind: store.HostPublic, Active: true}); err != nil {
			t.Fatal(err)
		}
	}
	return h, key
}

func jwksKids(t *testing.T, h http.Handler, host string) map[string]bool {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "https://"+host+"/.well-known/jwks.json", nil))
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			D   string `json:"d"`
		} `json:"keys"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &set) != nil {
		t.Fatalf("%s jwks: %d %s", host, rec.Code, rec.Body)
	}
	out := map[string]bool{}
	for _, k := range set.Keys {
		if k.D != "" {
			t.Fatalf("%s publishes private key material", host)
		}
		out[k.Kid] = true
	}
	return out
}

func TestCustomJWKSPublishedOnMarkedHost(t *testing.T) {
	h, _ := customJWKSEnv(t)
	marked := jwksKids(t, h, "login.customer.test")
	canonical := jwksKids(t, h, "acme.example.test")
	if !marked["customer-key"] || len(marked) != len(canonical)+1 {
		t.Fatalf("marked host %v, canonical %v", marked, canonical)
	}
	for kid := range canonical {
		if !marked[kid] {
			t.Fatalf("managed key %s missing on the marked host", kid)
		}
	}
	if canonical["customer-key"] || jwksKids(t, h, "plain.customer.test")["customer-key"] {
		t.Fatal("custom key published on an unmarked host")
	}
}

// TestCustomJWKSNotTrusted: publishing changes nothing about trust — a
// token signed by the custom key is refused on the marked host.
func TestCustomJWKSNotTrusted(t *testing.T) {
	h, key := customJWKSEnv(t)
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "customer-key"))
	raw, _ := jwt.Signed(signer).Claims(map[string]any{"iss": "https://login.customer.test/", "sub": "auth0|someone", "aud": []string{"https://login.customer.test/userinfo"},
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "scope": "openid profile"}).Serialize()
	req := httptest.NewRequest("GET", "https://login.customer.test/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("userinfo accepted a custom-key token: %d %s", rec.Code, rec.Body)
	}
}
