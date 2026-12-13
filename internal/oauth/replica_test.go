package oauth

import (
	"crypto/rand"
	"net/url"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/testutil/replicaspy"
)

func TestTokenClientAuthOnPrimary(t *testing.T) {
	f := newPKJWTFixture(t)
	client, err := f.st.Clients().Get(t.Context(), f.tenantID(t, "acme"), "m2m")
	if err != nil {
		t.Fatal(err)
	}
	secret := rand.Text()
	sealed, err := keys.SealClientSecret(f.wrapper, client.TenantID, client.ClientID, secret)
	if err != nil {
		t.Fatal(err)
	}
	client.Secrets = []store.ClientSecret{{Sealed: sealed, CreatedAt: fixedNow()}}
	if err := f.st.Clients().Update(t.Context(), client); err != nil {
		t.Fatal(err)
	}
	s := replicaspy.New(f.h.Store)
	f.h.Store = s
	for _, method := range []string{"client_secret_post", "private_key_jwt"} {
		t.Run(method, func(t *testing.T) {
			form := cc("m2m", secret, "audience", "https://api.acme.test")
			if method == "private_key_jwt" {
				f.usePrivateKeyJWT(t, "m2m", pkjwtCred{id: "cred_a", spki: "rsa2048.spki.pem", alg: "RS256"})
				form = withAssertion(url.Values{"grant_type": {"client_credentials"}, "audience": {"https://api.acme.test"}}, signAssertion(t, pkjwtKey(t, "rsa2048.priv.pem"), jose.RS256, "", assertionClaims("m2m")))
			}
			rec, _ := f.call(t, true, tokenCall{host: "acme.example.test", form: form})
			if rec.Code != 200 {
				t.Fatalf("status %d", rec.Code)
			}
			s.Check(t, "Clients.Get", false)
			s.Check(t, "tx.ResourceServers.GetByIdentifier", false)
		})
	}
}
