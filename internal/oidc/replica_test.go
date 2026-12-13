package oidc

import (
	"net/http/httptest"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/testutil/replicaspy"
)

func TestJWKSOptsIn(t *testing.T) {
	s := replicaspy.New(memory.New())
	tn := &store.Tenant{ID: "acme", Name: "acme"}
	if err := s.Tenants().Create(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	d := &store.CustomDomain{TenantID: tn.ID, ID: "example", Domain: "login.example.test", DomainMetadata: map[string]string{PublishCustomJWKSMetadata: "true"}}
	if err := s.CustomDomains().Create(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	h := Handlers{Store: s, Keys: keys.NewManager(s.SigningKeys(), nil)}
	req := httptest.NewRequest("GET", "/.well-known/jwks.json", nil)
	req = req.WithContext(tenant.WithResolved(req.Context(), tenant.Resolved{Tenant: tn, Host: d.Domain}))
	rec := httptest.NewRecorder()
	h.Jwks(rec, req)
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	s.Check(t, "SigningKeys.List", true)
	s.Check(t, "CustomSigningKeys.Get", true)
	if _, err := h.Keys.VerificationKeys(t.Context(), tn.ID); err != nil {
		t.Fatal(err)
	}
	s.Check(t, "SigningKeys.List", false)
}
