package login

import (
	"context"
	"net/url"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/hostedlogin"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/testutil/replicaspy"
)

func TestHostedLoginOptsIn(t *testing.T) {
	e := newEnv(t)
	s := replicaspy.New(e.st)
	e.h.Store = s
	e.h.Database.Store = s
	// Initialize legacy presentation before observing a normal page render.
	_, err := (hostedlogin.Service{Store: e.st}).Load(context.Background(), mustTenant(t, e, "acme").ID)
	if err != nil {
		t.Fatal(err)
	}
	b := e.browser("acme.example.test")
	_, state, csrf := b.begin(t)
	s.Check(t, "HostedLogins.Get", true)
	s.Check(t, "PromptRenderings.Get", true)
	rec := b.do(t, "POST", "/u/login", url.Values{"state": {state}, "csrf": {csrf}, "username": {"alice@acme.test"}, "password": {"invalid"}})
	if rec.Code >= 500 {
		t.Fatalf("status %d", rec.Code)
	}
	s.Check(t, "Users.FindByLogin", false)
	s.Check(t, "HostedLogins.Get", false)
}

func TestHostedProviderChoicesOptsIn(t *testing.T) {
	e := newEnv(t)
	s := replicaspy.New(e.st)
	e.h.Store = s
	e.h.Federation = &federation.FlowService{}
	f := &flow{res: tenant.Resolved{Tenant: mustTenant(t, e, "acme")}, txn: &store.AuthTransaction{ClientID: "spa"}}
	for _, includeHidden := range []bool{false, true} {
		if _, err := e.h.socialConnections(t.Context(), f, includeHidden); err != nil {
			t.Fatal(err)
		}
		s.Check(t, "Connections.List", !includeHidden)
	}
}
