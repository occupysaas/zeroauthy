package tokenvault

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/connrules"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

func (e *env) exchange(user string, scopes ...string) (*Exchanged, error) {
	return e.svc.Exchange(context.Background(), ExchangeRequest{TenantID: e.tenant.ID, UserID: user, Connection: "corp", Scopes: scopes})
}

// TestExchangeFreshToken: a token valid for more than 60 s is returned as
// stored, with the account's scopes and the remaining lifetime.
func TestExchangeFreshToken(t *testing.T) {
	e := newEnv(t)
	if _, err := e.complete(e.connect(t, "auth0|u1", "up-1", "calendar"), "auth0|u1"); err != nil {
		t.Fatal(err)
	}
	got, err := e.exchange("auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != "at-1" || got.ExpiresIn != 3600 || got.Scope == "" || e.idp.refresh.Load() != 0 {
		t.Fatalf("exchanged %+v, %d refreshes", got, e.idp.refresh.Load())
	}
}

// TestExchangeScopeSubset (Review Focus 3): a requested scope must be a
// subset of the granted scopes; the response never widens them.
func TestExchangeScopeSubset(t *testing.T) {
	e := newEnv(t)
	if _, err := e.complete(e.connect(t, "auth0|u1", "up-1", "calendar"), "auth0|u1"); err != nil {
		t.Fatal(err)
	}
	got, err := e.exchange("auth0|u1", "calendar")
	if err != nil || got.Scope != "calendar" {
		t.Fatalf("subset: %+v %v", got, err)
	}
	if _, err := e.exchange("auth0|u1", "calendar", "drive"); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("superset: %v", err)
	}
}

// TestExchangeRefreshOnce (Review Focus 4): ten concurrent exchanges of an
// expiring provider token refresh it once and all get the new token.
func TestExchangeRefreshOnce(t *testing.T) {
	e := newEnv(t)
	e.idp.expiresIn = 30 // inside the 60 s refresh window
	a, err := e.complete(e.connect(t, "auth0|u1", "up-1"), "auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	e.idp.expiresIn = 3600
	e.idp.refreshWait = 50 * time.Millisecond
	var wg sync.WaitGroup
	tokens := make([]string, 10)
	errs := make([]error, 10)
	for i := range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := e.exchange("auth0|u1")
			errs[i] = err
			if got != nil {
				tokens[i] = got.AccessToken
			}
		}()
	}
	wg.Wait()
	for i := range 10 {
		if errs[i] != nil || tokens[i] != "at-refreshed-1" {
			t.Fatalf("exchange %d: %q %v", i, tokens[i], errs[i])
		}
	}
	if n := e.idp.refresh.Load(); n != 1 {
		t.Fatalf("%d provider refreshes", n)
	}
	repo, _ := store.TokenVault(context.Background(), e.st)
	stored, _ := repo.GetConnectedAccount(context.Background(), e.tenant.ID, a.ID)
	tok, _ := e.svc.OpenTokens(stored)
	if tok.AccessToken != "at-refreshed-1" || tok.RefreshToken != "rt-1" || stored.Version != a.Version+1 {
		t.Fatalf("stored after refresh %+v v%d", tok, stored.Version)
	}
}

// TestExchangeConcurrentWriter: a refresh that loses the version
// compare-and-swap to another replica returns the winner's token.
func TestExchangeConcurrentWriter(t *testing.T) {
	e := newEnv(t)
	e.idp.expiresIn = 30
	a, err := e.complete(e.connect(t, "auth0|u1", "up-1"), "auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	e.idp.expiresIn = 3600
	repo, _ := store.TokenVault(context.Background(), e.st)
	e.svc.beforeWrite = func() {
		// Another replica refreshed first.
		other := *a
		sealed, _ := e.svc.sealTokens(&other, Tokens{AccessToken: "at-winner", RefreshToken: "rt-1", ExpiresAt: now().Add(time.Hour)})
		if _, err := repo.UpdateConnectedAccountTokens(context.Background(), e.tenant.ID, a.ID, a.Version, sealed, store.ConnectedAccountActive, now()); err != nil {
			t.Error(err)
		}
	}
	got, err := e.exchange("auth0|u1")
	if err != nil || got.AccessToken != "at-winner" {
		t.Fatalf("after a lost write: %+v %v", got, err)
	}
}

// TestExchangeInvalidGrant (T9): the provider refusing the refresh token
// marks the account unavailable; exchanges then answer ErrNoAccount
// without calling the provider.
func TestExchangeInvalidGrant(t *testing.T) {
	e := newEnv(t)
	e.idp.expiresIn = 30
	a, err := e.complete(e.connect(t, "auth0|u1", "up-1"), "auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	e.idp.refuseRT = true
	if _, err := e.exchange("auth0|u1"); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("refused refresh: %v", err)
	}
	repo, _ := store.TokenVault(context.Background(), e.st)
	stored, _ := repo.GetConnectedAccount(context.Background(), e.tenant.ID, a.ID)
	if stored.Status != store.ConnectedAccountUnavailable {
		t.Fatalf("status %s", stored.Status)
	}
	calls := e.idp.refresh.Load()
	if _, err := e.exchange("auth0|u1"); !errors.Is(err, ErrNoAccount) || e.idp.refresh.Load() != calls {
		t.Fatalf("unavailable account: %v, %d calls", err, e.idp.refresh.Load()-calls)
	}
	// Connecting again makes it available.
	e.idp.refuseRT, e.idp.expiresIn = false, 3600
	if _, err := e.complete(e.connect(t, "auth0|u1", "up-1"), "auth0|u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.exchange("auth0|u1"); err != nil {
		t.Fatalf("after reconnecting: %v", err)
	}
}

// TestExchangeSelection: no account is ErrNoAccount; with several,
// login_hint selects by upstream subject or email.
func TestExchangeSelection(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.exchange("auth0|u1"); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("no account: %v", err)
	}
	if _, err := e.complete(e.connect(t, "auth0|u1", "up-1"), "auth0|u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.complete(e.connect(t, "auth0|u1", "up-2"), "auth0|u1"); err != nil {
		t.Fatal(err)
	}
	for hint, want := range map[string]string{"up-1": "at-1", "up-2@idp.example": "at-2"} {
		got, err := e.svc.Exchange(ctx, ExchangeRequest{TenantID: e.tenant.ID, UserID: "auth0|u1", Connection: "corp", LoginHint: hint})
		if err != nil || got.AccessToken != want {
			t.Errorf("hint %s: %+v %v", hint, got, err)
		}
	}
	if _, err := e.svc.Exchange(ctx, ExchangeRequest{TenantID: e.tenant.ID, UserID: "auth0|u1", Connection: "corp", LoginHint: "nobody"}); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("unknown hint: %v", err)
	}
	if _, err := e.exchange("auth0|u2"); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("another user's account: %v", err)
	}
}

// TestExchangeInactiveConnection (T11): turning connected_accounts off
// keeps the accounts but refuses exchanges.
func TestExchangeInactiveConnection(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.complete(e.connect(t, "auth0|u1", "up-1"), "auth0|u1"); err != nil {
		t.Fatal(err)
	}
	conn, _ := e.st.Connections().Get(ctx, e.tenant.ID, "con_corp")
	spec := connrules.FromConnection(conn)
	spec.ConnectedAccounts = map[string]any{"active": false}
	connrules.Apply(spec, conn)
	if err := e.st.Connections().Update(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if _, err := e.exchange("auth0|u1"); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("inactive connection: %v", err)
	}
	if p, _ := e.svc.List(ctx, e.tenant.ID, "auth0|u1", nil, "", 10); len(p.Accounts) != 1 {
		t.Fatal("accounts removed when the connection was turned off")
	}
}
