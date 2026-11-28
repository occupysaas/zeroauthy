package tokenvault

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// TestConnectHappyPath: connect, ticket, provider, callback and complete
// store the account with its scopes and sealed provider tokens.
func TestConnectHappyPath(t *testing.T) {
	e := newEnv(t)
	f := e.connect(t, "auth0|u1", "up-1", "calendar.read")
	if f.app.Host != "app.test" || f.app.Query().Get("state") != "app-state" || f.app.Query().Get("connect_code") == "" {
		t.Fatalf("app redirect %s", f.app)
	}
	a, err := e.complete(f, "auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a.ID, "cac_") || a.UserID != "auth0|u1" || a.Subject != "up-1" || a.Email != "up-1@idp.example" || a.Status != store.ConnectedAccountActive {
		t.Fatalf("account %+v", a)
	}
	if !slices.Contains(a.Scopes, "calendar.read") || !slices.Contains(a.Scopes, "openid") {
		t.Fatalf("scopes %v", a.Scopes)
	}
	if strings.Contains(string(a.SealedTokens), "at-1") || strings.Contains(string(a.SealedTokens), "rt-1") {
		t.Fatal("tokens stored in the clear")
	}
	tok, err := e.svc.OpenTokens(a)
	if err != nil || tok.AccessToken != "at-1" || tok.RefreshToken != "rt-1" || tok.ExpiresAt.IsZero() {
		t.Fatalf("tokens %+v %v", tok, err)
	}
	// A connected account is not a login identity (T6).
	if _, err := e.st.Users().FindByIdentity(context.Background(), e.tenant.ID, "con_corp", "up-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("connect created a login identity: %v", err)
	}
}

// TestCompleteBindings (Review Focus 1): a connect code replayed, used with
// another auth_session, another user's token, another application, a
// different redirect_uri or a wrong PKCE verifier is refused and stores
// nothing; the right values work once.
func TestCompleteBindings(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	f := e.connect(t, "auth0|u1", "up-1")
	other := e.connect(t, "auth0|u1", "up-2")
	code := f.app.Query().Get("connect_code")
	base := CompleteRequest{TenantID: e.tenant.ID, UserID: "auth0|u1", ClientID: "app", AuthSession: f.session, ConnectCode: code, RedirectURI: "https://app.test/cb", CodeVerifier: f.verifier}
	for name, mutate := range map[string]func(*CompleteRequest){
		"other user":         func(r *CompleteRequest) { r.UserID = "auth0|u2" },
		"other application":  func(r *CompleteRequest) { r.ClientID = "other" },
		"other auth_session": func(r *CompleteRequest) { r.AuthSession = other.session },
		"other redirect_uri": func(r *CompleteRequest) { r.RedirectURI = "https://app.test/other" },
		"wrong verifier":     func(r *CompleteRequest) { r.CodeVerifier = strings.Repeat("w", 50) },
		"missing verifier":   func(r *CompleteRequest) { r.CodeVerifier = "" },
		"wrong code":         func(r *CompleteRequest) { r.ConnectCode = "nope" },
		"other tenant":       func(r *CompleteRequest) { r.TenantID = "ten_other" },
	} {
		r := base
		mutate(&r)
		if _, err := e.svc.Complete(ctx, r); !errors.Is(err, ErrSession) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if list, _ := e.svc.List(ctx, e.tenant.ID, "auth0|u1", nil, "", 10); len(list.Accounts) != 0 {
		t.Fatalf("a refused completion stored %d accounts", len(list.Accounts))
	}
	if _, err := e.svc.Complete(ctx, base); err != nil {
		t.Fatalf("valid completion after refusals: %v", err)
	}
	if _, err := e.svc.Complete(ctx, base); !errors.Is(err, ErrSession) {
		t.Fatalf("replayed completion: %v", err)
	}
}

// TestConnectTicketAndCallbackBindings: a ticket works once, on its origin;
// a callback needs the session's cookie and works once.
func TestConnectTicketAndCallbackBindings(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, err := e.svc.Connect(ctx, ConnectRequest{Tenant: e.tenant, Origin: origin, UserID: "auth0|u1", Client: e.client, Connection: "corp", RedirectURI: "https://app.test/cb"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Start(ctx, e.tenant.ID, "https://login.other.test", c.Ticket); !errors.Is(err, ErrSession) {
		t.Fatalf("ticket on another origin: %v", err)
	}
	started, err := e.svc.Start(ctx, e.tenant.ID, origin, c.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Start(ctx, e.tenant.ID, origin, c.Ticket); !errors.Is(err, ErrSession) {
		t.Fatalf("reused ticket: %v", err)
	}
	params, _ := federation.ParseCallback(e.idp.authorize(t, started.URL, "up-1").Encode())
	if _, err := e.svc.Callback(ctx, e.tenant.ID, origin, params, "wrong-cookie", func(...string) {}); !errors.Is(err, ErrSession) {
		t.Fatalf("callback without the cookie: %v", err)
	}
	if _, err := e.svc.Callback(ctx, e.tenant.ID, origin, params, started.CookieValue, func(...string) {}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Callback(ctx, e.tenant.ID, origin, params, started.CookieValue, func(...string) {}); !errors.Is(err, ErrSession) {
		t.Fatalf("replayed callback: %v", err)
	}
}

// TestConnectProviderDenied: an upstream error returns to the application
// with access_denied and the state.
func TestConnectProviderDenied(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.svc.Connect(ctx, ConnectRequest{Tenant: e.tenant, Origin: origin, UserID: "auth0|u1", Client: e.client, Connection: "corp", RedirectURI: "https://app.test/cb", State: "s1"})
	started, err := e.svc.Start(ctx, e.tenant.ID, origin, c.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	q := e.idp.authorize(t, started.URL, "up-1")
	params, _ := federation.ParseCallback("state=" + q.Get("state") + "&error=access_denied")
	redirect, err := e.svc.Callback(ctx, e.tenant.ID, origin, params, started.CookieValue, func(...string) {})
	if err != nil || !strings.Contains(redirect, "error=access_denied") || !strings.Contains(redirect, "state=s1") || strings.Contains(redirect, "connect_code") {
		t.Fatalf("denied redirect %q %v", redirect, err)
	}
}

// TestConnectOwnedElsewhere (Review Focus 2): an upstream account already
// connected to another user is 409, and that user's account is unchanged.
func TestConnectOwnedElsewhere(t *testing.T) {
	e := newEnv(t)
	first, err := e.complete(e.connect(t, "auth0|u1", "up-1"), "auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.complete(e.connect(t, "auth0|u2", "up-1"), "auth0|u2"); !errors.Is(err, ErrOwnedElsewhere) {
		t.Fatalf("other user's upstream account: %v", err)
	}
	repo, _ := store.TokenVault(context.Background(), e.st)
	got, _ := repo.GetConnectedAccount(context.Background(), e.tenant.ID, first.ID)
	if got.UserID != "auth0|u1" || got.Version != first.Version {
		t.Fatalf("first user's account changed: %+v", got)
	}
}

// TestConnectExpiry: a connect session expires after 300 s at every step.
func TestConnectExpiry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.svc.Connect(ctx, ConnectRequest{Tenant: e.tenant, Origin: origin, UserID: "auth0|u1", Client: e.client, Connection: "corp", RedirectURI: "https://app.test/cb"})
	clock.Add(int64(301 * time.Second))
	if _, err := e.svc.Start(ctx, e.tenant.ID, origin, c.Ticket); !errors.Is(err, ErrSession) {
		t.Fatalf("expired ticket: %v", err)
	}
	f := e.connect(t, "auth0|u1", "up-1")
	clock.Add(int64(301 * time.Second))
	if _, err := e.complete(f, "auth0|u1"); !errors.Is(err, ErrSession) {
		t.Fatalf("expired completion: %v", err)
	}
}

// TestReconnectUnionsScopes (T5): connecting the same upstream account
// again keeps the account, adds scopes and replaces the tokens, keeping the
// refresh token when the provider sends none.
func TestReconnectUnionsScopes(t *testing.T) {
	e := newEnv(t)
	a, err := e.complete(e.connect(t, "auth0|u1", "up-1", "calendar.read"), "auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	e.idp.noRT = true
	b, err := e.complete(e.connect(t, "auth0|u1", "up-1", "drive.read"), "auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	if b.ID != a.ID || !slices.Contains(b.Scopes, "calendar.read") || !slices.Contains(b.Scopes, "drive.read") {
		t.Fatalf("reconnected %+v", b)
	}
	tok, _ := e.svc.OpenTokens(b)
	if tok.AccessToken != "at-2" || tok.RefreshToken != "rt-1" {
		t.Fatalf("reconnected tokens %+v", tok)
	}
}

// TestConnectRefusals: connections without connected accounts, unknown or
// not enabled for the application, foreign redirect URIs and a bad PKCE
// method are 400s.
func TestConnectRefusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	other := *e.client
	other.ClientID = "other"
	for name, r := range map[string]ConnectRequest{
		"inactive":        {Connection: "off", RedirectURI: "https://app.test/cb"},
		"unknown":         {Connection: "nope", RedirectURI: "https://app.test/cb"},
		"not enabled":     {Connection: "corp", RedirectURI: "https://app.test/cb", Client: &other},
		"foreign uri":     {Connection: "corp", RedirectURI: "https://evil.test/cb"},
		"method no chal":  {Connection: "corp", RedirectURI: "https://app.test/cb", CodeChallengeMethod: "S256"},
		"plain challenge": {Connection: "corp", RedirectURI: "https://app.test/cb", CodeChallenge: strings.Repeat("c", 43), CodeChallengeMethod: "plain"},
	} {
		r.Tenant, r.Origin, r.UserID = e.tenant, origin, "auth0|u1"
		if r.Client == nil {
			r.Client = e.client
		}
		if _, err := e.svc.Connect(ctx, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestListAndConnections: newest first with a cursor, by connection; the
// connections list names active ones enabled for the application.
func TestListAndConnections(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.complete(e.connect(t, "auth0|u1", "up-1"), "auth0|u1"); err != nil {
		t.Fatal(err)
	}
	clock.Add(int64(time.Second))
	second, err := e.complete(e.connect(t, "auth0|u1", "up-2"), "auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	page, err := e.svc.List(ctx, e.tenant.ID, "auth0|u1", nil, "", 1)
	if err != nil || len(page.Accounts) != 1 || page.Accounts[0].ID != second.ID || page.Next == "" || page.Accounts[0].Connection.Name != "corp" {
		t.Fatalf("page 1 %+v %v", page, err)
	}
	page2, err := e.svc.List(ctx, e.tenant.ID, "auth0|u1", nil, page.Next, 1)
	if err != nil || len(page2.Accounts) != 1 || page2.Accounts[0].ID == second.ID || page2.Next != "" {
		t.Fatalf("page 2 %+v %v", page2, err)
	}
	if _, err := e.svc.List(ctx, e.tenant.ID, "auth0|u1", nil, "!!", 1); !errors.Is(err, ErrCursor) {
		t.Fatalf("bad cursor: %v", err)
	}
	if p, _ := e.svc.List(ctx, e.tenant.ID, "auth0|u1", []string{"off"}, "", 10); len(p.Accounts) != 0 {
		t.Fatalf("filter by connection %+v", p)
	}
	if p, _ := e.svc.List(ctx, e.tenant.ID, "auth0|u2", nil, "", 10); len(p.Accounts) != 0 {
		t.Fatalf("another user sees %+v", p)
	}
	conns, err := e.svc.Connections(ctx, e.tenant.ID, "app")
	if err != nil || len(conns) != 1 || conns[0].Name != "corp" || conns[0].Strategy != "oidc" || !slices.Contains(conns[0].Scopes, "openid") {
		t.Fatalf("connections %+v %v", conns, err)
	}
}

// TestDeleteRevokesUpstream: disconnecting deletes at once and revokes the
// refresh token with RFC 7009; another user's account is 404.
func TestDeleteRevokesUpstream(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, err := e.complete(e.connect(t, "auth0|u1", "up-1"), "auth0|u1")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, e.tenant.ID, "auth0|u2", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other user's delete: %v", err)
	}
	if err := e.svc.Delete(ctx, e.tenant.ID, "auth0|u1", a.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.idp.revocations(); len(got) != 1 || got[0] != "rt-1|refresh_token" {
		t.Fatalf("revocations %v", got)
	}
	if err := e.svc.Delete(ctx, e.tenant.ID, "auth0|u1", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	// Revocation failing upstream does not stop the delete (best effort).
	b, _ := e.complete(e.connect(t, "auth0|u1", "up-2"), "auth0|u1")
	e.idp.srv.Close()
	if err := e.svc.Delete(ctx, e.tenant.ID, "auth0|u1", b.ID); err != nil {
		t.Fatalf("delete with the provider down: %v", err)
	}
}
