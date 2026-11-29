package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/zeroauthy/zeroauthy/internal/connrules"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tokenvault"
)

// vaultIDP is an OIDC provider for the Connected Accounts HTTP test.
type vaultIDP struct {
	srv     *httptest.Server
	key     *rsa.PrivateKey
	mu      sync.Mutex
	codes   map[string][3]string // code → sub, nonce, redirect
	revoked []string
}

func (p *vaultIDP) base() string {
	u, _ := url.Parse(p.srv.URL)
	return "https://example.com:" + u.Port()
}

func (p *vaultIDP) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	iss := p.base()
	_ = r.ParseForm()
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/jwks", "revocation_endpoint": iss + "/revoke", "code_challenge_methods_supported": []string{"S256"}})
	case "/jwks":
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	case "/revoke":
		p.mu.Lock()
		p.revoked = append(p.revoked, r.PostForm.Get("token"))
		p.mu.Unlock()
	case "/token":
		p.mu.Lock()
		c, ok := p.codes[r.PostForm.Get("code")]
		p.mu.Unlock()
		if !ok || r.PostForm.Get("redirect_uri") != c[2] {
			w.WriteHeader(400)
			return
		}
		claims, _ := json.Marshal(map[string]any{"iss": iss, "aud": "client", "sub": c[0], "nonce": c[1], "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
		obj, _ := signer.Sign(claims)
		tok, _ := obj.CompactSerialize()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "vault-at", "refresh_token": "vault-rt", "token_type": "Bearer", "id_token": tok, "expires_in": 3600, "scope": "openid email calendar"})
	}
}

type vaultLoopback struct{}

func (vaultLoopback) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// TestConnectedAccountsHTTP drives the Connected Accounts flow through the
// server: My Account connect, GET /connect, the provider, /login/callback,
// complete, the listings and delete (Plan 43).
// newVaultEnv is the My Account env with a fixture OIDC provider and an
// oidc connection "corp" with connected accounts, enabled for ropg.
func newVaultEnv(t *testing.T) (*myAccountEnv, *vaultIDP) {
	e, idp, _ := newVaultEnvFed(t)
	return e, idp
}

// newVaultEnvFed is newVaultEnv that also returns the server's federation.
func newVaultEnvFed(t *testing.T, adjust ...func(*Deps)) (*myAccountEnv, *vaultIDP, *federation.FlowService) {
	t.Helper()
	idp := &vaultIDP{codes: map[string][3]string{}}
	idp.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	idp.srv = httptest.NewTLSServer(http.HandlerFunc(idp.serve))
	t.Cleanup(idp.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(idp.srv.Certificate())
	policy := federation.FixturePolicy(pool)
	policy.Resolver = vaultLoopback{}

	var fs *federation.FlowService
	e := newMyAccountEnvWith(t, func(d *Deps) {
		fs = &federation.FlowService{Service: federation.Service{Wrapper: d.Wrapper}, Store: d.Store, Providers: federation.NewProviders(policy, time.Now)}
		d.Federation = fs
		for _, f := range adjust {
			f(d)
		}
	})
	ctx := context.Background()
	ropg, _ := e.st.Clients().Get(ctx, e.tn.ID, "ropg")
	ropg.Callbacks = []string{"https://app.test/cb"}
	ropg.IsFirstParty = true
	if err := e.st.Clients().Update(ctx, ropg); err != nil {
		t.Fatal(err)
	}
	spec := connrules.Spec{Name: "corp", Strategy: "oidc", EnabledClients: []string{"ropg"}, ConnectedAccounts: map[string]any{"active": true},
		Options: connrules.Options{Extra: map[string]any{"type": "back_channel", "client_id": "client",
			"discovery_url": idp.base() + "/.well-known/openid-configuration", "scopes": "openid email"}}}
	conn := &store.Connection{TenantID: e.tn.ID, ID: "con_corp", CreatedAt: time.Now(), Origin: store.OriginAPI}
	connrules.Apply(&spec, conn)
	conn.FederationSecretsSealed, _ = federation.SealCredentials(e.w, e.tn.ID, conn.ID, federation.Credentials{ClientSecret: "provider-secret"})
	conn.FederationRevision = 1
	if err := e.st.Connections().Create(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ClientGrants().Update(ctx, &store.ClientGrant{TenantID: e.tn.ID, ID: "cgr_ma", ClientID: "ropg", Audience: e.api.Identifier, SubjectType: store.SubjectTypeUser,
		Scopes: append(append([]string{}, allMyAccountScopes...), "create:me:connected_accounts", "read:me:connected_accounts", "delete:me:connected_accounts"), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return e, idp, fs
}

func TestConnectedAccountsHTTP(t *testing.T) {
	e, idp := newVaultEnv(t)
	host := e.canonical
	tok := e.token(t, host, "create:me:connected_accounts", "read:me:connected_accounts", "delete:me:connected_accounts")
	readOnly := e.token(t, host, "read:me:connected_accounts")

	verifier := strings.Repeat("q", 48)
	sum := sha256.Sum256([]byte(verifier))
	body := map[string]any{"connection": "corp", "redirect_uri": "https://app.test/cb", "state": "xyz", "scopes": []string{"calendar"},
		"code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "code_challenge_method": "S256", "authorization_params": map[string]any{"prompt": "consent"}}
	if rec := e.on(host, "POST", "/me/v1/connected-accounts/connect", readOnly, body, nil); rec.Code != 403 {
		t.Fatalf("connect without the scope: %d %s", rec.Code, rec.Body)
	}
	rec := e.on(host, "POST", "/me/v1/connected-accounts/connect", tok, body, nil)
	started := decodeJSON(rec)
	if rec.Code != 201 || started["connect_uri"] != "https://"+host+"/connect" || started["expires_in"] != float64(300) {
		t.Fatalf("connect: %d %s", rec.Code, rec.Body)
	}
	ticket := started["connect_params"].(map[string]any)["ticket"].(string)
	session := started["auth_session"].(string)

	// The browser opens the connect URI and goes to the provider.
	rec = e.on(host, "GET", "/connect?ticket="+url.QueryEscape(ticket), "", nil, nil)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 303 || !strings.HasPrefix(loc.String(), idp.base()+"/authorize") || loc.Query().Get("prompt") != "consent" || !strings.Contains(loc.Query().Get("scope"), "calendar") {
		t.Fatalf("/connect: %d %s", rec.Code, loc)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, "za_connect_") {
			cookie = c
		}
	}
	if cookie == nil || cookie.Path != "/login/callback" || !cookie.HttpOnly || !cookie.Secure {
		t.Fatalf("connect cookie %+v", cookie)
	}
	idp.mu.Lock()
	idp.codes["code-1"] = [3]string{"up-77", loc.Query().Get("nonce"), loc.Query().Get("redirect_uri")}
	idp.mu.Unlock()
	cb := httptest.NewRequest("GET", "https://"+host+"/login/callback?"+url.Values{"code": {"code-1"}, "state": {loc.Query().Get("state")}}.Encode(), nil)
	cb.AddCookie(cookie)
	crec := httptest.NewRecorder()
	e.srv.Config.Handler.ServeHTTP(crec, cb)
	app, _ := url.Parse(crec.Header().Get("Location"))
	if crec.Code != 303 || app.Host != "app.test" || app.Query().Get("state") != "xyz" || app.Query().Get("connect_code") == "" {
		t.Fatalf("callback: %d %s %s", crec.Code, app, crec.Body)
	}

	complete := map[string]any{"auth_session": session, "connect_code": app.Query().Get("connect_code"), "redirect_uri": "https://app.test/cb", "code_verifier": verifier}
	rec = e.on(host, "POST", "/me/v1/connected-accounts/complete", tok, complete, nil)
	acct := decodeJSON(rec)
	if rec.Code != 201 || acct["connection"] != "corp" || acct["access_type"] != "offline" || !strings.HasPrefix(acct["id"].(string), "cac_") || strings.Contains(rec.Body.String(), "vault-") {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body)
	}
	if rec := e.on(host, "POST", "/me/v1/connected-accounts/complete", tok, complete, nil); rec.Code != 400 || problemOf(t, rec)["type"] != "invalid_auth_session" {
		t.Fatalf("replayed complete: %d %s", rec.Code, rec.Body)
	}
	rec = e.on(host, "GET", "/me/v1/connected-accounts/accounts", readOnly, nil, nil)
	if list := decodeJSON(rec); rec.Code != 200 || len(list["accounts"].([]any)) != 1 || strings.Contains(rec.Body.String(), "vault-") {
		t.Fatalf("accounts: %d %s", rec.Code, rec.Body)
	}
	rec = e.on(host, "GET", "/me/v1/connected-accounts/connections", readOnly, nil, nil)
	if list := decodeJSON(rec); rec.Code != 200 || len(list["connections"].([]any)) != 1 {
		t.Fatalf("connections: %d %s", rec.Code, rec.Body)
	}
	if rec := e.on(host, "GET", "/me/v1/connected-accounts/accounts?take=21", readOnly, nil, nil); rec.Code != 400 {
		t.Fatalf("take=21: %d", rec.Code)
	}
	if rec := e.on(host, "DELETE", "/me/v1/connected-accounts/accounts/"+acct["id"].(string), readOnly, nil, nil); rec.Code != 403 {
		t.Fatalf("delete without the scope: %d", rec.Code)
	}
	if rec := e.on(host, "DELETE", "/me/v1/connected-accounts/accounts/"+acct["id"].(string), tok, nil, nil); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	idp.mu.Lock()
	revoked := append([]string(nil), idp.revoked...)
	idp.mu.Unlock()
	if len(revoked) != 1 || revoked[0] != "vault-rt" {
		t.Fatalf("revoked %v", revoked)
	}
	if rec := e.on(host, "DELETE", "/me/v1/connected-accounts/accounts/"+acct["id"].(string), tok, nil, nil); rec.Code != 404 {
		t.Fatalf("second delete: %d", rec.Code)
	}
	// A spent ticket renders an error page, never a redirect.
	if rec := e.on(host, "GET", "/connect?ticket="+url.QueryEscape(ticket), "", nil, nil); rec.Code != 400 || rec.Header().Get("Location") != "" {
		t.Fatalf("spent ticket: %d", rec.Code)
	}
}

// connectVia connects upstream subject sub for alice through the server
// and returns the account ID.
func connectVia(t *testing.T, e *myAccountEnv, idp *vaultIDP, tok, sub string) string {
	t.Helper()
	host := e.canonical
	rec := e.on(host, "POST", "/me/v1/connected-accounts/connect", tok, map[string]any{"connection": "corp", "redirect_uri": "https://app.test/cb", "scopes": []string{"calendar"}}, nil)
	started := decodeJSON(rec)
	if rec.Code != 201 {
		t.Fatalf("connect: %d %s", rec.Code, rec.Body)
	}
	rec = e.on(host, "GET", "/connect?ticket="+url.QueryEscape(started["connect_params"].(map[string]any)["ticket"].(string)), "", nil, nil)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	code := "code-" + sub
	idp.mu.Lock()
	idp.codes[code] = [3]string{sub, loc.Query().Get("nonce"), loc.Query().Get("redirect_uri")}
	idp.mu.Unlock()
	cb := httptest.NewRequest("GET", "https://"+host+"/login/callback?"+url.Values{"code": {code}, "state": {loc.Query().Get("state")}}.Encode(), nil)
	for _, c := range rec.Result().Cookies() {
		cb.AddCookie(c)
	}
	crec := httptest.NewRecorder()
	e.srv.Config.Handler.ServeHTTP(crec, cb)
	app, _ := url.Parse(crec.Header().Get("Location"))
	rec = e.on(host, "POST", "/me/v1/connected-accounts/complete", tok, map[string]any{"auth_session": started["auth_session"], "connect_code": app.Query().Get("connect_code"), "redirect_uri": "https://app.test/cb"}, nil)
	if rec.Code != 201 {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body)
	}
	return decodeJSON(rec)["id"].(string)
}

// tokenRequest posts a token request on the canonical host.
func (e *myAccountEnv) tokenRequest(form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://"+e.canonical+"/oauth/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	e.srv.Config.Handler.ServeHTTP(rec, r)
	return rec
}

// TestFederatedExchangeGrant covers the Token Vault grant at /oauth/token:
// refresh-token and access-token subjects, a rotating subject refused
// without being consumed (Review Focus 5), the first-party and grant-type
// rules, a missing account and a scope outside the granted ones.
func TestFederatedExchangeGrant(t *testing.T) {
	e, idp := newVaultEnv(t)
	ctx := context.Background()
	api := &store.ResourceServer{TenantID: e.tn.ID, ID: "rs_vault", Identifier: "https://api.flow.test/", Name: "Agent API", SigningAlg: "RS256", AllowOfflineAccess: true, TokenLifetime: 3600, CreatedAt: time.Now()}
	if err := e.st.ResourceServers().Create(ctx, api); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ClientGrants().Create(ctx, &store.ClientGrant{TenantID: e.tn.ID, ID: "cgr_api", ClientID: "ropg", Audience: api.Identifier, SubjectType: store.SubjectTypeUser, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	connectVia(t, e, idp, e.token(t, e.canonical, "create:me:connected_accounts"), "up-9")
	issue := func() map[string]any {
		t.Helper()
		rec := e.tokenFor(e.canonical, api.Identifier, "openid", "offline_access")
		out := decodeJSON(rec)
		if rec.Code != 200 || out["refresh_token"] == nil {
			t.Fatalf("issue: %d %s", rec.Code, rec.Body)
		}
		return out
	}
	exchange := func(subject, subjectType string, extra url.Values) *httptest.ResponseRecorder {
		form := url.Values{"grant_type": {"urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token"}, "client_id": {"ropg"}, "client_secret": {"ropg-s3cret"},
			"subject_token": {subject}, "subject_token_type": {subjectType}, "requested_token_type": {"http://auth0.com/oauth/token-type/federated-connection-access-token"}, "connection": {"corp"}}
		for k, v := range extra {
			form[k] = v
		}
		return e.tokenRequest(form)
	}
	setRopg := func(f func(*store.Client)) {
		c, _ := e.st.Clients().Get(ctx, e.tn.ID, "ropg")
		f(c)
		if err := e.st.Clients().Update(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	toks := issue()
	rt, at := toks["refresh_token"].(string), toks["access_token"].(string)

	// The grant must be in grant_types.
	if rec := exchange(rt, "urn:ietf:params:oauth:token-type:refresh_token", nil); rec.Code != 403 || decodeJSON(rec)["error"] != "unauthorized_client" {
		t.Fatalf("grant not allowed: %d %s", rec.Code, rec.Body)
	}
	setRopg(func(c *store.Client) {
		c.GrantTypes = append(c.GrantTypes, "urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token")
	})

	rec := exchange(rt, "urn:ietf:params:oauth:token-type:refresh_token", nil)
	out := decodeJSON(rec)
	if rec.Code != 200 || out["access_token"] != "vault-at" || out["token_type"] != "Bearer" || out["issued_token_type"] != "http://auth0.com/oauth/token-type/federated-connection-access-token" ||
		out["refresh_token"] != nil || out["id_token"] != nil || out["expires_in"] == nil {
		t.Fatalf("refresh subject: %d %s", rec.Code, rec.Body)
	}
	if rec := exchange(at, "urn:ietf:params:oauth:token-type:access_token", nil); rec.Code != 200 || decodeJSON(rec)["access_token"] != "vault-at" {
		t.Fatalf("access subject: %d %s", rec.Code, rec.Body)
	}
	// A My Account token (a system API) is not a subject.
	if rec := exchange(e.token(t, e.canonical, "read:me:factors"), "urn:ietf:params:oauth:token-type:access_token", nil); rec.Code != 400 || decodeJSON(rec)["error"] != "invalid_grant" {
		t.Fatalf("My Account token as subject: %d %s", rec.Code, rec.Body)
	}
	if rec := exchange(rt, "urn:ietf:params:oauth:token-type:refresh_token", url.Values{"scope": {"calendar"}}); rec.Code != 200 || decodeJSON(rec)["scope"] != "calendar" {
		t.Fatalf("scope subset: %d %s", rec.Code, rec.Body)
	}
	if rec := exchange(rt, "urn:ietf:params:oauth:token-type:refresh_token", url.Values{"scope": {"calendar admin"}}); rec.Code != 400 || decodeJSON(rec)["error"] != "invalid_scope" {
		t.Fatalf("scope superset: %d %s", rec.Code, rec.Body)
	}
	if rec := exchange(rt, "urn:ietf:params:oauth:token-type:refresh_token", url.Values{"connection": {"nope"}}); rec.Code != 401 || decodeJSON(rec)["error"] != "unauthorized" {
		t.Fatalf("no account: %d %s", rec.Code, rec.Body)
	}
	if rec := exchange(rt, "urn:ietf:params:oauth:token-type:refresh_token", url.Values{"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"}}); rec.Code != 400 {
		t.Fatalf("wrong requested_token_type: %d %s", rec.Code, rec.Body)
	}
	if rec := exchange("garbage", "urn:ietf:params:oauth:token-type:refresh_token", nil); rec.Code != 400 || decodeJSON(rec)["error"] != "invalid_grant" {
		t.Fatalf("unknown subject: %d %s", rec.Code, rec.Body)
	}

	// Review Focus 5: a rotating refresh token is refused and still works.
	setRopg(func(c *store.Client) { c.RefreshToken.Rotating = true })
	rotating := issue()["refresh_token"].(string)
	if rec := exchange(rotating, "urn:ietf:params:oauth:token-type:refresh_token", nil); rec.Code != 400 || decodeJSON(rec)["error"] != "invalid_request" {
		t.Fatalf("rotating subject: %d %s", rec.Code, rec.Body)
	}
	if rec := e.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "client_id": {"ropg"}, "client_secret": {"ropg-s3cret"}, "refresh_token": {rotating}}); rec.Code != 200 {
		t.Fatalf("the refused rotating token was consumed: %d %s", rec.Code, rec.Body)
	}

	// Third-party applications cannot exchange (LR43-2).
	setRopg(func(c *store.Client) { c.RefreshToken.Rotating, c.IsFirstParty = false, false })
	if rec := exchange(rt, "urn:ietf:params:oauth:token-type:refresh_token", nil); rec.Code != 403 {
		t.Fatalf("third-party exchange: %d %s", rec.Code, rec.Body)
	}
	// No provider token or subject token reaches a response body or the logs
	// in the clear (the secret scan covers logs; here the error bodies).
	if strings.Contains(rec.Body.String(), rt) {
		t.Fatal("subject token echoed")
	}
}

// TestConnectedAccountsLifecycle: deleting the user or the connection
// through the Management API deletes the connected accounts and revokes the
// provider tokens (best effort).
func TestConnectedAccountsLifecycle(t *testing.T) {
	for _, what := range []string{"user", "connection"} {
		t.Run(what, func(t *testing.T) {
			e, idp, fs := newVaultEnvFed(t)
			ctx := context.Background()
			connectVia(t, e, idp, e.token(t, e.canonical, "create:me:connected_accounts"), "up-1")
			found, _ := e.st.Users().FindByEmail(ctx, e.tn.ID, "alice@flow.test")
			alice := found[0]
			h := &mgmt.Handlers{Store: e.st, Wrapper: e.w, TokenVault: &tokenvault.Service{Store: e.st, Federation: fs, Wrapper: e.w}}
			r := httptest.NewRequest("DELETE", "https://"+e.canonical+"/api/v2/x", nil)
			rctx := tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: e.tn, Host: e.canonical})
			r = r.WithContext(mgmt.WithCaller(rctx, mgmt.Caller{Kind: mgmt.M2M, ClientID: "m2m", Scopes: []string{"delete:users", "delete:connections"}}))
			w := httptest.NewRecorder()
			if what == "user" {
				h.DeleteUser(w, r, alice.UserID)
			} else {
				h.DeleteConnection(w, r, "con_corp")
			}
			if w.Code != 204 && w.Code != 202 {
				t.Fatalf("delete %s: %d %s", what, w.Code, w.Body)
			}
			repo, _ := store.TokenVault(ctx, e.st)
			if left, _ := repo.ListConnectedAccounts(ctx, e.tn.ID, store.ConnectedAccountFilter{UserID: alice.UserID}); len(left) != 0 {
				t.Fatalf("accounts kept: %d", len(left))
			}
			idp.mu.Lock()
			defer idp.mu.Unlock()
			if len(idp.revoked) != 1 || idp.revoked[0] != "vault-rt" {
				t.Fatalf("revoked %v", idp.revoked)
			}
		})
	}
}

// TestFederatedExchangeLogs (spec §4, T10): exchanges are logged as seta and
// feta with the connection and client, and no token reaches the log.
func TestFederatedExchangeLogs(t *testing.T) {
	var recorder *logs.AsyncRecorder
	e, idp, _ := newVaultEnvFed(t, func(d *Deps) {
		recorder = logs.NewRecorder(d.Store, logs.Config{}, slog.New(slog.DiscardHandler))
		d.Recorder = recorder
	})
	ctx := context.Background()
	connectVia(t, e, idp, e.token(t, e.canonical, "create:me:connected_accounts"), "up-9")
	ropg, _ := e.st.Clients().Get(ctx, e.tn.ID, "ropg")
	ropg.GrantTypes = append(ropg.GrantTypes, "urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token")
	if err := e.st.Clients().Update(ctx, ropg); err != nil {
		t.Fatal(err)
	}
	api := &store.ResourceServer{TenantID: e.tn.ID, ID: "rs_vault", Identifier: "https://api.flow.test/", Name: "Agent API", SigningAlg: "RS256", AllowOfflineAccess: true, TokenLifetime: 3600, CreatedAt: time.Now()}
	if err := e.st.ResourceServers().Create(ctx, api); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ClientGrants().Create(ctx, &store.ClientGrant{TenantID: e.tn.ID, ID: "cgr_api", ClientID: "ropg", Audience: api.Identifier, SubjectType: store.SubjectTypeUser, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	rec := e.tokenFor(e.canonical, api.Identifier, "openid", "offline_access")
	rt, _ := decodeJSON(rec)["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("issue: %d %s", rec.Code, rec.Body)
	}
	exchange := func(connection string) int {
		return e.tokenRequest(url.Values{"grant_type": {"urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token"}, "client_id": {"ropg"}, "client_secret": {"ropg-s3cret"},
			"subject_token": {rt}, "subject_token_type": {"urn:ietf:params:oauth:token-type:refresh_token"},
			"requested_token_type": {"http://auth0.com/oauth/token-type/federated-connection-access-token"}, "connection": {connection}}).Code
	}
	if a, b := exchange("corp"), exchange("nope"); a != 200 || b != 401 {
		t.Fatalf("exchanges %d %d", a, b)
	}
	if err := recorder.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	events, _, err := e.st.Logs().SearchLogs(ctx, e.tn.ID, nil, store.LogPage{PerPage: 100, Ascending: true})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.LogEvent{}
	for _, ev := range events {
		got[ev.Type] = ev
		if body := string(ev.Body); strings.Contains(body, rt) || strings.Contains(body, "vault-at") || strings.Contains(body, "vault-rt") {
			t.Fatalf("%s carries a token: %s", ev.Type, body)
		}
	}
	for _, code := range []string{"seta", "feta"} {
		ev, ok := got[code]
		if !ok {
			t.Fatalf("no %s event among %d", code, len(events))
		}
		var doc map[string]any
		_ = json.Unmarshal(ev.Body, &doc)
		if doc["client_id"] != "ropg" {
			t.Fatalf("%s body %s", code, ev.Body)
		}
	}
	var doc map[string]any
	_ = json.Unmarshal(got["seta"].Body, &doc)
	if doc["connection"] != "corp" || doc["user_id"] == nil {
		t.Fatalf("seta body %s", got["seta"].Body)
	}
}
