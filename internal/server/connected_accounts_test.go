package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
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
	"github.com/zeroauthy/zeroauthy/internal/store"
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
func TestConnectedAccountsHTTP(t *testing.T) {
	idp := &vaultIDP{codes: map[string][3]string{}}
	idp.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	idp.srv = httptest.NewTLSServer(http.HandlerFunc(idp.serve))
	t.Cleanup(idp.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(idp.srv.Certificate())
	policy := federation.FixturePolicy(pool)
	policy.Resolver = vaultLoopback{}

	e := newMyAccountEnvWith(t, func(d *Deps) {
		d.Federation = &federation.FlowService{Service: federation.Service{Wrapper: d.Wrapper}, Store: d.Store, Providers: federation.NewProviders(policy, time.Now)}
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
