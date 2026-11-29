package tokenvault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/zeroauthy/zeroauthy/internal/connrules"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

const origin = "https://acme.example.test"

// fakeIDP is an OIDC provider with code, refresh and revocation endpoints.
type fakeIDP struct {
	t        *testing.T
	srv      *httptest.Server
	key      *rsa.PrivateKey
	mu       sync.Mutex
	codes    map[string]idpCode
	issued   atomic.Int32
	refresh  atomic.Int32
	revoked  []string
	scope    string
	noRT     bool
	refuseRT bool
	// refreshWait delays refresh answers (concurrency tests).
	refreshWait time.Duration
	expiresIn   int
}

type idpCode struct{ sub, nonce, challenge, redirect, scope string }

func newFakeIDP(t *testing.T) *fakeIDP {
	p := &fakeIDP{t: t, codes: map[string]idpCode{}, expiresIn: 3600}
	p.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	p.srv = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeIDP) base() string {
	u, _ := url.Parse(p.srv.URL)
	return "https://example.com:" + u.Port()
}

func (p *fakeIDP) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	iss := p.base()
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/jwks", "revocation_endpoint": iss + "/revoke", "code_challenge_methods_supported": []string{"S256"}})
	case "/jwks":
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	case "/revoke":
		_ = r.ParseForm()
		p.mu.Lock()
		p.revoked = append(p.revoked, r.PostForm.Get("token")+"|"+r.PostForm.Get("token_type_hint"))
		p.mu.Unlock()
	case "/token":
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") == "refresh_token" {
			n := p.refresh.Add(1)
			if p.refreshWait > 0 {
				time.Sleep(p.refreshWait)
			}
			if p.refuseRT || !strings.HasPrefix(r.PostForm.Get("refresh_token"), "rt-") {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("at-refreshed-%d", n), "token_type": "Bearer", "expires_in": p.expiresIn, "scope": p.scope})
			return
		}
		p.mu.Lock()
		c, ok := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge || r.PostForm.Get("redirect_uri") != c.redirect {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		n := p.issued.Add(1)
		claims, _ := json.Marshal(map[string]any{"iss": iss, "aud": "client", "sub": c.sub, "nonce": c.nonce,
			"iat": now().Unix(), "exp": now().Add(time.Hour).Unix(), "email": c.sub + "@idp.example", "email_verified": true})
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
		obj, _ := signer.Sign(claims)
		tok, _ := obj.CompactSerialize()
		resp := map[string]any{"access_token": fmt.Sprintf("at-%d", n), "token_type": "Bearer", "id_token": tok, "expires_in": p.expiresIn, "scope": c.scope}
		if !p.noRT {
			resp["refresh_token"] = fmt.Sprintf("rt-%d", n)
		}
		_ = json.NewEncoder(w).Encode(resp)
	}
}

// authorize plays the user at the provider and returns the callback query.
func (p *fakeIDP) authorize(t *testing.T, providerURL, sub string) url.Values {
	t.Helper()
	u, err := url.Parse(providerURL)
	if err != nil || !strings.HasPrefix(providerURL, p.base()+"/authorize") {
		t.Fatalf("not a provider redirect: %q", providerURL)
	}
	q := u.Query()
	code := base64.RawURLEncoding.EncodeToString([]byte(sub + q.Get("state")))[:24]
	p.mu.Lock()
	p.codes[code] = idpCode{sub: sub, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), scope: q.Get("scope")}
	p.mu.Unlock()
	return url.Values{"code": {code}, "state": {q.Get("state")}}
}

func (p *fakeIDP) revocations() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.revoked...)
}

type loopback struct{}

func (loopback) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

var clock atomic.Int64

func now() time.Time { return time.Unix(0, clock.Load()).UTC() }

type env struct {
	st     *memory.Store
	svc    *Service
	idp    *fakeIDP
	tenant *store.Tenant
	client *store.Client
	w      keys.Wrapper
}

func newEnv(t *testing.T) *env {
	t.Helper()
	clock.Store(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC).UnixNano())
	ctx := context.Background()
	st := memory.New()
	w, _ := keys.NewLocalWrapper(bytes.Repeat([]byte{7}, 32))
	tn := &store.Tenant{ID: "ten_acme", Name: "acme", Domains: []string{"acme.example.test"}}
	if err := st.Tenants().Create(ctx, tn); err != nil {
		t.Fatal(err)
	}
	client := &store.Client{TenantID: tn.ID, ClientID: "app", Name: "App", AppType: store.AppTypeRegularWeb, IsFirstParty: true, Callbacks: []string{"https://app.test/cb"}}
	if err := st.Clients().Create(ctx, client); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"auth0|u1", "auth0|u2"} {
		if err := st.Users().Create(ctx, &store.User{TenantID: tn.ID, UserID: u, Email: u[6:] + "@acme.test"}); err != nil {
			t.Fatal(err)
		}
	}
	idp := newFakeIDP(t)
	pool := x509.NewCertPool()
	pool.AddCert(idp.srv.Certificate())
	policy := federation.FixturePolicy(pool)
	policy.Resolver = loopback{}
	fs := &federation.FlowService{Service: federation.Service{Wrapper: w, Now: now}, Store: st, Providers: federation.NewProviders(policy, now)}
	e := &env{st: st, idp: idp, tenant: tn, client: client, w: w, svc: &Service{Store: st, Federation: fs, Wrapper: w, Now: now}}
	e.addConnection(t, "con_corp", "corp", map[string]any{"active": true})
	e.addConnection(t, "con_off", "off", map[string]any{"active": false})
	return e
}

func (e *env) addConnection(t *testing.T, id, name string, ca map[string]any) {
	t.Helper()
	spec := connrules.Spec{Name: name, Strategy: "oidc", EnabledClients: []string{"app"}, ConnectedAccounts: ca,
		Options: connrules.Options{Extra: map[string]any{"type": "back_channel", "client_id": "client",
			"discovery_url": e.idp.base() + "/.well-known/openid-configuration", "scopes": "openid email"}}}
	c := &store.Connection{TenantID: e.tenant.ID, ID: id, CreatedAt: now(), Origin: store.OriginAPI}
	connrules.Apply(&spec, c)
	sealed, err := federation.SealCredentials(e.w, e.tenant.ID, id, federation.Credentials{ClientSecret: "provider-secret"})
	if err != nil {
		t.Fatal(err)
	}
	c.FederationSecretsSealed, c.FederationRevision = sealed, 1
	if err := e.st.Connections().Create(context.Background(), c); err != nil {
		t.Fatal(err)
	}
}

// flow is one connect session up to the application redirect.
type flow struct {
	session, verifier string
	app               *url.URL
}

func pkce() (verifier, challenge string) {
	verifier = strings.Repeat("v", 50)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// connect runs connect, the ticket and the provider callback for user,
// connecting upstream subject sub.
func (e *env) connect(t *testing.T, user, sub string, scopes ...string) *flow {
	t.Helper()
	ctx := context.Background()
	verifier, challenge := pkce()
	c, err := e.svc.Connect(ctx, ConnectRequest{Tenant: e.tenant, Origin: origin, UserID: user, Client: e.client, Connection: "corp",
		RedirectURI: "https://app.test/cb", State: "app-state", CodeChallenge: challenge, CodeChallengeMethod: "S256", Scopes: scopes})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if c.ConnectURI != origin+"/connect" || c.ExpiresIn != 300 || c.Ticket == "" || len(c.AuthSession) > 64 {
		t.Fatalf("connect response %+v", c)
	}
	started, err := e.svc.Start(ctx, e.tenant.ID, origin, c.Ticket)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	cb := e.idp.authorize(t, started.URL, sub)
	params, err := federation.ParseCallback(cb.Encode())
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := e.svc.Callback(ctx, e.tenant.ID, origin, params, started.CookieValue, func(...string) {})
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	app, _ := url.Parse(redirect)
	return &flow{session: c.AuthSession, verifier: verifier, app: app}
}

func (e *env) complete(f *flow, user string) (*store.ConnectedAccount, error) {
	return e.svc.Complete(context.Background(), CompleteRequest{TenantID: e.tenant.ID, UserID: user, ClientID: "app",
		AuthSession: f.session, ConnectCode: f.app.Query().Get("connect_code"), RedirectURI: "https://app.test/cb", CodeVerifier: f.verifier})
}
