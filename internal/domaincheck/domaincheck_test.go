package domaincheck

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/testutil/wallclock"
)

var key = []byte("0123456789abcdef0123456789abcdef")

func TestTokenBindsTenantAndHost(t *testing.T) {
	a := Token(key, "ten_a", "login.example.test")
	if a == "" || a != Token(key, "ten_a", "LOGIN.example.test.") {
		t.Fatalf("token not stable over host normalization: %q", a)
	}
	for _, other := range []string{Token(key, "ten_b", "login.example.test"), Token(key, "ten_a", "other.example.test"), Token([]byte("another key of thirty-two bytes!"), "ten_a", "login.example.test")} {
		if other == a {
			t.Fatal("token does not depend on tenant, host and key")
		}
	}
}

func TestHandlerAnswersResolvedTenant(t *testing.T) {
	r := httptest.NewRequest("GET", Path, nil)
	r = r.WithContext(tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: &store.Tenant{ID: "ten_a"}, Host: "login.example.test"}))
	w := httptest.NewRecorder()
	Handler(key).ServeHTTP(w, r)
	var body struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 || body.Token != Token(key, "ten_a", "login.example.test") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("probe answer is cacheable")
	}
	w = httptest.NewRecorder()
	Handler(key).ServeHTTP(w, httptest.NewRequest("GET", Path, nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("without a tenant: %d", w.Code)
	}
}

// probeServer answers the probe as tenant id would on any host.
func probeServer(t *testing.T, id string, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	if h == nil {
		h = func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{"deployment": deployment(key), "token": Token(key, id, r.Host)})
		}
	}
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return srv, u.Host
}

func checker(srv *httptest.Server, allowPrivate bool) *Checker {
	c := New(Config{Key: key, AllowPrivateNetworks: allowPrivate})
	tr := c.client.Transport.(*http.Transport)
	tr.TLSClientConfig.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return c
}

func TestCheckOK(t *testing.T) {
	srv, host := probeServer(t, "ten_a", nil)
	if got := checker(srv, true).Check(context.Background(), "ten_a", host); !got.OK || got.Reason != "" {
		t.Fatalf("%+v", got)
	}
}

func TestCheckFailures(t *testing.T) {
	ctx := context.Background()
	other, otherHost := probeServer(t, "ten_b", nil)
	if got := checker(other, true).Check(ctx, "ten_a", otherHost); got.OK || got.Reason != ReasonWrongTenant {
		t.Errorf("other tenant: %+v", got)
	}
	plain, plainHost := probeServer(t, "", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>hello</html>")) })
	if got := checker(plain, true).Check(ctx, "ten_a", plainHost); got.OK || got.Reason != ReasonWrongServer {
		t.Errorf("not zeroauthy: %+v", got)
	}
	var hits atomic.Int32
	redir, redirHost := probeServer(t, "", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "https://"+r.Host+"/elsewhere", http.StatusFound)
	})
	if got := checker(redir, true).Check(ctx, "ten_a", redirHost); got.OK || got.Reason != ReasonWrongServer || hits.Load() != 1 {
		t.Errorf("redirect followed or accepted: %+v hits=%d", got, hits.Load())
	}
	srv, host := probeServer(t, "ten_a", nil)
	if got := checker(srv, false).Check(ctx, "ten_a", host); got.OK || got.Reason != ReasonPrivateAddress {
		t.Errorf("loopback without allow_private_networks: %+v", got)
	}
	untrusted := New(Config{Key: key, AllowPrivateNetworks: true}) // system roots only
	if got := untrusted.Check(ctx, "ten_a", host); got.OK || got.Reason != ReasonTLS {
		t.Errorf("untrusted certificate: %+v", got)
	}
	if got := checker(srv, true).Check(ctx, "ten_a", "no-such-host.invalid"); got.OK || got.Reason != ReasonDNS {
		t.Errorf("unknown host: %+v", got)
	}
}

func TestCheckTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { // accept and never answer the TLS handshake
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	c := New(Config{Key: key, AllowPrivateNetworks: true, Timeout: 200 * time.Millisecond})
	start := time.Now()
	if got := c.Check(context.Background(), "ten_a", ln.Addr().String()); got.OK || got.Reason != ReasonTimeout {
		t.Errorf("%+v", got)
	}
	wallclock.Since(t, "check with 200ms timeout", start, 2*time.Second)
}

func TestCheckCaches(t *testing.T) {
	var hits atomic.Int32
	srv, host := probeServer(t, "", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"deployment": deployment(key), "token": Token(key, "ten_a", r.Host)})
	})
	c := checker(srv, true)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	for range 3 {
		c.Check(context.Background(), "ten_a", host)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1 within the cache window", hits.Load())
	}
	now = now.Add(CacheFor + time.Second)
	c.Check(context.Background(), "ten_a", host)
	if hits.Load() != 2 {
		t.Fatalf("hits = %d after expiry", hits.Load())
	}
	c.Forget("ten_a", host)
	c.Check(context.Background(), "ten_a", host)
	if hits.Load() != 3 {
		t.Fatalf("hits = %d after Forget", hits.Load())
	}
}

func TestBodyLimit(t *testing.T) {
	srv, host := probeServer(t, "", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"token":"` + strings.Repeat("a", 1<<20) + `"}`))
	})
	if got := checker(srv, true).Check(context.Background(), "ten_a", host); got.OK || got.Reason != ReasonWrongServer {
		t.Errorf("%+v", got)
	}
}
