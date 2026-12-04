// Package domaincheck reports whether a tenant's domain reaches this
// deployment and that tenant over HTTPS. Each tenant host answers Path with
// keyed proofs; the console's status check fetches it through the guarded
// dialer and compares them with its own.
package domaincheck

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// Path is the probe route on every tenant host.
const Path = "/.well-known/zeroauthy/domain-check"

// KeyInfo derives the proof key from the master key (secrets.DeriveKey).
const KeyInfo = "zeroauthy domain-check v1"

// CacheFor is how long a result is reused.
const CacheFor = 60 * time.Second

// Reasons a domain does not work. They are fixed strings, never error text.
const (
	ReasonDNS            = "dns"             // the name does not resolve
	ReasonPrivateAddress = "private_address" // it resolves to a private or loopback address
	ReasonTLS            = "tls"             // no valid certificate for the name
	ReasonTimeout        = "timeout"
	ReasonUnreachable    = "unreachable"  // connection refused or reset
	ReasonWrongServer    = "wrong_server" // something other than this deployment answered
	ReasonWrongTenant    = "wrong_tenant" // this deployment answered for another tenant
)

const maxBody = 4 << 10

func mac(key []byte, parts ...string) string {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Token proves that the deployment holding key answered for tenantID on host.
func Token(key []byte, tenantID, host string) string {
	return mac(key, "tenant", tenantID, tenant.NormalizeHost(host))
}

// deployment proves only that the deployment holding key answered.
func deployment(key []byte) string { return mac(key, "deployment") }

type answer struct {
	Deployment string `json:"deployment"`
	Token      string `json:"token"`
}

// Handler serves Path for the tenant resolved on the request.
func Handler(key []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, ok := tenant.FromContext(r.Context())
		if !ok || res.Tenant == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer{Deployment: deployment(key), Token: Token(key, res.Tenant.ID, res.Host)})
	})
}

// Config configures a Checker.
type Config struct {
	Key []byte
	// AllowPrivateNetworks lets domains resolving to private and loopback
	// addresses pass (server.domain_check.allow_private_networks).
	AllowPrivateNetworks bool
	// RootCAs adds trust roots, such as the self-signed test CA; nil uses
	// the system roots only.
	RootCAs []*x509.Certificate
	// Timeout bounds one probe; 0 means 5 s.
	Timeout time.Duration
}

// Result is one domain's status.
type Result struct {
	OK     bool
	Reason string
}

type cached struct {
	res Result
	at  time.Time
}

// Checker probes domains, caching results for CacheFor.
type Checker struct {
	key     []byte
	client  *http.Client
	timeout time.Duration
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]cached
}

// New returns a Checker.
func New(cfg Config) *Checker {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var roots *x509.CertPool
	if len(cfg.RootCAs) > 0 {
		if sys, err := x509.SystemCertPool(); err == nil {
			roots = sys
		} else {
			roots = x509.NewCertPool()
		}
		for _, c := range cfg.RootCAs {
			roots.AddCert(c)
		}
	}
	tr := &http.Transport{
		DialContext:           httpx.GuardedDialer(cfg.AllowPrivateNetworks),
		TLSClientConfig:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		Proxy:                 nil,
	}
	return &Checker{
		key: cfg.Key, timeout: timeout, now: time.Now, cache: map[string]cached{},
		client: &http.Client{
			Transport: tr, Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Check reports whether https://domain reaches tenantID on this deployment.
func (c *Checker) Check(ctx context.Context, tenantID, domain string) Result {
	domain = tenant.NormalizeHost(domain)
	k := tenantID + "\x00" + domain
	c.mu.Lock()
	if e, ok := c.cache[k]; ok && c.now().Sub(e.at) < CacheFor {
		c.mu.Unlock()
		return e.res
	}
	c.mu.Unlock()
	res := c.probe(ctx, tenantID, domain)
	c.mu.Lock()
	if len(c.cache) > 10000 { // bounded: drop everything rather than grow
		c.cache = map[string]cached{}
	}
	c.cache[k] = cached{res: res, at: c.now()}
	c.mu.Unlock()
	return res
}

// Forget drops a cached result so the next Check probes again.
func (c *Checker) Forget(tenantID, domain string) {
	c.mu.Lock()
	delete(c.cache, tenantID+"\x00"+tenant.NormalizeHost(domain))
	c.mu.Unlock()
}

func (c *Checker) probe(ctx context.Context, tenantID, domain string) Result {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+Path, nil)
	if err != nil {
		return Result{Reason: ReasonDNS}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return Result{Reason: classify(err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{Reason: ReasonWrongServer}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return Result{Reason: ReasonWrongServer}
	}
	var a answer
	if json.Unmarshal(body, &a) != nil || !hmac.Equal([]byte(a.Deployment), []byte(deployment(c.key))) {
		return Result{Reason: ReasonWrongServer}
	}
	if !hmac.Equal([]byte(a.Token), []byte(Token(c.key, tenantID, domain))) {
		return Result{Reason: ReasonWrongTenant}
	}
	return Result{OK: true}
}

func classify(err error) string {
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var netErr net.Error
	switch {
	case errors.Is(err, httpx.ErrBlockedAddress):
		return ReasonPrivateAddress
	case errors.As(err, &dnsErr):
		if dnsErr.IsTimeout {
			return ReasonTimeout
		}
		return ReasonDNS
	case errors.As(err, &certErr), errors.As(err, &unknown), errors.As(err, &hostErr), errors.As(err, &invalid),
		errors.As(err, &record), errors.As(err, &alert):
		return ReasonTLS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return ReasonTimeout
	}
	return ReasonUnreachable
}
