// Package dnsprovider implements deployment-owned DNS-01 TXT updates. Secrets
// belong in deployment files; provider errors never include response bodies.
package dnsprovider

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/httpx"
)

// Provider adds/removes one exact TXT value, preserving other values.
type Provider interface {
	Present(ctx context.Context, fqdn, value string) error
	CleanUp(ctx context.Context, fqdn, value string) error
}

// Record tracks provider ownership for durable crash recovery.
type Record struct {
	ID, Zone, Name, Value string
	Created               bool
}

// OwnedProvider additionally exposes exact inspection and ownership receipts.
// Certificate workers persist these receipts before cleanup. Simple Provider
// callers must arrange their own ownership and serialization.
type OwnedProvider interface {
	Provider
	PresentOwned(ctx context.Context, zone, name, value string) (Record, error)
	CleanUpOwned(ctx context.Context, record Record) error
	Find(ctx context.Context, zone, name, value string) (Record, int, error)
}

type httpConfig struct {
	endpoint string
	client   *http.Client
	deadline time.Duration
}
type Option func(*httpConfig)

// WithHTTP injects a local fake transport; production uses fixed HTTPS origins.
func WithHTTP(endpoint string, client *http.Client, deadline time.Duration) Option {
	return func(c *httpConfig) {
		c.endpoint = strings.TrimRight(endpoint, "/")
		if client != nil {
			c.client = client
		}
		if deadline > 0 {
			c.deadline = deadline
		}
	}
}
func newHTTP(endpoint string, opts []Option) httpConfig {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = httpx.GuardedDialer(false)
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	c := httpConfig{endpoint: endpoint, deadline: 10 * time.Second, client: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	for _, o := range opts {
		o(&c)
	}
	return c
}
func validRecord(zone, name, value string) (string, string, error) {
	z, rel, err := relative(zone, name)
	if err != nil {
		return "", "", err
	}
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	if len(n) > 253 || len(value) == 0 || len(value) > 255 {
		return "", "", errors.New("dns provider: invalid TXT record")
	}
	for _, label := range strings.Split(n, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", "", errors.New("dns provider: invalid record name")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return "", "", errors.New("dns provider: invalid record name")
			}
		}
	}
	return z, rel, nil
}
func validID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// InZone validates an ASCII DNS record owner and its suffix boundary.
func InZone(name, zone string) bool {
	_, _, err := validRecord(zone, name, "validation")
	return err == nil
}
