// Package updatecheck finds out whether a newer zeroauthy release exists,
// for the console's new-version notice. It polls a releases feed (GitHub's
// by default) a few times a day through the guarded dialer and sends
// nothing about the instance beyond a User-Agent naming its version.
package updatecheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"

	"github.com/zeroauthy/zeroauthy/internal/httpx"
)

// DefaultURL is GitHub's releases feed for zeroauthy.
const DefaultURL = "https://api.github.com/repos/occupysaas/zeroauthy/releases?per_page=20"

const (
	maxBody    = 256 << 10
	maxTag     = 64
	maxURL     = 2048
	jitter     = time.Hour
	defaultGap = 12 * time.Hour
)

// Release is a newer release: its version without the "v" and its page.
type Release struct {
	Version string
	URL     string
}

// Config configures a Checker.
type Config struct {
	URL     string // the releases feed; https only (config validation)
	Current string // this binary's version (buildinfo.Version)
	// AllowPrivateNetworks lets the feed resolve to private and loopback
	// addresses (update_check.allow_private_networks).
	AllowPrivateNetworks bool
	RootCAs              []*x509.Certificate // added trust roots; nil uses the system's
	Interval             time.Duration       // between polls; 0 means 12 h (±1 h jitter)
	FirstDelay           time.Duration       // before the first poll; 0 means 1 min
	Timeout              time.Duration       // per poll; 0 means 10 s
}

// Checker polls the feed and remembers the newest suitable release.
type Checker struct {
	cfg     Config
	current string // canonical "vX.Y.Z[-pre]", "" when not a release build
	client  *http.Client

	mu     sync.Mutex
	latest Release // newest suitable release seen; zero before a good poll
}

// New returns a Checker; call Start to poll.
func New(cfg Config) *Checker {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.FirstDelay <= 0 {
		cfg.FirstDelay = time.Minute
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
		TLSHandshakeTimeout:   cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout,
		Proxy:                 nil,
	}
	return &Checker{
		cfg:     cfg,
		current: canonical(cfg.Current),
		client: &http.Client{Transport: tr, Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// canonical is v as "vX.Y.Z[-pre]", or "" when it is not a semantic version.
func canonical(v string) string {
	if v == "" || len(v) > maxTag {
		return ""
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return ""
	}
	return v
}

// Start polls in the background until ctx ends. Builds that are not a
// release (version "dev") never poll.
func (c *Checker) Start(ctx context.Context) {
	if c.current == "" {
		return
	}
	go func() {
		wait := c.cfg.FirstDelay
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			_ = c.poll(ctx) // failures keep the last good result
			wait = c.cfg.Interval
			if wait <= 0 {
				wait = defaultGap + time.Duration(rand.Int64N(int64(2*jitter))) - jitter
			}
		}
	}()
}

// Latest is the newest release newer than this binary, if any is known.
func (c *Checker) Latest() (Release, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.latest.Version == "" || c.current == "" || semver.Compare("v"+c.latest.Version, c.current) <= 0 {
		return Release{}, false
	}
	return c.latest, true
}

type feedRelease struct {
	Tag        string `json:"tag_name"`
	Prerelease bool   `json:"prerelease"`
	Draft      bool   `json:"draft"`
	URL        string `json:"html_url"`
}

// releasePage keeps a release page link only when it is a plain https URL:
// it becomes a console link, and the feed is untrusted.
func releasePage(u string) string {
	if len(u) > maxURL || !strings.HasPrefix(u, "https://") {
		return ""
	}
	if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.Host == "" {
		return ""
	}
	return u
}

// poll fetches the feed once and keeps the newest suitable release: stable
// builds consider stable releases only, prerelease builds every release.
func (c *Checker) poll(ctx context.Context) error {
	if c.current == "" {
		return errors.New("updatecheck: not a release build")
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "zeroauthy/"+strings.TrimPrefix(c.current, "v"))
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("updatecheck: feed answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxBody {
		return errors.New("updatecheck: feed too large")
	}
	var rs []feedRelease
	if err := json.Unmarshal(body, &rs); err != nil {
		return fmt.Errorf("updatecheck: feed: %w", err)
	}
	wantPre := semver.Prerelease(c.current) != ""
	var best feedRelease
	bestV := ""
	for _, r := range rs {
		v := canonical(r.Tag)
		if v == "" || r.Draft || (r.Prerelease && !wantPre) || (semver.Prerelease(v) != "" && !wantPre) {
			continue
		}
		if bestV == "" || semver.Compare(v, bestV) > 0 {
			best, bestV = r, v
		}
	}
	c.mu.Lock()
	c.latest = Release{}
	if bestV != "" {
		c.latest = Release{Version: strings.TrimPrefix(bestV, "v"), URL: releasePage(best.URL)}
	}
	c.mu.Unlock()
	return nil
}
