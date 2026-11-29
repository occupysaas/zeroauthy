package netacl

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// CheckInterval is how often a replica compares a tenant's ACL revision
// with the store (LR38c-9).
const CheckInterval = 10 * time.Second

// Enforcer applies tenant ACLs to requests. Each replica keeps one
// compiled set per tenant, re-reading it when the tenant's revision has
// changed, checked at most every CheckInterval; Invalidate applies a local
// write at once.
type Enforcer struct {
	Store store.Store
	// TrustProxy reads the client IP from X-Forwarded-For (its rightmost
	// entry), as rate limiting does.
	TrustProxy bool
	// JA3Header and JA4Header name the operator-trusted fingerprint
	// headers; empty trusts none (LR38c-11).
	JA3Header, JA4Header string
	// Count receives every rule match (Plan 38c summaries); nil drops them.
	Count func(tenantID, ruleID string, client netip.Addr)
	Now   func() time.Time
	Log   *slog.Logger

	mu      sync.Mutex
	tenants map[string]*tenantSet
}

type tenantSet struct {
	mu  sync.Mutex // held while (re)loading
	cur atomic.Pointer[setState]
}

// setState is immutable once published.
type setState struct {
	compiled *Compiled
	revision int64
	checked  time.Time
}

func (e *Enforcer) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Enforcer) log() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.Default()
}

// Invalidate makes the next request for the tenant re-read its ACLs.
func (e *Enforcer) Invalidate(tenantID string) {
	e.mu.Lock()
	delete(e.tenants, tenantID)
	e.mu.Unlock()
}

func (e *Enforcer) set(tenantID string) *tenantSet {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tenants == nil {
		e.tenants = map[string]*tenantSet{}
	}
	ts, ok := e.tenants[tenantID]
	if !ok {
		ts = &tenantSet{}
		e.tenants[tenantID] = ts
	}
	return ts
}

// compiled returns the tenant's rules, refreshing them when due. While one
// request refreshes, others keep using the previous set; the first load
// waits. A store failure keeps the last set (or none, when nothing loaded).
func (e *Enforcer) compiled(ctx context.Context, tenantID string) *Compiled {
	ts := e.set(tenantID)
	now := e.now()
	if st := ts.cur.Load(); st != nil && now.Sub(st.checked) < CheckInterval {
		return st.compiled
	}
	if !ts.mu.TryLock() {
		if st := ts.cur.Load(); st != nil {
			return st.compiled
		}
		ts.mu.Lock()
	}
	defer ts.mu.Unlock()
	prev := ts.cur.Load()
	if prev != nil && now.Sub(prev.checked) < CheckInterval {
		return prev.compiled
	}
	next := &setState{checked: now}
	if prev != nil {
		next.compiled, next.revision = prev.compiled, prev.revision
	}
	repo, err := store.NetworkACLs(ctx, e.Store)
	switch {
	case errors.Is(err, store.ErrNetworkACLsUnavailable):
		next.compiled, err = nil, nil
	case err == nil:
		var rev int64
		if rev, err = repo.NetworkACLRevision(ctx, tenantID); err == nil && (prev == nil || rev != prev.revision) {
			var c *Compiled
			if c, err = e.load(ctx, repo, tenantID); err == nil {
				next.compiled, next.revision = c, rev
			}
		}
	}
	if err != nil {
		e.log().WarnContext(ctx, "network ACLs: refresh failed; keeping the previous rules", "tenant", tenantID, "err", err)
	}
	ts.cur.Store(next)
	return next.compiled
}

func (e *Enforcer) load(ctx context.Context, repo store.NetworkACLStore, tenantID string) (*Compiled, error) {
	rows, err := repo.ListNetworkACLs(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	acls := make([]*ACL, 0, len(rows))
	for _, a := range rows {
		var rule Rule
		if err := json.Unmarshal(a.Rule, &rule); err != nil {
			return nil, err
		}
		acls = append(acls, &ACL{ID: a.ID, Description: a.Description, Active: a.Active, Priority: a.Priority, Rule: rule})
	}
	return Compile(acls), nil
}

// Middleware enforces the resolved tenant's ACLs. It runs after tenant
// resolution and before any other handler; the system tenant and the
// health endpoints are never subject to ACLs (LR38c-5, LR38c-12).
func (e *Enforcer) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, ok := tenant.FromContext(r.Context())
		if !ok || res.Tenant == nil || res.Tenant.Reserved || Exempt(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		c := e.compiled(r.Context(), res.Tenant.ID)
		if c.Len() == 0 {
			next.ServeHTTP(w, r)
			return
		}
		req := e.request(r)
		var count func(string)
		if e.Count != nil {
			tid, client := res.Tenant.ID, req.ClientIP
			count = func(id string) { e.Count(tid, id, client) }
		}
		switch d := c.Evaluate(req, count); d.Action {
		case "block":
			blocked(w, r, req.Scope)
		case "redirect":
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Location", d.RedirectURI)
			w.WriteHeader(http.StatusFound)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

func (e *Enforcer) request(r *http.Request) Request {
	req := Request{Host: r.Host, UserAgent: r.UserAgent(), Scope: ScopeOf(r.URL.Path)}
	if a, err := netip.ParseAddr(httpx.ClientIP(r, e.TrustProxy)); err == nil {
		req.ClientIP = a.WithZone("")
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if a, err := netip.ParseAddr(host); err == nil {
			req.PeerIP = a.WithZone("")
		}
	}
	if e.JA3Header != "" {
		req.JA3 = strings.TrimSpace(r.Header.Get(e.JA3Header))
	}
	if e.JA4Header != "" {
		req.JA4 = strings.TrimSpace(r.Header.Get(e.JA4Header))
	}
	return req
}

const blockedPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Access blocked</title></head>` +
	`<body><h1>Access blocked</h1><p>This request was blocked by the tenant's network access policy.</p></body></html>`

// blocked answers 403 in the shape the caller expects (N3): Auth0's
// Management error on /api/v2, a page for browsers, else the
// Authentication API error.
func blocked(w http.ResponseWriter, r *http.Request, scope Scope) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case scope == ScopeManagement:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"statusCode": 403, "error": "Forbidden", "message": "Request blocked", "errorCode": "access_denied"})
	case strings.Contains(r.Header.Get("Accept"), "text/html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(blockedPage))
	default:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "access_denied", "error_description": "Request blocked"})
	}
}
