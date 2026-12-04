package mgmt

import (
	"context"
	"net"
	"net/http"
	"slices"
	"sync"

	"github.com/zeroauthy/zeroauthy/internal/domaincheck"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// DomainChecker probes a tenant's domain (domaincheck.Checker).
type DomainChecker interface {
	Check(ctx context.Context, tenantID, domain string) domaincheck.Result
	Forget(tenantID, domain string)
}

// maxDomainProbes bounds concurrent probes for one request.
const maxDomainProbes = 8

var errDomainCheckUnavailable = &Error{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Message: "Domain checks are not configured"}

// implicitHost is the tenant's <name>.<base_domain> host, or "".
func (h *Handlers) implicitHost(name string) string {
	if h.BaseDomain == "" {
		return ""
	}
	return tenant.NormalizeHost(name + "." + h.BaseDomain)
}

// GetTenantDomainStatus probes each of the tenant's domains.
func (h *Handlers) GetTenantDomainStatus(w http.ResponseWriter, r *http.Request, name string, p mgmtapi.GetTenantDomainStatusParams) {
	caller, ok := CallerFrom(r.Context())
	if !ok || caller.Kind != Operator || !manages(caller.Tenants, name) {
		WriteError(w, http.StatusForbidden, "insufficient_scope", "The operator does not manage this tenant")
		return
	}
	tn := h.executionTenant(w, r, name)
	if tn == nil {
		return
	}
	if h.DomainChecker == nil {
		Fail(w, errDomainCheckUnavailable)
		return
	}
	type entry struct {
		domain   string
		implicit bool
	}
	var list []entry
	if host := h.implicitHost(tn.Name); host != "" {
		list = append(list, entry{host, true})
	}
	for _, d := range tn.Domains {
		if !slices.ContainsFunc(list, func(e entry) bool { return e.domain == d }) {
			list = append(list, entry{d, false})
		}
	}
	refresh := p.Refresh != nil && *p.Refresh
	results := make([]domaincheck.Result, len(list))
	sem := make(chan struct{}, maxDomainProbes)
	var wg sync.WaitGroup
	for i, e := range list {
		if refresh {
			h.DomainChecker.Forget(tn.ID, e.domain)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = h.DomainChecker.Check(r.Context(), tn.ID, e.domain)
		}()
	}
	wg.Wait()
	type domainView struct {
		Domain   string `json:"domain"`
		OK       bool   `json:"ok"`
		Reason   string `json:"reason,omitempty"`
		Implicit bool   `json:"implicit"`
	}
	views := make([]domainView, len(list))
	for i, e := range list {
		views[i] = domainView{Domain: e.domain, OK: results[i].OK, Implicit: e.implicit}
		if !results[i].OK {
			views[i].Reason = results[i].Reason
		}
	}
	out := struct {
		CNAMETarget    string       `json:"cname_target"`
		HostingManaged bool         `json:"hosting_managed"`
		Domains        []domainView `json:"domains"`
	}{h.cnameTarget(), h.HostingManaged, views}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// cnameTarget is where a tenant domain's CNAME should point:
// server.domain_check.cname_target, or else the Admin tenant's canonical
// host without a port.
func (h *Handlers) cnameTarget() string {
	if h.CNAMETarget != "" {
		return h.CNAMETarget
	}
	host := tenant.NormalizeHost(h.SystemHost)
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return host
}
