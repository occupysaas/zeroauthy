package mgmt

import (
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// HostingTokenHash hashes hosting.domains_token for HostingDomains; nil for
// an empty token, which leaves the endpoint off.
func HostingTokenHash(token string) []byte {
	if token == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

type hostingDomain struct {
	Domain string `json:"domain"`
	Tenant string `json:"tenant"`
}

// HostingDomains lists every tenant's listed domains for a hosting provider
// that attaches them to the deployment. It needs hosting.domains_token, not
// an operator token, and answers 404 when that is not configured. Hosts
// under the base domain are left out: the provider's wildcard covers them.
func (h *Handlers) HostingDomains(w http.ResponseWriter, r *http.Request) {
	if h.HostingTokenHash == nil {
		WriteError(w, http.StatusNotFound, "", "Not Found")
		return
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	sum := sha256.Sum256([]byte(token))
	if !strings.EqualFold(scheme, "Bearer") || token == "" || subtle.ConstantTimeCompare(sum[:], h.HostingTokenHash) != 1 {
		WriteError(w, http.StatusUnauthorized, "", "Invalid token")
		return
	}
	tenants, err := h.Store.Tenants().List(r.Context())
	if err != nil {
		Fail(w, internalError(h, r, "list tenants for hosting", err))
		return
	}
	base := tenant.NormalizeHost(h.BaseDomain)
	seen := map[string]bool{}
	out := []hostingDomain{}
	for _, t := range tenants {
		if t.Reserved {
			continue
		}
		for _, d := range t.Domains {
			d = tenant.NormalizeHost(d)
			if host, _, err := net.SplitHostPort(d); err == nil {
				d = host
			}
			if d == "" || seen[d] || (base != "" && (d == base || strings.HasSuffix(d, "."+base))) {
				continue
			}
			seen[d] = true
			out = append(out, hostingDomain{Domain: d, Tenant: t.Name})
		}
	}
	slices.SortFunc(out, func(a, b hostingDomain) int { return strings.Compare(a.Domain, b.Domain) })
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		BaseDomain string          `json:"base_domain"`
		Domains    []hostingDomain `json:"domains"`
	}{base, out})
}
