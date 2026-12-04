package mgmt

import (
	"net/http"

	"github.com/zeroauthy/zeroauthy/internal/buildinfo"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/updatecheck"
)

// UpdateSource reports the newest release newer than this binary
// (updatecheck.Checker).
type UpdateSource interface {
	Latest() (updatecheck.Release, bool)
}

// GetVersion answers the console's new-version notice: this release and,
// when the update check knows one, a newer release and its page. Only
// operators with Admin Tenant access may ask; others cannot upgrade.
func (h *Handlers) GetVersion(w http.ResponseWriter, r *http.Request) {
	caller, ok := CallerFrom(r.Context())
	if !ok || caller.Kind != Operator || !manages(caller.Tenants, tenant.SystemName) {
		WriteError(w, http.StatusForbidden, "insufficient_scope", "Only operators with Admin Tenant access see the release status")
		return
	}
	out := struct {
		Current string `json:"current"`
		Latest  string `json:"latest,omitempty"`
		URL     string `json:"url,omitempty"`
	}{Current: buildinfo.Version}
	if h.Updates != nil {
		if rel, ok := h.Updates.Latest(); ok {
			out.Latest, out.URL = rel.Version, rel.URL
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}
