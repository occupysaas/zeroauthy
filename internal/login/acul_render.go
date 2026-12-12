package login

import (
	"net/http"

	"github.com/zeroauthy/zeroauthy/internal/store"

	"github.com/zeroauthy/zeroauthy/internal/acul"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

// aculRenderer serves f's pages as ACUL host pages when the tenant stored an
// advanced rendering for the screen that applies to this client,
// organization and host (Plan 44). Before writing the page it records the
// screen on the transaction, so the SDK's post (no CSRF field, no hosted
// revision) is accepted for this transaction only (LR44-6). Anything that
// fails falls back to the standard page.
func (h *Handlers) aculRenderer(r *http.Request, f *flow) ui.AdvancedRenderer {
	return func(w http.ResponseWriter, status int, page string, t ui.Tenant, data any) bool {
		ctx := r.Context()
		v := ui.NewScreenView(page, t, data)
		if v.Screen == "" {
			return false
		}
		client, _ := h.Store.Clients().Get(store.WithReplicaReads(ctx), f.res.Tenant.ID, f.txn.ClientID)
		cfg, err := acul.Select(ctx, h.Store, f.res.Tenant.ID, v.Screen, client, f.org.Org, r.Host)
		if err != nil || cfg == nil {
			return false
		}
		uctx, err := acul.BuildContext(v, cfg)
		if err != nil {
			return false
		}
		if f.txn.HostedState.ACULScreen != v.Screen {
			next := f.txn.HostedState.Clone()
			next.ACULScreen = v.Screen
			if err := h.transitionHosted(r, f, next); err != nil {
				return false
			}
		}
		nonce := secrets.RandomString(22)
		var actions []string
		if cb := f.txn.Params["redirect_uri"]; cb != "" {
			actions = append(actions, cb)
		}
		return acul.RenderHost(w, status, cfg, uctx, ui.PageTemplate(t, page, nonce), nonce, actions, t.L.Lang(), t.Name) == nil
	}
}
