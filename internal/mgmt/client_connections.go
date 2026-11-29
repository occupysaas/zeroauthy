package mgmt

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// GetClientConnections serves GET /clients/{id}/connections (Plan 38d):
// the connections enabled for the client, by connection ID, with the
// repeatable strategy filter, checkpoint paging and field projection.
func (h *Handlers) GetClientConnections(w http.ResponseWriter, r *http.Request, id string, _ mgmtapi.GetClientConnectionsParams) {
	after, take, err := effectivePage(r)
	if err != nil {
		Fail(w, err)
		return
	}
	fields, include, err := Fields(r)
	if err != nil {
		Fail(w, err)
		return
	}
	ctx, tid := r.Context(), resolved(r).ID
	if _, err := h.Store.Clients().Get(ctx, tid, id); errors.Is(err, store.ErrNotFound) {
		Fail(w, errClientNotFound)
		return
	} else if err != nil {
		Fail(w, internalError(h, r, "get client", err))
		return
	}
	all, _, err := h.Store.Connections().List(ctx, tid, store.ConnectionFilter{Strategies: r.URL.Query()["strategy"]}, store.Page{})
	if err != nil {
		Fail(w, internalError(h, r, "list connections", err))
		return
	}
	all = slices.DeleteFunc(all, func(c *store.Connection) bool { return !slices.Contains(c.EnabledClients, id) })
	slices.SortFunc(all, func(a, b *store.Connection) int { return strings.Compare(a.ID, b.ID) })
	page, next := effectiveWindow(all, func(c *store.Connection) string { return c.ID }, after, take)
	views, err := h.connectionViews(r, page, fields, include)
	if err != nil {
		Fail(w, internalError(h, r, "list client connections", err))
		return
	}
	out := map[string]any{"connections": views}
	if next != "" {
		out["next"] = next
	}
	writeJSON(w, http.StatusOK, out)
}
