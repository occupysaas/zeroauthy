package mgmt

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// GetUserConnectedAccounts lists a user's Token Vault connected accounts
// (Plan 43, D-0110), newest first: take 1 to 20 (10 by default; up to 100
// accepted and capped at 20, as Auth0 documents), from the opaque next.
// Provider tokens are never returned.
func (h *Handlers) GetUserConnectedAccounts(w http.ResponseWriter, r *http.Request, id string) {
	if err := h.userForSessions(r, id); err != nil {
		Fail(w, err)
		return
	}
	take := 10
	if q := r.URL.Query(); q.Has("take") {
		n, err := strconv.Atoi(q.Get("take"))
		switch {
		case err != nil:
			Fail(w, badQuery("Query validation error: 'Expected type integer but found type string' on property take"))
			return
		case n < 1:
			Fail(w, badQuery("Query validation error: 'Value %d is less than minimum 1' on property take", n))
			return
		case n > 100:
			Fail(w, badQuery("Query validation error: 'Value %d is greater than maximum 100' on property take", n))
			return
		}
		take = min(n, 20)
	}
	ctx, tid := r.Context(), resolved(r).ID
	repo, err := store.TokenVault(ctx, h.Store)
	if errors.Is(err, store.ErrTokenVaultUnavailable) {
		writeJSON(w, http.StatusOK, map[string]any{"connected_accounts": []any{}})
		return
	}
	if err != nil {
		Fail(w, internalError(h, r, "list connected accounts", err))
		return
	}
	f := store.ConnectedAccountFilter{UserID: id, Limit: take + 1}
	if from := r.URL.Query().Get("from"); from != "" {
		c := decodeTimeCursor(from)
		if c == nil {
			Fail(w, errBadCheckpoint)
			return
		}
		f.After = &store.ConnectedAccountCursor{CreatedAt: time.Unix(0, c.T).UTC(), ID: c.ID}
	}
	list, err := repo.ListConnectedAccounts(ctx, tid, f)
	if err != nil {
		Fail(w, internalError(h, r, "list connected accounts", err))
		return
	}
	more := len(list) > take
	if more {
		list = list[:take]
	}
	conns := map[string]*store.Connection{}
	views := []any{}
	for _, a := range list {
		c, ok := conns[a.ConnectionID]
		if !ok {
			c, _ = h.Store.Connections().Get(ctx, tid, a.ConnectionID)
			conns[a.ConnectionID] = c
		}
		if c == nil {
			continue
		}
		views = append(views, map[string]any{"id": a.ID, "connection": c.Name, "connection_id": c.ID, "strategy": c.Strategy,
			"access_type": "offline", "scopes": nonNilScopes(a.Scopes), "created_at": a.CreatedAt.UTC().Format(time.RFC3339Nano)})
	}
	out := map[string]any{"connected_accounts": views}
	if more {
		last := list[len(list)-1]
		out["next"] = encodeTimeCursor(last.CreatedAt, last.ID)
	}
	writeJSON(w, http.StatusOK, out)
}

func nonNilScopes(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

// connectedAccounts lists accounts about to be deleted with their user or
// connection, so their provider tokens can be revoked afterwards. Failures
// return none: revocation is best effort and never blocks a delete.
func (h *Handlers) connectedAccounts(ctx context.Context, tid string, list func(store.TokenVaultStore) ([]*store.ConnectedAccount, error)) []*store.ConnectedAccount {
	if h.TokenVault == nil {
		return nil
	}
	repo, err := store.TokenVault(ctx, h.Store)
	if err != nil {
		return nil
	}
	out, err := list(repo)
	if err != nil {
		h.log().WarnContext(ctx, "list connected accounts to revoke", "tenant", tid, "err", err)
		return nil
	}
	return out
}

// revokeConnectedAccounts revokes deleted accounts' provider tokens
// upstream, best effort (ruled 2026-11-28).
func (h *Handlers) revokeConnectedAccounts(ctx context.Context, accounts []*store.ConnectedAccount, deleted *store.Connection) {
	if h.TokenVault != nil && len(accounts) > 0 {
		var conns map[string]*store.Connection
		if deleted != nil {
			conns = map[string]*store.Connection{deleted.ID: deleted}
		}
		h.TokenVault.RevokeAll(context.WithoutCancel(ctx), accounts, conns)
	}
}
