package mgmt

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/zeroauthy/zeroauthy/internal/logout"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// PostUserRevokeAccess serves POST /users/{id}/revoke-access (Plan 38d):
// it ends one of the user's sessions or all of them and, unless
// preserve_refresh_tokens, revokes their refresh tokens. It runs
// synchronously and answers 202 (LR38d-4). Another user's session ID is
// 404 and changes nothing (G3).
func (h *Handlers) PostUserRevokeAccess(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		SessionID *string `json:"session_id"`
		Preserve  bool    `json:"preserve_refresh_tokens"`
	}
	raw, err := readBodyRaw(r)
	if err != nil {
		Fail(w, err)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		Fail(w, badBody("the body must be an object with session_id and preserve_refresh_tokens"))
		return
	}
	if body.SessionID != nil && (*body.SessionID == "" || len(*body.SessionID) > 50 || !storableText(*body.SessionID)) {
		Fail(w, badBody("session_id must be 1 to 50 characters"))
		return
	}
	if err := h.userForSessions(r, id); err != nil {
		Fail(w, err)
		return
	}
	ctx, tid, now := r.Context(), resolved(r).ID, h.now()
	var sessions, tokens int
	err = h.Store.WithTx(ctx, func(tx store.Store) error {
		if h.Logout != nil {
			if _, err := tx.Tenants().Get(ctx, tid); err != nil {
				return err
			}
		}
		var ended []*store.LoginSession
		if body.SessionID != nil {
			s, err := tx.Sessions().GetForUpdate(ctx, tid, *body.SessionID)
			if err != nil {
				return err
			}
			if s.UserID != id {
				return store.ErrNotFound
			}
			if err := tx.Sessions().Delete(ctx, tid, s.ID); err != nil {
				return err
			}
			ended, sessions = []*store.LoginSession{s}, 1
		} else {
			// Bump first and lock the user, as DELETE /users/{id}/sessions does.
			if _, err := tx.Users().BumpVersion(ctx, tid, id); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			var err error
			if h.Logout != nil {
				if ended, err = tx.Sessions().ListByUser(ctx, tid, id); err != nil {
					return err
				}
			}
			if sessions, err = tx.Sessions().DeleteByUser(ctx, tid, id); err != nil {
				return err
			}
		}
		if !body.Preserve {
			list, err := tx.RefreshTokens().ListByUser(ctx, tid, id)
			if err != nil {
				return err
			}
			for _, t := range list {
				if t.RevokedAt != nil || body.SessionID != nil && t.SessionID != *body.SessionID {
					continue
				}
				if err := tx.RefreshTokens().Revoke(ctx, tid, t.ID, now); err != nil && !errors.Is(err, store.ErrNotFound) {
					return err
				}
				tokens++
			}
		}
		if h.Logout != nil && len(ended) > 0 {
			return h.Logout.WithStore(tx).SessionsEnded(ctx, tid, ended, logout.SessionRevoked)
		}
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		Fail(w, errNoSession)
		return
	}
	if err != nil {
		Fail(w, internalError(h, r, "revoke user access", err))
		return
	}
	logDetails(r, "revoke user access", "user_id", id, "sessions", sessions, "refresh_tokens", tokens)
	writeJSON(w, http.StatusAccepted, map[string]any{})
}
