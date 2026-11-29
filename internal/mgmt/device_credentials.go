package mgmt

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

var errDeviceSubject = &Error{Status: 403, Code: "insufficient_scope", Message: "User to be acted on does not match subject in bearer token"}

// deviceSubject applies the subject boundary even if a user token also has an administrative scope.
func deviceSubject(r *http.Request, uid string) (string, error) {
	c, _ := CallerFrom(r.Context())
	if c.Kind != Operator && c.UserID != "" {
		if uid != "" && uid != c.UserID {
			return "", errDeviceSubject
		}
		return c.UserID, nil
	}
	if uid == "" {
		return "", badQuery("user_id is required")
	}
	return uid, nil
}
func (h *Handlers) deviceRepo(w http.ResponseWriter, r *http.Request) (store.DeviceCredentialStore, bool) {
	repo, err := store.DeviceCredentials(r.Context(), h.Store)
	if errors.Is(err, store.ErrDeviceCredentialsUnavailable) {
		Fail(w, &Error{Status: 501, Code: "not_implemented", Message: "The storage backend does not support device credentials"})
		return nil, false
	}
	if err != nil {
		h.failTx(w, r, "device credentials", err)
		return nil, false
	}
	return repo, true
}
func deviceView(a *store.DeviceCredential) map[string]any {
	return map[string]any{"id": a.ID, "user_id": a.UserID, "client_id": a.ClientID, "device_id": a.DeviceID, "device_name": a.DeviceName, "type": "public_key"}
}

// GetDeviceCredentials combines public keys and live refresh tokens. With no type, paging is ignored.
func (h *Handlers) GetDeviceCredentials(w http.ResponseWriter, r *http.Request, _ mgmtapi.GetDeviceCredentialsParams) {
	uid, err := deviceSubject(r, r.URL.Query().Get("user_id"))
	if err != nil {
		Fail(w, err)
		return
	}
	typ, client := r.URL.Query().Get("type"), r.URL.Query().Get("client_id")
	if typ != "" && typ != "public_key" && typ != "refresh_token" && typ != "rotating_refresh_token" {
		Fail(w, badQuery("invalid type"))
		return
	}
	fields, include, err := Fields(r)
	if err != nil {
		Fail(w, err)
		return
	}
	out := []map[string]any{}
	tid := resolved(r).ID
	if typ == "" || typ == "public_key" {
		repo, ok := h.deviceRepo(w, r)
		if !ok {
			return
		}
		all, err := repo.ListDeviceCredentials(r.Context(), tid)
		if err != nil {
			h.failTx(w, r, "list device credentials", err)
			return
		}
		for _, a := range all {
			if a.UserID == uid && (client == "" || a.ClientID == client) {
				out = append(out, deviceView(a))
			}
		}
	}
	if typ != "public_key" {
		all, err := h.Store.RefreshTokens().ListByUser(r.Context(), tid, uid)
		if err != nil {
			h.failTx(w, r, "list device refresh tokens", err)
			return
		}
		for _, a := range all {
			if !tokenLive(a, h.now()) || (client != "" && a.ClientID != client) {
				continue
			}
			kind := "refresh_token"
			if a.Rotating {
				kind = "rotating_refresh_token"
			}
			if (typ == "" && a.Rotating) || (typ != "" && kind != typ) {
				continue
			}
			name := ""
			if a.Device != nil {
				name = a.Device.InitialUserAgent
			}
			out = append(out, map[string]any{"id": a.ID, "user_id": a.UserID, "client_id": a.ClientID, "device_id": a.ID, "device_name": name, "type": kind})
		}
	}
	slices.SortFunc(out, func(a, b map[string]any) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
	for i, a := range out {
		out[i] = ProjectKeeping(a, fields, include, nil)
	}
	if typ != "" {
		page, per, totals, err := Page(r)
		if err != nil {
			Fail(w, err)
			return
		}
		n := len(out)
		start := min(page*per, n)
		out = out[start:min(start+per, n)]
		if totals {
			writeJSON(w, 200, map[string]any{"device_credentials": out, "start": page * per, "limit": per, "total": n})
			return
		}
	}
	writeJSON(w, 200, out)
}

func (h *Handlers) PostDeviceCredentials(w http.ResponseWriter, r *http.Request) {
	c, _ := CallerFrom(r.Context())
	if c.UserID == "" {
		Fail(w, errDeviceSubject)
		return
	}
	raw, err := readBodyRaw(r)
	if err != nil {
		Fail(w, err)
		return
	}
	var b mgmtapi.DeviceCredentialCreate
	if err = decodeStrict(raw, &b); err != nil {
		Fail(w, badBody("invalid device credential body"))
		return
	}
	if b.Type != "public_key" || b.DeviceId == "" || len(b.DeviceId) > 36 || strings.Trim(b.DeviceId, "-0123456789abcdefABCDEF") != "" || b.DeviceName == "" || len(b.DeviceName) > 1024 || b.Value == "" || len(b.Value) > 4096 {
		Fail(w, badBody("public_key, device_id, device_name and value (at most 4 KiB) are required"))
		return
	}
	client := c.ClientID
	if b.ClientId != nil {
		client = *b.ClientId
	}
	if client == "" || len(client) > 128 || len(c.UserID) > 128 {
		Fail(w, badBody("invalid client or user"))
		return
	}
	if _, err = h.Store.Users().Get(r.Context(), resolved(r).ID, c.UserID); err != nil {
		h.failTx(w, r, "get device credential user", err)
		return
	}
	if _, err = h.Store.Clients().Get(r.Context(), resolved(r).ID, client); err != nil {
		h.failTx(w, r, "get device credential client", err)
		return
	}
	repo, ok := h.deviceRepo(w, r)
	if !ok {
		return
	}
	a := &store.DeviceCredential{TenantID: resolved(r).ID, ID: "dcr_" + newACLID(), UserID: c.UserID, ClientID: client, DeviceID: b.DeviceId, DeviceName: b.DeviceName, Value: b.Value}
	if err = repo.CreateDeviceCredential(r.Context(), a); errors.Is(err, store.ErrConflict) {
		Fail(w, &Error{Status: 409, Code: "conflict", Message: "A public key already exists for the device"})
		return
	} else if err != nil {
		h.failTx(w, r, "create device credential", err)
		return
	}
	logDetails(r, "create device credential", "id", a.ID)
	writeJSON(w, 201, mgmtapi.DeviceCredentialCreated{Id: a.ID})
}

func (h *Handlers) DeleteDeviceCredential(w http.ResponseWriter, r *http.Request, id string) {
	ctx, tid := r.Context(), resolved(r).ID
	c, _ := CallerFrom(ctx)
	own := c.Kind != Operator && (c.UserID != "" || !c.Has("delete:device_credentials"))
	check := func(uid string) bool {
		if own && (c.UserID == "" || c.UserID != uid) {
			Fail(w, errDeviceSubject)
			return false
		}
		return true
	}
	// Refresh token IDs are shared with /refresh-tokens; revoke only this token.
	rt, err := h.Store.RefreshTokens().Get(ctx, tid, id)
	if err == nil {
		if !tokenLive(rt, h.now()) {
			Fail(w, &Error{Status: 404, Code: "not_found", Message: "The device credential does not exist"})
			return
		}
		if !check(rt.UserID) {
			return
		}
		if err = h.Store.RefreshTokens().Revoke(ctx, tid, id, h.now()); err != nil {
			h.failTx(w, r, "revoke device refresh token", err)
			return
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		h.failTx(w, r, "get device refresh token", err)
		return
	} else {
		repo, ok := h.deviceRepo(w, r)
		if !ok {
			return
		}
		a, err := repo.GetDeviceCredential(ctx, tid, id)
		if errors.Is(err, store.ErrNotFound) {
			Fail(w, &Error{Status: 404, Code: "not_found", Message: "The device credential does not exist"})
			return
		}
		if err != nil {
			h.failTx(w, r, "get device credential", err)
			return
		}
		if !check(a.UserID) {
			return
		}
		if err = repo.DeleteDeviceCredential(ctx, tid, id); err != nil {
			h.failTx(w, r, "delete device credential", err)
			return
		}
	}
	logDetails(r, "delete device credential", "id", id)
	w.WriteHeader(204)
}
