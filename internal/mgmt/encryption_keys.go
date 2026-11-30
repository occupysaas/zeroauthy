package mgmt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
)

func (h *Handlers) encryption(w http.ResponseWriter, r *http.Request) (*keys.TenantWrapper, bool) {
	tw, ok := h.Wrapper.(*keys.TenantWrapper)
	if !ok {
		Fail(w, &Error{Status: 501, Code: "not_implemented", Message: "Encryption key hierarchy is unavailable"})
		return nil, false
	}
	if _, err := store.KeyHierarchy(r.Context(), h.Store); err != nil {
		h.encryptionFail(w, r, err)
		return nil, false
	}
	return tw, true
}
func (h *Handlers) encryptionFail(w http.ResponseWriter, r *http.Request, err error) {
	var typed *Error
	switch {
	case errors.As(err, &typed):
		Fail(w, typed)
	case errors.Is(err, store.ErrNotFound):
		Fail(w, &Error{Status: 404, Code: "not_found", Message: "Encryption key does not exist"})
	case errors.Is(err, store.ErrConflict):
		Fail(w, &Error{Status: 409, Code: "conflict", Message: "Encryption key operation conflicts with its current state"})
	case errors.Is(err, keys.ErrInvalidWrappedKey) || errors.Is(err, keys.ErrKeyType) || errors.Is(err, store.ErrInvalid):
		Fail(w, badBody("Invalid encryption key request"))
	case errors.Is(err, store.ErrKeyHierarchyUnavailable):
		Fail(w, &Error{Status: 501, Code: "not_implemented", Message: "Encryption key hierarchy is unavailable"})
	default:
		Fail(w, internalError(h, r, "encryption keys", errors.New("encryption key operation failed")))
	}
}

// Whitelist the public contract. Never serialize a storage hierarchy row.
func encryptionView(k *store.HierarchyKey) map[string]any {
	out := map[string]any{"kid": k.KID, "type": k.Type, "state": k.State, "created_at": k.CreatedAt, "updated_at": k.UpdatedAt, "parent_kid": nil}
	if k.ParentKID != "" {
		out["parent_kid"] = k.ParentKID
	}
	if k.PublicKey != "" {
		out["public_key"] = k.PublicKey
	}
	return out
}
func (h *Handlers) encryptionViews(r *http.Request, tw *keys.TenantWrapper) ([]map[string]any, error) {
	return tw.Hierarchy(r.Context(), resolved(r).ID)
}
func (h *Handlers) GetEncryptionKeys(w http.ResponseWriter, r *http.Request, _ mgmtapi.GetEncryptionKeysParams) {
	tw, ok := h.encryption(w, r)
	if !ok {
		return
	}
	page, per, totals, err := Page(r)
	if err != nil {
		Fail(w, err)
		return
	}
	out, err := h.encryptionViews(r, tw)
	if err != nil {
		h.encryptionFail(w, r, err)
		return
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["kid"].(string) < out[j]["kid"].(string) })
	WriteList(w, "keys", out, page, per, totals)
}
func (h *Handlers) GetEncryptionKey(w http.ResponseWriter, r *http.Request, id string) {
	tw, ok := h.encryption(w, r)
	if !ok {
		return
	}
	out, err := h.encryptionViews(r, tw)
	if err != nil {
		h.encryptionFail(w, r, err)
		return
	}
	for _, k := range out {
		if k["kid"] == id {
			writeJSON(w, 200, k)
			return
		}
	}
	h.encryptionFail(w, r, store.ErrNotFound)
}
func readEncryptionBody(r *http.Request, dst any) error {

	var raw []byte
	var err error
	if r.Body != nil {
		raw, err = io.ReadAll(io.LimitReader(r.Body, 8193))
		if err != nil {
			return badBody("Invalid encryption key request")
		}
	}
	if len(raw) > 8192 {
		return badBody("Encryption key request is too large")
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media == "application/x-www-form-urlencoded" {
		values, e := url.ParseQuery(string(raw))
		if e != nil {
			return badBody("Invalid encryption key form")
		}
		obj := map[string]string{}
		for k, v := range values {
			if len(v) != 1 {
				return badBody("Repeated encryption key property")
			}
			obj[k] = v[0]
		}
		raw, err = json.Marshal(obj)
		if err != nil {
			return badBody("Invalid encryption key form")
		}
	} else if len(raw) == 0 {
		raw = []byte("{}")
	}
	if !json.Valid(raw) {
		return badBody("Invalid encryption key request")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(dst); err != nil {
		return badBody("Invalid encryption key request")
	}
	return nil
}
func (h *Handlers) PostEncryption(w http.ResponseWriter, r *http.Request) {
	tw, ok := h.encryption(w, r)
	if !ok {
		return
	}
	var b struct {
		Type string `json:"type"`
	}
	if err := readEncryptionBody(r, &b); err != nil {
		Fail(w, err)
		return
	}
	if b.Type != store.CustomerRootKey {
		Fail(w, badBody("Unsupported encryption key type"))
		return
	}
	k, err := tw.CreateCustomerKey(r.Context(), resolved(r).ID)
	if err != nil {
		h.encryptionFail(w, r, err)
		return
	}
	logDetails(r, "create encryption key", "kid", k.KID)
	writeJSON(w, 201, encryptionView(k))
}
func (h *Handlers) PostEncryptionWrappingKey(w http.ResponseWriter, r *http.Request, id string) {
	tw, ok := h.encryption(w, r)
	if !ok {
		return
	}
	pub, err := tw.CustomerWrappingKey(r.Context(), resolved(r).ID, id)
	if errors.Is(err, store.ErrNotFound) {
		err = store.ErrInvalid
	}
	if err != nil {
		h.encryptionFail(w, r, err)
		return
	}
	logDetails(r, "create encryption wrapping key", "kid", id)
	writeJSON(w, 201, map[string]string{"public_key": pub, "algorithm": keys.CustomerWrappingAlgorithm})
}
func (h *Handlers) PostEncryptionKey(w http.ResponseWriter, r *http.Request, id string) {
	tw, ok := h.encryption(w, r)
	if !ok {
		return
	}
	var b struct {
		WrappedKey string `json:"wrapped_key"`
	}
	if err := readEncryptionBody(r, &b); err != nil {
		Fail(w, err)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(b.WrappedKey)
	if err != nil || len(raw) != 424 {
		Fail(w, badBody("Invalid wrapped_key"))
		return
	}
	k, err := tw.ImportCustomerKey(r.Context(), resolved(r).ID, id, raw)
	if errors.Is(err, store.ErrNotFound) {
		err = store.ErrInvalid
	}
	if err != nil {
		h.encryptionFail(w, r, err)
		return
	}
	logDetails(r, "import encryption key", "kid", id)
	writeJSON(w, 201, encryptionView(k))
}
