package mgmt

import (
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"net/http"
	"strings"
)

func (h *Handlers) PostEncryptionRekey(w http.ResponseWriter, r *http.Request) {
	tw, ok := h.encryption(w, r)
	if !ok {
		return
	}
	if err := tw.Rekey(r.Context(), resolved(r).ID); err != nil {
		h.encryptionFail(w, r, err)
		return
	}
	logDetails(r, "rekey encryption hierarchy")
	w.WriteHeader(204)
}
func (h *Handlers) DeleteEncryptionKey(w http.ResponseWriter, r *http.Request, id string) {
	tw, ok := h.encryption(w, r)
	if !ok {
		return
	}
	if id == tw.CurrentKID || strings.HasPrefix(id, "dek-") {
		h.encryptionFail(w, r, keys.ErrKeyType)
		return
	}
	if err := tw.DeleteCustomerKey(r.Context(), resolved(r).ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			err = store.ErrInvalid
		}
		h.encryptionFail(w, r, err)
		return
	}
	logDetails(r, "delete customer encryption key", "kid", id)
	w.WriteHeader(204)
}
