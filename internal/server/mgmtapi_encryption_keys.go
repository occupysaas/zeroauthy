package server

import (
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"net/http"
)

func (a mgmtAPI) GetEncryptionKeys(w http.ResponseWriter, r *http.Request, p mgmtapi.GetEncryptionKeysParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetEncryptionKeys(w, r, p) }, "read:encryption_keys")
}
func (a mgmtAPI) PostEncryption(w http.ResponseWriter, r *http.Request) {
	scopedAll(w, r, a.h.PostEncryption, "create:encryption_keys")
}
func (a mgmtAPI) GetEncryptionKey(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetEncryptionKey(w, r, id) }, "read:encryption_keys")
}
func (a mgmtAPI) PostEncryptionWrappingKey(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PostEncryptionWrappingKey(w, r, id) }, "create:encryption_keys")
}
func (a mgmtAPI) PostEncryptionKey(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PostEncryptionKey(w, r, id) }, "update:encryption_keys")
}
