package server

import "net/http"

func (a mgmtAPI) PostEncryptionRekey(w http.ResponseWriter, r *http.Request) {
	scopedAll(w, r, a.h.PostEncryptionRekey, "create:encryption_keys", "update:encryption_keys")
}
func (a mgmtAPI) DeleteEncryptionKey(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteEncryptionKey(w, r, id) }, "delete:encryption_keys")
}
