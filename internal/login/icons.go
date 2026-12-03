package login

import (
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// ConnectionIcon serves only the resolved tenant's content-addressed uploads.
func (h *Handlers) ConnectionIcon(w http.ResponseWriter, r *http.Request) {
	res, ok := tenant.FromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	id, ext, ok := strings.Cut(chi.URLParam(r, "name"), ".")
	if !ok || len(id) != 64 || strings.ToLower(id) != id {
		http.NotFound(w, r)
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		http.NotFound(w, r)
		return
	}
	ct := map[string]string{"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp"}[ext]
	if ct == "" {
		http.NotFound(w, r)
		return
	}
	icons, err := store.IconStore(r.Context(), h.Store)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	icon, err := icons.Get(r.Context(), res.Tenant.ID, id)
	if err != nil || icon.ContentType != ct {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", icon.ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(icon.Data)
}
