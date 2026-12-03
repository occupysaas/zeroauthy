package ui

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/zeroauthy/zeroauthy/internal/ui/assets/providers"
)

// ProviderAsset serves only exact embedded SVG names, never the manifest or
// paths selected by callers. The caller includes the build revision in the URL.
func ProviderAsset(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "file")
	if strings.ContainsAny(name, "/\\") || !strings.HasSuffix(name, ".svg") {
		http.NotFound(w, r)
		return
	}
	data, err := providers.FS.ReadFile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(data)
}
