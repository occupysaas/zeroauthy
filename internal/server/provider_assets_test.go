package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProviderAssetsOnTenantHost(t *testing.T) {
	h, _ := newMgmtEnv(t)
	for _, path := range []string{"github.svg?v=test-revision", "manifest.json", "nope.svg"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "https://acme.example.test/u/assets/providers/"+path, nil))
		if strings.HasPrefix(path, "github.svg") {
			if w.Code != 200 || w.Header().Get("Content-Type") != "image/svg+xml" || w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("asset response=%d %v", w.Code, w.Header())
			}
		} else if w.Code != 404 {
			t.Fatalf("%s status=%d", path, w.Code)
		}
	}
}
