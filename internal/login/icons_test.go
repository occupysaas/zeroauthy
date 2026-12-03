package login

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

type oldIconStore struct{ store.Store }

func TestIconServing(t *testing.T) {
	for ct, ext := range map[string]string{"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"} {
		t.Run(ct, func(t *testing.T) {
			s := memory.New()
			id := strings.Repeat("a", 64)
			data := []byte("stored raster bytes")
			if err := s.ConnectionIcons().Put(t.Context(), &store.ConnectionIcon{TenantID: "owner", ID: id, ContentType: ct, Data: data}); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, tid        string
				code             int
				legacy, noTenant bool
			}{
				{name: id + "." + ext, tid: "owner", code: 200},
				{name: id + "." + ext, tid: "other", code: 404},
				{name: id + ".svg", tid: "owner", code: 404},
				{name: id + map[string]string{"png": ".jpg", "jpg": ".webp", "webp": ".png"}[ext], tid: "owner", code: 404},
				{name: id + ".jpeg", tid: "owner", code: 404},
				{name: strings.Repeat("b", 64) + "." + ext, tid: "owner", code: 404},
				{name: "bad.png", tid: "owner", code: 404},
				{name: strings.Repeat("A", 64) + "." + ext, tid: "owner", code: 404},
				{name: id + "." + ext, tid: "owner", code: 404, legacy: true},
				{name: id + "." + ext, code: 404, noTenant: true},
			} {
				t.Run(fmt.Sprintf("%s/%s/%t/%t", tc.tid, tc.name, tc.legacy, tc.noTenant), func(t *testing.T) {
					h := &Handlers{Store: s}
					if tc.legacy {
						h.Store = oldIconStore{s}
					}
					router := chi.NewRouter()
					router.Get("/u/icons/{name}", h.ConnectionIcon)
					r := httptest.NewRequest("GET", "https://"+tc.tid+".example.test/u/icons/"+tc.name, nil)
					if !tc.noTenant {
						r = r.WithContext(tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: &store.Tenant{ID: tc.tid}, Host: tc.tid + ".example.test"}))
					}
					w := httptest.NewRecorder()
					router.ServeHTTP(w, r)
					if w.Code != tc.code {
						t.Fatalf("status=%d body=%s", w.Code, w.Body)
					}
					if tc.code == 200 {
						for k, v := range map[string]string{"Content-Type": ct, "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; sandbox", "Cache-Control": "public, max-age=31536000, immutable"} {
							if w.Header().Get(k) != v {
								t.Errorf("%s=%q want %q", k, w.Header().Get(k), v)
							}
						}
						if !bytes.Equal(w.Body.Bytes(), data) {
							t.Fatal("body differs")
						}
					}
				})
			}
		})
	}
}
