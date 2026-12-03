package mgmt

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

type failingCleanupIcons struct{ store.ConnectionIcons }

func (f failingCleanupIcons) Delete(context.Context, string, string) error {
	return errors.New("cleanup failed")
}

type failingCleanupStore struct {
	store.Store
	icons store.ConnectionIcons
}

func (s failingCleanupStore) ConnectionIcons() store.ConnectionIcons { return s.icons }

func TestUpdateConnectionReleasesOldIcon(t *testing.T) { testConnectionIconCleanup(t, false) }
func TestDeleteConnectionReleasesIcon(t *testing.T)    { testConnectionIconCleanup(t, true) }
func testConnectionIconCleanup(t *testing.T, deleting bool) {
	for _, mode := range []string{"release", "clear", "unchanged", "same URL", "shared", "failure", "unavailable", "invalid update"} {
		t.Run(mode, func(t *testing.T) {
			if deleting && (mode == "unchanged" || mode == "same URL" || mode == "clear" || mode == "invalid update") {
				t.Skip("update-only case")
			}
			s := memory.New()
			tn := &store.Tenant{ID: "t", Name: "t", CanonicalHost: "t.example"}
			if err := s.Tenants().Create(t.Context(), tn); err != nil {
				t.Fatal(err)
			}
			id := strings.Repeat("a", 64)
			u := tenant.CanonicalOrigin(tn) + "/u/icons/" + id + ".png"
			if err := s.ConnectionIcons().Put(t.Context(), &store.ConnectionIcon{TenantID: tn.ID, ID: id, ContentType: "image/png", Data: []byte{1}, CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			c := &store.Connection{TenantID: tn.ID, ID: "con_test", Name: "test", Strategy: store.StrategyDatabase, Extra: map[string]any{"icon_url": u}}
			if err := s.Connections().Create(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			if mode == "shared" {
				c.ID = "con_shared"
				c.Name = "shared"
				if err := s.Connections().Create(t.Context(), c); err != nil {
					t.Fatal(err)
				}
			}
			var logs bytes.Buffer
			h := &Handlers{Store: s, Log: slog.New(slog.NewJSONHandler(&logs, nil))}
			if mode == "failure" {
				h.Store = failingCleanupStore{s, failingCleanupIcons{s.ConnectionIcons()}}
			}
			if mode == "unavailable" {
				h.Store = oldIconStore{s}
			}
			body := `{"options":{"icon_url":"https://cdn.example/new.png"}}`
			if mode == "same URL" {
				body = `{"options":{"icon_url":"` + u + `"}}`
			}
			if mode == "clear" {
				body = `{"options":{}}`
			}
			if mode == "unchanged" {
				body = `{"display_name":"Renamed"}`
			}
			if mode == "invalid update" {
				body = `{"display_name":false}`
			}
			r := httptest.NewRequest("PATCH", "https://t.example/api/v2/connections/con_test", strings.NewReader(body))
			r = r.WithContext(tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: tn, Host: tn.CanonicalHost}))
			w := httptest.NewRecorder()
			if deleting {
				h.DeleteConnection(w, r, "con_test")
			} else {
				h.UpdateConnection(w, r, "con_test")
			}
			want := 200
			if deleting {
				want = 202
			}
			if mode == "invalid update" {
				want = 400
			}
			if w.Code != want {
				t.Fatalf("response=%d %s", w.Code, w.Body)
			}
			_, err := s.ConnectionIcons().Get(t.Context(), tn.ID, id)
			if mode == "release" || mode == "clear" {
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("old icon retained: %v", err)
				}
			} else if err != nil {
				t.Fatalf("icon removed: %v", err)
			}
			if mode == "failure" && !strings.Contains(logs.String(), "cleanup failed") {
				t.Fatalf("cleanup not logged: %s", &logs)
			}
			if mode == "unavailable" && logs.Len() != 0 {
				t.Fatalf("unavailable logged: %s", &logs)
			}
		})
	}
}
