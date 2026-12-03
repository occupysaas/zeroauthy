package mgmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

type oldIconStore struct{ store.Store }

func connectionIconFixture(t *testing.T, ct string) []byte {
	t.Helper()
	var b bytes.Buffer
	var err error
	switch ct {
	case "image/png":
		err = png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 1, 1)))
	case "image/jpeg":
		err = jpeg.Encode(&b, image.NewRGBA(image.Rect(0, 0, 1, 1)), nil)
	case "image/webp":
		return []byte("RIFF\x0c\x00\x00\x00WEBPVP8 \x00\x00\x00\x00")
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestConnectionIconUpload(t *testing.T) {
	for ct, ext := range map[string]string{"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"} {
		t.Run(ct, func(t *testing.T) {
			s := memory.New()
			target := &store.Tenant{ID: "target", Name: "target", CanonicalHost: "target.example.test"}
			if err := s.Tenants().Create(t.Context(), target); err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			h := &Handlers{Store: s, SystemHost: "system.example.test", Log: slog.New(slog.NewJSONHandler(&logs, nil))}
			data := connectionIconFixture(t, ct)
			want := fmt.Sprintf("https://target.example.test/u/icons/%x.%s", sha256.Sum256(data), ext)
			for range 2 {
				r := httptest.NewRequest("POST", "https://system.example.test/api/system/tenants/target/connection-icons", bytes.NewReader(data))
				r.Header.Set("Content-Type", ct)
				ctx := tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: &store.Tenant{CanonicalHost: "system.example.test"}, Host: "system.example.test"})
				r = r.WithContext(WithCaller(ctx, Caller{Kind: Operator, UserID: "operator", Tenants: []string{"target"}}))
				w := httptest.NewRecorder()
				h.UploadConnectionIcon(w, r, "target")
				var out map[string]string
				_ = json.Unmarshal(w.Body.Bytes(), &out)
				if w.Code != 201 || out["icon_url"] != want {
					t.Fatalf("response %d %s", w.Code, w.Body)
				}
			}
			n, err := s.ConnectionIcons().Count(t.Context(), target.ID)
			if err != nil || n != 1 {
				t.Fatalf("count=%d err=%v", n, err)
			}
			var entry map[string]any
			if err := json.Unmarshal(bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n"))[0], &entry); err != nil {
				t.Fatal(err)
			}
			if entry["tenant"] != "target" || entry["id"] != fmt.Sprintf("%x", sha256.Sum256(data)) || entry["size"] != float64(len(data)) || entry["type"] != ct {
				t.Fatalf("log=%s", &logs)
			}
			if len(entry) != 7 || strings.Contains(logs.String(), string(data)) {
				t.Fatalf("unexpected log fields/body: %s", &logs)
			}
		})
	}
}

func TestConnectionIconUploadRefused(t *testing.T) {
	pngData := connectionIconFixture(t, "image/png")
	for _, tc := range []struct {
		name, ct string
		data     []byte
		code     int
		old      bool
		caller   Caller
	}{
		{name: "svg disguised", ct: "image/png", data: []byte("<svg>private-body-marker</svg>"), code: 415},
		{name: "type mismatch", ct: "image/jpeg", data: pngData, code: 415},
		{name: "html disguised", ct: "image/png", data: []byte("<html>private-body-marker</html>"), code: 415},
		{name: "svg type", ct: "image/svg+xml", data: []byte("<svg/>"), code: 415},
		{name: "empty", ct: "image/png", code: 415},
		{name: "oversize", ct: "image/png", data: make([]byte, 262145), code: 413},
		{name: "legacy plugin", ct: "image/png", data: pngData, code: 501, old: true},
		{name: "missing scope", ct: "image/png", data: pngData, code: 403, caller: Caller{Kind: M2M}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := memory.New()
			if err := s.Tenants().Create(t.Context(), &store.Tenant{ID: "target", Name: "target", CanonicalHost: "target.example.test"}); err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			h := &Handlers{Store: s, SystemHost: "system.example.test", Log: slog.New(slog.NewJSONHandler(&logs, nil))}
			if tc.old {
				h.Store = oldIconStore{s}
			}
			r := httptest.NewRequest("POST", "https://system.example.test/api/system/tenants/target/connection-icons", bytes.NewReader(tc.data))
			r.Header.Set("Content-Type", tc.ct)
			c := tc.caller
			if c.Kind == 0 {
				c = Caller{Kind: Operator, UserID: "operator", Tenants: []string{"target"}}
			}
			ctx := tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: &store.Tenant{CanonicalHost: "system.example.test"}, Host: "system.example.test"})
			r = r.WithContext(WithCaller(ctx, c))
			w := httptest.NewRecorder()
			h.UploadConnectionIcon(w, r, "target")
			if w.Code != tc.code {
				t.Fatalf("response=%d %s", w.Code, w.Body)
			}
			if tc.old && !strings.Contains(w.Body.String(), "connection_icons_unavailable") {
				t.Fatal(w.Body)
			}
			n, _ := s.ConnectionIcons().Count(t.Context(), "target")
			if n != 0 {
				t.Fatalf("stored %d", n)
			}
			if logs.Len() != 0 {
				t.Fatalf("refused body logged: %s", &logs)
			}
		})
	}
}

func TestConnectionIconLimit(t *testing.T) {
	s := memory.New()
	if err := s.Tenants().Create(t.Context(), &store.Tenant{ID: "target", Name: "target", CanonicalHost: "target.example.test"}); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{Store: s, SystemHost: "system.example.test", Log: slog.New(slog.DiscardHandler)}
	var first string
	for i := 0; i < 201; i++ {
		data := append(connectionIconFixture(t, "image/png"), byte(i))
		r := httptest.NewRequest("POST", "https://system.example.test/api/system/tenants/target/connection-icons", bytes.NewReader(data))
		r.Header.Set("Content-Type", "image/png")
		ctx := tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: &store.Tenant{CanonicalHost: "system.example.test"}, Host: "system.example.test"})
		r = r.WithContext(WithCaller(ctx, Caller{Kind: Operator, UserID: "operator", Tenants: []string{"target"}}))
		w := httptest.NewRecorder()
		h.UploadConnectionIcon(w, r, "target")
		if i == 0 {
			first = w.Body.String()
		}
		if i < 200 && w.Code != 201 || i == 200 && (w.Code != 409 || !strings.Contains(w.Body.String(), "too_many_icons")) {
			t.Fatalf("upload %d: %d %s", i, w.Code, w.Body)
		}
	}
	// Re-uploading an existing icon remains idempotent at the cap.
	data := append(connectionIconFixture(t, "image/png"), byte(0))
	r := httptest.NewRequest("POST", "/", bytes.NewReader(data))
	r.Header.Set("Content-Type", "image/png")
	ctx := tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: &store.Tenant{CanonicalHost: "system.example.test"}, Host: "system.example.test"})
	r = r.WithContext(WithCaller(ctx, Caller{Kind: Operator, UserID: "operator", Tenants: []string{"target"}}))
	w := httptest.NewRecorder()
	h.UploadConnectionIcon(w, r, "target")
	if w.Code != 201 || w.Body.String() != first {
		t.Fatalf("duplicate at cap: %d %s", w.Code, w.Body)
	}
	n, _ := s.ConnectionIcons().Count(t.Context(), "target")
	if n != 200 {
		t.Fatalf("count=%d", n)
	}
}

func TestConnectionIconSizeBoundary(t *testing.T) {
	for _, size := range []int{262144, 262145, 1 << 20} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			s := memory.New()
			if err := s.Tenants().Create(t.Context(), &store.Tenant{ID: "target", Name: "target", CanonicalHost: "target.example.test"}); err != nil {
				t.Fatal(err)
			}
			h := &Handlers{Store: s, SystemHost: "system.example.test", Log: slog.New(slog.DiscardHandler)}
			data := make([]byte, size)
			copy(data, connectionIconFixture(t, "image/png"))
			body := bytes.NewReader(data)
			r := httptest.NewRequest("POST", "/", body)
			r.Header.Set("Content-Type", "image/png")
			ctx := tenant.WithResolved(r.Context(), tenant.Resolved{Tenant: &store.Tenant{CanonicalHost: "system.example.test"}, Host: "system.example.test"})
			r = r.WithContext(WithCaller(ctx, Caller{Kind: Operator, UserID: "operator", Tenants: []string{"target"}}))
			w := httptest.NewRecorder()
			h.UploadConnectionIcon(w, r, "target")
			want := 201
			if size > 262144 {
				want = 413
			}
			if w.Code != want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, want, w.Body)
			}
			if consumed := size - body.Len(); consumed > 262145 {
				t.Fatalf("read %d bytes, limit is 262145", consumed)
			}
		})
	}
}
