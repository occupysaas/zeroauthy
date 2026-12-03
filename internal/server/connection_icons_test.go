package server

import (
	"bytes"
	"encoding/json"
	"image"
	"image/png"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func TestConnectionIconRoutesAndGrants(t *testing.T) {
	var logs bytes.Buffer
	h, st := newMgmtEnvWith(t, func(d *Deps) { d.Log = slog.New(slog.NewJSONHandler(&logs, nil)) })
	token, uid := tenantOperatorToken(t, st, "icon-op@example.test", []string{"acme"})
	if err := st.Operators().Upsert(t.Context(), &store.Operator{TenantID: mustSystemID(t, st), UserID: uid, Tenants: []string{"acme"}}); err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	if err := png.Encode(&data, image.NewRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	data.WriteString("private-icon-body-marker")
	upload := func(tok, host, name string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://"+host+"/api/system/tenants/"+name+"/connection-icons", bytes.NewReader(data.Bytes()))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "image/png")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := upload(token, mgmtSystemHost, "acme")
	if w.Code != 201 {
		t.Fatalf("upload %d %s", w.Code, w.Body)
	}
	var out map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out["icon_url"], "https://acme.example.test/u/icons/") {
		t.Fatal(out)
	}
	for _, host := range []string{"acme.example.test", "login.acme.test"} {
		r := httptest.NewRequest("GET", strings.Replace(out["icon_url"], "acme.example.test", host, 1), nil)
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data.Bytes()) || w.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
			t.Fatalf("serve %s: %d %s", host, w.Code, w.Body)
		}
	}
	if strings.Contains(logs.String(), "private-icon-body-marker") {
		t.Fatal("image body leaked to logs")
	}
	if err := st.Tenants().Create(t.Context(), &store.Tenant{ID: "other-icon-tenant", Name: "other-icon-tenant", CanonicalHost: "other-icon.example.test", Domains: []string{"other-icon.example.test"}}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", strings.Replace(out["icon_url"], "acme.example.test", "other-icon.example.test", 1), nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("cross-tenant serve=%d %s", w.Code, w.Body)
	}
	if w = upload(token, "acme.example.test", "acme"); w.Code != 404 {
		t.Fatalf("tenant host upload=%d", w.Code)
	}
	// Token claims and persisted grants must both authorize the target.
	wrong := mintTargetOperator(t, st, uid, []string{"other"})
	if w = upload(wrong, mgmtSystemHost, "acme"); w.Code != 403 {
		t.Fatalf("token grant denial=%d %s", w.Code, w.Body)
	}
	if err := st.Operators().Upsert(t.Context(), &store.Operator{TenantID: mustSystemID(t, st), UserID: uid, Tenants: []string{"other"}}); err != nil {
		t.Fatal(err)
	}
	if w = upload(token, mgmtSystemHost, "acme"); w.Code != 403 {
		t.Fatalf("stored grant denial=%d %s", w.Code, w.Body)
	}
}
