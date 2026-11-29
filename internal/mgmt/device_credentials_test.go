package mgmt_test

import (
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeviceCredentialsSubject(t *testing.T) {
	e := newUsersEnv(t)
	c := mgmt.Caller{Kind: mgmt.M2M, UserID: "auth0|self", Scopes: []string{"create:current_user_device_credentials"}}
	rec, out := e.do(t, c, "GET", "/api/v2/device-credentials?user_id=auth0%7Cother", nil, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetDeviceCredentials(w, r, mgmtapi.GetDeviceCredentialsParams{})
	})
	if rec.Code != 403 || out.(map[string]any)["message"] != "User to be acted on does not match subject in bearer token" {
		t.Fatalf("%d %v", rec.Code, out)
	}
}

func TestDeviceCredentialDeleteKeepsGrant(t *testing.T) {
	e := newUsersEnv(t)
	u := e.mustCreate(t, map[string]any{"email": "device@example.test"})["user_id"].(string)
	ctx := t.Context()
	g, err := e.st.UserGrants().Upsert(ctx, &store.UserGrant{TenantID: e.tn.ID, ID: "grant", UserID: u, ClientID: "spa", Audience: "api", Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	e.addToken(t, "rt_a", u, now)
	e.addToken(t, "rt_b", u, now)
	rec, _ := e.do(t, m2mCaller("delete:device_credentials"), "DELETE", "/api/v2/device-credentials/rt_a", nil, func(w http.ResponseWriter, r *http.Request) { e.h.DeleteDeviceCredential(w, r, "rt_a") })
	if rec.Code != 204 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	rt, _ := e.st.RefreshTokens().Get(ctx, e.tn.ID, "rt_a")
	other, _ := e.st.RefreshTokens().Get(ctx, e.tn.ID, "rt_b")
	if rt.RevokedAt == nil || other.RevokedAt != nil {
		t.Fatal("wrong tokens revoked")
	}
	if _, err = e.st.UserGrants().Get(ctx, e.tn.ID, g.ID); err != nil {
		t.Fatalf("grant deleted: %v", err)
	}
}

func TestDeviceCredentialCreateListDelete(t *testing.T) {
	e := newUsersEnv(t)
	u := e.mustCreate(t, map[string]any{"email": "key@example.test"})["user_id"].(string)
	if err := e.st.Clients().Create(t.Context(), &store.Client{TenantID: e.tn.ID, ClientID: "spa", Name: "SPA"}); err != nil {
		t.Fatal(err)
	}
	c := mgmt.Caller{Kind: mgmt.User, UserID: u, ClientID: "spa", Scopes: []string{"create:current_user_device_credentials", "delete:current_user_device_credentials"}}
	body := map[string]any{"type": "public_key", "device_id": "de", "device_name": "Laptop", "value": "generated-public-data"}
	rec, out := e.do(t, c, "POST", "/api/v2/device-credentials", body, e.h.PostDeviceCredentials)
	if rec.Code != 201 {
		t.Fatal(rec.Code, out)
	}
	id := out.(map[string]any)["id"].(string)
	if !strings.HasPrefix(id, "dcr_") {
		t.Fatal(id)
	}
	rec, out = e.do(t, c, "POST", "/api/v2/device-credentials", body, e.h.PostDeviceCredentials)
	if rec.Code != 409 || out.(map[string]any)["message"] != "A public key already exists for the device" {
		t.Fatal(rec.Code, out)
	}
	e.addToken(t, "plain", u, now, func(rt *store.RefreshToken) { rt.Rotating = false })
	e.addToken(t, "rotating", u, now)
	e.addToken(t, "expired", u, now, func(rt *store.RefreshToken) { rt.ExpiresAt = now.Add(-time.Hour) })
	get := func(q string) (*httptest.ResponseRecorder, any) {
		return e.do(t, c, "GET", "/api/v2/device-credentials"+q, nil, func(w http.ResponseWriter, r *http.Request) {
			e.h.GetDeviceCredentials(w, r, mgmtapi.GetDeviceCredentialsParams{})
		})
	}
	rec, out = get("?page=99&per_page=0&include_totals=true")
	if rec.Code != 200 || len(out.([]any)) != 2 {
		t.Fatal(rec.Code, out)
	}
	for _, typ := range []string{"public_key", "refresh_token", "rotating_refresh_token"} {
		rec, out = get("?type=" + typ + "&include_totals=true&per_page=1")
		if rec.Code != 200 {
			t.Fatal(rec.Code, out)
		}
		m := out.(map[string]any)
		if m["total"] != float64(1) || m["device_credentials"].([]any)[0].(map[string]any)["type"] != typ {
			t.Fatal(out)
		}
	}
	rec, out = get("?type=public_key&client_id=other")
	if rec.Code != 200 || len(out.([]any)) != 0 {
		t.Fatal(rec.Code, out)
	}
	foreign := c
	foreign.UserID = "other"
	rec, _ = e.do(t, foreign, "DELETE", "/x", nil, func(w http.ResponseWriter, r *http.Request) { e.h.DeleteDeviceCredential(w, r, id) })
	if rec.Code != 403 {
		t.Fatal(rec.Code)
	}
	rec, _ = e.do(t, c, "DELETE", "/x", nil, func(w http.ResponseWriter, r *http.Request) { e.h.DeleteDeviceCredential(w, r, id) })
	if rec.Code != 204 {
		t.Fatal(rec.Code)
	}
	rec, _ = e.do(t, c, "DELETE", "/x", nil, func(w http.ResponseWriter, r *http.Request) { e.h.DeleteDeviceCredential(w, r, id) })
	if rec.Code != 404 {
		t.Fatal(rec.Code)
	}
	body["value"] = strings.Repeat("a", 4097)
	rec, _ = e.do(t, c, "POST", "/x", body, e.h.PostDeviceCredentials)
	if rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestOAuthDoesNotReadDeviceCredentials(t *testing.T) {
	err := filepath.WalkDir("../oauth", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), "store.DeviceCredentials(") || strings.Contains(string(raw), "GetDeviceCredential(") || strings.Contains(string(raw), "ListDeviceCredentials(") {
			t.Errorf("OAuth reads data-only credentials: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDeviceCredentialUserTokenAuthentication(t *testing.T) {
	e := newEnv(t)
	if err := e.st.Users().Create(t.Context(), &store.User{TenantID: e.ids["acme"], UserID: "auth0|device"}); err != nil {
		t.Fatal(err)
	}
	p := m2m("acme", "https://acme.example.com/", acmeAPI, "openid", "create:current_user_device_credentials")
	p.sub = "auth0|device"
	p.gty = "authorization_code"
	raw := e.mint(t, p)
	code, out := e.do(t, "acme.example.com", "/any", "Bearer "+raw)
	if code != 200 || out["UserID"] != "auth0|device" {
		t.Fatalf("%d %v", code, out)
	}
	code, _ = e.do(t, "acme.example.com", "/read", "Bearer "+raw)
	if code != 403 {
		t.Fatal("user token escaped current-user scope", code)
	}
	p.scopes = append(p.scopes, "read:clients")
	code, _ = e.do(t, "acme.example.com", "/any", "Bearer "+e.mint(t, p))
	if code != 401 {
		t.Fatal("administrative user scopes accepted", code)
	}
}

func TestDeviceCredentialDeviceIDContract(t *testing.T) {
	e := newUsersEnv(t)
	u := e.mustCreate(t, map[string]any{"email": "device-id@example.test"})["user_id"].(string)
	if err := e.st.Clients().Create(t.Context(), &store.Client{TenantID: e.tn.ID, ClientID: "spa"}); err != nil {
		t.Fatal(err)
	}
	c := mgmt.Caller{Kind: mgmt.User, UserID: u, ClientID: "spa", Scopes: []string{"create:current_user_device_credentials"}}
	for _, id := range []string{"xyz", strings.Repeat("a", 37), "é"} {
		rec, out := e.do(t, c, "POST", "/x", map[string]any{"type": "public_key", "device_id": id, "device_name": "device", "value": "public-data"}, e.h.PostDeviceCredentials)
		if rec.Code != 400 {
			t.Fatalf("invalid ID %q: %d %v", id, rec.Code, out)
		}
	}
}
