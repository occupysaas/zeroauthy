package mgmt_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func (e *usersEnv) connectedAccounts(t *testing.T, id, query string) (int, map[string]any) {
	return e.call2(t, "read:users", "GET", "/api/v2/users/"+url.PathEscape(id)+"/connected-accounts"+query, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetUserConnectedAccounts(w, r, id)
	})
}

// TestUserConnectedAccountsListing: Auth0's ConnectedAccount shape, newest
// first, take 1–20 (10 by default, larger capped), the opaque next, 404
// for an unknown user and 400 for a bad cursor. No token is returned.
func TestUserConnectedAccountsListing(t *testing.T) {
	e := newUsersEnv(t)
	ctx := context.Background()
	uid := e.mustCreate(t, map[string]any{"email": "ca@x.test"})["user_id"].(string)
	google := &store.Connection{TenantID: e.tn.ID, ID: "con_g", Name: "google-oauth2", Strategy: "google-oauth2", CreatedAt: now}
	if err := e.st.Connections().Create(ctx, google); err != nil {
		t.Fatal(err)
	}
	repo, err := store.TokenVault(ctx, e.st)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		at := now.Add(time.Duration(i) * time.Minute)
		if _, err := repo.SaveConnectedAccount(ctx, &store.ConnectedAccount{TenantID: e.tn.ID, ID: "cac_" + string(rune('a'+i)), UserID: uid, ConnectionID: "con_g",
			Subject: "g-" + string(rune('a'+i)), Scopes: []string{"openid", "calendar"}, SealedTokens: []byte("sealed-provider-token"), Status: store.ConnectedAccountActive, CreatedAt: at, UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	code, out := e.connectedAccounts(t, uid, "")
	list, _ := out["connected_accounts"].([]any)
	if code != 200 || len(list) != 10 || out["next"] == nil {
		t.Fatalf("default page: %d %v", code, out)
	}
	first := list[0].(map[string]any)
	if first["id"] != "cac_l" || first["connection"] != "google-oauth2" || first["connection_id"] != "con_g" || first["strategy"] != "google-oauth2" ||
		first["access_type"] != "offline" || first["created_at"] == nil || len(first["scopes"].([]any)) != 2 {
		t.Fatalf("account shape %v", first)
	}
	code, out = e.connectedAccounts(t, uid, "?take=10&from="+url.QueryEscape(out["next"].(string)))
	if list, _ := out["connected_accounts"].([]any); code != 200 || len(list) != 2 || list[1].(map[string]any)["id"] != "cac_a" {
		t.Fatalf("second page: %d %v", code, out)
	}
	if code, out := e.connectedAccounts(t, uid, "?take=100"); code != 200 || len(out["connected_accounts"].([]any)) != 12 {
		// 12 < the 20 cap
		t.Fatalf("take=100: %d %v", code, out)
	}
	if code, _ := e.connectedAccounts(t, uid, "?take=0"); code != 400 {
		t.Fatalf("take=0: %d", code)
	}
	if code, _ := e.connectedAccounts(t, uid, "?from=%21%21"); code != 400 {
		t.Fatalf("bad cursor: %d", code)
	}
	if code, out := e.connectedAccounts(t, "auth0|000000000000000000000000", ""); code != 404 || out["errorCode"] != "inexistent_user" {
		t.Fatalf("unknown user: %d %v", code, out)
	}
	if code, out := e.connectedAccounts(t, "nope", ""); code != 400 || out["errorCode"] != "invalid_uri" {
		t.Fatalf("malformed user ID: %d", code)
	}
	rec, _ := e.do(t, m2mCaller("read:users"), "GET", "/api/v2/users/"+url.PathEscape(uid)+"/connected-accounts", nil, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetUserConnectedAccounts(w, r, uid)
	})
	if strings.Contains(rec.Body.String(), "sealed") {
		t.Fatal("tokens in the listing")
	}
}
