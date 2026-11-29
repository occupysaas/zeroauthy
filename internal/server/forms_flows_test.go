package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
)

// TestInProcessManagementScopes: a flow's AUTH0 action reaches the tenant's
// Management API with exactly its client's scopes.
func TestInProcessManagementScopes(t *testing.T) {
	_, st := newMgmtEnvSeed(t, usersSeed, nil)
	ctx := context.Background()
	w, _ := keys.NewLocalWrapper(bytes.Repeat([]byte{5}, 32))
	tn, _ := st.Tenants().GetByName(ctx, "acme")
	call := inProcessManagement(st, &mgmt.Handlers{Store: st, Wrapper: w})
	status, body, err := call(ctx, tn.ID, "flows", []string{"read:users"}, http.MethodGet, "/api/v2/users?per_page=1", nil)
	if err != nil || status != 200 || !bytes.HasPrefix(body, []byte("[")) {
		t.Fatalf("read: %d %s %v", status, body, err)
	}
	if status, _, _ := call(ctx, tn.ID, "flows", []string{"read:clients"}, http.MethodGet, "/api/v2/users", nil); status != 403 {
		t.Fatalf("without scope: %d", status)
	}
	if _, _, err := call(ctx, tn.ID, "flows", []string{"read:users"}, http.MethodGet, "/oauth/token", nil); err == nil {
		t.Fatal("non-Management path accepted")
	}
}

// TestInProcessManagementEscapedUserID: AUTH0 UPDATE_USER escapes the
// "|" of a user ID; the in-process router must still find the user.
func TestInProcessManagementEscapedUserID(t *testing.T) {
	_, st := newMgmtEnvSeed(t, usersSeed, nil)
	ctx := context.Background()
	w, _ := keys.NewLocalWrapper(bytes.Repeat([]byte{5}, 32))
	tn, _ := st.Tenants().GetByName(ctx, "acme")
	call := inProcessManagement(st, &mgmt.Handlers{Store: st, Wrapper: w})
	status, body, err := call(ctx, tn.ID, "flows", []string{"create:users"}, http.MethodPost, "/api/v2/users", []byte(`{"connection":"Username-Password-Authentication","user_id":"flowuser","email":"flow@acme.test","password":"`+secrets.RandomString(20)+`Aa1!"}`))
	if err != nil || status != 201 {
		t.Fatalf("create: %d %s %v", status, body, err)
	}
	status, body, err = call(ctx, tn.ID, "flows", []string{"update:users"}, http.MethodPatch, "/api/v2/users/"+url.PathEscape("auth0|flowuser"), []byte(`{"user_metadata":{"full_name":"Jane"}}`))
	if err != nil || status != 200 {
		t.Fatalf("update: %d %s %v", status, body, err)
	}
}

// TestInProcessManagementInsideRoutedRequest: flows run while a hosted page
// request is being routed; the outer router's route context (path
// /u/forms/...) must not steer the in-process Management router.
func TestInProcessManagementInsideRoutedRequest(t *testing.T) {
	_, st := newMgmtEnvSeed(t, usersSeed, nil)
	w, _ := keys.NewLocalWrapper(bytes.Repeat([]byte{5}, 32))
	tn, _ := st.Tenants().GetByName(context.Background(), "acme")
	call := inProcessManagement(st, &mgmt.Handlers{Store: st, Wrapper: w})
	outer := chi.NewRouter()
	var status int
	var body []byte
	outer.Post("/u/forms/{form}", func(_ http.ResponseWriter, r *http.Request) {
		status, body, _ = call(r.Context(), tn.ID, "flows", []string{"read:users"}, http.MethodGet, "/api/v2/users?per_page=1", nil)
	})
	outer.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/u/forms/ap_x", nil))
	if status != 200 || !bytes.HasPrefix(body, []byte("[")) {
		t.Fatalf("read inside a routed request: %d %s", status, body)
	}
}
