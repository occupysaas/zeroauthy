package server

import (
	"bytes"
	"context"
	"net/http"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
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
