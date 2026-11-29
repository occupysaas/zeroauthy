package seed

import (
	"context"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/connrules"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

// TestSeedConnectedAccounts: a seed connection carries Auth0's
// connected_accounts object (Plan 43), validated like the Management API's,
// and a client may list the Token Vault grant.
func TestSeedConnectedAccounts(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	doc := `tenants: [{name: acme,
  clients: [{client_id: agent, app_type: regular_web, client_secret: agent-secret, grant_types: [authorization_code, refresh_token, "urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token"]}],
  connections: [{name: corp, strategy: oidc, enabled_clients: [agent], connected_accounts: {active: true, allow_missing_user_id: true},
    options: {type: back_channel, client_id: client, client_secret: fixture, scope: openid, discovery_url: "https://idp.example/discovery"}}]}]`
	if err := applySeed(t, st, doc, ModeApply); err != nil {
		t.Fatal(err)
	}
	tn, _ := st.Tenants().GetByName(ctx, "acme")
	conn, err := st.Connections().GetByName(ctx, tn.ID, "corp")
	if err != nil {
		t.Fatal(err)
	}
	if !federation.ConnectedAccountsActive(conn) || !federation.AllowMissingUserID(conn) {
		t.Fatalf("connected_accounts %v", connrules.FromConnection(conn).ConnectedAccounts)
	}
	_, err = Parse([]byte(`tenants: [{name: acme, connections: [{name: db, strategy: auth0, connected_accounts: {active: true}}]}]`))
	if err == nil || !strings.Contains(err.Error(), "connected_accounts.active is not supported on auth0 connections") {
		t.Fatalf("database connected accounts: %v", err)
	}
}
