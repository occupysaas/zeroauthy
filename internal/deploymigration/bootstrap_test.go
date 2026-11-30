package deploymigration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/seed"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

func TestBootstrapPreservesCredentials(t *testing.T) {
	bootstrap, err := seed.Parse([]byte("tenants:\n  - name: destination\n    domains: [dest.example.test]\n    clients:\n      - client_id: local-tool\n        app_type: non_interactive\n        client_secret: local-secret\n        grant_types: [client_credentials]\n    client_grants:\n      - client_id: local-tool\n        audience: https://dest.example.test/api/v2/\n        scopes: [read:clients]\n"))
	if err != nil {
		t.Fatal(err)
	}
	source := Export{Resources: map[string]json.RawMessage{"clients": json.RawMessage(`[{"client_id":"source-id","name":"Web","client_metadata":{"tier":"gold"},"app_type":"regular_web","token_endpoint_auth_method":"client_secret_post","grant_types":["authorization_code"],"is_first_party":false},{"client_id":"public-id","name":"SPA","app_type":"spa","token_endpoint_auth_method":"none","grant_types":["authorization_code"],"is_first_party":false}]`)}}
	got, err := PrepareBootstrap(source, bootstrap, map[string]string{"source-id": "source-secret"}, BootstrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Tenants) != 1 || len(got.Tenants[0].Clients) != 3 {
		t.Fatalf("prepared clients: %+v", got.Tenants)
	}
	if got.Tenants[0].Clients[2].ClientSecret != "" || got.Tenants[0].Clients[2].TokenEndpointAuthMethod != "none" {
		t.Fatal("public client credentials were not preserved as absent")
	}
	if err := got.CheckManagementAPI(""); err != nil {
		t.Fatal(err)
	}
	w, err := keys.NewLocalWrapper(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	st := memory.New()
	defer st.Close()
	result, err := ApplyBootstrap(t.Context(), st, got, w, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	web, err := st.Clients().Get(t.Context(), result.TenantID, "source-id")
	if err != nil || len(web.Secrets) != 1 {
		t.Fatal("confidential web client not applied")
	}
	if web.Metadata["tier"] != "gold" {
		t.Fatal("client metadata was not preserved by bootstrap")
	}
	secret, err := keys.OpenClientSecret(w, web.TenantID, web.ClientID, web.Secrets[0].Sealed)
	if err != nil || subtle.ConstantTimeCompare([]byte(secret), []byte("source-secret")) != 1 {
		t.Fatal("confidential web credential changed")
	}
	public, err := st.Clients().Get(t.Context(), result.TenantID, "public-id")
	if err != nil || len(public.Secrets) != 0 {
		t.Fatal("public client gained a secret")
	}
	if _, err = CheckBootstrap(t.Context(), st, got, w); err != nil {
		t.Fatalf("web client without client_credentials must support bootstrap rerun: %v", err)
	}

}

func TestBootstrapInventoryCollision(t *testing.T) {
	if err := CheckExportInventory([]json.RawMessage{json.RawMessage(`{"name":"Auth0 Management API"}`)}); err == nil {
		t.Fatal("user API with reserved export name was not rejected")
	}
	if err := CheckExportInventory([]json.RawMessage{json.RawMessage(`{"name":"Auth0 Management API","is_system":true}`)}); err != nil {
		t.Fatalf("system API collision rejected: %v", err)
	}
}

func TestBootstrapRerun(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	w, err := keys.NewLocalWrapper(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f, err := seed.Parse([]byte("tenants:\n  - name: destination\n    domains: [dest.example.test]\n    clients:\n      - client_id: local-tool\n        app_type: non_interactive\n        client_secret: local-secret\n        grant_types: [client_credentials]\n    client_grants:\n      - client_id: local-tool\n        audience: https://dest.example.test/api/v2/\n        scopes: [read:clients]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.CheckManagementAPI(""); err != nil {
		t.Fatal(err)
	}
	f.Mode = seed.ModeCreateOnly
	first, err := ApplyBootstrap(ctx, st, f, w, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if first.TenantID == "" || first.AlreadyApplied {
		t.Fatalf("first result: %+v", first)
	}
	second, err := ApplyBootstrap(ctx, st, f, w, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if !second.AlreadyApplied || second.TenantID != first.TenantID {
		t.Fatalf("repeat result: %+v", second)
	}
	tn, err := st.Tenants().Get(ctx, first.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	tn.FriendlyName = "edited after import"
	if err := st.Tenants().Update(ctx, tn); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckBootstrap(ctx, st, f, w); err != nil {
		t.Fatalf("mutable tenant setting blocked rerun: %v", err)
	}
	api, err := st.ResourceServers().GetByIdentifier(ctx, first.TenantID, "https://dest.example.test/api/v2/")
	if err != nil {
		t.Fatal(err)
	}
	api.TokenLifetime = 1234
	if err = st.ResourceServers().Update(ctx, api); err != nil {
		t.Fatal(err)
	}
	if err = st.Connections().Create(ctx, &store.Connection{TenantID: first.TenantID, ID: "imported-users", Name: "Imported users", Strategy: store.StrategyDatabase}); err != nil {
		t.Fatal(err)
	}
	if _, err = ApplyBootstrap(ctx, st, f, w, time.Now); err != nil {
		t.Fatal(err)
	}
	saved, err := st.ResourceServers().GetByIdentifier(ctx, first.TenantID, api.Identifier)
	if err != nil || saved.TokenLifetime != 1234 {
		t.Fatal("bootstrap rerun reset edited Management API defaults")
	}
	savedTenant, err := st.Tenants().Get(ctx, first.TenantID)
	if err != nil || savedTenant.FriendlyName != "edited after import" {
		t.Fatal("bootstrap rerun reset imported settings")
	}
	if _, err = st.Connections().Get(ctx, first.TenantID, "imported-users"); err != nil {
		t.Fatal("bootstrap rerun changed imported connections")
	}

}

func TestBootstrapRedaction(t *testing.T) {
	boot, err := seed.Parse([]byte("tenants:\n  - name: destination\n    domains: [dest.example.test]\n    clients:\n      - client_id: tool\n        app_type: non_interactive\n        client_secret: local-secret\n        grant_types: [client_credentials]\n"))
	if err != nil {
		t.Fatal(err)
	}
	source := Export{Resources: map[string]json.RawMessage{"clients": json.RawMessage(`[{"client_id":"worker","name":"Worker","app_type":"regular_web","token_endpoint_auth_method":"client_secret_post","grant_types":["authorization_code"],"is_first_party":false}]`)}}
	_, err = PrepareBootstrap(source, boot, nil, BootstrapOptions{})
	if err == nil || strings.Contains(err.Error(), "SENTINEL") {
		t.Fatalf("missing secret error was not safely reported: %v", err)
	}
	source.Resources["clients"] = json.RawMessage(`[{"client_id":"worker","name":"Worker","app_type":"regular_web","token_endpoint_auth_method":"client_secret_post","grant_types":["authorization_code"],"SENTINEL_FIELD":"SENTINEL_SECRET"}]`)
	_, err = PrepareBootstrap(source, boot, map[string]string{"worker": "SENTINEL_SECRET"}, BootstrapOptions{})
	if err == nil || strings.Contains(err.Error(), "SENTINEL") {
		t.Fatalf("unsupported source field leaked input: %v", err)
	}
	source.Resources["clients"] = json.RawMessage(`[]`)
	_, err = PrepareBootstrap(source, boot, map[string]string{"SENTINEL_ID": "SENTINEL_SECRET"}, BootstrapOptions{})
	if err == nil || strings.Contains(err.Error(), "SENTINEL") {
		t.Fatalf("unexpected credential leaked input: %v", err)
	}

}

func TestBootstrapPinnedExportMetadata(t *testing.T) {
	boot, err := seed.Parse([]byte("tenants:\n  - name: destination\n    domains: [dest.example.test]\n"))
	if err != nil {
		t.Fatal(err)
	}
	source := Export{Resources: map[string]json.RawMessage{"clients": json.RawMessage(`[{"client_id":"web","name":"Web","tenant":"source","created_at":"2026-10-20T12:00:00Z","app_type":"regular_web","oidc_conformant":true,"token_endpoint_auth_method":"client_secret_post","grant_types":["authorization_code"],"jwt_configuration":{"alg":"RS256","lifetime_in_seconds":1234,"secret_encoded":false},"refresh_token":{"rotation_type":"non-rotating","expiration_type":"non-expiring","token_lifetime":31557600,"idle_token_lifetime":2592000,"infinite_token_lifetime":true,"infinite_idle_token_lifetime":true}}]`)}}
	prepared, err := PrepareBootstrap(source, boot, map[string]string{"web": "web-secret"}, BootstrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Tenants[0].Clients[0].IDTokenLifetime != 1234 {
		t.Fatal("exported ID-token lifetime lost")
	}
}

func TestBootstrapRerunRefusesConflictsWithoutMutation(t *testing.T) {
	for _, kind := range []string{"credential", "authentication", "partial", "api-origin", "unrelated-domain", "expired-credential"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			st := memory.New()
			defer st.Close()
			w, err := keys.NewLocalWrapper(bytes.Repeat([]byte{9}, 32))
			if err != nil {
				t.Fatal(err)
			}
			raw := []byte("tenants:\n  - name: destination\n    domains: [dest.example.test]\n    clients:\n      - client_id: web\n        name: Web\n        app_type: regular_web\n        client_secret: web-secret\n        token_endpoint_auth_method: client_secret_post\n        grant_types: [authorization_code]\n")
			f, err := seed.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err = f.CheckManagementAPI(""); err != nil {
				t.Fatal(err)
			}
			first, err := ApplyBootstrap(ctx, st, f, w, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "expired-credential":
				client, _ := st.Clients().Get(ctx, first.TenantID, "web")
				expired := time.Now().Add(-time.Hour)
				for i := range client.Secrets {
					client.Secrets[i].ExpiresAt = &expired
				}
				if err = st.Clients().Update(ctx, client); err != nil {
					t.Fatal(err)
				}
			case "credential":
				f.Tenants[0].Clients[0].ClientSecret = "CHANGED-SENTINEL"
			case "authentication":
				f.Tenants[0].Clients[0].TokenEndpointAuthMethod = "client_secret_basic"
			case "partial":
				f.Tenants[0].Clients = append(f.Tenants[0].Clients, seed.Client{ClientID: "missing", Name: "Missing", AppType: "spa", TokenEndpointAuthMethod: "none", GrantTypes: []string{"authorization_code"}})
			case "api-origin":
				tn, _ := st.Tenants().Get(ctx, first.TenantID)
				tn.Origin = store.OriginAPI
				if err = st.Tenants().Update(ctx, tn); err != nil {
					t.Fatal(err)
				}
			case "unrelated-domain":
				f.Tenants[0].Name = "different"
			}
			before, _ := st.Clients().Get(ctx, first.TenantID, "web")
			beforeJSON, _ := json.Marshal(before)
			_, err = ApplyBootstrap(ctx, st, f, w, time.Now)
			if err == nil || strings.Contains(err.Error(), "CHANGED-SENTINEL") {
				t.Fatalf("conflict was not safely rejected: %v", err)
			}
			after, _ := st.Clients().Get(ctx, first.TenantID, "web")
			afterJSON, _ := json.Marshal(after)
			if !bytes.Equal(beforeJSON, afterJSON) {
				t.Fatal("failed bootstrap mutated existing client")
			}
		})
	}
}

func TestBootstrapOrganizationFields(t *testing.T) {
	f, err := seed.Parse([]byte("tenants:\n  - name: destination\n    domains: [dest.example.test]\n"))
	if err != nil {
		t.Fatal(err)
	}
	source := Export{Resources: map[string]json.RawMessage{"clients": json.RawMessage(`[{"client_id":"org-spa","name":"Org SPA","app_type":"spa","token_endpoint_auth_method":"none","grant_types":["authorization_code"],"organization_usage":"require","organization_require_behavior":"pre_login_prompt","organization_discovery_methods":["organization_name"]}]`)}}
	got, err := PrepareBootstrap(source, f, nil, BootstrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st := memory.New()
	w, _ := keys.NewLocalWrapper(bytes.Repeat([]byte{8}, 32))
	result, err := ApplyBootstrap(t.Context(), st, got, w, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.Clients().Get(t.Context(), result.TenantID, "org-spa")
	if err != nil {
		t.Fatal(err)
	}
	if c.OrganizationUsage != "require" || c.OrganizationRequireBehavior != "pre_login_prompt" || len(c.OrganizationDiscoveryMethods) != 1 || c.OrganizationDiscoveryMethods[0] != "organization_name" {
		t.Fatalf("lost organization fields: %+v", c)
	}
	if _, err := CheckBootstrap(t.Context(), st, got, w); err != nil {
		t.Fatal(err)
	}

}

func TestBootstrapRefreshTokensII(t *testing.T) {
	bootstrap, err := seed.Parse([]byte("tenants:\n - name: destination\n   domains: [dest.example.test]\n"))
	if err != nil {
		t.Fatal(err)
	}
	source := Export{Resources: map[string]json.RawMessage{"clients": json.RawMessage(`[{"client_id":"public-id","name":"SPA","app_type":"spa","token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"is_first_party":true,"require_proof_of_possession":true,"token_quota":{"client_credentials":{"per_hour":42,"enforce":false}},"refresh_token":{"rotation_type":"rotating","expiration_type":"expiring","policies":[{"audience":"https://api.example.test","scope":["read:things"]}]}}]`)}}
	got, err := PrepareBootstrap(source, bootstrap, map[string]string{}, BootstrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c := got.Tenants[0].Clients[0]
	if !c.RequireProofOfPossession || len(c.RefreshToken.Policies) != 1 || c.TokenQuota == nil {
		t.Fatal("prepared client lost II settings")
	}
	st := memory.New()
	result, err := ApplyBootstrap(t.Context(), st, got, func() keys.Wrapper {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		w, err := keys.NewLocalWrapper(key)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := st.Clients().Get(t.Context(), result.TenantID, "public-id")
	if err != nil {
		t.Fatal(err)
	}
	if !stored.RequireProofOfPossession || len(stored.RefreshToken.Policies) != 1 || stored.RefreshToken.Policies[0].Audience != "https://api.example.test" || stored.TokenQuota == nil || stored.TokenQuota.PerHour != 42 || stored.TokenQuota.Enforce {
		t.Fatal("bootstrap did not persist protected settings")
	}
}

func TestBootstrapOIDCSettings(t *testing.T) {
	f, err := seed.Parse([]byte(`tenants: [{name: destination, domains: [dest.example.test]}]`))
	if err != nil {
		t.Fatal(err)
	}
	source := Export{Resources: map[string]json.RawMessage{"clients": json.RawMessage(`[{"client_id":"oidc-client","name":"OIDC","app_type":"spa","token_endpoint_auth_method":"none","jwt_configuration":{"alg":"PS256"},"oidc_support":{"is_allowed":true,"allowed_scopes":["email"]},"oidc_logout":{"backchannel_logout_urls":["https://rp.example/logout"],"backchannel_logout_initiators":{"mode":"all"}}}]`)}}
	prepared, err := PrepareBootstrap(source, f, nil, BootstrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st := memory.New()
	defer st.Close()
	w, _ := keys.NewLocalWrapper([]byte(strings.Repeat("t", 32)))
	result, err := ApplyBootstrap(t.Context(), st, prepared, w, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.Clients().Get(t.Context(), result.TenantID, "oidc-client")
	if err != nil {
		t.Fatal(err)
	}
	if c.IDTokenAlg != "PS256" || c.OIDCLogout == nil || c.OIDCLogout.InitiatorsMode != "all" || c.OIDCSupport == nil || len(c.OIDCSupport.AllowedScopes) != 1 {
		t.Fatal("OIDC bootstrap fields dropped")
	}
	if _, err := CheckBootstrap(t.Context(), st, prepared, w); err != nil {
		t.Fatal("OIDC bootstrap rerun", err)
	}
}
