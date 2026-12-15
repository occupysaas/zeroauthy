package mgmt_test

import (
	"context"
	"slices"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/system"
	"github.com/zeroauthy/zeroauthy/internal/tenantsetup"
)

// Issue #154: flags.enable_client_connections (default true) enables every
// connection of the tenant for a new first-party application, as on Auth0.
func TestCreateClientEnablesConnections(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, e *clientsEnv) {
		t.Helper()
		for _, name := range []string{"db", "other"} {
			err := tenantsetup.UpsertConnection(ctx, e.st, e.tn.ID, name, now, func(c *store.Connection) error {
				c.Strategy, c.EnabledClients = store.StrategyDatabase, []string{"existing"}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	enabled := func(t *testing.T, e *clientsEnv, conn string) []string {
		t.Helper()
		c, err := e.st.Connections().GetByName(ctx, e.tn.ID, conn)
		if err != nil {
			t.Fatal(err)
		}
		return c.EnabledClients
	}

	t.Run("default on", func(t *testing.T) {
		e := newClientsEnv(t)
		setup(t, e)
		id := e.mustCreate(t, map[string]any{"name": "Web", "app_type": "regular_web"})["client_id"].(string)
		for _, conn := range []string{"db", "other"} {
			if got := enabled(t, e, conn); !slices.Equal(got, []string{"existing", id}) {
				t.Errorf("%s enabled clients = %v", conn, got)
			}
		}
	})

	t.Run("flag off", func(t *testing.T) {
		e := newClientsEnv(t)
		setup(t, e)
		e.tn.SettingsExtra = map[string]any{"flags": map[string]any{"enable_client_connections": false}}
		e.mustCreate(t, map[string]any{"name": "Web"})
		if got := enabled(t, e, "db"); !slices.Equal(got, []string{"existing"}) {
			t.Errorf("enabled clients = %v", got)
		}
	})

	t.Run("third party", func(t *testing.T) {
		e := newClientsEnv(t)
		setup(t, e)
		e.mustCreate(t, map[string]any{"name": "Partner", "is_first_party": false})
		if got := enabled(t, e, "db"); !slices.Equal(got, []string{"existing"}) {
			t.Errorf("third-party client enabled: %v", got)
		}
	})

	t.Run("system tenant operators stay isolated", func(t *testing.T) {
		e := newClientsEnv(t)
		rec, out := e.call(t, e.sys, m2mCaller(allClientScopes...), "POST", "/api/v2/clients", map[string]any{"name": "Web"}, e.h.CreateClient)
		if rec.Code != 201 {
			t.Fatalf("create = %d %s", rec.Code, rec.Body)
		}
		id := out.(map[string]any)["client_id"].(string)
		conns, _, err := e.st.Connections().List(ctx, e.sys.ID, store.ConnectionFilter{}, store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range conns {
			if slices.Contains(c.EnabledClients, id) {
				t.Errorf("connection %s enabled for the new client", c.Name)
			}
			if c.Name == system.OperatorsConnection && !slices.Equal(c.EnabledClients, []string{system.ConsoleClientID}) {
				t.Errorf("Operators enabled clients = %v", c.EnabledClients)
			}
		}
	})
}
