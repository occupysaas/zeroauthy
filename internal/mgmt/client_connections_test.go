package mgmt_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

func TestClientConnections(t *testing.T) {
	e := newUsersEnv(t)
	ctx := context.Background()
	client := e.mustCreateClient(t)
	for _, c := range []struct {
		id, name, strategy string
		enabled            bool
	}{
		{"con_c", "gamma", "google-oauth2", true}, {"con_a", "alpha", store.StrategyDatabase, true},
		{"con_b", "beta", "github", true}, {"con_z", "zeta", store.StrategyDatabase, false},
	} {
		conn := &store.Connection{TenantID: e.tn.ID, ID: c.id, Name: c.name, Strategy: c.strategy, CreatedAt: now}
		if c.enabled {
			conn.EnabledClients = []string{client}
		}
		if err := e.st.Connections().Create(ctx, conn); err != nil {
			t.Fatal(err)
		}
	}
	list := func(id, query string) (int, map[string]any) {
		rec, out := e.do(t, m2mCaller("read:connections", "read:clients"), "GET", "/api/v2/clients/"+url.PathEscape(id)+"/connections"+query, nil, func(w http.ResponseWriter, r *http.Request) {
			e.h.GetClientConnections(w, r, id, mgmtapi.GetClientConnectionsParams{})
		})
		m, _ := out.(map[string]any)
		return rec.Code, m
	}
	ids := func(out map[string]any) string {
		var s []string
		for _, c := range out["connections"].([]any) {
			s = append(s, c.(map[string]any)["id"].(string))
		}
		return strings.Join(s, ",")
	}
	code, out := list(client, "")
	if code != 200 || ids(out) != "con_a,con_b,con_c" || out["next"] != nil {
		t.Fatalf("all: %d %v", code, out)
	}
	first := out["connections"].([]any)[0].(map[string]any)
	if first["name"] != "alpha" || first["strategy"] != store.StrategyDatabase || first["enabled_clients"] != nil {
		t.Fatalf("shape %v", first)
	}
	if code, out := list(client, "?strategy=github&strategy=google-oauth2"); code != 200 || ids(out) != "con_b,con_c" {
		t.Fatalf("strategy filter: %d %v", code, out)
	}
	code, out = list(client, "?take=2")
	if code != 200 || ids(out) != "con_a,con_b" || out["next"] == nil {
		t.Fatalf("page 1: %d %v", code, out)
	}
	if code, out := list(client, "?take=2&from="+url.QueryEscape(out["next"].(string))); code != 200 || ids(out) != "con_c" || out["next"] != nil {
		t.Fatalf("page 2: %d %v", code, out)
	}
	if code, out := list(client, "?fields=id,name&include_fields=true"); code != 200 || out["connections"].([]any)[0].(map[string]any)["strategy"] != nil {
		t.Fatalf("fields: %d %v", code, out)
	}
	for _, bad := range []string{"?take=0", "?take=101", "?from=%21"} {
		if code, _ := list(client, bad); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, out := list("nope", ""); code != 404 || out["errorCode"] != "inexistent_client" {
		t.Fatalf("unknown client: %d %v", code, out)
	}
}
