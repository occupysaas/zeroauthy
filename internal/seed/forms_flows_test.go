package seed

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

const formsSeed = `
tenants:
  - name: acme
    domains: [acme.example.test]
    flows_vault_connections:
      - id: ac_seedhttp
        name: Billing API
        app_id: HTTP
        setup: {type: BEARER, token: "${ZA_TEST_VAULT_TOKEN}"}
    flows:
      - id: af_seedflow
        name: Save profile
        actions:
          - {id: store, type: FLOW, action: STORE_VARS, params: {vars: {n: "{{fields.full_name}}"}}}
    forms:
      - name: Progressive profile
        start: {next_node: one}
        nodes:
          - {id: one, type: STEP, config: {next_node: run, components: [{id: full_name, category: FIELD, type: TEXT, required: true}]}}
          - {id: run, type: FLOW, config: {flow_id: af_seedflow, next_node: $ending}}
        ending: {resume_flow: true}
`

func TestSeedFormsFlows(t *testing.T) {
	t.Setenv("ZA_TEST_VAULT_TOKEN", "seed-vault-secret-1")
	f, err := Parse([]byte(formsSeed))
	if err != nil {
		t.Fatal(err)
	}
	st := memory.New()
	w, _ := keys.NewLocalWrapper(bytes.Repeat([]byte{2}, 32))
	ctx := context.Background()
	now := func() time.Time { return time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) }
	for range 2 { // create-only: a second apply changes nothing
		if err := Apply(ctx, st, f, now, w); err != nil {
			t.Fatal(err)
		}
	}
	tn, _ := st.Tenants().GetByName(ctx, "acme")
	repo, _ := store.FormsFlows(ctx, st)
	forms, total, _ := repo.ListForms(ctx, tn.ID, store.Page{})
	flows, _, _ := repo.ListFlows(ctx, tn.ID, store.Page{})
	v, err := repo.GetFlowVaultConnection(ctx, tn.ID, "ac_seedhttp")
	if err != nil || total != 1 || len(flows) != 1 || forms[0].Name != "Progressive profile" || !strings.Contains(string(forms[0].Body), "af_seedflow") || !v.Ready {
		t.Fatalf("forms %d flows %d vault %+v %v", total, len(flows), v, err)
	}
	if bytes.Contains(v.SetupSealed, []byte("seed-vault-secret-1")) {
		t.Fatal("vault setup stored in clear")
	}
	if plain, err := keys.OpenFlowVaultSetup(w, tn.ID, v.ID, v.SetupSealed); err != nil || !bytes.Contains(plain, []byte("seed-vault-secret-1")) {
		t.Fatalf("vault setup %s %v", plain, err)
	}
}

func TestSeedFormsFlowsRefusals(t *testing.T) {
	for name, extra := range map[string]string{
		"literal vault secret": "    flows_vault_connections:\n      - {name: x, app_id: HTTP, setup: {type: BEARER, token: literal}}\n",
		"invalid flow":         "    flows:\n      - {name: x, actions: [{id: a, type: FLOW, action: TELEPORT, params: {}}]}\n",
		"duplicate form":       "    forms:\n      - {name: x}\n      - {name: x}\n",
		"bad id":               "    forms:\n      - {id: nope, name: x}\n",
	} {
		if _, err := Parse([]byte("tenants:\n  - name: acme\n    domains: [acme.example.test]\n" + extra)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
