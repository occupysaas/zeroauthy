package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// testFormsFlows covers Plan 38b's forms, flows, vault connections and
// executions: CRUD with tenant isolation, conflicts, paging, executions
// scoped to their flow and removed with it, the retention sweep, tenant
// deletion and transaction rollback.
func testFormsFlows(t *testing.T, factory Factory) {
	s := open(t, factory)
	ctx := context.Background()
	for _, tid := range []string{"a", "b"} {
		mustNoErr(t, s.Tenants().Create(ctx, newTenant(tid)))
	}
	repo, err := store.FormsFlows(ctx, s)
	if err != nil {
		t.Fatalf("store.FormsFlows: %v", err)
	}
	t0 := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	body := json.RawMessage(`{"nodes":[{"id":"step_1","type":"STEP"}],"start":{"next_node":"step_1"}}`)

	// Forms.
	for i, id := range []string{"ap_1", "ap_2", "ap_3"} {
		mustNoErr(t, repo.CreateForm(ctx, &store.Form{TenantID: "ten_a", ID: id, Name: "form " + id, Body: body, CreatedAt: t0.Add(time.Duration(i) * time.Second), UpdatedAt: t0}))
	}
	if err := repo.CreateForm(ctx, &store.Form{TenantID: "ten_a", ID: "ap_1", Name: "dup", Body: body, CreatedAt: t0, UpdatedAt: t0}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate form: %v", err)
	}
	mustNoErr(t, repo.CreateForm(ctx, &store.Form{TenantID: "ten_b", ID: "ap_1", Name: "other tenant", Body: body, CreatedAt: t0, UpdatedAt: t0}))
	f, err := repo.GetForm(ctx, "ten_a", "ap_1")
	mustNoErr(t, err)
	if f.Name != "form ap_1" || !jsonEqual(f.Body, body) || !f.CreatedAt.Equal(t0) || f.EmbeddedAt != nil {
		t.Fatalf("form %+v", f)
	}
	sub := t0.Add(time.Hour)
	f.Name, f.Body, f.UpdatedAt, f.SubmittedAt = "renamed", json.RawMessage(`{"nodes":[]}`), t0.Add(time.Minute), &sub
	mustNoErr(t, repo.UpdateForm(ctx, f))
	f2, _ := repo.GetForm(ctx, "ten_a", "ap_1")
	if f2.Name != "renamed" || !jsonEqual(f2.Body, json.RawMessage(`{"nodes":[]}`)) || f2.SubmittedAt == nil || !f2.SubmittedAt.Equal(sub) {
		t.Fatalf("updated form %+v", f2)
	}
	if other, _ := repo.GetForm(ctx, "ten_b", "ap_1"); other.Name != "other tenant" {
		t.Fatalf("tenant isolation: %+v", other)
	}
	page, total, err := repo.ListForms(ctx, "ten_a", store.Page{Offset: 1, Limit: 1})
	mustNoErr(t, err)
	if total != 3 || len(page) != 1 || page[0].ID != "ap_2" {
		t.Fatalf("form page %v total %d", pluck(page, func(f *store.Form) string { return f.ID }), total)
	}
	mustNoErr(t, repo.DeleteForm(ctx, "ten_a", "ap_3"))
	if _, err := repo.GetForm(ctx, "ten_a", "ap_3"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted form: %v", err)
	}
	if err := repo.DeleteForm(ctx, "ten_a", "ap_3"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete absent form: %v", err)
	}
	if err := repo.UpdateForm(ctx, &store.Form{TenantID: "ten_a", ID: "ap_missing", Name: "x", Body: body}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update absent form: %v", err)
	}

	// Flows.
	actions := json.RawMessage(`[{"id":"a1","type":"FLOW","action":"DO_NOTHING","params":{}}]`)
	mustNoErr(t, repo.CreateFlow(ctx, &store.Flow{TenantID: "ten_a", ID: "af_1", Name: "flow", Actions: actions, CreatedAt: t0, UpdatedAt: t0}))
	mustNoErr(t, repo.CreateFlow(ctx, &store.Flow{TenantID: "ten_a", ID: "af_2", Name: "flow 2", Actions: json.RawMessage(`[]`), CreatedAt: t0.Add(time.Second), UpdatedAt: t0}))
	fl, err := repo.GetFlow(ctx, "ten_a", "af_1")
	mustNoErr(t, err)
	if !jsonEqual(fl.Actions, actions) || fl.ExecutedAt != nil {
		t.Fatalf("flow %+v", fl)
	}
	ex := t0.Add(2 * time.Hour)
	mustNoErr(t, repo.MarkFlowExecuted(ctx, "ten_a", "af_1", ex))
	if err := repo.MarkFlowExecuted(ctx, "ten_b", "af_1", ex); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross tenant execution timestamp: %v", err)
	}
	if fl2, _ := repo.GetFlow(ctx, "ten_a", "af_1"); fl2.ExecutedAt == nil || !fl2.ExecutedAt.Equal(ex) {
		t.Fatalf("executed_at %+v", fl2)
	}
	if _, total, _ := repo.ListFlows(ctx, "ten_a", store.Page{Limit: 50}); total != 2 {
		t.Fatalf("flows total %d", total)
	}

	// Vault connections: the sealed setup round trips byte for byte.
	v := &store.FlowVaultConnection{TenantID: "ten_a", ID: "ac_1", AppID: "HTTP", Name: "api", SetupSealed: []byte{0, 1, 2, 250}, Fingerprint: "fp1", Ready: true, CreatedAt: t0, UpdatedAt: t0}
	mustNoErr(t, repo.CreateFlowVaultConnection(ctx, v))
	gv, err := repo.GetFlowVaultConnection(ctx, "ten_a", "ac_1")
	mustNoErr(t, err)
	if string(gv.SetupSealed) != string(v.SetupSealed) || gv.AppID != "HTTP" || !gv.Ready || gv.Fingerprint != "fp1" {
		t.Fatalf("vault %+v", gv)
	}
	gv.Ready, gv.Name, gv.AccountName, gv.Environment = false, "api 2", "acct", "prod"
	mustNoErr(t, repo.UpdateFlowVaultConnection(ctx, gv))
	if g2, _ := repo.GetFlowVaultConnection(ctx, "ten_a", "ac_1"); g2.Ready || g2.Name != "api 2" || g2.AccountName != "acct" || g2.Environment != "prod" {
		t.Fatalf("vault update %+v", g2)
	}
	if _, err := repo.GetFlowVaultConnection(ctx, "ten_b", "ac_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("vault isolation: %v", err)
	}
	if list, total, _ := repo.ListFlowVaultConnections(ctx, "ten_a", store.Page{Limit: 10}); total != 1 || len(list) != 1 {
		t.Fatalf("vault list %d", total)
	}
	mustNoErr(t, repo.DeleteFlowVaultConnection(ctx, "ten_a", "ac_1"))

	// Executions: scoped to their flow, newest first.
	for i, id := range []string{"afe_1", "afe_2", "afe_3"} {
		mustNoErr(t, repo.CreateFlowExecution(ctx, &store.FlowExecution{TenantID: "ten_a", ID: id, FlowID: "af_1", TraceID: "tr" + id, Status: "pending",
			Debug: json.RawMessage(`{"a":1}`), CreatedAt: t0.Add(time.Duration(i) * time.Hour), UpdatedAt: t0}))
	}
	mustNoErr(t, repo.CreateFlowExecution(ctx, &store.FlowExecution{TenantID: "ten_a", ID: "afe_9", FlowID: "af_2", TraceID: "x", Status: "success", CreatedAt: t0, UpdatedAt: t0}))
	e, err := repo.GetFlowExecution(ctx, "ten_a", "af_1", "afe_1")
	mustNoErr(t, err)
	end := t0.Add(time.Minute)
	e.Status, e.EndedAt, e.Debug, e.JourneyID = "success", &end, json.RawMessage(`{"b":2}`), "j1"
	mustNoErr(t, repo.UpdateFlowExecution(ctx, e))
	if g, _ := repo.GetFlowExecution(ctx, "ten_a", "af_1", "afe_1"); g.Status != "success" || g.EndedAt == nil || !jsonEqual(g.Debug, json.RawMessage(`{"b":2}`)) || g.JourneyID != "j1" {
		t.Fatalf("execution %+v", g)
	}
	if _, err := repo.GetFlowExecution(ctx, "ten_a", "af_2", "afe_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("execution under another flow: %v", err)
	}
	list, total, err := repo.ListFlowExecutions(ctx, "ten_a", "af_1", store.Page{Limit: 2})
	mustNoErr(t, err)
	if total != 3 || len(list) != 2 || list[0].ID != "afe_3" || list[1].ID != "afe_2" {
		t.Fatalf("executions %v total %d", pluck(list, func(e *store.FlowExecution) string { return e.ID }), total)
	}
	mustNoErr(t, repo.DeleteFlowExecution(ctx, "ten_a", "af_1", "afe_2"))
	n, err := repo.DeleteExpiredFlowExecutions(ctx, t0.Add(30*time.Minute))
	mustNoErr(t, err)
	if n != 2 { // afe_1 and afe_9
		t.Fatalf("swept %d", n)
	}
	// Deleting a flow deletes its executions.
	mustNoErr(t, repo.DeleteFlow(ctx, "ten_a", "af_1"))
	if _, err := repo.GetFlowExecution(ctx, "ten_a", "af_1", "afe_3"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("execution survives its flow: %v", err)
	}

	// A rolled-back transaction leaves nothing.
	boom := errors.New("boom")
	err = s.WithTx(ctx, func(tx store.Store) error {
		r, err := store.FormsFlows(ctx, tx)
		if err != nil {
			return err
		}
		if err := r.CreateForm(ctx, &store.Form{TenantID: "ten_a", ID: "ap_tx", Name: "tx", Body: body, CreatedAt: t0, UpdatedAt: t0}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("tx: %v", err)
	}
	if _, err := repo.GetForm(ctx, "ten_a", "ap_tx"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rolled-back form: %v", err)
	}

	// Deleting a tenant removes its forms and flows.
	mustNoErr(t, s.Tenants().Delete(ctx, "ten_b"))
	if _, err := repo.GetForm(ctx, "ten_b", "ap_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("form after tenant delete: %v", err)
	}
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return string(ja) == string(jb)
}

func pluck[T any](xs []T, id func(T) string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = id(x)
	}
	return out
}
