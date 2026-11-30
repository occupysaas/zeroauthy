package keys

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"testing"
	"time"
)

func TestDeleteCustomerKeyFallsBack(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	root := randomRoot(t)
	w, _ := NewTenantWrapper(ctx, s, root, nil)
	blob, err := SealClientSecret(w, "t", "c", "secret")
	if err != nil {
		t.Fatal(err)
	}
	k, err := w.CreateCustomerKey(ctx, "t")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := w.CustomerWrappingKey(ctx, "t", k.KID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.ImportCustomerKey(ctx, "t", k.KID, wrapCustomer(t, pub, randomRoot(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err = w.DeleteCustomerKey(ctx, "t", k.KID); err != nil {
		t.Fatal(err)
	}
	r, _ := store.KeyHierarchy(ctx, s)
	rows, _ := r.ListHierarchyKeys(ctx, "t")
	native, _ := NewLocalWrapper(root)
	for _, row := range rows {
		if row.Type == store.TenantMasterKey {
			if row.ParentKID != w.CurrentKID {
				t.Fatal("not native")
			}
			if _, err = native.Unwrap(row.Wrapped, hierarchyAAD(row)); err != nil {
				t.Fatal(err)
			}
		} else if row.KID == k.KID && (row.State != "destroyed" || len(row.Wrapped) != 0 || len(row.WrappingPrivate) != 0) {
			t.Fatal("key material retained")
		}
	}
	if p, err := OpenClientSecret(w, "t", "c", blob); err != nil || p != "secret" {
		t.Fatalf("fallback: %q %v", p, err)
	}
}
func TestRekey(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	root := randomRoot(t)
	w, _ := NewTenantWrapper(ctx, s, root, nil)
	s.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "tenant"})
	blob, err := SealClientSecret(w, "t", "c", "secret")
	if err != nil {
		t.Fatal(err)
	}
	s.Clients().Create(ctx, &store.Client{TenantID: "t", ClientID: "c", Secrets: []store.ClientSecret{{Sealed: blob}}})
	r, _ := store.KeyHierarchy(ctx, s)
	rows, _ := r.ListHierarchyKeys(ctx, "t")
	old := rows[0].KID
	if err = w.Rekey(ctx, "t"); err != nil {
		t.Fatal(err)
	}
	c, err := s.Clients().Get(ctx, "t", "c")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := OpenClientSecret(w, "t", "c", c.Secrets[0].Sealed); err != nil || p != "secret" {
		t.Fatalf("rekey: %q %v", p, err)
	}
	rows, _ = r.ListHierarchyKeys(ctx, "t")
	if len(rows) != 2 {
		t.Fatalf("keys: %d", len(rows))
	}
	for _, k := range rows {
		if k.KID == old && k.State != "deactivated" {
			t.Fatalf("old state %s", k.State)
		}
	}
	kold, _ := r.GetHierarchyKey(ctx, "t", old)
	kold.UpdatedAt = time.Now().Add(-25 * time.Hour)
	if err = r.CompareAndSwapHierarchyKey(ctx, kold, kold.Revision); err != nil {
		t.Fatal(err)
	}
	if err = w.ContinueRekeys(ctx); err != nil {
		t.Fatal(err)
	}
	k, _ := r.GetHierarchyKey(ctx, "t", old)
	if k.State != "destroyed" || len(k.Wrapped) != 0 {
		t.Fatalf("not destroyed: %s", k.State)
	}
}

func TestRekeyNestedSnapshots(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	s.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "tenant"})
	w, _ := NewTenantWrapper(ctx, s, randomRoot(t), nil)
	inner, err := SealActionSecret(w, "t", "action", "KEY", "value")
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"Units": []any{map[string]any{"ActionID": "action", "Secrets": []any{map[string]any{"Name": "KEY", "Sealed": inner}}}}})
	outer, err := SealBound(w, "action-job/v1", []string{"t", "job", "post-user-registration"}, payload)
	if err != nil {
		t.Fatal(err)
	}
	job := &store.ActionJob{TenantID: "t", ID: "job", Trigger: "post-user-registration", Status: "pending", Sealed: outer, NextAt: time.Now(), CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err = s.Actions().EnqueueJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err = w.Rekey(ctx, "t"); err != nil {
		t.Fatal(err)
	}
	repo, _ := store.KeyHierarchy(ctx, s)
	rows, _ := repo.ListHierarchyKeys(ctx, "t")
	var active string
	for _, k := range rows {
		if k.State == "active" {
			active = k.KID
		}
	}
	records, _, err := s.ListSealedRecords(ctx, "t", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		if r.Kind != "actionJobs" {
			continue
		}
		var j store.ActionJob
		if json.Unmarshal(r.Data, &j) != nil {
			t.Fatal("bad job")
		}
		raw, err := OpenBound(w, "action-job/v1", []string{"t", "job", "post-user-registration"}, j.Sealed)
		if err != nil {
			t.Fatal(err)
		}
		var p struct {
			Units []struct{ Secrets []struct{ Sealed []byte } }
		}
		json.Unmarshal(raw, &p)
		var e envelope
		json.Unmarshal(p.Units[0].Secrets[0].Sealed, &e)
		if e.TMK != active {
			t.Fatalf("nested snapshot still references retired TMK %s", e.TMK)
		}
		got, err := OpenActionSecret(w, "t", "action", "KEY", p.Units[0].Secrets[0].Sealed)
		if err != nil || got != "value" {
			t.Fatalf("nested secret %q %v", got, err)
		}
	}
}

func TestRekeyIgnoresPublicSecretNames(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	s.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "tenant"})
	w, _ := NewTenantWrapper(ctx, s, randomRoot(t), nil)
	name := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"dek":"","ct":""}`))
	blob, err := SealActionSecret(w, "t", "action", name, "value")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(&store.Action{TenantID: "t", ID: "action", Secrets: []store.ActionSecret{{Name: name, Sealed: blob}}})
	if err = w.Rekey(ctx, "t"); err != nil {
		t.Fatal(err)
	}
	next, n, err := w.rewriteRecord(ctx, store.SealedRecord{Kind: "actions", TenantID: "t", Data: data}, nil)
	if err != nil || n != 1 {
		t.Fatalf("public name entered migration: %d %v", n, err)
	}
	var a store.Action
	json.Unmarshal(next, &a)
	if a.Secrets[0].Name != name {
		t.Fatal("secret name changed")
	}
	if got, err := OpenActionSecret(w, "t", "action", name, a.Secrets[0].Sealed); err != nil || got != "value" {
		t.Fatalf("secret: %q %v", got, err)
	}
	secretsJSON, _ := json.Marshal([]store.ActionSecret{{Name: name, Sealed: blob}})
	sqlJSON, _ := json.Marshal(map[string]any{"tenant_id": "t", "id": "action", "secrets": map[string]string{"$bytes": base64.StdEncoding.EncodeToString(secretsJSON)}})
	_, n, err = w.rewriteRecord(ctx, store.SealedRecord{Kind: "actions", TenantID: "t", Data: sqlJSON}, nil)
	if err != nil || n != 1 {
		t.Fatalf("SQL binary secret field skipped: %d %v", n, err)
	}

}

func TestRekeyMyAccountChallenge(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	s.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "tenant"})
	w, _ := NewTenantWrapper(ctx, s, randomRoot(t), nil)
	if err := s.Users().Create(ctx, &store.User{TenantID: "t", UserID: "user"}); err != nil {
		t.Fatal(err)
	}
	fields := []string{"t", "user", "client", "totp", "method", "challenge"}
	blob, err := SealBound(w, "zeroauthy my-account auth_session v1", fields, []byte(`{"Type":"totp"}`))
	if err != nil {
		t.Fatal(err)
	}
	challenge := &store.MFAChallenge{TenantID: "t", ID: "challenge", UserID: "user", Kind: "my-account", Binding: blob, ExpiresAt: time.Now().Add(5 * time.Minute)}
	if err = s.MFA().CreateChallenge(ctx, challenge); err != nil {
		t.Fatal(err)
	}
	if err = w.Rekey(ctx, "t"); err != nil {
		t.Fatal(err)
	}
	refs, err := w.RecordReferences(ctx, "t")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := store.KeyHierarchy(ctx, s)
	rows, _ := r.ListHierarchyKeys(ctx, "t")
	for _, k := range rows {
		if k.State == "active" && refs["tmk:"+k.KID] != 1 {
			t.Fatalf("challenge reference not tracked: %v", refs)
		}
	}
}
