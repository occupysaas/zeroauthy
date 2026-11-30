package keys

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRewrapConcurrent(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	old, newRoot := randomRoot(t), randomRoot(t)
	w, _ := NewTenantWrapper(ctx, s, old, nil)
	blob, err := SealClientSecret(w, "t", "c", "secret")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 101; i++ {
		if _, err := SealClientSecret(w, fmt.Sprintf("t-%03d", i), "c", "secret"); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := NewTenantWrapper(ctx, s, newRoot, [][]byte{old})
	b, _ := NewTenantWrapper(ctx, s, newRoot, [][]byte{old})
	var n atomic.Int64
	var wg sync.WaitGroup
	for _, w := range []*TenantWrapper{a, b} {
		wg.Add(1)
		go func(w *TenantWrapper) {
			defer wg.Done()
			count, err := w.RewrapRoots(ctx)
			if err != nil {
				t.Error(err)
			}
			n.Add(int64(count))
		}(w)
	}
	wg.Wait()
	if n.Load() != 102 {
		t.Fatalf("rewrapped %d times", n.Load())
	}
	repo, _ := store.KeyHierarchy(ctx, s)
	rows, _ := repo.ListHierarchyKeys(ctx, "t")
	if rows[0].Revision != 2 {
		t.Fatalf("revision %d", rows[0].Revision)
	}
	fresh, _ := NewTenantWrapper(ctx, s, newRoot, nil)
	if p, err := OpenClientSecret(fresh, "t", "c", blob); err != nil || p != "secret" {
		t.Fatalf("after rotation: %q %v", p, err)
	}
}
func TestMissingRootRefuses(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	old := randomRoot(t)
	w, _ := NewTenantWrapper(ctx, s, old, nil)
	if _, err := SealClientSecret(w, "t", "c", "secret"); err != nil {
		t.Fatal(err)
	}
	next, _ := NewTenantWrapper(ctx, s, randomRoot(t), nil)
	if _, err := next.RewrapRoots(ctx); err == nil || !strings.Contains(err.Error(), RootKID(old)) {
		t.Fatalf("missing root: %v", err)
	}
}
func TestRecordRewrap(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	root := randomRoot(t)
	w, _ := NewTenantWrapper(ctx, s, root, nil)
	legacy, _ := NewLocalWrapper(root)
	if err := s.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "tenant"}); err != nil {
		t.Fatal(err)
	}
	v1, err := SealClientSecret(legacy, "t", "c", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Clients().Create(ctx, &store.Client{TenantID: "t", ClientID: "c", Secrets: []store.ClientSecret{{Sealed: v1}}}); err != nil {
		t.Fatal(err)
	}
	n, err := w.RewrapRecords(ctx, "t")
	if err != nil || n != 1 {
		t.Fatalf("rewrap: %d %v", n, err)
	}
	c, err := s.Clients().Get(ctx, "t", "c")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := OpenClientSecret(w, "t", "c", c.Secrets[0].Sealed); err != nil || p != "secret" {
		t.Fatalf("open: %q %v", p, err)
	}
	var e envelope
	json.Unmarshal(c.Secrets[0].Sealed, &e)
	if e.Version != 2 {
		t.Fatal("not converted")
	}
	n, err = w.RewrapRecords(ctx, "t")
	if err != nil || n != 0 {
		t.Fatalf("not idempotent: %d %v", n, err)
	}
}

func TestRecordCursorByteBudget(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	s.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "tenant"})
	callbacks := make([]string, 128)
	for i := range callbacks {
		callbacks[i] = "https://example.test/" + strings.Repeat("x", 240)
	}
	for i := 0; i < 45; i++ {
		if err := s.Clients().Create(ctx, &store.Client{TenantID: "t", ClientID: fmt.Sprintf("c%02d", i), Callbacks: callbacks}); err != nil {
			t.Fatal(err)
		}
	}
	rows, next, err := s.ListSealedRecords(ctx, "t", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	for _, r := range rows {
		size += len(r.Data)
	}
	if size > 1<<20 || next == "" {
		t.Fatalf("unbounded RPC batch: %d bytes, next=%q", size, next)
	}
}
