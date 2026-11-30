package keys

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"sync"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

func randomRoot(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
func TestTenantEnvelope(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	root := randomRoot(t)
	w, err := NewTenantWrapper(ctx, s, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := NewLocalWrapper(root)
	v1, err := SealClientSecret(legacy, "t", "c", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := OpenClientSecret(w, "t", "c", v1); err != nil || got != "secret" {
		t.Fatalf("legacy: %q %v", got, err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			blob, err := SealClientSecret(w, "t", "c", "secret")
			if err != nil {
				t.Error(err)
				return
			}
			var env envelope
			if err = json.Unmarshal(blob, &env); err != nil || env.Version != 2 || env.TMK == "" {
				t.Errorf("v2: %+v %v", env, err)
			}
			if got, err := OpenClientSecret(w, "t", "c", blob); err != nil || got != "secret" {
				t.Errorf("open: %q %v", got, err)
			}
			if _, err := OpenClientSecret(w, "other", "c", blob); err == nil {
				t.Error("cross tenant opened")
			}
			if _, err := OpenClientSecret(w, "t", "wrong", blob); err == nil {
				t.Error("wrong AAD opened")
			}
		}()
	}
	wg.Wait()
	repo, err := store.KeyHierarchy(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := repo.ListHierarchyKeys(ctx, "t")
	if err != nil || len(rows) != 1 {
		t.Fatalf("lazy keys: %d %v", len(rows), err)
	}
}
