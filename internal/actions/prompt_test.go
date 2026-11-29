package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/sqlstore"
)

// TestAdvancePromptStepCanWrite: a form step's flows write executions and
// call the Management API through the store; on SQLite (one writer) that
// must not wait on a lock AdvancePrompt holds. A failed step keeps the
// state for a retry; a completed form yields a fresh state.
func TestAdvancePromptStepCanWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, err := sqlstore.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.Tenants().Create(ctx, &store.Tenant{ID: "t1", Name: "acme", Domains: []string{"acme.test"}}); err != nil {
		t.Fatal(err)
	}
	w, _ := keys.NewLocalWrapper(bytes.Repeat([]byte{8}, 32))
	e := &Engine{Store: st, Secrets: w, Now: time.Now}
	sess := &store.LoginSession{TenantID: "t1", ID: "sess-1", UserID: "auth0|u1"}
	state := secrets.RandomString(43)
	payload, _ := json.Marshal(map[string]any{"Prompt": PromptState{FormID: "ap_1"}, "Input": map[string]any{"Session": sess, "User": &store.User{UserID: "auth0|u1"}}})
	hash := secrets.HashToken(state)
	origin := "https://acme.test"
	sealed, err := keys.SealBound(w, continueLabel, []string{"t1", hash, sess.ID, origin}, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Actions().CreateContinue(ctx, &store.ContinueState{TenantID: "t1", StateHash: hash, SessionID: sess.ID, Sealed: sealed, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	b := PromptBinding{Session: sess, Origin: origin}
	write := func(ctx context.Context, n int) error {
		repo, err := store.FormsFlows(ctx, st)
		if err != nil {
			return err
		}
		return repo.CreateFlow(ctx, &store.Flow{TenantID: "t1", ID: "af_" + string(rune('a'+n)), Name: "f", Actions: []byte("[]"), CreatedAt: time.Now(), UpdatedAt: time.Now()})
	}
	// A step that writes and keeps going leaves the same state.
	next, err := e.AdvancePrompt(ctx, "t1", state, "ap_1", b, func(ctx context.Context, p *PromptState, _ map[string]any) (*PromptResult, error) {
		p.Journey = []byte(`{"node":"one"}`)
		return nil, write(ctx, 0)
	})
	if err != nil || next != state {
		t.Fatalf("step: %q %v", next, err)
	}
	// A failing step keeps the state (and its journey) for a retry.
	boom := errors.New("boom")
	if _, err := e.AdvancePrompt(ctx, "t1", state, "ap_1", b, func(context.Context, *PromptState, map[string]any) (*PromptResult, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("failing step: %v", err)
	}
	// Completion writes too, and yields a fresh state.
	next, err = e.AdvancePrompt(ctx, "t1", state, "ap_1", b, func(ctx context.Context, p *PromptState, _ map[string]any) (*PromptResult, error) {
		if string(p.Journey) != `{"node":"one"}` {
			t.Errorf("journey %s", p.Journey)
		}
		return &PromptResult{ID: "ap_1"}, write(ctx, 1)
	})
	if err != nil || next == "" || next == state {
		t.Fatalf("complete: %q %v", next, err)
	}
	if _, err := e.AdvancePrompt(ctx, "t1", state, "ap_1", b, func(context.Context, *PromptState, map[string]any) (*PromptResult, error) { return nil, nil }); !errors.Is(err, ErrInvalidContinue) {
		t.Fatalf("spent state: %v", err)
	}
}
