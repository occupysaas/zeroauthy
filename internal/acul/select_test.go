package acul

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

func TestSelect(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	repo, err := store.RenderingStore(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	advanced := `{"rendering_mode":"advanced","head_tags":[{"tag":"script","attributes":{"src":"https://cdn.example.test/a.js","integrity":"` + integrity + `"}}]`
	put := func(prompt, screen, body string) {
		t.Helper()
		if err := repo.Put(ctx, &store.PromptRendering{TenantID: "t1", Prompt: prompt, Screen: screen, Config: json.RawMessage(body)}); err != nil {
			t.Fatal(err)
		}
	}
	put("login-id", "login-id", advanced+`}`)
	put("login-password", "login-password", `{"rendering_mode":"standard"}`)
	put("reset-password", "reset-password", advanced+`}`)
	put("mfa-push", "mfa-push-welcome", advanced+`}`)
	put("signup", "signup", advanced+`,"filters":{"match_type":"includes_any","clients":[{"id":"only-this"}]}}`)
	gold := &store.Client{ClientID: "c1"}
	for _, tc := range []struct {
		name, screen string
		client       *store.Client
		want         bool
	}{
		{"advanced screen", "login-id", gold, true},
		{"standard mode", "login-password", gold, false},
		{"no rendering stored", "consent", gold, false},
		{"ticket-bound reset page", "reset-password", gold, false},
		{"stored-only screen", "mfa-push-welcome", gold, false},
		{"filter excludes this client", "signup", gold, false},
		{"filter includes this client", "signup", &store.Client{ClientID: "only-this"}, true},
		{"unknown screen", "no-such-screen", gold, false},
	} {
		c, err := Select(ctx, st, "t1", tc.screen, tc.client, nil, "acme.example.test")
		if err != nil || (c != nil) != tc.want {
			t.Errorf("%s: Select = %v, %v; want advanced %v", tc.name, c, err, tc.want)
		}
	}
	if c, err := Select(ctx, st, "other-tenant", "login-id", gold, nil, ""); c != nil || err != nil {
		t.Errorf("other tenant got %v, %v", c, err)
	}
}
