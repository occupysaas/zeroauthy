package server

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

// TestOriginIndexMatchesScan (Plan 45c, Review Focus 1): after every random
// client create, update or delete, the cached index answers exactly what
// the full scan answers, for every origin, through the events wrapper too.
func TestOriginIndexMatchesScan(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewPCG(45, 3))
	origins := make([]string, 12)
	for i := range origins {
		origins[i] = fmt.Sprintf("https://o%d.test", i)
	}
	pick := func() []string {
		var out []string
		for _, o := range origins {
			if rng.IntN(5) == 0 {
				out = append(out, o)
			}
		}
		return out
	}
	for name, st := range map[string]store.Store{"memory": memory.New(), "events": events.Wrap(memory.New(), events.Config{})} {
		t.Run(name, func(t *testing.T) {
			for _, tid := range []string{"ten_a", "ten_b"} {
				if err := st.Tenants().Create(ctx, &store.Tenant{ID: tid, Name: tid[4:]}); err != nil {
					t.Fatal(err)
				}
			}
			idx := newOriginIndex(st)
			r := httptest.NewRequest("POST", "/oauth/token", nil)
			for step := range 300 {
				tid := []string{"ten_a", "ten_b"}[rng.IntN(2)]
				id := fmt.Sprintf("c%d", rng.IntN(8))
				c := &store.Client{TenantID: tid, ClientID: id, Name: id, AppType: "spa", WebOrigins: pick(), AllowedOrigins: pick()}
				switch rng.IntN(3) {
				case 0:
					_ = st.Clients().Create(ctx, c)
				case 1:
					_ = st.Clients().Update(ctx, c)
				default:
					_ = st.Clients().Delete(ctx, tid, id)
				}
				for _, tenant := range []string{"ten_a", "ten_b"} {
					for _, o := range append(origins, "https://never.test") {
						if got, want := idx.allowed(r, tenant, o), originAllowed(r, st, tenant, o); got != want {
							t.Fatalf("step %d %s %s: index %v, scan %v", step, tenant, o, got, want)
						}
					}
				}
			}
		})
	}
}

func BenchmarkOriginAllowed(b *testing.B) {
	ctx := context.Background()
	st := memory.New()
	_ = st.Tenants().Create(ctx, &store.Tenant{ID: "ten_a", Name: "a"})
	for i := range 10000 {
		_ = st.Clients().Create(ctx, &store.Client{TenantID: "ten_a", ClientID: fmt.Sprintf("c%05d", i), Name: "c", AppType: "spa", WebOrigins: []string{fmt.Sprintf("https://app%d.test", i)}})
	}
	r := httptest.NewRequest("POST", "/oauth/token", nil)
	b.Run("scan", func(b *testing.B) {
		for b.Loop() {
			originAllowed(r, st, "ten_a", "https://app9999.test")
		}
	})
	idx := newOriginIndex(st)
	b.Run("index", func(b *testing.B) {
		for b.Loop() {
			idx.allowed(r, "ten_a", "https://app9999.test")
		}
	})
}
