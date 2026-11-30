package dnsprovider

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/tests/e2e/domains/provider"
)

func TestDigitalOceanProvider(t *testing.T) {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	token := hex.EncodeToString(raw)
	for _, mode := range []string{"success", "auth", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			fake := provider.New(token, "example.test")
			fake.Add("_acme-challenge", "unrelated")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mode == "auth" {
					http.Error(w, token, 403)
					return
				}
				if mode == "timeout" {
					<-r.Context().Done()
					return
				}
				fake.ServeHTTP(w, r)
			}))
			defer srv.Close()
			p := NewDigitalOcean("example.test", token, WithHTTP(srv.URL, srv.Client(), 50*time.Millisecond))
			ctx := context.Background()
			err := p.Present(ctx, "_acme-challenge.example.test", "value")
			if mode != "success" {
				if err == nil || strings.Contains(err.Error(), token) {
					t.Fatalf("provider failure: %v", err)
				}
				if err = p.CleanUpOwned(ctx, Record{ID: "123", Zone: "example.test", Name: "_acme-challenge.example.test", Value: "value", Created: true}); err == nil || strings.Contains(err.Error(), token) {
					t.Fatalf("cleanup failure: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = p.CleanUp(ctx, "_acme-challenge.example.test", "value"); err != nil {
				t.Fatal(err)
			}
			if len(fake.Records()) != 1 || fake.TXT("_acme-challenge.example.test")[0] != "unrelated" {
				t.Fatal("cleanup removed unrelated TXT")
			}
		})
	}
}
