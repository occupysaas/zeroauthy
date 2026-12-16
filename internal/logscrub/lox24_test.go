package logscrub_test

import (
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/logscrub"
)

func TestLox24CredentialsSensitive(t *testing.T) {
	for _, key := range []string{"api_token", "X-LOX24-AUTH-TOKEN", "x-lox24-auth-token"} {
		if !logscrub.SensitiveKey(key) {
			t.Errorf("LOX24 secret key %q is public", key)
		}
	}
	out, err := logscrub.Scrub([]byte(`{"api_token":"lox-token-value","X-LOX24-AUTH-TOKEN":"header-secret","sender_id":"Acme"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "lox-token-value") || strings.Contains(string(out), "header-secret") || !strings.Contains(string(out), "Acme") {
		t.Fatalf("scrubbed %s", out)
	}
}
