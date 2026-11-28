package logscrub

import (
	"strings"
	"testing"
)

// TestFlowsVaultSetupScrubbed: the secret-bearing members of Flows Vault
// connection setups (Plan 38b) are scrubbed by name. The generic members
// that can also carry secrets (an API key setup's value, a webhook url, an
// OAuth code) are never logged: the handlers log connection IDs only.
func TestFlowsVaultSetupScrubbed(t *testing.T) {
	for _, k := range []string{"token", "password", "api_key", "client_secret", "private_key", "secret_key"} {
		if !SensitiveKey(k) {
			t.Errorf("%s not sensitive", k)
		}
	}
	out, err := Scrub([]byte(`{"app_id":"HTTP","setup":{"type":"BEARER","token":"vault-token-0123456789"},"name":"api"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "vault-token-0123456789") || !strings.Contains(string(out), `"name":"api"`) {
		t.Fatalf("scrubbed %s", out)
	}
}
