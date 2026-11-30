package acul

import (
	"os"
	"strings"
	"testing"
)

func TestScreenMapCoversSDK(t *testing.T) {
	b, err := os.ReadFile("testdata/sdk-screens.txt")
	if err != nil {
		t.Fatal(err)
	}
	names := strings.Fields(string(b))
	if len(names) != 81 || len(Screens) != 81 {
		t.Fatalf("SDK=%d screens=%d", len(names), len(Screens))
	}
	for _, name := range names {
		r, ok := Screens[name]
		if !ok || r.Prompt == "" {
			t.Errorf("missing %s", name)
		}
		if r.Served && (r.Path == "" || r.Handler == "") {
			t.Errorf("served without route: %s", name)
		}
		if !r.Served && (r.Path != "" || r.Handler != "") {
			t.Errorf("stored-only route: %s", name)
		}
	}
	for _, tc := range []struct {
		name, prompt, path string
		served             bool
	}{
		{"login-id", "login-id", "/u/login", true}, {"passkey-enrollment", "passkeys", "/u/passkey-enrollment", true},
		{"mfa-country-codes", "mfa-sms", "", false}, {"brute-force-protection-unblock", "brute-force-protection", "", false},
		{"organization-selection", "organizations", "/u/login", true}, {"mfa-push-list", "mfa-push", "", false},
	} {
		r := Screens[tc.name]
		if r.Prompt != tc.prompt || r.Path != tc.path || r.Served != tc.served {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
}
