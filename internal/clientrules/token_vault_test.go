package clientrules

import (
	"strings"
	"testing"
)

// TestFederatedConnectionGrantRules pins LR43-2: the Token Vault exchange
// grant is for first-party applications only.
func TestFederatedConnectionGrantRules(t *testing.T) {
	no := false
	ok := Spec{AppType: "regular_web", GrantTypes: []string{GrantAuthorizationCode, GrantRefreshToken, GrantFederatedConnection}}
	if errs := Normalize(&ok, false); len(errs) > 0 {
		t.Fatalf("first-party client: %v", errs)
	}
	third := Spec{AppType: "regular_web", IsFirstParty: &no, ThirdPartySecurityMode: "permissive", GrantTypes: []string{GrantFederatedConnection}}
	errs := Normalize(&third, false)
	if len(errs) == 0 || !strings.Contains(errs[0].Error(), "third-party") {
		t.Fatalf("third-party client: %v", errs)
	}
}
