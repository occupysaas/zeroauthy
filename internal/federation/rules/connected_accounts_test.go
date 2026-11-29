package rules

import (
	"strings"
	"testing"
)

// TestConnectedAccountsStrategies pins LR43-5: connected_accounts.active is
// accepted on the OAuth 2.0 code strategies only, and the object's shape is
// Auth0's (active required, three boolean members).
func TestConnectedAccountsStrategies(t *testing.T) {
	active := map[string]any{"active": true}
	for _, s := range []string{Google, WindowsLive, WAAD, OAuth2, OIDC, Okta, GitHub, "box", "dropbox", "linkedin", "twitter"} {
		if errs := ConnectedAccountsErrors(s, active); len(errs) != 0 {
			t.Errorf("%s: %v", s, errs)
		}
	}
	for _, s := range []string{Apple, SAMLP, ADFS, AD, OAuth1, "evernote", "auth0", "email", "sms", GoogleApps} {
		if errs := ConnectedAccountsErrors(s, active); len(errs) != 1 || !strings.Contains(errs[0].Error(), "connected_accounts.active is not supported") {
			t.Errorf("%s accepted: %v", s, errs)
		}
		if errs := ConnectedAccountsErrors(s, map[string]any{"active": false}); len(errs) != 0 {
			t.Errorf("%s inactive refused: %v", s, errs)
		}
	}
	for name, ca := range map[string]map[string]any{
		"no active":   {"cross_app_access": true},
		"not boolean": {"active": "yes"},
		"unknown key": {"active": true, "vault": true},
		"bad member":  {"active": true, "allow_missing_user_id": 1},
	} {
		if errs := ConnectedAccountsErrors(Google, ca); len(errs) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	if errs := ConnectedAccountsErrors(Google, nil); len(errs) != 0 {
		t.Errorf("absent object refused: %v", errs)
	}
}
