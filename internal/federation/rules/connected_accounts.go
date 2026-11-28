package rules

import (
	"fmt"
	"slices"

	"github.com/zeroauthy/zeroauthy/internal/federation/providers"
)

// ConnectedAccountsStrategy reports whether a strategy supports connected
// accounts and the Token Vault (Plan 43, LR43-5): the OAuth 2.0
// authorization-code strategies.
func ConnectedAccountsStrategy(strategy string) bool {
	switch strategy {
	case Google, WindowsLive, WAAD, OAuth2, OIDC, Okta, GitHub:
		return true
	}
	if d, ok := providers.Get(strategy); ok {
		return d.Protocol != providers.ProtocolOAuth1
	}
	return false
}

var connectedAccountsMembers = []string{"active", "cross_app_access", "allow_missing_user_id"}

// ConnectedAccountsErrors validates a connection's connected_accounts
// object (Auth0's ConnectionConnectedAccountsPurpose); nil means absent.
func ConnectedAccountsErrors(strategy string, ca map[string]any) []error {
	if ca == nil {
		return nil
	}
	var errs []error
	for k, v := range ca {
		if !slices.Contains(connectedAccountsMembers, k) {
			errs = append(errs, fmt.Errorf("connected_accounts.%s is not supported", k))
			continue
		}
		if _, ok := v.(bool); !ok {
			errs = append(errs, fmt.Errorf("connected_accounts.%s must be a boolean", k))
		}
	}
	active, ok := ca["active"]
	if !ok {
		errs = append(errs, fmt.Errorf("connected_accounts.active is required"))
	}
	if active == true && !ConnectedAccountsStrategy(strategy) {
		errs = append(errs, fmt.Errorf("connected_accounts.active is not supported on %s connections", strategy))
	}
	return errs
}
