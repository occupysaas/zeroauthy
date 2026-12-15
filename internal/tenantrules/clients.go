package tenantrules

import "github.com/zeroauthy/zeroauthy/internal/store"

// ClientConnections reports flags.enable_client_connections: a new
// application starts with every connection of the tenant enabled. Auth0's
// default is true, so an unset flag is on.
func ClientConnections(t *store.Tenant) bool {
	if t == nil {
		return false
	}
	flags, _ := t.SettingsExtra["flags"].(map[string]any)
	on, ok := flags["enable_client_connections"].(bool)
	return on || !ok
}
