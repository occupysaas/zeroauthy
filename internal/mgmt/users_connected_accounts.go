package mgmt

import "net/http"

// GetUserConnectedAccounts lists a user's Token Vault connected accounts
// (Plan 43, D-0110). Implemented in Task 5.
func (h *Handlers) GetUserConnectedAccounts(w http.ResponseWriter, r *http.Request, id string) {
	WriteError(w, http.StatusNotImplemented, "not_implemented", "connected accounts are not available yet")
}
