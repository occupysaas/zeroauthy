package keys

import "errors"

const flowVaultLabel = "flow-vault-setup/v1"

// SealFlowVaultSetup seals a Flows Vault connection's setup object (its
// tokens, passwords and keys) to the tenant and connection (Plan 38b).
func SealFlowVaultSetup(w Wrapper, tenantID, connectionID string, setup []byte) ([]byte, error) {
	if w == nil {
		return nil, errors.New("keys: a master key wrapper is required to seal a vault setup")
	}
	return SealBound(w, flowVaultLabel, []string{tenantID, connectionID}, setup)
}

// OpenFlowVaultSetup reverses SealFlowVaultSetup under the same tenant and
// connection.
func OpenFlowVaultSetup(w Wrapper, tenantID, connectionID string, sealed []byte) ([]byte, error) {
	if w == nil {
		return nil, errors.New("keys: a master key wrapper is required to open a vault setup")
	}
	return OpenBound(w, flowVaultLabel, []string{tenantID, connectionID}, sealed)
}
