package tenantsetup

import (
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/ffschema"
)

// TestFormsFlowsScopesIssuable: every Forms and Flows operation's scope is a
// Management API scope, so client grants can carry it (Plan 38b).
func TestFormsFlowsScopesIssuable(t *testing.T) {
	for id, op := range ffschema.Load().Operations {
		for _, s := range op.Scopes {
			if !IsManagementAPIScope(s) {
				t.Errorf("%s: %s is not a Management API scope", id, s)
			}
		}
	}
}
