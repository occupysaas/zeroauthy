package storeplugin

import (
	"context"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// forms_flows.v1 (Plan 38b): the repository and capability pass through the
// wrapper, also on transaction stores. Without them store.FormsFlows would
// treat the wrapper as unsupported.

func (s *opened) CheckFormsFlowsSupport(ctx context.Context) error {
	_, err := store.FormsFlows(ctx, s.Store)
	return err
}

func (s *opened) FormsFlows() store.FormsFlowsRepo { return store.FormsFlowsVia(s.Store) }
