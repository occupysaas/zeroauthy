package events

import (
	"context"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// forms_flows.v1 (Plan 38b): the repository and capability pass through the
// decorator, also on transaction stores.

func (s *capture) CheckFormsFlowsSupport(ctx context.Context) error {
	_, err := store.FormsFlows(ctx, s.Store)
	return err
}

func (s *capture) FormsFlows() store.FormsFlowsRepo { return store.FormsFlowsVia(s.Store) }
