package acul

import (
	"context"
	"errors"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// ticketBound lists screens the map serves whose standard form is bound to
// a password reset ticket, not a login transaction: an ACUL post there
// could not prove its browser (LR44-6), so they stay standard (D-0230).
var ticketBound = map[string]bool{"reset-password": true, "reset-password-error": true, "reset-password-success": true}

// Select returns the advanced rendering configuration to use for screen, or
// nil for the standard page: the screen must be one zeroauthy serves
// (LR44-1), stored in advanced mode for the tenant, valid, and its filters
// must apply to this client, organization and host. A store without
// renderings, a missing row or an invalid stored configuration all mean the
// standard page; only an unexpected store error is returned.
func Select(ctx context.Context, st store.Store, tenantID, screen string, client *store.Client, org *store.Organization, host string) (*Config, error) {
	route, ok := Screens[screen]
	if !ok || !route.Served || ticketBound[screen] {
		return nil, nil
	}
	repo, err := store.RenderingStore(ctx, st)
	if errors.Is(err, store.ErrPromptRenderingsUnavailable) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	row, err := repo.Get(store.WithReplicaReads(ctx), tenantID, route.Prompt, screen)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	c, err := Parse(route.Prompt, screen, row.Config)
	if err != nil || c.Mode != "advanced" || !c.Applies(client, org, host) {
		return nil, nil
	}
	return c, nil
}
