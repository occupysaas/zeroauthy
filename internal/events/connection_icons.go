package events

import (
	"context"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Connection icons emit no events; the decorator only forwards them so a
// wrapped store keeps the capability.
func (s *capture) CheckConnectionIconsSupport(ctx context.Context) error {
	_, err := store.IconStore(ctx, s.Store)
	return err
}
func (s *capture) ConnectionIcons() store.ConnectionIcons { return iconProxy{s.Store} }

type iconProxy struct{ s store.Store }

func (r iconProxy) Put(ctx context.Context, v *store.ConnectionIcon) error {
	p, e := store.IconStore(ctx, r.s)
	if e != nil {
		return e
	}
	return p.Put(ctx, v)
}
func (r iconProxy) Get(ctx context.Context, tid, id string) (*store.ConnectionIcon, error) {
	p, e := store.IconStore(ctx, r.s)
	if e != nil {
		return nil, e
	}
	return p.Get(ctx, tid, id)
}
func (r iconProxy) Delete(ctx context.Context, tid, id string) error {
	p, e := store.IconStore(ctx, r.s)
	if e != nil {
		return e
	}
	return p.Delete(ctx, tid, id)
}
func (r iconProxy) Count(ctx context.Context, tid string) (int, error) {
	p, e := store.IconStore(ctx, r.s)
	if e != nil {
		return 0, e
	}
	return p.Count(ctx, tid)
}
func (r iconProxy) ListOlderThan(ctx context.Context, before time.Time, after *store.ConnectionIconCursor, limit int) ([]*store.ConnectionIcon, error) {
	p, e := store.IconStore(ctx, r.s)
	if e != nil {
		return nil, e
	}
	return p.ListOlderThan(ctx, before, after, limit)
}
