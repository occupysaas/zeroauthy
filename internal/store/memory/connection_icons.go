package memory

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

type iconKey struct{ tenant, id string }
type connectionIcons struct{ s *Store }

func (s *Store) ConnectionIcons() store.ConnectionIcons { return connectionIcons{s} }
func (r connectionIcons) Put(_ context.Context, v *store.ConnectionIcon) error {
	if err := store.ValidateConnectionIcon(v); err != nil {
		return err
	}
	r.s.lock()
	defer r.s.unlock()
	k := iconKey{v.TenantID, v.ID}
	if r.s.connectionIcons[k] == nil {
		r.s.connectionIcons[k] = v.Clone()
	}
	return nil
}
func (r connectionIcons) Get(_ context.Context, tid, id string) (*store.ConnectionIcon, error) {
	r.s.readLock()
	defer r.s.readUnlock()
	v := r.s.connectionIcons[iconKey{tid, id}]
	if v == nil {
		return nil, store.ErrNotFound
	}
	return v.Clone(), nil
}
func (r connectionIcons) Delete(_ context.Context, tid, id string) error {
	r.s.lock()
	defer r.s.unlock()
	delete(r.s.connectionIcons, iconKey{tid, id})
	return nil
}
func (r connectionIcons) Count(_ context.Context, tid string) (int, error) {
	r.s.readLock()
	defer r.s.readUnlock()
	n := 0
	for k := range r.s.connectionIcons {
		if k.tenant == tid {
			n++
		}
	}
	return n, nil
}
func (r connectionIcons) ListOlderThan(_ context.Context, before time.Time, after *store.ConnectionIconCursor, limit int) ([]*store.ConnectionIcon, error) {
	if err := store.ValidateConnectionIconListLimit(limit); err != nil {
		return nil, err
	}
	r.s.readLock()
	defer r.s.readUnlock()
	out := []*store.ConnectionIcon{}
	for _, v := range r.s.connectionIcons {
		if v.CreatedAt.Before(before) && (after == nil || cmp.Or(v.CreatedAt.Compare(after.CreatedAt), cmp.Compare(v.TenantID, after.TenantID), cmp.Compare(v.ID, after.ID)) > 0) {
			c := *v
			c.Data = nil
			out = append(out, &c)
		}
	}
	slices.SortFunc(out, func(a, b *store.ConnectionIcon) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.ID, b.ID))
	})
	return out[:min(limit, len(out))], nil
}
