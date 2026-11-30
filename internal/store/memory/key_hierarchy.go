package memory

import (
	"cmp"
	"context"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"slices"
)

func (s *Store) hierarchySlotTaken(k *store.HierarchyKey) bool {
	for _, r := range s.hierarchyKeys {
		if r.TenantID == k.TenantID && r.Type == k.Type && r.KID != k.KID && r.Slot() == k.Slot() {
			return true
		}
	}
	return false
}
func (s *Store) CreateHierarchyKey(_ context.Context, k *store.HierarchyKey) error {
	if err := k.Validate(); err != nil {
		return err
	}
	s.lock()
	defer s.unlock()
	id := key{k.TenantID, k.KID}
	if s.hierarchyKeys[id] != nil || s.hierarchySlotTaken(k) {
		return store.ErrConflict
	}
	n := k.Clone()
	n.Revision = 1
	s.hierarchyKeys[id] = n
	return nil
}
func (s *Store) GetHierarchyKey(_ context.Context, t, id string) (*store.HierarchyKey, error) {
	s.readLock()
	defer s.readUnlock()
	k := s.hierarchyKeys[key{t, id}]
	if k == nil {
		return nil, store.ErrNotFound
	}
	return k.Clone(), nil
}
func (s *Store) ListHierarchyKeys(_ context.Context, t string) ([]*store.HierarchyKey, error) {
	s.readLock()
	defer s.readUnlock()
	out := []*store.HierarchyKey{}
	for _, k := range s.hierarchyKeys {
		if t == "" || k.TenantID == t {
			out = append(out, k.Clone())
		}
	}
	slices.SortFunc(out, func(a, b *store.HierarchyKey) int {
		return cmp.Or(cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.KID, b.KID))
	})
	return out, nil
}
func (s *Store) CompareAndSwapHierarchyKey(_ context.Context, k *store.HierarchyKey, rev int64) error {
	if err := k.Validate(); err != nil {
		return err
	}
	s.lock()
	defer s.unlock()
	id := key{k.TenantID, k.KID}
	cur := s.hierarchyKeys[id]
	if cur == nil || cur.Revision != rev || cur.Type != k.Type || s.hierarchySlotTaken(k) {
		return store.ErrConflict
	}
	n := k.Clone()
	n.CreatedAt = cur.CreatedAt
	n.Revision = rev + 1
	s.hierarchyKeys[id] = n
	return nil
}
