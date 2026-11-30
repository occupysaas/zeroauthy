package events

import (
	"context"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

func (s *capture) CheckKeyHierarchySupport(ctx context.Context) error {
	_, err := store.KeyHierarchy(ctx, s.Store)
	return err
}
func (s *capture) CreateHierarchyKey(ctx context.Context, k *store.HierarchyKey) error {
	r, err := store.KeyHierarchy(ctx, s.Store)
	if err != nil {
		return err
	}
	return r.CreateHierarchyKey(ctx, k)
}
func (s *capture) GetHierarchyKey(ctx context.Context, t, id string) (*store.HierarchyKey, error) {
	r, err := store.KeyHierarchy(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return r.GetHierarchyKey(ctx, t, id)
}
func (s *capture) ListHierarchyKeys(ctx context.Context, t string) ([]*store.HierarchyKey, error) {
	r, err := store.KeyHierarchy(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return r.ListHierarchyKeys(ctx, t)
}
func (s *capture) CompareAndSwapHierarchyKey(ctx context.Context, k *store.HierarchyKey, rev int64) error {
	r, err := store.KeyHierarchy(ctx, s.Store)
	if err != nil {
		return err
	}
	return r.CompareAndSwapHierarchyKey(ctx, k, rev)
}
