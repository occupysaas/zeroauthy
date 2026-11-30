package storeplugin

import (
	"context"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

func (s *opened) CheckKeyHierarchySupport(ctx context.Context) error {
	_, err := store.KeyHierarchy(ctx, s.Store)
	return err
}
func (s *opened) CreateHierarchyKey(ctx context.Context, k *store.HierarchyKey) error {
	r, err := store.KeyHierarchy(ctx, s.Store)
	if err != nil {
		return err
	}
	return r.CreateHierarchyKey(ctx, k)
}
func (s *opened) GetHierarchyKey(ctx context.Context, t, id string) (*store.HierarchyKey, error) {
	r, err := store.KeyHierarchy(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return r.GetHierarchyKey(ctx, t, id)
}
func (s *opened) ListHierarchyKeys(ctx context.Context, t string) ([]*store.HierarchyKey, error) {
	r, err := store.KeyHierarchy(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	return r.ListHierarchyKeys(ctx, t)
}
func (s *opened) CompareAndSwapHierarchyKey(ctx context.Context, k *store.HierarchyKey, rev int64) error {
	r, err := store.KeyHierarchy(ctx, s.Store)
	if err != nil {
		return err
	}
	return r.CompareAndSwapHierarchyKey(ctx, k, rev)
}
