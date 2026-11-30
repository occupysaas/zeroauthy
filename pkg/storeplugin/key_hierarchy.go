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
func (s *opened) ListSealedRecords(ctx context.Context, t, from string, take int) ([]store.SealedRecord, string, error) {
	r, ok := s.Store.(store.SealedRecordStore)
	if !ok {
		return nil, "", store.ErrKeyHierarchyUnavailable
	}
	return r.ListSealedRecords(ctx, t, from, take)
}
func (s *opened) CompareAndSwapSealedRecord(ctx context.Context, old store.SealedRecord, data []byte) error {
	r, ok := s.Store.(store.SealedRecordStore)
	if !ok {
		return store.ErrKeyHierarchyUnavailable
	}
	return r.CompareAndSwapSealedRecord(ctx, old, data)
}
func (s *opened) ListHierarchyKeysPage(ctx context.Context, from string, take int) ([]*store.HierarchyKey, string, error) {
	p, ok := s.Store.(store.KeyHierarchyPager)
	if !ok {
		return nil, "", store.ErrKeyHierarchyUnavailable
	}
	return p.ListHierarchyKeysPage(ctx, from, take)
}
func (s *opened) PendingKeyTenants(ctx context.Context) ([]string, error) {
	m, ok := s.Store.(store.KeyHierarchyMaintenance)
	if !ok {
		return nil, store.ErrKeyHierarchyUnavailable
	}
	return m.PendingKeyTenants(ctx)
}
