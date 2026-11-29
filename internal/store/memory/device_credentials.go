package memory

import (
	"context"
	"slices"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func (s *Store) CreateDeviceCredential(_ context.Context, a *store.DeviceCredential) error {
	s.lock()
	defer s.unlock()
	for k, b := range s.deviceCredentials {
		if k.tenant == a.TenantID && (b.ID == a.ID || (b.UserID == a.UserID && b.ClientID == a.ClientID && b.DeviceID == a.DeviceID)) {
			return store.ErrConflict
		}
	}
	s.deviceCredentials[key{a.TenantID, a.ID}] = a.Clone()
	return nil
}
func (s *Store) GetDeviceCredential(_ context.Context, tid, id string) (*store.DeviceCredential, error) {
	s.readLock()
	defer s.readUnlock()
	a, ok := s.deviceCredentials[key{tid, id}]
	if !ok {
		return nil, store.ErrNotFound
	}
	return a.Clone(), nil
}
func (s *Store) ListDeviceCredentials(_ context.Context, tid string) ([]*store.DeviceCredential, error) {
	s.readLock()
	defer s.readUnlock()
	out := []*store.DeviceCredential{}
	for k, a := range s.deviceCredentials {
		if k.tenant == tid {
			out = append(out, a.Clone())
		}
	}
	slices.SortFunc(out, func(a, b *store.DeviceCredential) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}
func (s *Store) DeleteDeviceCredential(_ context.Context, tid, id string) error {
	s.lock()
	defer s.unlock()
	k := key{tid, id}
	if _, ok := s.deviceCredentials[k]; !ok {
		return store.ErrNotFound
	}
	delete(s.deviceCredentials, k)
	return nil
}
