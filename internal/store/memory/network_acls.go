package memory

import (
	"context"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// The memory store implements store.NetworkACLStore (Plan 38c).

// aclPriorityTaken is called with the lock held.
func (s *Store) aclPriorityTaken(tid, exceptID string, priority int) bool {
	for k, a := range s.networkACLs {
		if k.tenant == tid && a.ID != exceptID && a.Priority == priority {
			return true
		}
	}
	return false
}

func (s *Store) CreateNetworkACL(_ context.Context, a *store.NetworkACL) error {
	s.lock()
	defer s.unlock()
	if _, ok := s.networkACLs[key{a.TenantID, a.ID}]; ok || s.aclPriorityTaken(a.TenantID, "", a.Priority) {
		return store.ErrConflict
	}
	n := 0
	for k := range s.networkACLs {
		if k.tenant == a.TenantID {
			n++
		}
	}
	if n >= store.MaxNetworkACLs {
		return store.ErrNetworkACLLimit
	}
	s.networkACLs[key{a.TenantID, a.ID}] = a.Clone()
	s.networkACLRevisions[a.TenantID]++
	return nil
}

func (s *Store) GetNetworkACL(_ context.Context, tid, id string) (*store.NetworkACL, error) {
	s.readLock()
	defer s.readUnlock()
	a, ok := s.networkACLs[key{tid, id}]
	if !ok {
		return nil, store.ErrNotFound
	}
	return a.Clone(), nil
}

func (s *Store) ListNetworkACLs(_ context.Context, tid string) ([]*store.NetworkACL, error) {
	s.readLock()
	defer s.readUnlock()
	out := []*store.NetworkACL{}
	for k, a := range s.networkACLs {
		if k.tenant == tid {
			out = append(out, a.Clone())
		}
	}
	store.SortNetworkACLs(out)
	return out, nil
}

func (s *Store) UpdateNetworkACL(_ context.Context, a *store.NetworkACL) error {
	s.lock()
	defer s.unlock()
	cur, ok := s.networkACLs[key{a.TenantID, a.ID}]
	if !ok {
		return store.ErrNotFound
	}
	if s.aclPriorityTaken(a.TenantID, a.ID, a.Priority) {
		return store.ErrConflict
	}
	next := a.Clone()
	next.CreatedAt = cur.CreatedAt
	s.networkACLs[key{a.TenantID, a.ID}] = next
	s.networkACLRevisions[a.TenantID]++
	return nil
}

func (s *Store) DeleteNetworkACL(_ context.Context, tid, id string) error {
	s.lock()
	defer s.unlock()
	if _, ok := s.networkACLs[key{tid, id}]; !ok {
		return store.ErrNotFound
	}
	delete(s.networkACLs, key{tid, id})
	s.networkACLRevisions[tid]++
	return nil
}

func (s *Store) NetworkACLRevision(_ context.Context, tid string) (int64, error) {
	s.readLock()
	defer s.readUnlock()
	return s.networkACLRevisions[tid], nil
}
