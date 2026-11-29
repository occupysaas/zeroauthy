package memory

import "context"

// ClientRevision implements store.ClientRevisions (Plan 45c).
func (s *Store) ClientRevision(_ context.Context, tid string) (int64, error) {
	s.readLock()
	defer s.readUnlock()
	return s.clientRevisions[tid], nil
}
