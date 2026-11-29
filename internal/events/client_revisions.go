package events

import (
	"context"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// ClientRevision passes store.ClientRevisions through the wrapper (Plan 45c);
// a backing store without it reports ErrInvalid, so callers scan.
func (s *capture) ClientRevision(ctx context.Context, tid string) (int64, error) {
	if r, ok := s.Store.(store.ClientRevisions); ok {
		return r.ClientRevision(ctx, tid)
	}
	return 0, store.ErrInvalid
}
