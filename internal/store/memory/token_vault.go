package memory

import (
	"context"
	"slices"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// The memory store implements store.TokenVaultStore (Plan 43).

func (s *Store) CreateConnectSession(_ context.Context, c *store.ConnectSession) error {
	s.lock()
	defer s.unlock()
	if _, ok := s.connectSessions[key{c.TenantID, c.SessionHash}]; ok {
		return store.ErrConflict
	}
	if s.connectSessionBy(c.TenantID, "ticket", c.TicketHash) != nil {
		return store.ErrConflict
	}
	s.connectSessions[key{c.TenantID, c.SessionHash}] = c.Clone()
	return nil
}

func (s *Store) GetConnectSession(_ context.Context, tid, sessionHash string) (*store.ConnectSession, error) {
	s.readLock()
	defer s.readUnlock()
	c, ok := s.connectSessions[key{tid, sessionHash}]
	if !ok {
		return nil, store.ErrNotFound
	}
	return c.Clone(), nil
}

func (s *Store) GetConnectSessionBy(_ context.Context, tid, field, hash string) (*store.ConnectSession, error) {
	s.readLock()
	defer s.readUnlock()
	if c := s.connectSessionBy(tid, field, hash); c != nil {
		return c.Clone(), nil
	}
	return nil, store.ErrNotFound
}

// connectSessionBy is called with the lock held.
func (s *Store) connectSessionBy(tid, field, hash string) *store.ConnectSession {
	if hash == "" {
		return nil
	}
	for k, c := range s.connectSessions {
		if k.tenant != tid {
			continue
		}
		switch field {
		case "ticket":
			if c.TicketHash == hash {
				return c
			}
		case "state":
			if c.StateHash == hash {
				return c
			}
		case "code":
			if c.CodeHash == hash {
				return c
			}
		}
	}
	return nil
}

func (s *Store) AdvanceConnectSession(_ context.Context, from store.ConnectSessionStatus, next *store.ConnectSession) error {
	s.lock()
	defer s.unlock()
	k := key{next.TenantID, next.SessionHash}
	cur, ok := s.connectSessions[k]
	if !ok {
		return store.ErrNotFound
	}
	if cur.Status != from {
		return store.ErrAlreadyUsed
	}
	for _, f := range []struct{ field, hash string }{{"state", next.StateHash}, {"code", next.CodeHash}} {
		if o := s.connectSessionBy(next.TenantID, f.field, f.hash); o != nil && o.SessionHash != next.SessionHash {
			return store.ErrConflict
		}
	}
	s.connectSessions[k] = next.Clone()
	return nil
}

func (s *Store) DeleteExpiredConnectSessions(_ context.Context, before time.Time) (int, error) {
	s.lock()
	defer s.unlock()
	n := 0
	for k, c := range s.connectSessions {
		if !c.ExpiresAt.After(before) {
			delete(s.connectSessions, k)
			n++
		}
	}
	return n, nil
}

func (s *Store) SaveConnectedAccount(_ context.Context, a *store.ConnectedAccount) (*store.ConnectedAccount, error) {
	s.lock()
	defer s.unlock()
	want := store.ConnectedAccountKey(a.Subject, a.UserID)
	for k, cur := range s.connectedAccounts {
		if k.tenant != a.TenantID || cur.ConnectionID != a.ConnectionID || store.ConnectedAccountKey(cur.Subject, cur.UserID) != want {
			continue
		}
		if cur.UserID != a.UserID {
			return nil, store.ErrConflict
		}
		next := a.Clone()
		next.ID, next.CreatedAt, next.Version = cur.ID, cur.CreatedAt, cur.Version+1
		s.connectedAccounts[k] = next
		return next.Clone(), nil
	}
	k := key{a.TenantID, a.ID}
	if _, ok := s.connectedAccounts[k]; ok {
		return nil, store.ErrConflict
	}
	next := a.Clone()
	next.Version = 1
	s.connectedAccounts[k] = next
	return next.Clone(), nil
}

func (s *Store) GetConnectedAccount(_ context.Context, tid, id string) (*store.ConnectedAccount, error) {
	s.readLock()
	defer s.readUnlock()
	a, ok := s.connectedAccounts[key{tid, id}]
	if !ok {
		return nil, store.ErrNotFound
	}
	return a.Clone(), nil
}

func (s *Store) ListConnectedAccounts(_ context.Context, tid string, f store.ConnectedAccountFilter) ([]*store.ConnectedAccount, error) {
	s.readLock()
	defer s.readUnlock()
	var out []*store.ConnectedAccount
	for k, a := range s.connectedAccounts {
		if k.tenant != tid || a.UserID != f.UserID || len(f.ConnectionIDs) > 0 && !slices.Contains(f.ConnectionIDs, a.ConnectionID) || !store.ConnectedAccountAfter(a, f.After) {
			continue
		}
		out = append(out, a.Clone())
	}
	store.SortConnectedAccounts(out)
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (s *Store) ListConnectedAccountsByConnection(_ context.Context, tid, connectionID string) ([]*store.ConnectedAccount, error) {
	s.readLock()
	defer s.readUnlock()
	var out []*store.ConnectedAccount
	for k, a := range s.connectedAccounts {
		if k.tenant == tid && a.ConnectionID == connectionID {
			out = append(out, a.Clone())
		}
	}
	store.SortConnectedAccounts(out)
	return out, nil
}

func (s *Store) UpdateConnectedAccountTokens(_ context.Context, tid, id string, version int64, sealed []byte, status store.ConnectedAccountStatus, at time.Time) (*store.ConnectedAccount, error) {
	s.lock()
	defer s.unlock()
	a, ok := s.connectedAccounts[key{tid, id}]
	if !ok {
		return nil, store.ErrNotFound
	}
	if a.Version != version {
		return nil, store.ErrConflict
	}
	a.SealedTokens, a.Status, a.UpdatedAt = slices.Clone(sealed), status, at
	a.Version++
	return a.Clone(), nil
}

func (s *Store) DeleteConnectedAccount(_ context.Context, tid, id string) (*store.ConnectedAccount, error) {
	s.lock()
	defer s.unlock()
	k := key{tid, id}
	a, ok := s.connectedAccounts[k]
	if !ok {
		return nil, store.ErrNotFound
	}
	delete(s.connectedAccounts, k)
	return a, nil
}

// dropTokenVaultUsers removes the users' accounts and connect sessions; the
// caller holds the lock.
func (s *Store) dropTokenVaultUsers(tid string, gone map[string]bool) {
	for k, a := range s.connectedAccounts {
		if k.tenant == tid && gone[a.UserID] {
			delete(s.connectedAccounts, k)
		}
	}
	for k, c := range s.connectSessions {
		if k.tenant == tid && gone[c.UserID] {
			delete(s.connectSessions, k)
		}
	}
}

// dropTokenVaultConnection removes a connection's accounts and sessions;
// the caller holds the lock.
func (s *Store) dropTokenVaultConnection(tid, connectionID string) {
	for k, a := range s.connectedAccounts {
		if k.tenant == tid && a.ConnectionID == connectionID {
			delete(s.connectedAccounts, k)
		}
	}
	for k, c := range s.connectSessions {
		if k.tenant == tid && c.ConnectionID == connectionID {
			delete(s.connectSessions, k)
		}
	}
}
