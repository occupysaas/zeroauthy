package memory

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

type clients struct{ s *Store }

func (r clients) Create(_ context.Context, c *store.Client) error {
	r.s.lock()
	defer r.s.unlock()
	k := key{c.TenantID, c.ClientID}
	if _, ok := r.s.clients[k]; ok || r.aliasTaken(c) || r.externalTaken(c) {
		return store.ErrConflict
	}
	r.s.clients[k] = cloneClient(c)
	r.s.clientRevisions[c.TenantID]++
	return nil
}

// aliasTaken reports whether another client of c's tenant has one of c's
// client_aliases (LR37b-3).
func (r clients) aliasTaken(c *store.Client) bool {
	for k, other := range r.s.clients {
		if k.tenant != c.TenantID || k.id == c.ClientID {
			continue
		}
		for _, a := range c.ClientAliases {
			if slices.Contains(other.ClientAliases, a) {
				return true
			}
		}
	}
	return false
}

// externalTaken reports whether another client of c's tenant has c's
// Client ID Metadata Document URL (Plan 41b).
func (r clients) externalTaken(c *store.Client) bool {
	url := c.ExternalClientID()
	if url == "" {
		return false
	}
	for k, other := range r.s.clients {
		if k.tenant == c.TenantID && k.id != c.ClientID && other.ExternalClientID() == url {
			return true
		}
	}
	return false
}

func (r clients) Get(_ context.Context, tenantID, clientID string) (*store.Client, error) {
	r.s.readLock()
	defer r.s.readUnlock()
	c, ok := r.s.clients[key{tenantID, clientID}]
	if !ok {
		return nil, store.ErrNotFound
	}
	return cloneClient(c), nil
}

func (r clients) Update(_ context.Context, c *store.Client) error {
	r.s.lock()
	defer r.s.unlock()
	k := key{c.TenantID, c.ClientID}
	if _, ok := r.s.clients[k]; !ok {
		return store.ErrNotFound
	}
	if r.aliasTaken(c) || r.externalTaken(c) {
		return store.ErrConflict
	}
	r.s.clients[k] = cloneClient(c)
	r.s.clientRevisions[c.TenantID]++
	return nil
}

func (r clients) Delete(_ context.Context, tenantID, clientID string) error {
	r.s.lock()
	defer r.s.unlock()
	k := key{tenantID, clientID}
	if _, ok := r.s.clients[k]; !ok {
		return store.ErrNotFound
	}
	r.s.cleanupOrgII(tenantID, orgIICleanup{client: clientID})
	for dk, v := range r.s.deviceCredentials {
		if dk.tenant == tenantID && v.ClientID == clientID {
			delete(r.s.deviceCredentials, dk)
		}
	}
	delete(r.s.clients, k)
	r.s.clientRevisions[tenantID]++
	delete(r.s.myOrgConfigs, k)
	for ck, c := range r.s.cibaRequests {
		if ck.tenant == tenantID && c.ClientID == clientID {
			delete(r.s.cibaRequests, ck)
		}
	}
	r.s.dropClientCredentials(tenantID, clientID)
	for gk, g := range r.s.clientGrants {
		if gk.tenant == tenantID && g.ClientID == clientID {
			r.s.cleanupOrgII(tenantID, orgIICleanup{grant: g.ID})
			delete(r.s.clientGrants, gk)
		}
	}
	for gk, g := range r.s.userGrants {
		if gk.tenant == tenantID && g.ClientID == clientID {
			delete(r.s.userGrants, gk)
		}
	}
	for tk, token := range r.s.mfaTokens {
		if tk.tenant == tenantID && token.ClientID == clientID {
			delete(r.s.mfaTokens, tk)
		}
	}
	for tk, t := range r.s.refreshTokens {
		if tk.tenant == tenantID && t.ClientID == clientID {
			delete(r.s.refreshTokens, tk)
		}
	}
	return nil
}

func (r clients) List(_ context.Context, tenantID string, f store.ClientFilter, p store.Page) ([]*store.Client, int, error) {
	query, err := store.ParseClientQuery(f.Query)
	if err != nil {
		return nil, 0, err
	}
	r.s.readLock()
	defer r.s.readUnlock()
	var all []*store.Client
	for k, c := range r.s.clients {
		if k.tenant == tenantID && (len(f.AppTypes) == 0 || slices.Contains(f.AppTypes, string(c.AppType))) &&
			(f.IsFirstParty == nil || c.IsFirstParty == *f.IsFirstParty) && (f.Alias == "" || slices.Contains(c.ClientAliases, f.Alias)) &&
			(f.ExternalClientID == "" || c.ExternalClientID() == f.ExternalClientID) && query.Matches(c) &&
			(f.After == nil || c.CreatedAt.After(f.After.CreatedAt) || c.CreatedAt.Equal(f.After.CreatedAt) && c.ClientID > f.After.ClientID) {
			all = append(all, c)
		}
	}
	slices.SortFunc(all, func(a, b *store.Client) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), strings.Compare(a.ClientID, b.ClientID))
	})
	total := len(all)
	all = all[min(max(p.Offset, 0), total):]
	if p.Limit > 0 && len(all) > p.Limit {
		all = all[:p.Limit]
	}
	out := make([]*store.Client, len(all))
	for i, c := range all {
		out[i] = cloneClient(c)
	}
	return out, total, nil
}
