package server

import (
	"net/http"
	"sync"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// originIndex answers originAllowed from a per-tenant set of client origins
// (Plan 45c item 4), cached per replica and keyed by the tenant's client
// revision, which every client write bumps in its transaction: a cached set
// is used only while the revision is unchanged, so it always answers
// exactly what the scan would. Stores without revisions keep the scan.
type originIndex struct {
	st   store.Store
	mu   sync.Mutex
	sets map[string]*originSet
}

type originSet struct {
	revision int64
	origins  map[string]struct{}
}

func newOriginIndex(st store.Store) *originIndex {
	return &originIndex{st: st, sets: map[string]*originSet{}}
}

func (x *originIndex) allowed(r *http.Request, tenantID, origin string) bool {
	revs, ok := x.st.(store.ClientRevisions)
	if !ok {
		return originAllowed(r, x.st, tenantID, origin)
	}
	rev, err := revs.ClientRevision(r.Context(), tenantID)
	if err != nil {
		return originAllowed(r, x.st, tenantID, origin)
	}
	x.mu.Lock()
	set := x.sets[tenantID]
	x.mu.Unlock()
	if set == nil || set.revision != rev {
		// Read the revision first, then the clients: a write in between
		// makes the stored revision older than the set, so the next request
		// rebuilds; the set is never older than its revision.
		clients, _, err := x.st.Clients().List(r.Context(), tenantID, store.ClientFilter{}, store.Page{})
		if err != nil {
			return false
		}
		set = &originSet{revision: rev, origins: map[string]struct{}{}}
		for _, c := range clients {
			for _, o := range c.AllowedOrigins {
				set.origins[o] = struct{}{}
			}
			for _, o := range c.WebOrigins {
				set.origins[o] = struct{}{}
			}
		}
		x.mu.Lock()
		x.sets[tenantID] = set
		x.mu.Unlock()
	}
	_, ok = set.origins[origin]
	return ok
}
