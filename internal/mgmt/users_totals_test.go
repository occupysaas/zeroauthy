package mgmt_test

import (
	"context"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// pageRecorder records the Page of each Users().List call.
type pageRecorder struct {
	store.Store
	pages *[]store.Page
}

func (p pageRecorder) Users() store.Users { return recordingUsers{p.Store.Users(), p.pages} }

type recordingUsers struct {
	store.Users
	pages *[]store.Page
}

func (r recordingUsers) List(ctx context.Context, tid string, q *store.UserQuery, s store.UserSort, p store.Page) ([]*store.User, int, error) {
	*r.pages = append(*r.pages, p)
	return r.Users.List(ctx, tid, q, s, p)
}

// A user search counts its matches only when the caller asks for totals:
// the count costs as much as the search.
func TestListUsersCountsOnlyWithTotals(t *testing.T) {
	e := newUsersEnv(t)
	var pages []store.Page
	e.h.Store = pageRecorder{Store: e.st, pages: &pages}
	for query, skip := range map[string]bool{"?q=email:a*": true, "?q=email:a*&include_totals=true": false} {
		pages = nil
		if rec, _ := e.list(t, query); rec.Code != 200 {
			t.Fatalf("%s: %d %s", query, rec.Code, rec.Body)
		}
		if len(pages) != 1 || pages[0].SkipTotal != skip {
			t.Errorf("%s: pages = %+v, want SkipTotal %v", query, pages, skip)
		}
	}
}
