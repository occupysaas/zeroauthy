package connicons

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

func TestOwnedID(t *testing.T) {
	tn := &store.Tenant{ID: "t", CanonicalHost: "canonical.example:8443"}
	id := strings.Repeat("a", 64)
	own := tenant.CanonicalOrigin(tn) + "/u/icons/" + id
	for _, ext := range []string{"png", "jpg", "webp"} {
		if got, ok := OwnedID(tn, own+"."+ext); !ok || got != id {
			t.Fatalf("%s: %s %v", ext, got, ok)
		}
	}
	for _, u := range []string{
		"https://other.example/u/icons/" + id + ".png", "https://custom.example/u/icons/" + id + ".png",
		own + ".jpeg", own + ".svg", own + ".PNG", own + ".png?x", own + ".png#x", own + ".png/", own + ".png?", own + ".png#",
		strings.Replace(own, "https:", "http:", 1) + ".png", strings.Replace(own, id, strings.Repeat("A", 64), 1) + ".png",
		strings.Replace(own, id, strings.Repeat("z", 64), 1) + ".png", strings.Replace(own, id, id[:63], 1) + ".png",
		"/u/icons/" + id + ".png", "https://canonical.example/u/icons/" + id + ".png",
	} {
		if _, ok := OwnedID(tn, u); ok {
			t.Errorf("accepted %q", u)
		}
	}
	if _, ok := OwnedID(nil, own+".png"); ok {
		t.Fatal("nil tenant accepted")
	}
	if _, ok := OwnedID(&store.Tenant{}, "/u/icons/"+id+".png"); ok {
		t.Fatal("empty origin accepted")
	}
}

func iconFixture(t *testing.T, s *memory.Store, tn *store.Tenant, n int, at time.Time) string {
	t.Helper()
	id := fmt.Sprintf("%064x", n)
	if err := s.ConnectionIcons().Put(t.Context(), &store.ConnectionIcon{TenantID: tn.ID, ID: id, ContentType: "image/png", Data: []byte{1}, CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
	return tenant.CanonicalOrigin(tn) + "/u/icons/" + id + ".png"
}
func assertIcon(t *testing.T, s *memory.Store, tn *store.Tenant, u string, present bool) {
	t.Helper()
	id, _ := OwnedID(tn, u)
	_, err := s.ConnectionIcons().Get(t.Context(), tn.ID, id)
	if present && err != nil || !present && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("icon %s present=%v err=%v", id, present, err)
	}
}
func TestReleaseKeepsSharedIcon(t *testing.T) {
	s := memory.New()
	tn := &store.Tenant{ID: "t", Name: "t", CanonicalHost: "t.example"}
	if err := s.Tenants().Create(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	u := iconFixture(t, s, tn, 1, time.Now())
	// The reference on the second page must also keep the shared upload.
	for i := 0; i < 102; i++ {
		c := &store.Connection{TenantID: tn.ID, ID: fmt.Sprint(i), Name: fmt.Sprintf("c%03d", i), Strategy: "oidc"}
		if i == 0 || i == 101 {
			c.Extra = map[string]any{"icon_url": u}
		}
		if err := s.Connections().Create(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range []int{0, 101} {
		c, err := s.Connections().Get(t.Context(), tn.ID, fmt.Sprint(i))
		if err != nil {
			t.Fatal(err)
		}
		c.Extra = nil
		if err := s.Connections().Update(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		if err := ReleaseIfUnused(t.Context(), s, tn, u); err != nil {
			t.Fatal(err)
		}
		assertIcon(t, s, tn, u, i == 0)
	}
}
func TestSweepRemovesOldUnreferenced(t *testing.T) {
	s := memory.New()
	tn := &store.Tenant{ID: "t", Name: "t", CanonicalHost: "t.example"}
	if err := s.Tenants().Create(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-25 * time.Hour)
	unused := iconFixture(t, s, tn, 1, old)
	used := iconFixture(t, s, tn, 2, old)
	fresh := iconFixture(t, s, tn, 3, now)
	boundary := iconFixture(t, s, tn, 4, now.Add(-24*time.Hour))
	if err := s.Connections().Create(t.Context(), &store.Connection{TenantID: tn.ID, ID: "c", Name: "c", Strategy: "oidc", Extra: map[string]any{"icon_url": used}}); err != nil {
		t.Fatal(err)
	}
	n, err := Sweep(t.Context(), s, now)
	if err != nil || n != 1 {
		t.Fatalf("sweep=%d %v", n, err)
	}
	assertIcon(t, s, tn, unused, false)
	assertIcon(t, s, tn, used, true)
	assertIcon(t, s, tn, fresh, true)
	assertIcon(t, s, tn, boundary, true)
}
func TestSweepIconFullReferencedBatchDoesNotStarve(t *testing.T) {
	s := memory.New()
	tn := &store.Tenant{ID: "t", Name: "t", CanonicalHost: "t.example"}
	if err := s.Tenants().Create(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 100; i++ {
		u := iconFixture(t, s, tn, i, now.Add(-26*time.Hour))
		if err := s.Connections().Create(t.Context(), &store.Connection{TenantID: tn.ID, ID: fmt.Sprint(i), Name: fmt.Sprint(i), Strategy: "oidc", Extra: map[string]any{"icon_url": u}}); err != nil {
			t.Fatal(err)
		}
	}
	u := iconFixture(t, s, tn, 100, now.Add(-25*time.Hour))
	n, err := Sweep(t.Context(), s, now)
	if err != nil || n != 1 {
		t.Fatalf("sweep=%d %v", n, err)
	}
	assertIcon(t, s, tn, u, false)
	n, err = Sweep(t.Context(), s, now)
	if err != nil || n != 0 {
		t.Fatalf("repeat sweep=%d %v", n, err)
	}
}

type legacyStore struct{ store.Store }

func TestIconCleanupUnavailable(t *testing.T) {
	s := legacyStore{memory.New()}
	tn := &store.Tenant{ID: "t", CanonicalHost: "t.example"}
	if err := ReleaseIfUnused(t.Context(), s, tn, tenant.CanonicalOrigin(tn)+"/u/icons/"+strings.Repeat("a", 64)+".png"); err != nil {
		t.Fatal(err)
	}
	if n, err := Sweep(t.Context(), s, time.Now()); err != nil || n != 0 {
		t.Fatalf("%d %v", n, err)
	}
}

// These wrappers measure Sweep's store work while retaining real memory behavior.
type sweepCountingStore struct {
	*memory.Store
	limits []int
	lists  map[string]int
}

func (s *sweepCountingStore) ConnectionIcons() store.ConnectionIcons {
	return sweepCountingIcons{s.Store.ConnectionIcons(), s}
}
func (s *sweepCountingStore) Connections() store.Connections {
	return sweepCountingConnections{s.Store.Connections(), s}
}

type sweepCountingIcons struct {
	store.ConnectionIcons
	s *sweepCountingStore
}

func (r sweepCountingIcons) ListOlderThan(ctx context.Context, before time.Time, after *store.ConnectionIconCursor, limit int) ([]*store.ConnectionIcon, error) {
	r.s.limits = append(r.s.limits, limit)
	return r.ConnectionIcons.ListOlderThan(ctx, before, after, limit)
}

type sweepCountingConnections struct {
	store.Connections
	s *sweepCountingStore
}

func (r sweepCountingConnections) List(ctx context.Context, tid string, f store.ConnectionFilter, p store.Page) ([]*store.Connection, int, error) {
	r.s.lists[tid]++
	return r.Connections.List(ctx, tid, f, p)
}
func TestSweepIconBoundedPagesAndTenantReferences(t *testing.T) {
	s := &sweepCountingStore{Store: memory.New(), lists: map[string]int{}}
	now := time.Now().UTC()
	tenants := []*store.Tenant{}
	for j := 0; j < 5; j++ {
		tn := &store.Tenant{ID: fmt.Sprint(j), Name: fmt.Sprint(j), CanonicalHost: fmt.Sprintf("t%d.example", j)}
		tenants = append(tenants, tn)
		if err := s.Tenants().Create(t.Context(), tn); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 50; i++ {
			u := iconFixture(t, s.Store, tn, i, now.Add(-26*time.Hour))
			if err := s.Connections().Create(t.Context(), &store.Connection{TenantID: tn.ID, ID: fmt.Sprint(i), Name: fmt.Sprint(i), Strategy: "oidc", Extra: map[string]any{"icon_url": u}}); err != nil {
				t.Fatal(err)
			}
		}
		iconFixture(t, s.Store, tn, 100, now.Add(-25*time.Hour))
	}
	n, err := Sweep(t.Context(), s, now)
	if err != nil || n != 5 {
		t.Fatalf("sweep=%d %v", n, err)
	}
	for _, tn := range tenants {
		for i := 0; i < 50; i++ {
			assertIcon(t, s.Store, tn, fmt.Sprintf("https://%s/u/icons/%064x.png", tn.CanonicalHost, i), true)
		}
		assertIcon(t, s.Store, tn, fmt.Sprintf("https://%s/u/icons/%064x.png", tn.CanonicalHost, 100), false)
		if s.lists[tn.ID] != 1 {
			t.Errorf("tenant %s connection lists=%d, want 1", tn.ID, s.lists[tn.ID])
		}
	}
	for _, limit := range s.limits {
		if limit > 100 {
			t.Errorf("icon page limit=%d, want <=100", limit)
		}
	}
	if len(s.limits) != 3 {
		t.Errorf("icon page calls=%d, want 3", len(s.limits))
	}
}

func TestSweepIconOrphanDoesNotStopCleanup(t *testing.T) {
	s := memory.New()
	tn := &store.Tenant{ID: "live", Name: "live", CanonicalHost: "live.example"}
	if err := s.Tenants().Create(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	// A plugin may retain an icon even after its owning tenant has disappeared.
	orphan := &store.Tenant{ID: "deleted", CanonicalHost: "deleted.example"}
	orphanURL := iconFixture(t, s, orphan, 1, now.Add(-26*time.Hour))
	unused := iconFixture(t, s, tn, 2, now.Add(-25*time.Hour))
	n, err := Sweep(t.Context(), s, now)
	if err != nil || n != 2 {
		t.Fatalf("sweep=%d %v", n, err)
	}
	assertIcon(t, s, orphan, orphanURL, false)
	assertIcon(t, s, tn, unused, false)
}

type tenantLookupFailure struct {
	*memory.Store
	err error
}

func (s tenantLookupFailure) Tenants() store.Tenants {
	return failingTenantLookup{s.Store.Tenants(), s.err}
}

type failingTenantLookup struct {
	store.Tenants
	err error
}

func (r failingTenantLookup) Get(context.Context, string) (*store.Tenant, error) { return nil, r.err }
func TestSweepIconTenantLookupFailurePreservesRows(t *testing.T) {
	s := memory.New()
	tn := &store.Tenant{ID: "t", CanonicalHost: "t.example"}
	now := time.Now().UTC()
	u := iconFixture(t, s, tn, 1, now.Add(-25*time.Hour))
	failure := errors.New("tenant lookup failed")
	n, err := Sweep(t.Context(), tenantLookupFailure{s, failure}, now)
	if n != 0 || !errors.Is(err, failure) {
		t.Fatalf("sweep=%d %v", n, err)
	}
	assertIcon(t, s, tn, u, true)
}
