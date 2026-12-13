package tenant

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/testutil/replicaspy"
)

func TestResolverOptsIn(t *testing.T) {
	s := replicaspy.New(newTestStore(t))
	r := NewResolver(s.Tenants(), "example.test", false)
	_, _ = r.Resolve(context.Background(), "system.example.test")
	s.Check(t, "Tenants.GetByDomain", true)
	s.Check(t, "Tenants.GetByName", true)
	next := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if store.ReplicaReadsAllowed(req.Context()) {
			t.Error("resolver propagated replica reads to the handler")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	rec := httptest.NewRecorder()
	r.Middleware(next).ServeHTTP(rec, httptest.NewRequest("GET", "https://login.acme.test/", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("middleware status %d", rec.Code)
	}
	s.Check(t, "Tenants.GetByDomain", true)
}
