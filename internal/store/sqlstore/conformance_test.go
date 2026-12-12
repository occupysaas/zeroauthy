package sqlstore

import (
	"context"
	"reflect"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/pkg/storetest"
)

var _ store.Store = (*Store)(nil)

func TestConformance(t *testing.T) {
	for name, fresh := range dialectsUnderTest(t) {
		t.Run(name, func(t *testing.T) {
			// A regression must fail here, never show up as a silent SKIP of
			// the ClientCredentials suite.
			if !store.ClientCredentialsAvailable(context.Background(), fresh(t)) {
				t.Fatal("SQL store must report client credentials available")
			}
			storetest.Run(t, func(t *testing.T) store.Store { return fresh(t) })
		})
	}
}

// MySQL reports changed rows unless clientFoundRows is set; an Update that
// writes identical values must still succeed.
func TestUsersUpdateUnchangedTwice(t *testing.T) {
	ctx := context.Background()
	for name, fresh := range dialectsUnderTest(t) {
		t.Run(name, func(t *testing.T) {
			s := fresh(t)
			u := &store.User{TenantID: "ten_a", UserID: "auth0|u1", Email: "a@example.test",
				Identities: []store.Identity{{Connection: "Database", Provider: "auth0", UserID: "u1"}}}
			if err := s.Users().Create(ctx, u); err != nil {
				t.Fatal(err)
			}
			for i := range 2 {
				if err := s.Users().Update(ctx, u); err != nil {
					t.Fatalf("Update #%d: %v", i+1, err)
				}
			}
			got, err := s.Users().Get(ctx, u.TenantID, u.UserID)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, u) {
				t.Fatalf("got %+v, want %+v", got, u)
			}
		})
	}
}

// TestConformanceWithReplica runs the store contract with a "replica" that
// is the primary database itself and every allow-listed read routed to it:
// routing must not change behavior (Review Focus: replica_dsn pointing at
// the primary).
func TestConformanceWithReplica(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			storetest.Run(t, func(t *testing.T) store.Store {
				dsn := mk(t)
				mustOpen(t, dsn).Close()
				s, err := OpenWith(context.Background(), dsn, Options{ReplicaDSN: dsn, noMonitor: true})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				s.forceReplicaReads = true
				s.setReplicaUsableForTest(true)
				return s
			})
		})
	}
}
