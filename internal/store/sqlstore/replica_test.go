package sqlstore

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// serverDialects returns the fresh-DSN constructors for PostgreSQL and
// MySQL only: SQLite cannot have a replica.
func serverDialects(t *testing.T) map[string]func(t *testing.T) string {
	out := dsnsUnderTest(t)
	delete(out, "sqlite")
	if len(out) == 0 {
		t.Skip("no server dialects (scripts/test-sql.sh sets ZA_TEST_POSTGRES_DSN and ZA_TEST_MYSQL_DSN)")
	}
	return out
}

// divergedPair opens a store whose primary is database A and whose
// "replica" is a separate database B with the same schema but different
// rows. It returns the store and a store on B for seeding the replica.
func divergedPair(t *testing.T, mk func(t *testing.T) string) (*Store, *Store) {
	t.Helper()
	a, b := mk(t), mk(t)
	mustOpen(t, a).Close()
	rep := mustOpen(t, b)
	s, err := OpenWith(context.Background(), a, Options{ReplicaDSN: b})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	s.setReplicaUsableForTest(true)
	return s, rep
}

// seedTenant creates tenant id named name on st.
func seedTenant(t *testing.T, st *Store, id, name string) {
	t.Helper()
	if err := st.Tenants().Create(context.Background(), &store.Tenant{ID: id, Name: name}); err != nil {
		t.Fatal(err)
	}
}

// probeName reads tenant id's name through the replica-capable path.
func probeName(t *testing.T, ctx context.Context, s *Store, id string) string {
	t.Helper()
	var name string
	if err := s.readRow(ctx, "SELECT name FROM tenants WHERE id = ?", id).Scan(&name); err != nil {
		t.Fatalf("probe %s: %v", id, err)
	}
	return name
}

func TestReplicaReadRequiresOptIn(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, rep := divergedPair(t, mk)
			seedTenant(t, s, "t1", "primary")
			seedTenant(t, rep, "t1", "replica")
			ctx := context.Background()
			if got := probeName(t, ctx, s, "t1"); got != "primary" {
				t.Fatalf("without opt-in got %q", got)
			}
			if got := probeName(t, store.WithReplicaReads(ctx), s, "t1"); got != "replica" {
				t.Fatalf("with opt-in got %q", got)
			}
		})
	}
}

func TestReplicaNeverInTx(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, rep := divergedPair(t, mk)
			seedTenant(t, s, "t1", "primary")
			seedTenant(t, rep, "t1", "replica")
			ctx := store.WithReplicaReads(context.Background())
			err := s.WithTx(ctx, func(tx store.Store) error {
				if got := probeName(t, ctx, tx.(*Store), "t1"); got != "primary" {
					t.Errorf("in tx got %q", got)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReplicaNotFoundFallsBack(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, _ := divergedPair(t, mk)
			seedTenant(t, s, "t2", "only-primary")
			if got := probeName(t, store.WithReplicaReads(context.Background()), s, "t2"); got != "only-primary" {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestReplicaUnusableUsesPrimary(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, rep := divergedPair(t, mk)
			seedTenant(t, s, "t1", "primary")
			seedTenant(t, rep, "t1", "replica")
			s.setReplicaUsableForTest(false)
			if got := probeName(t, store.WithReplicaReads(context.Background()), s, "t1"); got != "primary" {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestReplicaConnErrorFallsBack(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, rep := divergedPair(t, mk)
			seedTenant(t, s, "t1", "primary")
			seedTenant(t, rep, "t1", "replica")
			_ = s.replica.Close()
			ctx := store.WithReplicaReads(context.Background())
			if got := probeName(t, ctx, s, "t1"); got != "primary" {
				t.Fatalf("row read got %q", got)
			}
			if s.rs.usable() {
				t.Fatal("replica still usable after a connection error")
			}
			s.setReplicaUsableForTest(true)
			rows, err := s.readQuery(ctx, "SELECT name FROM tenants WHERE id = ?", "t1")
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var got string
			if !rows.Next() || rows.Scan(&got) != nil || got != "primary" {
				t.Fatalf("query read got %q (%v)", got, rows.Err())
			}
		})
	}
}

func TestReplicaQueryErrorReturned(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, _ := divergedPair(t, mk)
			ctx := store.WithReplicaReads(context.Background())
			if _, err := s.readQuery(ctx, "SELECT no_such_column FROM tenants"); err == nil {
				t.Fatal("bad query succeeded")
			}
			if !s.rs.usable() {
				t.Fatal("a query error marked the replica down")
			}
		})
	}
}

func TestOpenWithPoolSize(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			a := mk(t)
			mustOpen(t, a).Close()
			s, err := OpenWith(context.Background(), a, Options{MaxOpenConns: 7, ReplicaDSN: a})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if n := s.db.Stats().MaxOpenConnections; n != 7 {
				t.Fatalf("primary pool = %d", n)
			}
			if n := s.replica.Stats().MaxOpenConnections; n != 7 {
				t.Fatalf("replica pool = %d", n)
			}
			d, err := Open(context.Background(), a)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if n := d.db.Stats().MaxOpenConnections; n != 20 {
				t.Fatalf("default pool = %d", n)
			}
		})
	}
	s, err := OpenWith(context.Background(), "sqlite://"+t.TempDir()+"/z.db", Options{MaxOpenConns: 50})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n := s.db.Stats().MaxOpenConnections; n != 1 {
		t.Fatalf("sqlite pool = %d", n)
	}
}

func TestOpenWithBadReplicaDSN(t *testing.T) {
	const pw = "hunter2-secret"
	_, err := OpenWith(context.Background(), "sqlite://"+t.TempDir()+"/z.db", Options{ReplicaDSN: "mysql://u:" + pw + "@[bad/z"})
	if err == nil {
		t.Fatal("bad replica DSN accepted")
	}
	if strings.Contains(err.Error(), pw) {
		t.Fatalf("error quotes the password: %v", err)
	}
	_, err = OpenWith(context.Background(), "sqlite://"+t.TempDir()+"/z.db", Options{ReplicaDSN: "sqlite://" + t.TempDir() + "/r.db"})
	if !errors.Is(err, errReplicaDriver) {
		t.Fatalf("sqlite replica: %v", err)
	}
}
