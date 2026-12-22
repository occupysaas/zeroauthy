package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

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
	s, err := OpenWith(context.Background(), a, Options{ReplicaDSN: b, noMonitor: true})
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
			var got []string
			err := s.readEach(ctx, func() { got = nil }, func(rows *sql.Rows) error {
				var name string
				err := rows.Scan(&name)
				got = append(got, name)
				return err
			}, "SELECT name FROM tenants WHERE id = ?", "t1")
			if err != nil || len(got) != 1 || got[0] != "primary" {
				t.Fatalf("query read got %q (%v)", got, err)
			}
		})
	}
}

func TestReplicaQueryErrorReturned(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, _ := divergedPair(t, mk)
			ctx := store.WithReplicaReads(context.Background())
			if err := s.readEach(ctx, nil, func(*sql.Rows) error { return nil }, "SELECT no_such_column FROM tenants"); err == nil {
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

// logBuf collects slog records for assertions.
type logBuf struct {
	mu   sync.Mutex
	recs []string
}

func (b *logBuf) Enabled(context.Context, slog.Level) bool { return true }
func (b *logBuf) Handle(_ context.Context, r slog.Record) error {
	var sb strings.Builder
	sb.WriteString(r.Level.String() + " " + r.Message)
	r.Attrs(func(a slog.Attr) bool { sb.WriteString(" " + a.String()); return true })
	b.mu.Lock()
	b.recs = append(b.recs, sb.String())
	b.mu.Unlock()
	return nil
}
func (b *logBuf) WithAttrs([]slog.Attr) slog.Handler { return b }
func (b *logBuf) WithGroup(string) slog.Handler      { return b }
func (b *logBuf) count(sub string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, r := range b.recs {
		if strings.Contains(r, sub) {
			n++
		}
	}
	return n
}
func (b *logBuf) all() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.recs, "\n")
}

// monitored opens primary A with "replica" B (separate databases, no real
// replication) and a fast monitor. The test plays replication by writing
// B's heartbeat row itself.
func monitored(t *testing.T, mk func(t *testing.T) string, maxLag time.Duration) (*Store, *Store, *logBuf) {
	t.Helper()
	a, b := mk(t), mk(t)
	mustOpen(t, a).Close()
	rep := mustOpen(t, b)
	logs := &logBuf{}
	s, err := OpenWith(context.Background(), a, Options{ReplicaDSN: b, ReplicaMaxLag: maxLag, InstanceID: "inst-1",
		interval: 20 * time.Millisecond, schemaEvery: 2, Logger: slog.New(logs)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, rep, logs
}

func setBeat(t *testing.T, rep *Store, at time.Time) {
	t.Helper()
	ctx := context.Background()
	if _, err := rep.db.ExecContext(ctx, rep.d.rebind("DELETE FROM replica_heartbeats WHERE instance_id = ?"), "inst-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := rep.db.ExecContext(ctx, rep.d.rebind("INSERT INTO replica_heartbeats (instance_id, beat_ms) VALUES (?, ?)"), "inst-1", at.UnixMilli()); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitLogged waits until sub has been logged n times, then lets the
// monitor tick a few more times and checks it was not logged again. The
// monitor logs a transition just after the state flags change, so a test
// that saw usable() change must wait for the log line too.
func waitLogged(t *testing.T, logs *logBuf, sub string, n int) {
	t.Helper()
	waitFor(t, fmt.Sprintf("%d log lines with %q", n, sub), func() bool { return logs.count(sub) >= n })
	time.Sleep(100 * time.Millisecond) // several more ticks
	if got := logs.count(sub); got != n {
		t.Fatalf("%q logged %d times, want %d:\n%s", sub, got, n, logs.all())
	}
}

func TestReplicaHeartbeatRow(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, _, _ := monitored(t, mk, 2*time.Second)
			waitFor(t, "heartbeat row", func() bool {
				var ms int64
				err := s.db.QueryRow(s.d.rebind("SELECT beat_ms FROM replica_heartbeats WHERE instance_id = ?"), "inst-1").Scan(&ms)
				return err == nil && time.Since(time.UnixMilli(ms)) < time.Second
			})
		})
	}
}

func TestReplicaLagSkips(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, rep, logs := monitored(t, mk, 2*time.Second)
			setBeat(t, rep, time.Now())
			waitFor(t, "usable", s.rs.usable)
			setBeat(t, rep, time.Now().Add(-3*time.Second))
			waitFor(t, "skipped for lag", func() bool { return !s.rs.usable() })
			waitLogged(t, logs, "reason=lag", 1)
			setBeat(t, rep, time.Now().Add(time.Second))
			waitFor(t, "usable again", s.rs.usable)
			waitLogged(t, logs, "read replica healthy", 2)
		})
	}
}

func TestReplicaSchemaBehind(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, rep, logs := monitored(t, mk, 2*time.Second)
			setBeat(t, rep, time.Now().Add(time.Hour))
			waitFor(t, "usable", s.rs.usable)
			var top int64
			if err := rep.db.QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&top); err != nil {
				t.Fatal(err)
			}
			if _, err := rep.db.Exec(rep.d.rebind("UPDATE schema_migrations SET version = -1 WHERE version = ?"), top); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "skipped for schema", func() bool { return !s.rs.usable() })
			waitLogged(t, logs, "reason=schema", 1)
			if _, err := rep.db.Exec(rep.d.rebind("UPDATE schema_migrations SET version = ? WHERE version = -1"), top); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "usable again", s.rs.usable)
		})
	}
}

func TestReplicaDownAtStartup(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			a := mk(t)
			mustOpen(t, a).Close()
			const pw = "closed-port-secret"
			dead := "postgres://u:" + pw + "@127.0.0.1:1/z?sslmode=disable&connect_timeout=1"
			if name == "mysql" {
				dead = "mysql://u:" + pw + "@127.0.0.1:1/z?timeout=1s"
			}
			logs := &logBuf{}
			s, err := OpenWith(context.Background(), a, Options{ReplicaDSN: dead, interval: 20 * time.Millisecond, Logger: slog.New(logs)})
			if err != nil {
				t.Fatalf("OpenWith with a dead replica: %v", err)
			}
			defer s.Close()
			if s.rs.usable() {
				t.Fatal("dead replica usable")
			}
			waitLogged(t, logs, "reason=unreachable", 1)
			if strings.Contains(logs.all(), pw) {
				t.Fatal("log quotes the DSN")
			}
			seedTenant(t, s, "t1", "primary")
			if got := probeName(t, store.WithReplicaReads(context.Background()), s, "t1"); got != "primary" {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestHeartbeatPrune(t *testing.T) {
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			s, _, _ := monitored(t, mk, 2*time.Second)
			ins := s.d.rebind("INSERT INTO replica_heartbeats (instance_id, beat_ms) VALUES (?, ?)")
			if _, err := s.db.Exec(ins, "old", time.Now().Add(-2*time.Hour).UnixMilli()); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(ins, "recent", time.Now().Add(-10*time.Minute).UnixMilli()); err != nil {
				t.Fatal(err)
			}
			s.pruneHeartbeats(context.Background())
			var n int
			if err := s.db.QueryRow("SELECT COUNT(*) FROM replica_heartbeats WHERE instance_id IN ('old','recent')").Scan(&n); err != nil || n != 1 {
				t.Fatalf("rows left = %d (%v)", n, err)
			}
		})
	}
}

func TestMigration66AllDrivers(t *testing.T) {
	for name, mk := range dialectsUnderTest(t) {
		t.Run(name, func(t *testing.T) {
			s := mk(t)
			if s.LatestVersion() != 67 {
				t.Fatalf("LatestVersion = %d", s.LatestVersion())
			}
			if _, err := s.db.Exec(s.d.rebind("INSERT INTO replica_heartbeats (instance_id, beat_ms) VALUES (?, ?)"), "x", 1); err != nil {
				t.Fatal(err)
			}
		})
	}
}
