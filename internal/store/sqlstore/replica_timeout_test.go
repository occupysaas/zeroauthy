package sqlstore

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/testutil/wallclock"
)

// slowReplicaPair opens two SQLite databases, a primary and a stand-in
// replica, each with a probe table (rows t1 and t2 named after the side) and
// a view "slow". On the primary slow answers at once; on the replica it
// counts for a very long time, as a standby query does while it waits behind
// replayed locks or on a blackholed connection.
func slowReplicaPair(t *testing.T) *Store {
	t.Helper()
	open := func(side, view string) *Store {
		s := mustOpenRaw(t, "sqlite://"+filepath.Join(t.TempDir(), side+".db"))
		for _, q := range []string{
			`CREATE TABLE probe (id TEXT PRIMARY KEY, name TEXT)`,
			`INSERT INTO probe VALUES ('t1', '` + side + `'), ('t2', '` + side + `')`,
			`CREATE VIEW slow AS ` + view,
		} {
			if _, err := s.db.ExecContext(context.Background(), q); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	s := open("primary", `SELECT 0 AS n`)
	rep := open("replica", `WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 4000000000) SELECT count(*) AS n FROM c`)
	s.rq = rep.db
	s.rs = newReplicaState(0)
	s.setReplicaUsableForTest(true)
	return s
}

func shortQueryTimeout(t *testing.T) {
	old := replicaQueryTimeout
	replicaQueryTimeout = 200 * time.Millisecond
	t.Cleanup(func() { replicaQueryTimeout = old })
}

// A multi-row read stuck on the replica gives up after replicaQueryTimeout,
// re-runs on the primary, and leaves the replica's health to the monitor.
func TestReplicaQueryTimeoutFallsBack(t *testing.T) {
	shortQueryTimeout(t)
	s := slowReplicaPair(t)
	ctx := store.WithReplicaReads(context.Background())
	start := time.Now()
	var got []string
	err := s.readEach(ctx, func() { got = nil }, func(rows *sql.Rows) error {
		var name string
		err := rows.Scan(&name)
		got = append(got, name)
		return err
	}, `SELECT name FROM probe WHERE (SELECT n FROM slow) >= 0 ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"primary", "primary"}) {
		t.Fatalf("got %q, want both rows from the primary", got)
	}
	wallclock.Max(t, "replica read past replicaQueryTimeout", time.Since(start), 3*time.Second)
	if !s.rs.usable() {
		t.Fatal("a slow statement marked the replica down")
	}
}

// A replica that stalls after returning some rows: those rows are dropped
// (reset) and the whole read comes from the primary. Server dialects only:
// SQLite cannot interrupt a statement inside rows.Next, and cannot be a
// replica anyway.
func TestReplicaQueryTimeoutMidRowsResets(t *testing.T) {
	shortQueryTimeout(t)
	for name, mk := range serverDialects(t) {
		t.Run(name, func(t *testing.T) {
			a, b := mk(t), mk(t)
			s, err := OpenWith(context.Background(), a, Options{ReplicaDSN: b, noMonitor: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			s.setReplicaUsableForTest(true)
			sleep := `SELECT 1 AS n FROM (SELECT pg_sleep(30)) z`
			if name == "mysql" {
				sleep = `SELECT SLEEP(30) AS n`
			}
			for db, view := range map[*sql.DB]string{s.db: `SELECT 0 AS n`, s.replica: sleep} {
				side := "primary"
				if db == s.replica {
					side = "replica"
				}
				for _, q := range []string{
					`CREATE TABLE probe (id VARCHAR(8) PRIMARY KEY, name VARCHAR(16))`,
					`INSERT INTO probe VALUES ('t1', '` + side + `'), ('t2', '` + side + `')`,
					`CREATE VIEW slow AS ` + view,
				} {
					if _, err := db.ExecContext(context.Background(), q); err != nil {
						t.Fatal(err)
					}
				}
			}
			ctx := store.WithReplicaReads(context.Background())
			var got []string
			resets := 0
			err = s.readEach(ctx, func() { got = nil; resets++ }, func(rows *sql.Rows) error {
				var name string
				var n int64
				err := rows.Scan(&name, &n)
				got = append(got, name)
				return err
			}, `SELECT name, CASE WHEN id = 't2' THEN (SELECT n FROM slow) ELSE 0 END FROM probe ORDER BY id`)
			if err != nil {
				t.Fatal(err)
			}
			if resets != 1 || !slices.Equal(got, []string{"primary", "primary"}) {
				t.Fatalf("got %q after %d resets, want both rows from the primary after one reset", got, resets)
			}
			if !s.rs.usable() {
				t.Fatal("a slow statement marked the replica down")
			}
		})
	}
}

// A single-row read past replicaReadTimeout falls back without marking the
// replica down (a slow COUNT(*) on a large tenant is not a replica failure).
func TestReplicaRowTimeoutKeepsReplica(t *testing.T) {
	s := slowReplicaPair(t)
	ctx := store.WithReplicaReads(context.Background())
	var name string
	if err := s.readRow(ctx, `SELECT name FROM probe WHERE id = 't1' AND (SELECT n FROM slow) >= 0`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != "primary" {
		t.Fatalf("got %q, want the primary's row", name)
	}
	if !s.rs.usable() {
		t.Fatal("a slow statement marked the replica down")
	}
}

// A cancelled caller is not retried on the primary.
func TestReplicaQueryCallerCancelled(t *testing.T) {
	s := slowReplicaPair(t)
	ctx, cancel := context.WithTimeout(store.WithReplicaReads(context.Background()), 200*time.Millisecond)
	defer cancel()
	calls := 0
	err := s.readEach(ctx, func() { calls = -100 }, func(*sql.Rows) error { calls++; return nil },
		`SELECT name FROM probe WHERE (SELECT n FROM slow) >= 0`)
	if err == nil || calls != 0 {
		t.Fatalf("err %v, calls %d: a cancelled caller was served", err, calls)
	}
}
