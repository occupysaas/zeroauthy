package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Options configures OpenWith. The zero value is what Open uses.
type Options struct {
	// MaxOpenConns is the pool size of the primary and, separately, of the
	// replica; 0 means 20. SQLite always uses one connection.
	MaxOpenConns int
	// ReplicaDSN is an optional read replica of a PostgreSQL or MySQL
	// primary, with the same scheme family.
	ReplicaDSN string
	// ReplicaMaxLag skips the replica while its lag exceeds this; 0 means 2s.
	ReplicaMaxLag time.Duration
	// InstanceID names this server's heartbeat row; empty means random.
	InstanceID string

	// Logger receives replica health transitions; nil means slog.Default().
	Logger *slog.Logger

	// Test hooks: monitor tick (default 500ms) and schema check every n
	// ticks (default 60, so 30s).
	interval    time.Duration
	schemaEvery int
	noMonitor   bool // tests that set the replica state by hand
}

// errReplicaDriver means a replica was configured for a driver that cannot
// have one, or with a different driver than the primary.
var errReplicaDriver = errors.New("sqlstore: storage.replica_dsn needs a PostgreSQL or MySQL storage.dsn with the same driver")

// replicaReadTimeout bounds one single-row replica read; on timeout the
// read is retried on the primary.
const replicaReadTimeout = time.Second

// replicaQueryTimeout bounds one multi-row replica read, rows included, so a
// replica that stops answering (a blackholed connection, a standby query
// waiting behind replayed locks) cannot hold a request; on timeout the read
// is retried on the primary. A variable for tests.
var replicaQueryTimeout = 5 * time.Second

// replicaState is the health of the replica, shared by the pool Store.
type replicaState struct {
	healthy  atomic.Bool  // reachable at the last attempt
	beatOK   atomic.Bool  // own heartbeat row found on the replica
	lagOK    atomic.Bool  // last measured lag within bounds
	schemaOK atomic.Bool  // replica schema not behind the primary
	lagMS    atomic.Int64 // last measured lag
	checked  atomic.Bool  // the monitor has completed a check; logs wait for it
	maxLag   time.Duration

	mu     sync.Mutex
	reason string // why the replica is skipped; "" when usable
	log    *slog.Logger
}

func newReplicaState(maxLag time.Duration) *replicaState {
	if maxLag <= 0 {
		maxLag = 2 * time.Second
	}
	return &replicaState{maxLag: maxLag, log: slog.Default(), reason: "starting"}
}

// usable reports whether reads may go to the replica now.
func (r *replicaState) usable() bool {
	return r != nil && r.healthy.Load() && r.beatOK.Load() && r.lagOK.Load() && r.schemaOK.Load()
}

// markDown records a connection failure on the replica.
func (r *replicaState) markDown() {
	r.healthy.Store(false)
	r.update()
}

// update logs a transition between usable and skipped, once per change,
// with the reason. It never logs the DSN.
func (r *replicaState) update() {
	reason := ""
	switch {
	case !r.healthy.Load():
		reason = "unreachable"
	case !r.schemaOK.Load():
		reason = "schema"
	case !r.beatOK.Load():
		reason = "heartbeat"
	case !r.lagOK.Load():
		reason = "lag"
	}
	r.setReason(reason)
}

func (r *replicaState) setReason(reason string) {
	if !r.checked.Load() {
		return
	}
	r.mu.Lock()
	prev := r.reason
	r.reason = reason
	r.mu.Unlock()
	switch {
	case prev == reason:
	case reason == "":
		r.log.Info("storage: read replica healthy; serving replica reads", "lag_ms", r.lagMS.Load())
	default:
		r.log.Warn("storage: read replica skipped; reads use the primary", "reason", reason, "lag_ms", r.lagMS.Load())
	}
}

// setReplicaUsableForTest forces the replica usable or not, for tests
// without real replication.
func (s *Store) setReplicaUsableForTest(ok bool) {
	s.rs.checked.Store(true)
	s.rs.healthy.Store(ok)
	s.rs.beatOK.Store(ok)
	s.rs.lagOK.Store(ok)
	s.rs.schemaOK.Store(ok)
	s.rs.update()
}

// replicaFor returns the replica querier when this read may use it: the
// Store holds a usable replica, is not inside a transaction, and ctx opted
// in with store.WithReplicaReads.
func (s *Store) replicaFor(ctx context.Context) querier {
	if s.tx != nil || s.rq == nil || !s.rs.usable() || !(s.forceReplicaReads || store.ReplicaReadsAllowed(ctx)) {
		return nil
	}
	return s.rq
}

// eachFn runs a multi-row read and calls each for every row; reset clears
// what each gathered, before a re-run. It is queryEach or readEach.
type eachFn func(ctx context.Context, reset func(), each func(*sql.Rows) error, q string, args ...any) error

// rowError marks an error returned by an each callback, so that it is never
// taken for a replica failure.
type rowError struct{ err error }

func (e rowError) Error() string { return e.err.Error() }
func (e rowError) Unwrap() error { return e.err }

// eachRow runs q on qr and calls each for every row.
func eachRow(ctx context.Context, qr querier, q string, args []any, each func(*sql.Rows) error) error {
	rows, err := qr.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := each(rows); err != nil {
			return rowError{err}
		}
	}
	return rows.Err()
}

// queryEach is the primary-only eachFn.
func (s *Store) queryEach(ctx context.Context, _ func(), each func(*sql.Rows) error, q string, args ...any) error {
	if err := s.usable(); err != nil {
		return err
	}
	err := eachRow(ctx, s.q, s.d.rebind(q), args, each)
	if re, ok := err.(rowError); ok {
		return re.err
	}
	return err
}

// readEach is queryEach for allow-listed reads (replica_allowlist.go): it
// may run on the replica, bounded by replicaQueryTimeout for the query and
// its rows. When the replica fails or times out, before or while the rows
// are read, reset is called and the read re-runs on the primary; a
// connection failure also marks the replica down. Statement errors and
// errors from each are returned.
func (s *Store) readEach(ctx context.Context, reset func(), each func(*sql.Rows) error, q string, args ...any) error {
	if rq := s.replicaFor(ctx); rq != nil {
		rctx, cancel := context.WithTimeout(ctx, replicaQueryTimeout)
		err := eachRow(rctx, rq, s.d.rebind(q), args, each)
		timedOut := errors.Is(rctx.Err(), context.DeadlineExceeded)
		cancel()
		if err == nil {
			return nil
		}
		if re, ok := err.(rowError); ok && !timedOut {
			return re.err
		}
		fb, down := replicaFallback(ctx, err)
		if timedOut && ctx.Err() == nil {
			fb, down = true, false // a slow statement, not a failed replica
		}
		if !fb {
			return err
		}
		if down {
			s.rs.markDown()
		}
		if reset != nil {
			reset()
		}
	}
	return s.queryEach(ctx, nil, each, q, args...)
}

// readRow is queryRow for allow-listed reads: it may run on the replica.
// When the replica has no such row (it may lag behind a fresh insert), is
// unreachable or times out, Scan re-runs the read on the primary.
func (s *Store) readRow(ctx context.Context, q string, args ...any) row {
	rq := s.replicaFor(ctx)
	if rq == nil {
		return s.queryRow(ctx, q, args...)
	}
	rctx, cancel := context.WithTimeout(ctx, replicaReadTimeout)
	return row{
		r:      rq.QueryRowContext(rctx, s.d.rebind(q), args...),
		cancel: cancel,
		fallback: func(err error) (row, bool) {
			fb, down := replicaFallback(ctx, err)
			if errors.Is(err, sql.ErrNoRows) || errors.Is(rctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				fb, down = true, false // lagging row, or a slow statement rather than a failed replica
			}
			if !fb {
				return row{}, false
			}
			if down {
				s.rs.markDown()
			}
			return s.queryRow(ctx, q, args...), true
		},
	}
}

// replicaFallback classifies a replica error: fallback means re-run the
// read on the primary; down means the replica itself failed (connection,
// timeout, shutdown) rather than this one statement. A cancelled caller
// context is neither.
func replicaFallback(ctx context.Context, err error) (fallback, down bool) {
	if ctx.Err() != nil {
		return false, false
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, mysql.ErrInvalidConn) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, net.ErrClosed) || err.Error() == "sql: database is closed" {
		return true, true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true, true
	}
	var ce *pgconn.ConnectError
	if errors.As(err, &ce) || pgconn.Timeout(err) {
		return true, true
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch {
		case len(pe.Code) == 5 && pe.Code[:2] == "08", pe.Code == "57P01", pe.Code == "57P02", pe.Code == "57P03":
			return true, true // connection exception, admin shutdown, crash, cannot connect now
		case pe.Code == "40001":
			return true, false // hot standby: canceled by a conflict with recovery
		}
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		switch me.Number {
		case 1040, 1053, 1077, 1129, 1130, 1152, 1158, 1159, 1160, 1161, 1184, 1203:
			return true, true // too many connections, shutdown, host blocked, aborted or broken connection
		}
	}
	return false, false
}

// openPool opens a database/sql pool for a parsed dialect with the pool
// size of o, and pings it.
func openPool(ctx context.Context, d dialect, native string, maxOpen int) (*sql.DB, error) {
	db, err := sql.Open(d.driver, native)
	if err != nil {
		return nil, err
	}
	if d.name == "sqlite" {
		db.SetMaxOpenConns(1)
	} else {
		if maxOpen <= 0 {
			maxOpen = 20
		}
		db.SetMaxOpenConns(maxOpen)
		db.SetConnMaxIdleTime(5 * time.Minute)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlstore: connect %s: %w", d.name, err)
	}
	return db, nil
}

// attachReplica opens the replica pool and starts its monitor. The replica
// serves reads only after the monitor has seen this server's heartbeat on
// it with lag in bounds and its schema not behind the primary. Failing to
// connect is not an error: the monitor keeps trying.
func (s *Store) attachReplica(ctx context.Context, d dialect, native string, o Options) {
	s.rs = newReplicaState(o.ReplicaMaxLag)
	if o.Logger != nil {
		s.rs.log = o.Logger
	}
	db, err := sql.Open(d.driver, native)
	if err != nil {
		s.rs.update()
		return
	}
	maxOpen := o.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 20
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetConnMaxIdleTime(5 * time.Minute)
	s.replica, s.rq = db, db
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s.rs.healthy.Store(db.PingContext(pctx) == nil)
	s.rs.update()

	if o.noMonitor {
		return
	}
	id := o.InstanceID
	if id == "" {
		id = randomInstanceID()
	}
	interval, schemaEvery := o.interval, o.schemaEvery
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	if schemaEvery <= 0 {
		schemaEvery = 60
	}
	mctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.stopReplica = func() { stop(); <-done }
	go func() {
		defer close(done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for n := 0; ; n++ {
			s.replicaTick(mctx, id, n%schemaEvery == 0, n%120 == 0)
			select {
			case <-mctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// replicaTick writes this server's heartbeat on the primary, reads it back
// from the replica to measure lag, and on schedule checks the replica's
// schema and prunes stale heartbeat rows.
func (s *Store) replicaTick(ctx context.Context, id string, checkSchema, prune bool) {
	tctx, cancel := context.WithTimeout(ctx, replicaReadTimeout)
	defer cancel()
	now := time.Now()
	up := "INSERT INTO replica_heartbeats (instance_id, beat_ms) VALUES (?, ?) ON CONFLICT (instance_id) DO UPDATE SET beat_ms = excluded.beat_ms"
	if s.d.name == "mysql" {
		up = "INSERT INTO replica_heartbeats (instance_id, beat_ms) VALUES (?, ?) ON DUPLICATE KEY UPDATE beat_ms = VALUES(beat_ms)"
	}
	_, _ = s.db.ExecContext(tctx, s.d.rebind(up), id, now.UnixMilli())

	var beat int64
	err := s.replica.QueryRowContext(tctx, s.d.rebind("SELECT beat_ms FROM replica_heartbeats WHERE instance_id = ?"), id).Scan(&beat)
	switch {
	case err == nil:
		lag := max(time.Since(time.UnixMilli(beat)), 0)
		s.rs.lagMS.Store(lag.Milliseconds())
		s.rs.healthy.Store(true)
		s.rs.beatOK.Store(true)
		s.rs.lagOK.Store(lag <= s.rs.maxLag)
	case ctx.Err() != nil:
		return
	default:
		if _, down := replicaFallback(ctx, err); down {
			s.rs.healthy.Store(false)
		} else {
			// Reachable, but no row yet (not replicated, or the table is
			// not migrated yet): unknown lag.
			s.rs.healthy.Store(true)
			s.rs.beatOK.Store(false)
		}
	}
	if checkSchema && s.rs.healthy.Load() {
		pv, perr := s.SchemaVersion(tctx)
		rv, rerr := (&Store{db: s.replica, q: s.replica, d: s.d}).SchemaVersion(tctx)
		if perr == nil && rerr == nil {
			s.rs.schemaOK.Store(rv >= pv)
		}
	}
	if prune {
		s.pruneHeartbeats(tctx)
	}
	s.rs.checked.Store(true)
	s.rs.update()
}

// pruneHeartbeats deletes heartbeat rows of servers gone for an hour.
func (s *Store) pruneHeartbeats(ctx context.Context) {
	_, _ = s.db.ExecContext(ctx, s.d.rebind("DELETE FROM replica_heartbeats WHERE beat_ms < ?"), time.Now().Add(-time.Hour).UnixMilli())
}

func randomInstanceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
