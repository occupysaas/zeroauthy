package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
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
}

// errReplicaDriver means a replica was configured for a driver that cannot
// have one, or with a different driver than the primary.
var errReplicaDriver = errors.New("sqlstore: storage.replica_dsn needs a PostgreSQL or MySQL storage.dsn with the same driver")

// replicaReadTimeout bounds one single-row replica read; on timeout the
// read is retried on the primary.
const replicaReadTimeout = time.Second

// replicaState is the health of the replica, shared by the pool Store.
type replicaState struct {
	healthy  atomic.Bool  // reachable at the last attempt
	lagOK    atomic.Bool  // last measured lag within bounds
	schemaOK atomic.Bool  // replica schema not behind the primary
	lagMS    atomic.Int64 // last measured lag
	maxLag   time.Duration

	mu     sync.Mutex
	reason string // why the replica is skipped; "" when usable
	log    *slog.Logger
}

func newReplicaState(maxLag time.Duration) *replicaState {
	if maxLag <= 0 {
		maxLag = 2 * time.Second
	}
	return &replicaState{maxLag: maxLag, log: slog.Default()}
}

// usable reports whether reads may go to the replica now.
func (r *replicaState) usable() bool {
	return r != nil && r.healthy.Load() && r.lagOK.Load() && r.schemaOK.Load()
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
	case !r.lagOK.Load():
		reason = "lag"
	}
	r.setReason(reason)
}

func (r *replicaState) setReason(reason string) {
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
	s.rs.healthy.Store(ok)
	s.rs.lagOK.Store(ok)
	s.rs.schemaOK.Store(ok)
	s.rs.update()
}

// replicaFor returns the replica querier when this read may use it: the
// Store holds a usable replica, is not inside a transaction, and ctx opted
// in with store.WithReplicaReads.
func (s *Store) replicaFor(ctx context.Context) querier {
	if s.tx != nil || s.rq == nil || !s.rs.usable() || !store.ReplicaReadsAllowed(ctx) {
		return nil
	}
	return s.rq
}

// readQuery is query for allow-listed reads (replica_allowlist.go): it may
// run on the replica. A connection error there marks the replica down and
// re-runs the query on the primary; other errors are returned. Errors met
// while iterating the rows are returned as they are.
func (s *Store) readQuery(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	rq := s.replicaFor(ctx)
	if rq == nil {
		return s.query(ctx, q, args...)
	}
	rows, err := rq.QueryContext(ctx, s.d.rebind(q), args...)
	if err == nil {
		return rows, nil
	}
	if fallback, down := replicaFallback(ctx, err); fallback {
		if down {
			s.rs.markDown()
		}
		return s.query(ctx, q, args...)
	}
	return nil, err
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
			if errors.Is(err, sql.ErrNoRows) {
				fb, down = true, false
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

// attachReplica opens the replica pool and starts its monitor. Failing to
// connect leaves the replica marked unreachable; the monitor keeps trying.
func (s *Store) attachReplica(ctx context.Context, d dialect, native string, o Options) {
	s.rs = newReplicaState(o.ReplicaMaxLag)
	s.rs.schemaOK.Store(true)
	s.rs.lagOK.Store(true)
	db, err := sql.Open(d.driver, native)
	if err != nil {
		s.rs.log.Warn("storage: read replica cannot be opened; reads use the primary", "reason", "unreachable")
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
	if err := db.PingContext(pctx); err != nil {
		s.rs.markDown()
		return
	}
	s.rs.healthy.Store(true)
	s.rs.update()
}
