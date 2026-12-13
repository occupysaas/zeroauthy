# Read replicas implementation record

Status: **implemented** 2026-12-12 on `plan-read-replicas-w1` (integration
branch; `plan-read-replicas` holds the spec, plan and Task 1), based on
`main` at `2be8e594`. Plan-branch CI: pending.

Plan: [read replicas](plans/2026-12-07-zeroauthy-read-replicas.md).
Spec: [read replicas and login load testing](specs/2026-12-07-zeroauthy-read-replicas-design.md).
Guide: [deployment → read replicas](../deployment.md#read-replicas).
Migration: 0066 (`replica_heartbeats`).

## Maintainer rulings

- 2026-12-07: approach A (opt-in, allow-listed replica reads inside the SQL
  store, PostgreSQL and MySQL).
- 2026-12-12: JMeter is for load testing in BlazeMeter only; performance
  tests don't run in CI or as local benchmarks. Task 9's local trial and
  `docs/performance.md` were dropped; `tests/load/run-trial.sh` stays as a
  smoke check of `login.jmx`. BlazeMeter runs are the maintainer's.

## What was built

1. Task 1: `storage.replica_dsn`, `replica_max_lag` (1s–1m, default 2s) and
   `max_open_conns`; the DSN is secret in config dumps and logs.
2. Tasks 2–4: an optional replica pool in `internal/store/sqlstore`; reads
   reach it only when the context opts in (`store.WithReplicaReads`) and
   the method is in the static allow-list (`replica_allowlist.go`, kept
   equal to the code by an AST test). A heartbeat monitor (500ms ticks)
   gates use on reachability, lag, its own heartbeat row and schema.
3. Task 5: opt-in at the login hot path (tenant by host, application,
   connection, API and hosted-page lookups), the token audience lookup,
   JWKS, and Management user and log search.
4. Task 6: wiring in `internal/app`; transport (TLS) checks on the replica.
5. Task 7: `make e2e-replicas` (real PostgreSQL and MySQL replication:
   fresh data, replay paused, recovery, reader stopped), in the CI matrix.
6. Task 8: `tests/load` (`login.jmx`, local podman stack, BlazeMeter steps).
7. Task 10: deployment, upgrading, threat model, changelog and
   configuration docs.

## Changes after the final review (2026-12-12)

An Opus review of the whole branch found no blockers; fixed:

- Multi-row replica reads had no timeout of their own (a standby query
  waiting behind replayed locks could hold a request for up to 30s).
  `readQuery` became `readEach` (a per-row callback): the query and its
  rows are bounded by 5s on the replica; a failure or timeout, also while
  reading rows (including PostgreSQL recovery-conflict cancels), resets
  what was gathered and re-runs the read on the primary.
- A replica statement hitting its own timeout (a slow `COUNT(*)`) marked
  the whole replica down; now it only falls back. Replica health stays the
  monitor's.
- `replica_max_lag` below 1s flapped (the monitor measures in 500ms
  ticks); the minimum is now 1s.
- Docs and threat model: tenant settings (including attack-protection
  settings and domains) and API token settings read with the replica and
  can lag; Management user search reads the replica; refresh-token use
  rechecks offline access on the primary (already pinned by
  `TestRefreshPolicyAtCommit`); reader endpoints and poolers keep the lag
  bound only when lag-aware.

Also during finishing: Task 7's suite had never been committed (it sat in
worker w2's worktree) and used `enabled_clients` on a connection PATCH,
which is create-only (D-0042); it now uses `PATCH /connections/{id}/clients`.
The load driver's JMeter logged a "CookieManager superseded" warning on
every sample; its synchronous log writes stalled every thread whenever the
disk was busy (gaps of 4–28s). The driver now raises that logger to ERROR.

Not changed (review nits): the E2E suite does not prove a read was served
by the replica while healthy (unit tests with `countingQuerier` and
`TestReplicaNotFoundFallsBack` do); `tenants.oneVia` may read the tenant row
and its domains from different sides when the row falls back.

## Verification
Local, 2026-12-12, on `49fe5fa2` plus docs (TMPDIR/GOTMPDIR on `/dev/shm`):

| Command | Exit | Result |
| --- | ---: | --- |
| `go test ./...` | 0 | 137 packages ok |
| `./scripts/test-sql.sh -timeout 20m -v -run 'Replica\|Allow\|Migration66\|Heartbeat\|OpenWith' ./internal/store/sqlstore` | 0 | PostgreSQL and MySQL: `TestConformanceWithReplica` (959s), allow-list, fallback, lag, schema, heartbeat, migration 0066 and the four new timeout tests passed, none skipped |
| `make e2e-replicas` | 0 | PostgreSQL and MySQL: login on fresh data, during lag, after recovery, replica stopped |
| `gofmt -l .` | 0 | empty |
| `govulncheck ./...` (via `go run`) | 3 | GO-2026-7051 in `golang.org/x/net` v0.63.0 (IDNA, reached from `federation/rules/googleapps.go`); already on `main`, not from this branch; fixed separately |

Not run locally: the full `./scripts/test-sql.sh` (the whole sqlstore suite
under `-race` exceeds go test's 10-minute default; the first attempt timed
out inside `TestConformance/mysql` with no failure) and `zizmor` (not
installed; the only workflow change adds `e2e-replicas` to a matrix). Both
run in plan-branch CI. No local load trial (maintainer ruling above).
