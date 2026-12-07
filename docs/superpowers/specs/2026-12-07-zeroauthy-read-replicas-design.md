# Read replicas and login load testing — design

Date: 2026-12-07. Approved approach: the maintainer chose "A" in the
conversation (opt-in reads, routed by hand inside the SQL store, PostgreSQL
and MySQL) and asked for a JMeter trial run now, with cloud (BlazeMeter)
runs on AWS, Google Cloud and Azure later. Calls marked *(Claude's call)*
were made under the 2026-11-29 delegation of rulings.

## Why

Enterprises evaluating zeroauthy want to know that it scales upwards and
outwards, and want load-test evidence for it. Today:

- Every zeroauthy server talks to one database through one pool of 20
  connections (`internal/store/sqlstore/sqlstore.go`, `Open`). Every
  request re-reads its tenant, client, connection and branding rows; there
  is almost no read cache. So the primary database carries every read and
  every write of every server.
- There is no load-test harness and no published throughput number.

A login is write-heavy (authorization transaction, session, code, the
user's last-login fields, a log entry, events) and those writes must go to
the primary. Read replicas take the configuration reads off it, which frees
capacity for those writes; they do not raise the write ceiling. Any number
we publish comes from a measured, reproducible run, never an estimate.

## Goals

1. **Optional read replica for PostgreSQL and MySQL.** One new setting,
   `storage.replica_dsn`. Without it nothing changes.
2. **Safe by construction.** A read goes to the replica only when (a) the
   store method is on an explicit allow-list and (b) the caller marked the
   request context as tolerant of replica lag. Everything else, including
   anything inside a transaction, reads the primary.
3. **Bounded staleness.** A lagging (`storage.replica_max_lag`, default
   2s), unreachable or schema-behind replica is skipped automatically;
   reads go to the primary until it recovers.
4. **Enforced allow-list.** A test fails when a method outside the
   allow-list reads the replica, or when a method on the never-replica list
   is added to the allow-list.
5. **A login load test.** A JMeter test plan committed to the repo, runnable
   locally in non-GUI mode now and uploadable unchanged to BlazeMeter later,
   that measures how many users can log in at the same time.
6. **A trial run.** A local podman setup (primary + replica, two zeroauthy
   servers behind a load balancer) and a recorded trial: with and without
   the replica, PostgreSQL and MySQL, published as a trial on stated
   hardware, not as a capacity claim.
7. Ship in the next release candidate and in 1.0.

## Non-goals

- Cloud runs (BlazeMeter, AWS, Google Cloud, Azure). The test plan is
  written so they need no changes; running them is a later decision.
- More than one replica, or replica load balancing. One `replica_dsn`; a
  pooler or DNS name (PgBouncer, ProxySQL, an RDS/Aurora reader endpoint)
  can spread it across several replicas. *(Claude's call: a list of DSNs
  adds health-tracking per host for little gain over a reader endpoint.)*
- Write scaling, sharding, Vitess, multi-primary.
- Replicas for SQLite, memory or gRPC storage plugins (a plugin can route
  reads itself). Setting `replica_dsn` with those drivers is a startup
  error.
- An in-process read cache. It would help single-database deployments too,
  but cross-server invalidation is a separate design.
- MariaDB.

## Anti-goals (failure even if it "works")

- A security decision made on stale data: a blocked user signs in, a used
  authorization code or refresh token is accepted, an MFA challenge or
  brute-force counter is read stale, a revoked session survives.
- A Management read-modify-write (`Get`, change, `Update`) that reads the
  replica and writes stale fields back.
- A "not found" caused by lag: a client or connection created a moment ago
  must work immediately.
- Any change in behavior when `replica_dsn` is unset.
- A published number that a reader cannot reproduce from the repo.

## Approaches considered

- **A. Allow-listed reads inside the SQL store, opted in per request
  (chosen).** Small, explicit, reviewable; same code for PostgreSQL and
  MySQL.
- **B. Route every SELECT to the replica.** Least code, but breaks
  read-after-write (codes, sessions, blocked users). Rejected.
- **C. A store wrapper sending chosen interface calls to a second store.**
  Would also cover plugins, but means two full store instances and makes
  "stay on the primary inside this request" harder. Plugins can already do
  this themselves. Rejected.

## Design

### Configuration

| Key | Env | Default | Meaning |
|---|---|---|---|
| `storage.replica_dsn` | `ZEROAUTHY_STORAGE__REPLICA_DSN` | — | Secret. Same scheme as `storage.dsn` (postgres/mysql only). |
| `storage.replica_max_lag` | `ZEROAUTHY_STORAGE__REPLICA_MAX_LAG` | `2s` | Skip the replica while its measured lag exceeds this. 100ms–1m. |
| `storage.max_open_conns` | `ZEROAUTHY_STORAGE__MAX_OPEN_CONNS` | `20` | Pool size for the primary and (separately) the replica. 1–1000. Ignored for SQLite (always 1). |

- `storage.max_open_conns` *(Claude's call)*: the fixed 20 will be the
  first bottleneck in the load test; making it configurable is needed to
  measure anything above it.
- `replica_dsn` follows the same TLS rules as `dsn`
  (`dsn_check.go`): warning, or refusal with `storage.require_tls`.
- `replica_dsn` must use the same scheme as `dsn`; a mismatch is a config
  error. It is marked secret in the config reference and scrubbed from
  logs like `dsn` (`internal/logscrub`).
- `zeroauthy migrate` and `auto_migrate` never touch the replica.

### Routing

- `internal/store` gains a driver-neutral context flag:
  `store.WithReplicaReads(ctx) context.Context` and
  `store.ReplicaReadsAllowed(ctx) bool`. Memory, SQLite and plugin stores
  ignore it.
- `sqlstore.Store` gains `replica *sql.DB`, `rq querier` (nil without a
  replica) and a `replicaState` shared by the pool Store (health, lag,
  schema check). Transaction Stores never carry `rq`.
- Allow-listed methods call new helpers `readQuery` / `readRow` instead of
  `query` / `queryRow`. The helper uses the replica only when all of these
  hold: not in a transaction (`s.tx == nil`), the context flag is set, the
  replica is healthy, the lag is within bounds, and the schema check passed.
  Otherwise it behaves exactly like `query` / `queryRow`.
- **Not-found falls back to the primary.** When a single-row replica read
  returns `sql.ErrNoRows` (or the method's `store.ErrNotFound`), the helper
  re-runs it on the primary. This removes the "just created" anti-goal.
  Probing for random IDs costs one extra primary read, and those requests
  are already rate limited. List reads have no such fallback.
- **Connection errors fall back too.** A driver or network error on the
  replica marks it unhealthy and the read is retried once on the primary.
  Query errors that are not connection errors (bad SQL, constraint) are
  returned as they are.

### Lag and health

- **Heartbeat** *(Claude's call)*: a new table `replica_heartbeats
  (instance_id PRIMARY KEY, beat_ms BIGINT)` (migration for all three SQL
  drivers; unused on SQLite). Each server with a replica writes its own
  row on the primary every 500ms with its own clock, and reads its own row
  back from the replica. Lag = now − `beat_ms` seen on the replica. Same
  clock on both ends, no replication privileges, works the same on
  PostgreSQL and MySQL, and stays correct on an idle primary (where
  `pg_last_xact_replay_timestamp` and `Seconds_Behind_Source` mislead).
  Rows not beaten for an hour are deleted by the same loop.
- **Schema check**: at startup and every 30s, compare the highest applied
  migration on the replica with the primary's. Replica behind → skipped
  (covers a rolling upgrade where the primary migrated first).
- State changes (healthy ↔ skipped, with the reason) are logged at
  `INFO`/`WARN`, once per change, never per request. The DSN is never
  logged.
- `/readyz` does not depend on the replica: a dead replica degrades to
  primary-only, it does not take the server out of rotation.

### What may read the replica (initial allow-list)

The method must be on the allow-list *and* the handler must opt in.

Hot path for logins (opted in by the handlers named):

| Store method | Opted in by |
|---|---|
| Tenants `Get`, `GetByName`, `GetByDomain` | tenant resolver (`internal/tenant`) |
| Custom domain lookup by host | tenant resolver |
| Clients `Get` | `/authorize`, hosted login, logout (not client authentication, below) |
| Connections `Get`, `GetByName`, enabled-connections-for-client | `/authorize`, hosted login |
| Resource servers by identifier | `/authorize`, `/oauth/token` audience lookup |
| Branding, prompt renderings, custom texts, templates | hosted login page rendering |
| Public signing keys for JWKS | `/.well-known/jwks.json` |

Eventually consistent at Auth0 as well (opted in by Management `GET` list
and search handlers only):

| Store method | Note |
|---|---|
| Users search / list | Auth0 documents user search as eventually consistent. |
| Logs list / search | Auth0 log search is eventually consistent. |

The builder confirms each method name and call site in the code during the
first task and records the final list in the store package
(`replicaAllowList`) and in `docs/deployment.md`.

### What never reads the replica (enforced)

Users by ID, email or username, credentials, password hashes and the
blocked flag; sessions; refresh tokens; authorization codes, authorization
transactions, PAR, device codes, CIBA; MFA enrollments and challenges;
brute-force and protection state; DPoP jti; rate-limit and quota counters;
Actions jobs, events and log-stream leases; signing-key selection for
issuing; client grants and RBAC used for authorization decisions; anything
called inside `atomic`/`WithTx`; every Management `GET` of a single
resource (it feeds read-modify-write and SDK read-after-write).

Client authentication (`client_secret_*`, `private_key_jwt`, mTLS) at
`/oauth/token` and other token endpoints reads the client from the primary,
so a rotated secret or key stops working immediately. *(Claude's call:
one primary read per token request is cheap next to the stale-credential
risk.)* `/authorize` and hosted login read the client from the replica.
Connection and client deletion, and configuration edits, take effect on
those paths within `replica_max_lag` (2s by default); this is documented.

### Enforcement tests

1. **Allow-list test (static)**: parses `internal/store/sqlstore` with
   `go/parser` and lists every method that calls `readQuery`/`readRow`.
   The set must equal `replicaAllowList`, and must not intersect
   `replicaDenyList` (the never-replica list above, by method).
2. **Diverged-replica test**: two databases with the same schema but
   different rows. Each allow-listed method returns the replica's row when
   opted in and the primary's when not; a not-found on the replica returns
   the primary's row; inside `WithTx` it always returns the primary's.
3. **Conformance with a replica**: the existing store conformance suite
   runs on PostgreSQL and MySQL with `replica_dsn` pointing at the same
   database and the flag forced on, proving no behavior change.
4. **Lag and failover**: lag above the bound, a stopped replica and a
   schema-behind replica each route to the primary and log once.
5. **Real replication E2E** (CI, plan-branch workflow): a PostgreSQL
   primary + streaming replica and a MySQL source + replica in containers;
   a full login plus Management create-then-use works; pausing replication
   moves reads to the primary within the bound.

### Load testing

Lives in `tests/load/`:

- `login.jmx`: one JMeter test plan, stock JMeter only (no plugins, so it
  runs on BlazeMeter unchanged), parameterized by properties
  (`-Jhost`, `-Jthreads`, `-Jramp`, `-Jduration`, `-Jusers_csv`). Two
  thread groups, enabled by property:
  - **Hosted login** (the realistic one): `/authorize` → login page
    (extract state and CSRF token) → POST credentials → follow to the
    callback → extract code → `/oauth/token` with
    `client_secret_post` (regular web app, so no PKCE scripting).
  - **Password grant** (`password-realm`): one request per login; isolates
    the server from page rendering.
  Each thread is one simulated user logging in repeatedly with its own
  cookie jar, cycling through seeded accounts from the CSV.
- `seed.sh`: creates a load-test tenant, client, connection and N users
  through the Management API, and writes the CSV. Throwaway credentials
  generated at run time; nothing committed.
- `compose.yaml` (podman): PostgreSQL 17 primary + streaming replica,
  MySQL 8.4 source + replica, two zeroauthy servers, HAProxy in front
  *(Claude's call: HAProxy, official image pinned by digest; needed to
  spread load across two servers, as an enterprise deployment would)*, and
  JMeter in a container (Eclipse Temurin JRE image pinned by digest plus
  the Apache JMeter release tarball verified against its published
  SHA-512) so nothing is installed on the host.
- `config.yaml` for the servers: rate limits and brute-force limits raised
  for the test (all traffic comes from one IP), stated in the report.
- `run-trial.sh`: brings the stack up, seeds, runs stepped concurrency
  (for example 25, 50, 100, 200, 400, 800 threads; 5-minute steps) for
  each database, with and without the replica, and writes JMeter's HTML
  dashboards plus a summary CSV.

**What "users logging in simultaneously" means**: JMeter threads are
concurrent users. The headline figure is the highest step where p95 login
latency stays under 1s and errors under 1%, together with logins per
second at that step. The report also gives p50/p95/p99, errors, and
primary/replica CPU.

**Things that dominate the number and must be stated in the report**:
argon2id password hashing (CPU per login, `internal/secrets`) and its
concurrency cap (`security.rate_limit.max_concurrent_secret_verifications`),
pool size, the hardware (CPU model, cores, RAM, disk), container limits,
versions and commit.

**Publishing**: `docs/performance.md` records the trial: setup, how to
reproduce, the results tables, and a clear "trial on one workstation; all
containers share the host" caveat. README links to it without quoting a
headline number until cloud runs exist. *(Claude's call: a number measured
with load generator, servers and databases on one machine understates and
distorts; it is good for before/after, not for a claim.)*

### Documentation

- `docs/deployment.md`: a "Read replicas" section (setup for PostgreSQL
  streaming replication and MySQL replication, the heartbeat table needing
  to replicate, lag semantics, what reads the replica, failover).
- `docs/configuration.md` regenerated from the config reference.
- `docs/upgrading.md`: rolling upgrades with a replica (schema check).
- `docs/performance.md` (new) and `tests/load/README.md`.
- `CHANGELOG.md`, `FEATURES.md`, `THREAT_MODEL.md` (stale-read threat and
  its controls).

## Constraints

- Security-sensitive packages touched: `internal/store`, `internal/tenant`,
  `internal/oauth`, `internal/login`/`internal/hostedlogin`,
  `internal/mgmt`, `internal/server` — say so in the pull request.
- No new Go modules. New container images and the JMeter tarball are
  test-only and pinned; the PR says why.
- The heartbeat is a new migration for SQLite, PostgreSQL and MySQL; the
  MySQL migration must be resumable (single statement).
- Plan-branch CI must cover the replication E2E; the load test itself is
  not part of CI (too slow and too noisy).

## Left to the builder

- Exact method names and call sites for the allow-list (confirmed against
  the code; differences recorded in the plan's record).
- Where the context flag is set in each handler.
- JMeter extractors for the login page (CSS/regex against the actual
  hosted login markup).
- Step sizes and durations, adjusted after the first trial step if the
  machine saturates early.
