# Read replicas and login load testing — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An optional read replica for PostgreSQL and MySQL that serves allow-listed, opted-in reads with bounded lag, plus a JMeter login load test and a recorded local trial run.

**Architecture:** `sqlstore.Store` opens a second pool for `storage.replica_dsn`. Allow-listed methods read through `readQuery`/`readRow`, which use the replica only outside transactions, when the request context carries `store.WithReplicaReads`, and while a heartbeat-measured lag and a schema check are within bounds; not-found and connection errors fall back to the primary. Handlers on the login hot path and Management list/search opt in. `tests/load/` holds a stock-JMeter plan, a podman stack and a trial script.

**Tech Stack:** Go, database/sql (pgx, go-sql-driver/mysql), `go/parser` for the static test, PostgreSQL 17 and MySQL 8.4 containers (podman), HAProxy, Apache JMeter 5.6.x on an Eclipse Temurin JRE container.

**Spec:** `docs/superpowers/specs/2026-12-07-zeroauthy-read-replicas-design.md`

## Global Constraints

- Branch `plan-read-replicas` (worktree `/mnt/nvme2/code/zeroauthy-read-replicas`); sign off every commit (`git commit -s`); never push `main`.
- Config keys exactly: `storage.replica_dsn` (secret), `storage.replica_max_lag` (default `2s`, range 100ms–1m), `storage.max_open_conns` (default `20`, range 1–1000, ignored for SQLite which stays 1).
- `replica_dsn` only with `postgres`/`postgresql`/`mysql` `dsn`, same scheme family; otherwise a config error. Errors and logs never quote a DSN.
- With `replica_dsn` unset, behavior, queries and pool settings are unchanged (default pool stays 20).
- Heartbeat: migration `0066_replica_heartbeats` for sqlite, postgres and mysql; table `replica_heartbeats(instance_id VARCHAR(64) PRIMARY KEY, beat_ms BIGINT NOT NULL)`; write every 500ms; prune rows older than 1h; schema check every 30s. The MySQL file is one statement (resumable).
- Replica unavailability never fails startup or `/readyz`.
- No new Go modules. Test-only container images pinned by digest; JMeter tarball verified against Apache's published SHA-512.
- Security-sensitive packages touched (`internal/store`, `internal/tenant`, `internal/oauth`, `internal/login`, `internal/hostedlogin`, `internal/mgmt`, `internal/server`, `internal/logscrub`): say so in the PR.
- Database tests run against containers (podman via `scripts/test-sql.sh`), never host installs; `TMPDIR`/`GOTMPDIR` on `/dev/shm/za-rr`.
- Run `gofmt -l .` repo-wide before pushing.

## Review Focus

1. **Replica unreachable at startup** (wrong host, firewall): the server starts, logs one WARN, and serves everything from the primary; it switches to the replica when it appears. → Task 3 `TestReplicaDownAtStartup`.
2. **Replication stopped but the replica still answers** (the common real failure): reads leave the replica within `replica_max_lag` + 500ms. → Task 3 `TestReplicaLagSkips`; Task 7 E2E pauses replication.
3. **Created a moment ago, used at once** (Management creates a client, the SDK immediately calls `/authorize`): no "unknown client". → Task 2 `TestReplicaNotFoundFallsBack`; Task 7 E2E.
4. **A secret in the replica DSN** (password with `@`, `%`, `/`): config dump, startup errors and logs show it masked. → Task 1 `TestReplicaDSNIsSecret`, `TestSensitiveKeyDSN`.
5. **`replica_dsn` pointing at the primary itself** (an operator's first test): works, lag ≈ 0, no duplicate heartbeat damage. → Task 6 conformance-with-replica run.

---

### Task 1: Config, context flag and secret handling

**Files:**
- Modify: `internal/config/config.go` (`Storage` struct ~347, validation ~809)
- Modify: `internal/config/reference.go` (`isSecretKey` ~190)
- Modify: `internal/logscrub/scrub.go` (`SensitiveKey`)
- Create: `internal/store/replica.go`
- Regenerate: `docs/configuration.md` (`go generate ./internal/config`)
- Test: `internal/config/config_test.go`, `internal/logscrub/scrub_test.go`, `internal/store/replica_test.go`

**Interfaces:**
- Produces: `config.Storage.ReplicaDSN string` (`koanf:"replica_dsn"`), `ReplicaMaxLag time.Duration` (`koanf:"replica_max_lag"`), `MaxOpenConns int` (`koanf:"max_open_conns"`); `store.WithReplicaReads(ctx context.Context) context.Context`; `store.ReplicaReadsAllowed(ctx context.Context) bool`.

- [ ] **Step 1: Write failing tests**
  - `TestStorageReplicaDefaults`: empty config → `ReplicaMaxLag == 2*time.Second`, `MaxOpenConns == 20`.
  - `TestStorageReplicaValidation` (table): `replica_dsn` with `dsn` `sqlite://…`, `memory://`, `plugin:///x` → error containing `storage.replica_dsn`; postgres dsn + mysql replica → error; `replica_max_lag` `50ms` and `2m` → error; `max_open_conns` `0` and `1001` → error; postgres+postgresql mix → ok. No error message contains the DSN's password.
  - `TestReplicaDSNIsSecret`: `isSecretKey("replica_dsn")` is true; the reference row for `storage.replica_dsn` says secret.
  - `TestSensitiveKeyDSN`: `logscrub.SensitiveKey` true for `dsn`, `replica_dsn`, `ReplicaDSN`.
  - `TestReplicaReadsFlag`: background ctx → false; `WithReplicaReads(ctx)` → true; derived child ctx → true.
- [ ] **Step 2: Run** `go test ./internal/config ./internal/logscrub ./internal/store -run 'Replica|DSN'` — expect FAIL (undefined).
- [ ] **Step 3: Implement.** `isSecretKey`: also true when the key ends in `dsn`. `SensitiveKey`: add `"dsn"` to the parts list. Context flag uses an unexported key type. Field comments become the reference text (state the TLS rules match `storage.dsn` and that `require_tls` applies).
- [ ] **Step 4:** `go generate ./internal/config`, then run the Step 2 command plus `go test ./internal/config ./internal/logscrub` — PASS (including `TestReferenceUpToDate`).
- [ ] **Step 5: Commit** `feat(config): storage.replica_dsn, replica_max_lag and max_open_conns`.

### Task 2: Replica pool and read routing in the SQL store

**Files:**
- Modify: `internal/store/sqlstore/sqlstore.go` (`Store` struct, `Open`, `Close`, new helpers)
- Create: `internal/store/sqlstore/replica.go`
- Modify: `internal/storage/open.go`
- Test: `internal/store/sqlstore/replica_test.go`

**Interfaces:**
- Consumes: `store.ReplicaReadsAllowed` (Task 1).
- Produces:
  - `type sqlstore.Options struct { MaxOpenConns int; ReplicaDSN string; ReplicaMaxLag time.Duration; InstanceID string }`
  - `sqlstore.OpenWith(ctx context.Context, dsn string, o Options) (*Store, error)`; `Open(ctx, dsn)` = `OpenWith(ctx, dsn, Options{})`.
  - `storage.OpenWith(ctx context.Context, dsn string, o sqlstore.Options) (store.Store, error)`; `storage.Open` unchanged in behavior.
  - `func (s *Store) readQuery(ctx context.Context, q string, args ...any) (*sql.Rows, error)`
  - `func (s *Store) readRow(ctx context.Context, q string, args ...any) row` — `row` gains the ability to retry on the primary (see Step 3).
  - `type replicaState struct` (healthy, lag, schemaOK as atomics; `usable() bool`; `markDown(err error)`), shared by the pool Store; transaction Stores get `rq == nil`.
  - Test hook: `func (s *Store) setReplicaUsableForTest(bool)`.

- [ ] **Step 1: Write failing tests** (server dialects only; skip SQLite). A helper `divergedPair(t)` opens two fresh migrated databases A (primary) and B (replica) and inserts tenant `t1` named `"primary"` in A and `"replica"` in B; store opened with `OpenWith(A, Options{ReplicaDSN: B})` and `setReplicaUsableForTest(true)`. Use a test-only allow-listed probe `func (r tenants) getForTest` that calls `readRow`, until Task 4 converts real methods.
  - `TestReplicaReadRequiresOptIn`: plain ctx → `"primary"`; `WithReplicaReads` → `"replica"`.
  - `TestReplicaNeverInTx`: inside `WithTx` with the flag → `"primary"`.
  - `TestReplicaNotFoundFallsBack`: tenant `t2` only in A; flag set → found, from A.
  - `TestReplicaUnusableUsesPrimary`: `setReplicaUsableForTest(false)` + flag → `"primary"`.
  - `TestReplicaConnErrorFallsBack`: close B's `*sql.DB` under the store; flag → `"primary"`, and `replicaState` is now unhealthy.
  - `TestReplicaQueryErrorReturned`: a malformed query via `readQuery` returns its error (no silent primary retry).
  - `TestOpenWithPoolSize`: `MaxOpenConns: 7` → `db.Stats().MaxOpenConnections == 7` on primary and replica; zero → 20; SQLite → 1.
  - `TestOpenWithBadReplicaDSN`: unparsable replica DSN with a password → error, message lacks the password.
- [ ] **Step 2: Run** `./scripts/test-sql.sh -run 'TestReplica|TestOpenWith' ./internal/store/sqlstore` — FAIL.
- [ ] **Step 3: Implement.** Replica connect failure at open is not an error: keep the pool, mark unhealthy (Task 3 re-probes). `readRow` returns a `row` that, on `sql.ErrNoRows` or a connection error from the replica, re-runs the same query on the primary in `Scan`. Classify connection errors as `driver.ErrBadConn`, `net.Error`, `io.EOF`, `context.DeadlineExceeded` from the replica's own timeout, and pgconn/mysql connection-class errors; everything else is returned. Each replica read gets a 1s timeout derived from ctx; a timeout falls back.
- [ ] **Step 4: Run** Step 2 command — PASS; `go test ./internal/store/... ./internal/storage` — PASS.
- [ ] **Step 5: Commit** `feat(sqlstore): optional replica pool with opt-in read routing`.

### Task 3: Heartbeat, lag, schema check and health logging

**Files:**
- Create: `internal/store/sqlstore/migrations/{sqlite,postgres,mysql}/0066_replica_heartbeats.sql`
- Modify: `internal/store/sqlstore/replica.go`
- Test: `internal/store/sqlstore/replica_test.go`; bump any latest-version pins that fail (`grep -rn LatestVersion internal`).

**Interfaces:**
- Consumes: `replicaState`, `Options.InstanceID` (empty → random 16-byte hex), `Options.ReplicaMaxLag`.
- Produces: `func (s *Store) startReplicaMonitor(ctx context.Context)` started by `OpenWith` when a replica is set, stopped by `Close`; injectable `replicaClock func() time.Time` and `replicaInterval time.Duration` for tests.

- [ ] **Step 1: Write failing tests** (server dialects; real tests use interval 20ms).
  - `TestReplicaHeartbeatRow`: after two ticks, primary has the instance row with `beat_ms` within 1s of now.
  - `TestReplicaLagSkips`: replica = separate database B whose heartbeat row the test freezes 3s old (no real replication) → `usable()` false within 2 ticks; refreshing it to now → true. One WARN and one INFO logged (capture slog), not one per tick.
  - `TestReplicaSchemaBehind`: delete B's top `schema_migrations` row → unusable, log reason `schema`; restore → usable.
  - `TestReplicaDownAtStartup`: replica DSN to a closed port → `OpenWith` succeeds, unusable, one WARN; the warning text has no DSN.
  - `TestHeartbeatPrune`: a row with `beat_ms` 2h old is deleted on the next tick; a 10min-old row stays.
  - `TestMigration66AllDrivers`: migrates on sqlite and both servers; `LatestVersion() == 66`.
- [ ] **Step 2: Run** `./scripts/test-sql.sh -run 'TestReplica|TestHeartbeat|TestMigration66' ./internal/store/sqlstore` — FAIL.
- [ ] **Step 3: Implement.** Each tick: upsert own row on the primary (`INSERT … ON CONFLICT`/`ON DUPLICATE KEY UPDATE`), read own row from the replica, lag = now − beat_ms (missing row → unusable, reason `heartbeat`), every 60 ticks prune; every 30s compare `SchemaVersion` on both. A reachable replica after being down re-enters only after a good heartbeat read. Health transitions log once with `reason` ∈ {`unreachable`, `lag`, `schema`, `heartbeat`} and `lag_ms`.
- [ ] **Step 4: Run** Step 2 command plus `go test ./internal/store/sqlstore -run Migrat` — PASS.
- [ ] **Step 5: Commit** `feat(sqlstore): replica heartbeat, lag bound and schema check (migration 0066)`.

### Task 4: The allow-list and its enforcement

**Files:**
- Create: `internal/store/sqlstore/replica_allowlist.go`
- Modify: the store files owning the methods below (`tenants.go`, `custom_domains.go`, `clients.go`, `connections.go`, resource-server, branding/prompt/custom-text/template files, signing-key file, `users` search file, `logs.go`)
- Test: `internal/store/sqlstore/replica_allowlist_test.go`, `replica_test.go`

**Interfaces:**
- Produces: `var replicaAllowList = []string{"tenants.Get", …}` and `var replicaDenyList = []string{…}` as `"receiver.Method"` strings.

- [ ] **Step 1: Confirm the method names** against the code for each spec row: tenants `Get`, `GetByName`, `GetByDomain`; custom-domain lookup by host; clients `Get`; connections `Get`, `GetByName`, the enabled-connections-for-client read; resource server by identifier; branding, prompt renderings, custom texts and templates reads used by hosted login; public signing keys for JWKS; users search/list; logs list/search. Write the final list in `replica_allowlist.go` with one comment line per entry naming its spec row. Deny list: every method of `users` except search/list, `sessions`, `refreshTokens`, auth codes, auth transactions, PAR, device codes, CIBA, `mfa`, protection state, DPoP, rate-limit/quota, Actions jobs, `events`, log-stream leases, signing-key selection for issuing, client grants, `rbac`.
- [ ] **Step 2: Write failing tests**
  - `TestReplicaAllowListMatchesCode`: parse every non-test `.go` file in the package with `go/parser`; collect `receiver.Method` for each method whose body calls `readQuery` or `readRow`; assert the set equals `replicaAllowList` (report extra and missing names).
  - `TestReplicaDenyListDisjoint`: no entry is in both lists, and no allow-list receiver is `users` unless the method name contains `Search` or `List`.
  - `TestReplicaAllowListDiverged` (server dialects): for each allow-listed method, a diverged pair (Task 2 helper, extended per type) returns replica data with the flag and primary data without. Remove the Task 2 `getForTest` probe.
- [ ] **Step 3: Run** `go test ./internal/store/sqlstore -run 'AllowList|DenyList'` — FAIL.
- [ ] **Step 4: Implement**: switch exactly those methods' reads to `readQuery`/`readRow`; nothing else.
- [ ] **Step 5: Run** Step 3 command, then `./scripts/test-sql.sh -run 'TestReplica' ./internal/store/sqlstore` — PASS.
- [ ] **Step 6: Commit** `feat(sqlstore): allow-listed replica reads with a static enforcement test`.

### Task 5: Opt in on the login hot path and Management search

**Files:**
- Modify: `internal/tenant/resolver.go` (`Resolve`), the `/authorize` and hosted-login client/connection/resource-server/branding lookups (`internal/oauth`, `internal/login`, `internal/hostedlogin`), the JWKS handler, Management users list/search and logs list/search handlers (`internal/mgmt`)
- Test: `internal/store/storetest_spy_test.go` helper or a package-local spy per package; tests next to each handler

**Interfaces:**
- Consumes: `store.WithReplicaReads`.
- Produces: `storetest`-style spy `type flagSpy struct{ store.Store; seen map[string]bool }` (test-only, in `internal/store/storespy` or local) that records `ReplicaReadsAllowed(ctx)` per wrapped method.

- [ ] **Step 1: Write failing tests** with the spy:
  - `TestResolverOptsIn`: `Resolve` calls `GetByDomain`/`GetByName` with the flag.
  - `TestAuthorizeOptsIn`: a GET `/authorize` reads client, connections and resource server with the flag.
  - `TestTokenClientAuthOnPrimary`: `POST /oauth/token` with `client_secret_post` reads the client **without** the flag (also `private_key_jwt`).
  - `TestHostedLoginOptsIn`: rendering the login page reads branding/prompt/custom texts with the flag; the credential POST's user lookup reads **without** it.
  - `TestJWKSOptsIn`.
  - `TestMgmtListOptsIn`: `GET /api/v2/users?q=…` and `GET /api/v2/logs` read with the flag; `GET /api/v2/users/{id}`, `GET /api/v2/clients/{id}` and `PATCH /api/v2/clients/{id}` read **without** it.
- [ ] **Step 2: Run** `go test ./internal/tenant ./internal/oauth ./internal/login ./internal/hostedlogin ./internal/mgmt -run 'OptsIn|OnPrimary'` — FAIL.
- [ ] **Step 3: Implement**: wrap ctx with `store.WithReplicaReads` only at the read call sites listed; never on a ctx that later reaches a write or a security check. Keep the wrapped ctx local to the read (`store.WithReplicaReads(ctx)` inline in the call), not stored on the request.
- [ ] **Step 4: Run** Step 2 command and the packages' full tests (`make test-group G=protocol` and the Management group) — PASS.
- [ ] **Step 5: Commit** `feat: opt the login hot path and Management search into replica reads`.

### Task 6: App wiring, TLS checks and conformance with a replica

**Files:**
- Modify: `internal/app/app.go` (`New`), `cmd/zeroauthy` migrate path if it opens the store
- Modify: `internal/store/sqlstore/conformance_test.go`
- Test: `internal/app/app_test.go`

**Interfaces:**
- Consumes: `storage.OpenWith`, `sqlstore.Options`, `sqlstore.TransportRisk`.

- [ ] **Step 1: Write failing tests**
  - `TestAppReplicaTransportRisk`: remote replica DSN without TLS → WARN mentioning `storage.replica_dsn`; with `require_tls` → `New` fails; message has no DSN.
  - `TestMigrateIgnoresReplica`: `zeroauthy migrate` with a replica DSN to a closed port succeeds and never dials it.
  - `TestConformanceWithReplica` (server dialects): `storetest.Run` against `OpenWith(dsn, Options{ReplicaDSN: dsn})` with a test hook that forces the flag on for every call (`Options.forceReplicaReadsForTest`, unexported field set via an `export_test.go` helper) and `setReplicaUsableForTest(true)`.
- [ ] **Step 2: Run** `go test ./internal/app -run Replica` and `./scripts/test-sql.sh -run TestConformanceWithReplica ./internal/store/sqlstore` — FAIL.
- [ ] **Step 3: Implement**: `New` runs `TransportRisk` on `ReplicaDSN` too (prefix messages with `storage.replica_dsn`), opens via `storage.OpenWith` with `MaxOpenConns`, `ReplicaDSN`, `ReplicaMaxLag`; migrate path opens with `Options{MaxOpenConns}` only.
- [ ] **Step 4: Run** Step 2 commands — PASS.
- [ ] **Step 5: Commit** `feat(app): wire the read replica and check its transport`.

### Task 7: Real-replication E2E in CI

**Files:**
- Create: `tests/e2e/run-replicas.sh`, `tests/e2e/replicas/` (container init scripts, `m-replicas.mjs`)
- Modify: `Makefile` (`e2e-replicas`), `.github/workflows/ci.yml` (add `e2e-replicas` to the E2E matrix)

**Interfaces:**
- Consumes: the built binary, `storage.replica_dsn`.

- [ ] **Step 1: Write the suite** `m-replicas.mjs`, run once per database:
  - PostgreSQL 17 primary + streaming replica (`pg_basebackup -R`), MySQL 8.4 source + GTID replica, each in podman with digest-pinned images.
  - Server with `replica_dsn`; assert log line `replica healthy`.
  - Management creates a client, connection and user, then a full hosted login + code exchange succeeds immediately (Review Focus 3).
  - Pause replication (`SELECT pg_wal_replay_pause()` / `STOP REPLICA SQL_THREAD`); within 3s the server logs `reason=lag`; a login still succeeds; a client created during the pause is usable at once. Resume; within 5s healthy again.
  - Stop the replica container; logins still succeed; log `reason=unreachable`.
- [ ] **Step 2: Run** `TMPDIR=/dev/shm/za-rr make e2e-replicas` — PASS for both databases.
- [ ] **Step 3:** `uvx zizmor .` — no new findings.
- [ ] **Step 4: Commit** `test(e2e): read replicas against real PostgreSQL and MySQL replication`.

### Task 8: JMeter load test and podman stack

**Files:**
- Create: `tests/load/login.jmx`, `tests/load/compose.yaml`, `tests/load/haproxy.cfg`, `tests/load/config.yaml`, `tests/load/seed.sh`, `tests/load/run-trial.sh`, `tests/load/jmeter.Containerfile`, `tests/load/README.md`
- Modify: `.gitignore` (`tests/load/out/`)

**Interfaces:**
- `login.jmx` properties: `host` (default `load.zeroauthy.localhost`), `port` (8443), `threads`, `ramp` (s), `duration` (s), `users_csv`, `client_id`, `client_secret`, `redirect_uri`, `flow` (`hosted`|`password`).
- `seed.sh <users>` → writes `tests/load/out/users.csv` (`username,password`) and `tests/load/out/client.env`.
- `run-trial.sh [--db postgres|mysql|both] [--steps "25 50 100 200 400 800"] [--step-seconds 300] [--flow hosted|password]` → `tests/load/out/<timestamp>/<db>-<replica|primary>-<threads>/` with JMeter's `-e -o` dashboard, `results.jtl`, and `summary.csv` rows: `db,replica,flow,threads,logins_per_s,p50_ms,p95_ms,p99_ms,error_pct,primary_cpu_pct,replica_cpu_pct`.

- [ ] **Step 1: Stack.** `compose.yaml`: primary+replica for each database (reuse Task 7 init scripts), two zeroauthy servers built from the worktree, HAProxy round-robin on 8443, JMeter image built from `jmeter.Containerfile` (Temurin JRE pinned by digest; downloads `apache-jmeter-5.6.3.tgz` and checks its SHA-512 from `downloads.apache.org` at build). `config.yaml` raises the per-IP and brute-force limits and states each override in a comment; `max_open_conns` 50.
- [ ] **Step 2: Test plan.** Stock JMeter only (Thread Group, HTTP Request, Cookie Manager, CSV Data Set, Regular Expression/CSS extractors, Response Assertions). `hosted`: `/authorize` → login page (extract `state` and CSRF fields from the actual hosted login markup) → POST credentials → follow to `redirect_uri` (don't fetch it; extract `code` from `Location`) → `POST /oauth/token` `client_secret_post`; a transaction controller "login" wraps all steps so the dashboard reports per-login latency. `password`: one `POST /oauth/token` `grant_type=http://auth0.com/oauth/grant-type/password-realm`. Assertions fail a sample on any non-2xx/302 or missing `access_token`.
- [ ] **Step 3: Smoke.** `tests/load/run-trial.sh --db postgres --steps 2 --step-seconds 30` — `summary.csv` has one row with `error_pct` 0 and `logins_per_s` > 0; repeat with `--flow password` and `--db mysql`.
- [ ] **Step 4:** Open `login.jmx` in BlazeMeter's validator rules by inspection: no plugins, no absolute file paths (CSV via property), no JSR223. Document upload steps in `tests/load/README.md`.
- [ ] **Step 5: Commit** `test(load): JMeter login test plan and local podman stack`.

### Task 9: Trial run and `docs/performance.md`

> **Superseded 2026-12-12 (maintainer):** JMeter is for load testing in BlazeMeter only, and performance tests don't belong in local or CI test runs. No local trial and no `docs/performance.md`; `tests/load/run-trial.sh` stays as a smoke check of `login.jmx`. BlazeMeter runs are the maintainer's.

**Files:**
- Create: `docs/performance.md`
- Modify: `README.md` (one link, no number)

- [ ] **Step 1: Run the trial** (long-running protocol from AGENTS.md: one background run, log to file, wait for completion notification): `tests/load/run-trial.sh --db both --flow hosted` with and without replica (the script does both), then `--flow password --steps "100 400"`.
- [ ] **Step 2: Write `docs/performance.md`**: setup (CPU model, cores, RAM, disk, podman version, container limits, commit, JMeter version, argon2id parameters from `internal/secrets`, `max_concurrent_secret_verifications`, pool size, rate-limit overrides); results tables from `summary.csv`; the headline per configuration = highest step with p95 < 1000ms and errors < 1%, with logins/s at that step; replica vs primary-only comparison; the caveat "trial on one workstation; load generator, servers and databases share the host; not a capacity claim; cloud runs pending"; how to reproduce. Numbers only from the run's files.
- [ ] **Step 3: Commit** `docs: login load-test trial results`.

### Task 10: Documentation, final verification and push

**Files:**
- Modify: `docs/deployment.md` (new "Read replicas" section; storage table mentions it), `docs/upgrading.md` (rolling upgrades with a replica), `THREAT_MODEL.md` (stale-read threat and controls), `CHANGELOG.md` (Unreleased), `FEATURES.md`, `docs/superpowers/README.md` and roadmap entry
- Create: `docs/superpowers/2026-12-07-read-replicas-implementation-record.md`

- [ ] **Step 1: Docs.** Deployment section: PostgreSQL streaming and MySQL replication setup outlines; the heartbeat table must replicate (no replication filters excluding it); what reads the replica (the allow-list, in words); lag semantics and the 2s window for config edits/deletions; client authentication always on the primary; failover behavior; pairing with a reader endpoint or pooler for several replicas.
- [ ] **Step 2: Fast local tier:** `TMPDIR=/dev/shm/za-rr GOTMPDIR=/dev/shm/za-rr go test ./...` — PASS; `./scripts/test-sql.sh ./internal/store/sqlstore` — PASS; `make e2e-replicas` — PASS; `gofmt -l .` empty; `govulncheck ./...` clean; `uvx zizmor .` clean.
- [ ] **Step 3: Final review** of the whole branch (security focus: deny-list completeness, every opt-in site, DSN leakage).
- [ ] **Step 4: Record** commands, exit codes, skips and the trial summary in the implementation record; commit.
- [ ] **Step 5: Push** `plan-read-replicas`; open the PR (security-sensitive packages listed; new test-only images and JMeter justified); report the plan-branch CI run URL and any failures.
