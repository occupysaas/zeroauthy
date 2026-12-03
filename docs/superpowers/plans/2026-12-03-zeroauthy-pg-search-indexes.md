# PostgreSQL search indexes — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Index the user-search, identity, log and sweep queries on PostgreSQL (and the sweeps everywhere), with optional pg_trgm.

**Architecture:** Migration 0065 for the small sweep indexes; an idempotent PostgreSQL-only `ensureSearchIndexes` step after `Migrate` builds large-table and trigram indexes concurrently; identity terms get a GIN-served prefilter; user searches skip the count when totals are not wanted.

**Tech Stack:** Go, database/sql (pgx, mysql, sqlite), PostgreSQL 17 in containers for tests.

**Spec:** `docs/superpowers/specs/2026-12-03-zeroauthy-pg-search-indexes-design.md`

## Global Constraints

- Migration files: `internal/store/sqlstore/migrations/{postgres,mysql,sqlite}/0065_search_indexes.sql`; bump the `LatestVersion` pins to 65.
- Large-table indexes use `CREATE INDEX CONCURRENTLY IF NOT EXISTS`, never inside a transaction; invalid leftovers (`pg_index.indisvalid = false`) are dropped and rebuilt.
- `pg_trgm` failures never fail startup; btree/GIN build failures do.
- No change to search results on any driver.
- Database tests run against containers (podman), never a host install.

## Review Focus

1. A server without `pg_trgm` available, or a role without database `CREATE`: startup succeeds and search works.
2. An index build interrupted mid-way: the next start drops the invalid index and rebuilds it.
3. Identity values with mixed case, `<`, `&` and non-ASCII: same results as before.
4. Upgrading an existing database: the post-migration step runs on every start and is cheap once indexes exist.
5. Plugins and the memory store ignore `SkipTotal` without breaking callers that page by total.

---

### Task 1: Migration 0065 (sweep indexes, all drivers)

**Files:** create the three `0065_search_indexes.sql`; modify `migrate_test.go`, `events_test.go` pins.

- [ ] Bump pins to 65; run `go test -run TestLatestVersion ./internal/store/sqlstore/` → FAIL.
- [ ] Write the migrations (PostgreSQL/SQLite partial `action_jobs_purge (updated_at) WHERE status <> 'pending'`, MySQL plain; `protection_receipts_sweep (completed, reserved_at)`).
- [ ] Rerun → PASS. Commit.

### Task 2: `ensureSearchIndexes` (PostgreSQL)

**Files:** create `internal/store/sqlstore/search_indexes.go`, `search_indexes_test.go`; modify `migrate.go` (call after `migrateTo` in `Migrate`, postgres only).

**Interfaces:** Produces `func (s *Store) ensureSearchIndexes(ctx context.Context) error`; `searchIndexes` (name → DDL) and `trigramIndexes`.

- [ ] Tests (postgres only, skip without `ZA_TEST_POSTGRES_DSN`):
  `TestSearchIndexesBuilt` (every name in `pg_indexes`, valid);
  `TestSearchIndexesRebuildInvalid` (mark one invalid via catalog-safe path: drop it and create an INVALID one by a failing concurrent build, or `UPDATE pg_index SET indisvalid=false` as superuser; reopen; valid again);
  `TestSearchIndexesWithoutTrigramPrivilege` (role with CONNECT and schema CREATE but no database CREATE: Open succeeds, btree indexes exist, trigram indexes absent);
  `TestSearchQueriesUseIndexes` (with `SET enable_seqscan = off`, EXPLAIN of the default list, `LOWER(email) =`, prefix LIKE, identity term, `LOWER(name) LIKE '%x%'` names the expected index).
- [ ] Run → FAIL. Implement. Run → PASS. Commit.

### Task 3: Identity prefilter (PostgreSQL)

**Files:** modify `internal/store/sqlstore/userquery.go`; test in `search_indexes_test.go` plus a cross-check test.

- [ ] Test `TestIdentitySearchPrefilterKeepsResults`: users whose identities hold `Google-OAuth2`, `a<b&c`, `Ünïcode` connections and user ids; terms in other cases return exactly the same users as the EXISTS-only condition.
- [ ] Add `CAST(LOWER(users.identities) AS jsonb) @> CAST(? AS jsonb)` AND the existing condition for term queries. Run → PASS. Commit.

### Task 4: Skip the count without totals

**Files:** modify `internal/store/types.go` (`Page.SkipTotal bool`), `sqlstore/userquery.go`, `internal/mgmt/users.go`; tests in `sqlstore` and `mgmt`.

- [ ] Test: SQL `List` with `SkipTotal` returns the page and total 0; mgmt list without `include_totals` passes `SkipTotal`, with it does not.
- [ ] Implement. Run → PASS. Commit.

### Task 5: Docs and verification

- [ ] `docs/deployment.md` (or the PostgreSQL section): optional `pg_trgm`, one-time concurrent builds on first start after upgrade; `CHANGELOG.md`.
- [ ] Fast tier `go test ./...` on tmpfs; PostgreSQL/MySQL store tests via `scripts/test-sql.sh`; `gofmt -l`.
- [ ] Final review; push `plan-pg-search-indexes`; PR naming `internal/store` as security-sensitive.
