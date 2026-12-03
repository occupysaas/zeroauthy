# PostgreSQL search indexes — design

Date: 2026-12-03. Approved by the maintainer in conversation ("yes and use
pg_trgm if available").

## Why

An audit of the PostgreSQL schema and queries (all 64 migrations applied,
the PostgreSQL store suite run with sequential scans disabled and every plan
logged, and timings on 450,000 users and 1,000,000 log rows in one tenant)
found that user search and the default users list scan or sort a tenant's
whole users table, identity search parses every user's identities JSON, and
two background sweeps have no usable index.

Measured before → with the index, at 450k users:

| Query | Before | After |
|---|---|---|
| Users list, default sort (last_login desc) | 83 ms | 0.04 ms |
| `q=email:"x"` | 52 ms | 0.03 ms |
| `q=email:user123*` | 55 ms | 0.9 ms |
| `q=name:*x*` (rare term, pg_trgm) | 57 ms | 0.5 ms |
| `q=identities.connection:"x"` count | 1,100 ms | index containment |

## Goals

- Index every user-search shape the console and Management API produce on
  PostgreSQL: the default order, exact and prefix matches on email,
  username, name, nickname, given_name and family_name (the bare-term
  rewrite uses the four name fields and email prefix/suffix), identity
  terms (the console's connection filter), and contains/suffix matches on
  email and name when `pg_trgm` is available.
- Index the protection-receipt sweep and the Actions job purge on every
  driver.
- Index log searches by `user_name` and `client_name` on PostgreSQL.
- Skip the `COUNT(*)` of a user search when the caller did not ask for
  totals.

## Non-goals and anti-goals

- No `citext`: case-insensitivity stays in the application (emails and
  usernames lowercased on write, `user_logins` unique on the lowercased
  value, search through `LOWER()`), which works on all three drivers.
- `pg_trgm` is never required: without it (not installed and not
  installable, or no privilege) every query still works, only contains and
  suffix searches stay sequential.
- Upgrades must not lock the users or logs table for the length of an index
  build: large-table indexes are built `CONCURRENTLY`, outside migrations.
- Federated emails keep the provider's case (Auth0 parity: Auth0 lowercases
  database and passwordless emails only). Lowercasing them is held for a
  maintainer decision.
- Bare log searches (no field) are not indexed: they OR across seven fields,
  most stored in JSON; deferred.

## Approaches

1. **Migration 0065 with every index.** Simple and versioned, but
   `CREATE INDEX` inside the migration transaction blocks writes to users and
   logs for the whole build on a large tenant, and `pg_trgm` cannot be
   conditional in plain SQL.
2. **Small sweep indexes in migration 0065; large-table and `pg_trgm`
   indexes in an idempotent PostgreSQL step after migrations
   (`CREATE INDEX CONCURRENTLY IF NOT EXISTS`, invalid leftovers dropped and
   rebuilt).** Chosen: no long write locks, conditional `pg_trgm`, and a
   failed build heals on the next start.
3. **Background index builder goroutine.** Startup stays fast, but adds a
   lifecycle to the store and leaves a window where search is slow; not
   worth it for a one-time build.

## Design

- **Migration 0065 (all drivers):** `protection_receipts (completed,
  reserved_at)`; `action_jobs (updated_at)` partial on
  `status <> 'pending'` (PostgreSQL, SQLite), plain on MySQL.
- **`ensureSearchIndexes` (PostgreSQL, after `Migrate`):**
  - users: `(tenant_id, CASE WHEN last_login IS NULL THEN 0 ELSE 1 END DESC,
    last_login DESC, user_id COLLATE "C")`, matching the query's ORDER BY;
    `(tenant_id, LOWER(col) text_pattern_ops)` for email, username, name,
    nickname, given_name, family_name; GIN
    `(CAST(LOWER(identities) AS jsonb) jsonb_path_ops)`.
  - tenant_logs: `(tenant_id, (CAST(searchable_body AS jsonb) ->> 'user_name')
    text_pattern_ops)` and the same for `client_name`.
  - `pg_trgm`: used when installed; otherwise `CREATE EXTENSION IF NOT
    EXISTS pg_trgm` is tried when the server offers it, and any failure is
    logged once and ignored. With it: GIN `LOWER(email) gin_trgm_ops` and
    `LOWER(name) gin_trgm_ops`.
- **Identity terms (PostgreSQL):** the existing exact `EXISTS` condition
  gains a necessary-condition prefilter,
  `CAST(LOWER(users.identities) AS jsonb) @> '[{"<key>": "<lower value>"}]'`,
  which the GIN index serves. Results are unchanged: lowering the JSON text
  lowers each decoded value the same way, and the keys become lowercase.
- **Totals:** `store.Page.SkipTotal`; the SQL store skips the count when set,
  and the Management API sets it when `include_totals` is false. Other
  stores may ignore it.

## Left to the builder

Index names, log wording, and the test shape (index-usage checks run with
`enable_seqscan = off`).
