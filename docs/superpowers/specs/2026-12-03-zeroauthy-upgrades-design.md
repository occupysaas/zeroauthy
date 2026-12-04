# Unattended upgrades and the new-version notice

Date: 2026-12-03. Status: design, awaiting approval.

## Intent

Authrizer (authrizer.com, the separate `authrizer-website` repo) sells hosted
zeroauthy. Each customer gets their own DigitalOcean App Platform app running
a pinned zeroauthy image, plus their own Postgres database. The maintainer
wants those instances upgraded automatically, so maintenance doesn't grow
with the number of customers. Authrizer will drive the upgrades, rolling a
new image version out in waves. zeroauthy's job is to make an unattended
rolling upgrade safe, and to make each step checkable by a machine.

Separately, operators of any deployment should see on the console Home page
when a newer zeroauthy release exists, so they know when to upgrade.

## What happens today

- An App Platform deploy starts the new container while the old one keeps
  serving, then switches traffic once the new one passes its health check.
- With `storage.auto_migrate: true` (the image default), the new container
  migrates the database at startup. For a while, the old binary therefore
  runs against a newer schema.
- `sqlstore.CheckSchema` and `migrateTo` refuse any schema newer than the
  binary ("newer than this binary; upgrade zeroauthy"). An old container
  restarted mid-rollout cannot come back up, and rolling back to the
  previous image always needs a database restore.
- `docs/upgrading.md` prescribes stop-all → migrate → start. Releases
  occasionally carry conversions that older releases cannot read (the Plan
  45b email-provider envelope).
- `buildinfo.Version` holds the release version, and the console already
  shows it via `<meta name="zeroauthy-version">`. `/readyz` returns only
  `{"status"}`.

## Goals

1. **Compatible migrations.** Every release's migrations keep the previous
   release working against the migrated schema (expand/contract). A
   breaking change is split across releases: release N adds the new form
   and stops depending on the old one; release N+1 or later removes the old
   form, in a migration marked as breaking.
2. **Schema compatibility floor.** The database records which applied
   migrations break older binaries. A binary may run against a newer schema
   when every migration beyond its own latest is compatible. That lets an
   old container restart during a rollout, and lets a rollback to the
   previous image skip the restore when nothing breaking was applied.
3. **CI enforcement.** A migration lint, plus a previous-release
   compatibility job, keep goal 1 true without relying on memory.
4. **Machine-checkable upgrades.** `/readyz` reports the version and schema
   state, so a rollout can confirm each instance really runs the new release
   on a fully migrated database.
5. **New-version notice.** The console Home shows operators that a newer
   release is available, with links to its changelog and the upgrade guide.

## Non-goals

- The rollout itself (waves, backups, pausing, emailing). That is
  authrizer-website work; see "Authrizer side" below.
- Self-update of the bare binary (the third option discussed). It may come
  later; nothing here depends on it.
- Down migrations. Rollback past a breaking migration still means restoring
  the pre-upgrade backup.
- Floating image tags with App Platform auto-deploy. The images already
  exist; authrizer pins versions and deploys them itself.

## Anti-goals

- An unattended upgrade that breaks customers still on the previous
  container while the deploy switches over.
- An update check that sends anything about the instance (tenants, users,
  hosts, counts) to anyone.
- Telling tenant-only operators, who cannot upgrade, to upgrade.

## Approaches considered

For migrations the old version can't handle:

1. **Enforce compatible migrations (chosen).** Expand/contract, with CI
   checks and a compatibility floor. Rolling deploys stay zero-downtime, and
   authrizer upgrades one release at a time. The cost is discipline: some
   changes take two releases.
2. **Mark breaking releases.** Each release declares itself breaking or not,
   and authrizer stops old instances before deploying a breaking one. Less
   discipline, but those upgrades cost downtime, and the rollout must branch
   on release metadata.
3. **The old version steps aside.** A running instance fails `/readyz` once
   the schema passes it. Simple, but every migrating upgrade has a short
   outage.

For the update itself: rollout driven by authrizer (chosen), a floating tag
with auto-deploy (not needed), or zeroauthy updating itself (later, possibly).

## Design

### 1. Schema compatibility floor (`internal/store/sqlstore`)

- `schema_migrations` gains `breaks_older BOOLEAN NOT NULL DEFAULT FALSE`
  (an `INTEGER`-style boolean on SQLite and MySQL, following the dialect
  rules the store already uses). The column is added by the code that
  creates the table, idempotently, before any migration runs. Older
  binaries ignore it.
- A migration file is marked breaking by a first-line header
  `-- zeroauthy:breaks-older <reason>`, the same in each dialect's copy. Its
  `schema_migrations` row is written with `breaks_older = TRUE`. A migration
  number marked in one dialect must be marked in all three; the lint checks
  this.
- **Floor:** `SELECT COALESCE(MAX(version), 0) FROM schema_migrations WHERE
  breaks_older`. A binary whose latest migration is L accepts a database at
  version V when:
  - V == L: as today;
  - V > L and floor ≤ L: newer, but compatible. It serves, and logs a
    warning once at startup naming both versions;
  - V > L and floor > L: refused, with the existing "newer than this binary"
    error, which now also names the breaking migration.
- `CheckSchema` (serve without auto-migrate) and `migrateTo` (auto-migrate
  and `zeroauthy migrate`) both use this rule. `migrateTo` on a compatible
  newer schema applies nothing and succeeds.
- Startup conversions written in Go, like the 45b reseal, that older
  releases cannot read must ship in the same release as a breaking-marked
  migration, so the floor covers them. If no schema change is needed, that
  is an empty migration with just the header. CONTRIBUTING states this
  rule.
- Binaries released before this change (up to v1.0.0-rc.2) don't know the
  floor and still refuse any newer schema. The guarantee starts with the
  first release that ships this. The upgrade docs say so.

### 2. CI enforcement

- **Migration lint** (a Go test in `internal/store/sqlstore`, so `go test
  ./...` and CI run it). Applies to migrations numbered above the last one
  in v1.0.0-rc.2; the existing ones are grandfathered by number.
  - A migration without the header may contain only additive statements:
    - `CREATE TABLE`, `CREATE INDEX`, `CREATE UNIQUE INDEX` on a new table;
    - `ADD COLUMN` that is nullable or has a default;
    - `INSERT`;
    - comments.
  - Anything else needs the header: `DROP`, `RENAME`, `ALTER COLUMN` /
    `MODIFY`, `NOT NULL` without a default, `UPDATE`, `DELETE`, and a unique
    index on an existing table. The test's error names the statement and
    says how to split the change, or how to mark it with a reason.
  - The parsing is a statement splitter and keyword match per dialect, not
    a full SQL parser. It errs toward asking for the header.
- **Previous-release compatibility job** (`plan-branch.yml` and `ci.yml`,
  Postgres). Inputs:
  - `COMPAT_BASE`: the newest release tag that knows the floor. Until such a
    release exists, the job logs that it has no baseline and passes.
  - the database migrated by HEAD.

  Steps: build the base tag's binary and start it on the database migrated
  by HEAD. It must log the compatible-newer warning and serve `/readyz`
  200. Then check that it still works: a `client_credentials` token
  request, a Management API user create, read and delete, and a hosted
  login for a seeded user. If HEAD applied a breaking migration, the job
  instead expects the base binary to refuse to start, and checks that the
  release notes (CHANGELOG `Unreleased`) carry a "Breaking upgrade" entry
  naming the migration.
- Workflow changes follow AGENTS.md: SHA-pinned actions, `permissions: {}`
  at the top, `persist-credentials: false`, values passed via `env:`.

### 3. Version and schema on `/readyz`

`/readyz` returns:

```json
{"status":"ok","version":"1.0.0","schema":{"version":66,"latest":66,"floor":0}}
```

- `version` is `buildinfo.Version`.
- `schema.version` is the database's applied version, `latest` is the
  binary's, and `floor` is the breaking floor.
- `status` stays `ok` when the version is ≥ `latest` and compatible. During
  a rollout the old container reports `version > latest`, which is correct
  and still ready.
- The fields are omitted on stores without SQL migrations (memory and
  plugins), where only `status` appears.
- The schema numbers are read with the readiness ping, inside the same 2 s
  timeout.

The release version is already public through the console's meta tag, so
exposing it here reveals nothing new. `/healthz` is unchanged.

### 4. New-version notice

- **Checker** (new `internal/updatecheck`):
  - Fetches the releases feed at most every 12 hours (with jitter), starting
    a minute after startup, through `httpx.GuardedDialer(false)`. HTTPS
    only, with a 10 s timeout, no redirects to other hosts, and a 256 KiB
    body limit.
  - Default feed: `https://api.github.com/repos/occupysaas/zeroauthy/releases?per_page=20`.
  - The request carries `User-Agent: zeroauthy/<version>` and nothing else
    about the instance.
  - It parses `tag_name`, `prerelease`, `draft` and `html_url`.
  - **Which release counts:** a stable build compares against the newest
    non-draft, non-prerelease release; a prerelease build (such as `-rc.2`)
    compares against the newest non-draft release of any kind. Comparison
    uses semver.
  - Builds whose version isn't a semver (`dev`, empty) never check.
  - Failures are logged at debug level and keep the last good result.
    Results are held in memory only; with several replicas, each checks on
    its own, which is fine at two requests a day.
- **Config:**
  - `update_check.enabled` (default `true`);
  - `update_check.url` (default the GitHub feed above; must be `https://`;
    lets authrizer or an air-gapped mirror point elsewhere);
  - an env override through the usual `ZEROAUTHY_UPDATE_CHECK__ENABLED`.
  - Documented in `docs/configuration.md` (generated) and in the deployment
    guide's "Outbound connections" list.
- **API:** `GET /api/console/version` returns `{"current","latest","url"}`,
  or `{"current"}` when there's no newer release, the check is disabled, or
  it has never succeeded. It is answered only to operators with access to
  the Admin Tenant (system scope). Others get 403, and the console doesn't
  call it for them.
- **Console:**
  - Home shows an info Banner (`data-testid="update-available"`) to those
    operators on every tenant's Home: "zeroauthy {latest} is available. You
    are running {current}." It links to the release page and to
    `docs/upgrading.md` at that release, built with the existing
    `changelogURL`/`docURL` helpers.
  - No banner when there is nothing newer.
  - The new strings are translated into all 29 other languages, as the
    locale parity test requires.

### 5. Docs

- **`docs/upgrading.md`:** a new "Rolling upgrades" section:
  - from release X on, upgrading one release at a time with a rolling
    deploy is supported while no breaking migration is involved, and
    `/readyz` reports the version and schema state;
  - releases with a breaking migration are listed in the changelog under
    "Breaking upgrade" and need stop-all → migrate → start, with a restore
    to roll back;
  - skipping releases is supported only through stop-all → migrate →
    start.
- **`CONTRIBUTING.md`:** expand/contract rules, the header, the
  Go-conversion rule and the lint.
- **`docs/deployment.md`:** the update check, what it sends and how to turn
  it off.
- **CHANGELOG.**

## Authrizer side (written into authrizer-website, not built here)

A note in `authrizer-website/docs/zeroauthy-integration-todo.md` lists what
that repo needs:
- an upgrade job in the Milestone 2 runner that rolls a target
  `ZEROAUTHY_VERSION` out in waves: authrizer's own `authrizer-auth` app,
  then a few canaries, then the rest;
- a database backup or snapshot before each instance;
- for each instance: update the app spec's image tag, wait for the deploy to
  become ACTIVE, then confirm `/readyz` reports the target `version` with
  `schema.version == schema.latest`;
- pause the rollout and email the owner on the first failure;
- refuse automatic rollout of releases marked "Breaking upgrade", or handle
  them with an explicit stop-then-deploy path;
- set `ZEROAUTHY_UPDATE_CHECK__ENABLED=false` on customer apps, since
  customers can't act on the notice;
- the item 7 (hosted sub-tenants) placeholder.

## Left to the builder

- Exact lint keyword lists per dialect, and test fixture layout.
- The semver library: use `golang.org/x/mod/semver` if it is already in
  `go.mod`; otherwise write a small comparator for `vMAJOR.MINOR.PATCH[-pre]`
  rather than adding a dependency.
- Banner wording polish and its placement under the existing Home banners.
- How the compatibility job seeds the login user (reuse
  `tests/e2e/seed.yaml` patterns).

## Verification

- **sqlstore tests** on all three dialects:
  - floor computation;
  - compatible-newer accepted with a warning;
  - breaking-newer refused, naming the migration;
  - header parsing, and a mismatch across dialects caught;
  - the lint accepts additive and rejects breaking statements.
- **`/readyz` JSON:** on SQL stores, and on the memory store without the
  schema fields.
- **updatecheck tests** against an `httptest` TLS server:
  - stable vs. prerelease selection, drafts ignored;
  - no notice when current is newest;
  - dev build skipped;
  - body limit, redirect refusal, non-https URL rejected by config
    validation;
  - only the User-Agent is sent.
- **Console:** vitest for the banner (shown, hidden, links) and the API
  client; an E2E step in the browser lane with `update_check.url` pointed
  at a local fixture serving a newer release.
- **CI:** the compatibility job passes with "no baseline" now. Its script
  is also run locally with `COMPAT_BASE` set to a local commit that already
  contains the floor, against a HEAD that adds one additive and then one
  breaking test migration, to prove both outcomes before relying on it.
