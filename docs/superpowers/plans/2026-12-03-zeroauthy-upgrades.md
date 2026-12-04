# Unattended Upgrades and New-Version Notice Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make rolling upgrades of zeroauthy safe and machine-checkable, and show operators when a newer release exists.

**Architecture:**
- `schema_migrations` records which migrations break older binaries. A binary accepts a newer schema when nothing beyond its own latest is breaking.
- A lint test and an upgrade E2E lane keep migrations compatible.
- `/readyz` reports version and schema state.
- A new `internal/updatecheck` package polls the releases feed; operators with Admin Tenant access see a Home banner through `GET /api/system/version`.

**Tech Stack:** Go (sqlstore, chi, koanf), `golang.org/x/mod/semver`, Vue 3 console with vue-i18n, Playwright, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-03-zeroauthy-upgrades-design.md`

## Global Constraints

- **Dependencies:** no new modules. `golang.org/x/mod` is already in go.mod (indirect; it becomes direct).
- **Outbound HTTP:** only through `httpx.GuardedDialer`.
- **Workflows:**
  - `permissions: {}` (or the existing minimum), `uses:` pinned to a full SHA, `persist-credentials: false`, values passed into `run:` via `env:`;
  - run `uvx zizmor .` after any workflow edit.
- **Commits:** `git commit -s` with the session trailers. The branch is `plan-upgrades`; never push to main.
- **Console:**
  - every new string goes in all 30 locale files, with the same keys and placeholders (`locales/parity.test.ts`);
  - `make console` twice with identical output before committing dist.
- **Formatting:** `gofmt -l` clean on tracked files.
- **Local test runs:** use `TMPDIR`/`GOTMPDIR` on `/dev/shm/<name>`.
- **Grandfathered migrations:** the lint applies to migrations numbered above **63** (the last in v1.0.0-rc.2).
- **Floor column:** `breaks_older INTEGER NOT NULL DEFAULT 0` in all three dialects; breaking means `breaks_older = 1`.
- **Header:** the first line of a breaking migration file is `-- zeroauthy:breaks-older <reason>`, where the reason is non-empty.
- **Update check:**
  - poll every 12 h ±1 h jitter, first poll 1 min after start;
  - 10 s timeout, 256 KiB body limit, no redirects;
  - `User-Agent: zeroauthy/<version>`.
- **Default feed:** `https://api.github.com/repos/occupysaas/zeroauthy/releases?per_page=20`.

## Deviations from the spec (rulings)

- **Endpoint path:** the notice endpoint is `GET /api/system/version`, not `/api/console/version`. The system API already carries operator authentication, and `/api/system/runner-sandbox` is the precedent. Cost if wrong: one route rename.
- **Private networks:** adds `update_check.allow_private_networks` (default false), so the E2E release feed on loopback is reachable, matching `domain_check` and `events`. Cost: one extra config key.
- **Compatibility lane:**
  - it downloads the base release's `linux_amd64` tarball, verified against `SHA256SUMS`, instead of building a tag;
  - it uses SQLite, since the floor logic itself runs on all three dialects in sqlstore tests;
  - it checks sign-in with the password-realm grant instead of a hosted login page.

  Cost: Postgres-specific runtime drift between releases is caught only by the sqlstore tests.
- **Notice E2E:** the browser check for the notice runs in the same new upgrade lane, with a version-stamped binary. The browser lane's binary is unversioned (`dev`), and unversioned builds never check.

## Review Focus

1. **Missing floor column:** a database last touched by an old binary (rc.2) has no `breaks_older` column. A newer schema there must be refused, not treated as compatible.
2. **MySQL resumable path:** `applyResumableMySQL` inserts `schema_migrations` rows too. Breaking migrations applied through it must record `breaks_older = 1`.
3. **Feed abuse:** an oversized, redirecting, non-JSON or hostile feed (huge `tag_name`, invalid semver, drafts) never panics or shows a bogus banner. It keeps the last good result.
4. **Notice audience:** tenant-only operators get 403 from `/api/system/version`, and the console doesn't call it for them.
5. **Startup with an incompatible newer schema:** auto-migrate on fails with the error naming the breaking migration; the process doesn't silently serve.

---

### Task 1: Schema compatibility floor

**Files:**
- Modify: `internal/store/sqlstore/migrate.go` (migration struct, loader, `CheckSchema`, `migrateTo`, `applyMigration`, `applyResumableMySQL`)
- Modify: `internal/store/store.go` (add `SchemaStatus`)
- Modify: `internal/app/app.go` (`prepareSchema` logs the compatible-newer warning)
- Test: `internal/store/sqlstore/migrate_test.go`

**Interfaces:**
- Produces:
  - `type SchemaStatus struct { Version, Latest, Floor int64; FloorKnown bool }` in `internal/store`;
  - `func (s *Store) SchemaStatus(ctx context.Context) (store.SchemaStatus, error)` on `sqlstore.Store`;
  - `migration` gains `breaksOlder bool` and `reason string`.

- [ ] **Step 1: Write the failing tests** in `migrate_test.go`:
  - `TestMigrate` "Database ahead" part, now three cases on every dialect from `dsnsUnderTest`:
    1. Insert `(LatestVersion()+1, 0, breaks_older 0)`: `CheckSchema` and `Migrate` return nil, and `SchemaStatus` = `{Version: latest+1, Latest: latest, Floor: 0, FloorKnown: true}`.
    2. Insert `(latest+2, 0, 1)`: both return an error containing `newer than this binary` and `migration latest+2 breaks older versions`.
    3. On a fresh database migrated, then `ALTER`ed to drop `breaks_older` (SQLite: recreate the table without the column), insert `latest+1`: refused with `newer than this binary`, and `FloorKnown == false`.
  - `TestBreaksOlderHeader`: `parseHeader("-- zeroauthy:breaks-older drops users.legacy\nALTER ...")` returns `(true, "drops users.legacy")`; a missing reason is an error; any other first line returns `(false, "")`.
  - `TestBreakingHeadersMatchAcrossDialects`: for each version, `breaksOlder` is equal in sqlite, postgres and mysql.
  - `TestMigrateRecordsBreaksOlder`: `applyMigration` of a synthetic `migration{version: latest+1, breaksOlder: true}` with no statements writes `breaks_older = 1`.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `TMPDIR=/dev/shm/up GOTMPDIR=/dev/shm/up go test ./internal/store/sqlstore -run 'TestMigrate$|TestBreaksOlder|TestBreakingHeaders|TestMigrateRecords' -count=1`
Expected: FAIL. Case 1 reports "newer than this binary", and `parseHeader`/`SchemaStatus` are undefined.

- [ ] **Step 3: Implement**
  - `parseHeader(src string) (bool, string, error)`, called from `migrations()`.
  - `ensureMigrationsTable(ctx)`: creates the table with `breaks_older INTEGER NOT NULL DEFAULT 0`, or adds the column when missing. It checks with `pragma_table_info` on SQLite and `information_schema.columns` elsewhere. Called at the top of `migrateTo`, replacing the inline `CREATE TABLE`.
  - `SchemaStatus`: Version from `SchemaVersion`, Latest from `LatestVersion`, Floor from `SELECT COALESCE(MAX(version),0) FROM schema_migrations WHERE breaks_older = 1`. FloorKnown is false when the column is absent; it doesn't call `ensureMigrationsTable`, because `CheckSchema` must not write.
  - **Rule:** with V > L, refuse unless `FloorKnown && Floor <= L`.
  - **Refusal error:** `errNewer` gains the breaking version: `database schema version %d is newer than this binary (%d); migration %d breaks older versions; upgrade zeroauthy`. Without a known floor, the message stays as today.
  - Both `INSERT INTO schema_migrations` statements write `breaks_older`.
  - `prepareSchema` logs `log.Warn("database schema is newer than this binary but compatible", "schema", V, "binary", L)` when V > L.

- [ ] **Step 4: Run the tests to verify they pass**

Run: the Step 2 command, plus `go test ./internal/store/sqlstore -count=1` (SQLite).
Expected: PASS.

- [ ] **Step 5: Run on the server dialects in podman**

Run: `./scripts/test-sql.sh` in the background, logging to `/dev/shm/up/sql.log`. Don't poll; wait for the completion notice.
Expected: exit 0. Record any failure verbatim.

- [ ] **Step 6: Commit** — `feat(sqlstore): schema compatibility floor for rolling upgrades`

### Task 2: Migration lint

**Files:**
- Create: `internal/store/sqlstore/migratelint.go`, `internal/store/sqlstore/migratelint_test.go`

**Interfaces:**
- Consumes: `migration{statements, breaksOlder, reason}` and `migrations()` from Task 1.
- Produces: `func lintStatement(dialect, stmt string) error` (nil when additive).

- [ ] **Step 1: Write the failing tests** in `TestLintStatement`, a table test per dialect:
  - **accepted:**
    - `CREATE TABLE x (...)`;
    - `CREATE INDEX i ON t (a)`;
    - `CREATE UNIQUE INDEX u ON newtable (a)` when `newtable` was created earlier in the same migration;
    - `ALTER TABLE t ADD COLUMN c TEXT`;
    - `ALTER TABLE t ADD COLUMN c INTEGER NOT NULL DEFAULT 0`;
    - `ALTER TABLE t ADD c VARCHAR(10) NULL` (MySQL);
    - `INSERT INTO t ...`.
  - **rejected, each error naming the statement:**
    - `DROP TABLE t`, `DROP INDEX i`;
    - `ALTER TABLE t DROP COLUMN c`, `ALTER TABLE t RENAME TO u`, `ALTER TABLE t RENAME COLUMN a TO b`;
    - `ALTER TABLE t ALTER COLUMN c TYPE TEXT`, `ALTER TABLE t MODIFY c TEXT`;
    - `ALTER TABLE t ADD COLUMN c TEXT NOT NULL` (no default);
    - `UPDATE t SET ...`, `DELETE FROM t`;
    - `CREATE UNIQUE INDEX u ON existing (a)`.

  `TestMigrationsAreCompatible`: for every dialect and every migration numbered above 63 without `breaksOlder`, each statement passes `lintStatement`. The failure message reads: `migration %s: %q is not additive; split the change across releases (docs: CONTRIBUTING.md#database-migrations) or mark the file with "-- zeroauthy:breaks-older <reason>"`.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test ./internal/store/sqlstore -run 'TestLintStatement|TestMigrationsAreCompatible' -count=1`
Expected: FAIL (`lintStatement` undefined).

- [ ] **Step 3: Implement `lintStatement`.** Upper-case the statement, collapse whitespace, then match keyword prefixes. When a statement isn't recognized, reject it.

- [ ] **Step 4: Run the tests to verify they pass.** Expected: PASS, including migrations 64 and 65. If either fails, rule on it in the ledger: mark it or adjust the lint. Never loosen the lint just to pass.

- [ ] **Step 5: Commit** — `test(sqlstore): lint new migrations for compatibility with the previous release`

### Task 3: Version and schema on `/readyz`

**Files:**
- Modify: `internal/server/server.go` (`Deps.Schema`, readyz handler)
- Modify: `internal/app/app.go` (pass `Schema` from the unwrapped store before `events.Wrap`)
- Test: `internal/server/readyz_test.go` (create)

**Interfaces:**
- Consumes: `store.SchemaStatus` and `(*sqlstore.Store).SchemaStatus` from Task 1.
- Produces: `Deps.Schema func(context.Context) (store.SchemaStatus, error)` (nil for stores without migrations).

- [ ] **Step 1: Write the failing tests** in `TestReadyz`:
  - **With `Schema` returning `{66,66,0,true}` and `buildinfo.Version="1.2.3"`:** 200 with body exactly `{"status":"ok","version":"1.2.3","schema":{"version":66,"latest":66,"floor":0}}`.
  - **With `Schema` nil:** 200 with `{"status":"ok","version":"1.2.3"}`.
  - **With a failing `Ping`:** 503 with `{"status":"unavailable"}`, and no schema field.
  - **With `Schema` returning an error:** 503.

- [ ] **Step 2: Run** `go test ./internal/server -run TestReadyz -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement.** Read the schema inside the existing 2 s context.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** — `feat(server): readyz reports version and schema state`

### Task 4: Update checker, config and `GET /api/system/version`

**Files:**
- Create: `internal/updatecheck/updatecheck.go`, `internal/updatecheck/updatecheck_test.go`
- Modify: `internal/config/config.go` (add `UpdateCheck` section and validation); regenerate `docs/configuration.md` with `go generate ./internal/config`
- Modify: `internal/mgmt/clients.go` (field `Updates UpdateSource`); create `internal/mgmt/system_version.go`; test `internal/mgmt/system_version_test.go`
- Modify: `internal/server/server.go` (route `mr.Get("/api/system/version", mh.GetVersion)`, `Deps.Updates`); `internal/app/app.go` (construct and `Start` the checker when enabled)

**Interfaces:**
- **Produces:**
  - `type Release struct { Version, URL string }`;
  - `func New(cfg Config) *Checker` with `Config{URL string; Current string; AllowPrivateNetworks bool; RootCAs []*x509.Certificate; Interval, Timeout time.Duration}`;
  - `func (c *Checker) Start(ctx context.Context)` (background loop);
  - `func (c *Checker) Latest() (Release, bool)` (true only when newer than Current);
  - `func (c *Checker) poll(ctx context.Context) error`.
- **mgmt:**
  - `type UpdateSource interface { Latest() (updatecheck.Release, bool) }`;
  - `func (h *Handlers) GetVersion(w, r)`.
- **Config:** `config.UpdateCheck{Enabled bool koanf:"enabled"; URL string koanf:"url"; AllowPrivateNetworks bool koanf:"allow_private_networks"}`, with Enabled defaulting to true and URL to the GitHub feed.

- [ ] **Step 1: Write the failing tests**
  - **`updatecheck_test.go`, against an `httptest.NewTLSServer` feed with its cert in `RootCAs` and `AllowPrivateNetworks: true`:**
    - `TestStableIgnoresPrereleases`: current `1.0.0`; feed `[v1.1.0-rc.1 prerelease, v1.0.1, v0.9.0, v2.0.0 draft]`. `Latest()` returns `{1.0.1, <html_url>}`.
    - `TestPrereleaseSeesPrereleases`: current `1.0.0-rc.2`; feed `[v1.0.0-rc.3 prerelease, v0.9.0]`. Returns `1.0.0-rc.3`.
    - `TestNothingNewer`: current `1.0.1`; feed `[v1.0.1]`. Returns `(Release{}, false)`.
    - `TestDevNeverPolls`: current `dev`; `Start` makes no request (count the hits).
    - `TestKeepsLastGood`: a good poll, then a 500, then `{"not":"json"}`, then a body over 256 KiB, then a 302 to another host. `Latest()` still returns the first result, and nothing panics.
    - `TestIgnoresBadTags`: tags `"latest"` and a 10 KiB string are skipped.
    - `TestSendsOnlyUserAgent`: the request has `User-Agent: zeroauthy/1.0.0`, and no `Authorization`, `Cookie` or query beyond the configured URL's.
  - **`config` test:**
    - `update_check.url: http://x` fails validation with `update_check.url must be an https URL`;
    - `ZEROAUTHY_UPDATE_CHECK__ENABLED=false` disables the check.
  - **`system_version_test.go`, with a fake `UpdateSource`:**
    - a full operator gets `{"current":"1.0.0","latest":"1.0.1","url":"…"}`;
    - when there's nothing newer, `{"current":"1.0.0"}`;
    - an operator limited to `["acme"]` gets 403 `insufficient_scope`;
    - with `Updates` nil, `{"current":…}`.

- [ ] **Step 2: Run** `go test ./internal/updatecheck ./internal/config ./internal/mgmt -run 'Test(Stable|Prerelease|Nothing|Dev|Keeps|Ignores|Sends|.*UpdateCheck|.*Version)' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement**
  - Compare with `semver.Compare("v"+a, "v"+b)`, accepting tags with or without a `v` prefix. Reject a tag when `!semver.IsValid` or it's longer than 64 bytes.
  - The client follows the domaincheck transport pattern: guarded dialer, TLS ≥1.2, `CheckRedirect` returning `http.ErrUseLastResponse`, and a 10 s `Timeout`.
  - Store the result under a mutex.
  - `GetVersion` allows only `caller.Kind == Operator && manages(caller.Tenants, "system")`.
  - `app.go` skips constructing the checker when `!cfg.UpdateCheck.Enabled`. Leave `Deps.Updates` nil when it isn't constructed, and copy it into mgmt only when non-nil (the PR #137 typed-nil lesson).
- [ ] **Step 4: Run.** Expected: PASS, plus `go test ./internal/config` (`reference_test.go` passes with the regenerated docs).
- [ ] **Step 5: Commit** — `feat: update check and GET /api/system/version`

### Task 5: Console banner

**Files:**
- Modify: `console/src/api/client.ts` (`systemVersion(): Promise<{current: string; latest?: string; url?: string}>`, calling `this.request(this.systemOrigin, 'GET', '/api/system/version')`)
- Create: `console/src/pages/UpdateBanner.vue`; modify `console/src/pages/Home.vue` (render it first, under the h1)
- Modify: all 30 `console/src/locales/*.ts` (keys `updateAvailable.title {latest} {current}`, `updateAvailable.releaseNotes`, `updateAvailable.howToUpgrade`)
- Test: `console/src/pages/updateBanner.test.ts`; rebuild `console/dist`

**Interfaces:**
- Consumes: the `/api/system/version` response from Task 4.
- Produces: an element with `data-testid="update-available"`.

- [ ] **Step 1: Write the failing tests** (`mountAt(Home, '/t/acme', …)` as in `tenants/tenantAdmin.test.ts`):
  - **Shows:** the response `{current:'1.0.0', latest:'1.0.1', url:'https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.1'}` renders the banner with the text `zeroauthy 1.0.1 is available. You are running 1.0.0.` It has a link to that URL, and a link whose href is `docURL('docs/upgrading.md')` built at tag `v1.0.1`.
  - **Hidden:** with `{current:'1.0.0'}`, there's no banner.
  - **Not called without access:** when the tenant list has no reserved tenant (a tenant-only operator), no request goes to `/api/system/version`.
  - **Errors:** a 500 shows no banner and no error.
- [ ] **Step 2: Run** `npx vitest run src/pages/updateBanner.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement.** Translate the strings into every locale with the same placeholders, and use each locale's existing word for "version". Then run `npx vitest run src/locales`.
- [ ] **Step 4: Run** the full `npx vitest run`, `npx vue-tsc --noEmit` and `npm run lint`. Expected: all pass. Then `make console` twice, with identical hashes.
- [ ] **Step 5: Commit** — `feat(console): new-version banner on Home`

### Task 6: Upgrade E2E lane

**Files:**
- Create:
  - `tests/e2e/run-upgrade.sh`;
  - `tests/e2e/upgrade-compat-base` (one line; empty now);
  - `tests/e2e/upgrade-config.yaml`, `tests/e2e/upgrade-seed.yaml`;
  - `tests/e2e/release-feed.mjs`, `tests/e2e/fixtures/releases.json`;
  - `tests/e2e/m50-update-notice.spec.mjs`.
- Modify:
  - `tests/e2e/playwright.config.mjs` (ignore `m50-update-notice.spec.mjs` unless `E2E_M50=1`);
  - `Makefile` (`e2e-upgrade` target and `.PHONY`);
  - `.github/workflows/ci.yml` (add `e2e-upgrade` to the e2e matrix).

**Interfaces:**
- Consumes:
  - `/readyz` JSON (Task 3);
  - the compatible-newer log line `database schema is newer than this binary but compatible` (Task 1);
  - the banner test id (Task 5);
  - `update_check.url` and `update_check.allow_private_networks` (Task 4).

- [ ] **Step 1: Write the lane**
  - **Part A, compatibility.** Skipped with `upgrade compat: no baseline release yet (tests/e2e/upgrade-compat-base is empty)` when the file is empty. Otherwise, with `BASE=<tag>`:
    1. Download `zeroauthy_${BASE#v}_linux_amd64.tar.gz` and `SHA256SUMS` with `gh release download` (`GH_TOKEN` from `env:`), and verify them with `sha256sum -c`.
    2. Build HEAD; run `zeroauthy migrate` (HEAD) on a fresh SQLite file with `upgrade-config.yaml` and `upgrade-seed.yaml`.
    3. Start the base binary on the same file.
       - **If it starts:**
         - its log contains the compatible-newer line;
         - `/readyz` is 200 and reports `version == ${BASE#v}`;
         - a `client_credentials` token for the seeded M2M client works;
         - a Management API user create, read and delete works;
         - a `password-realm` grant for the seeded user returns an `id_token`.
       - **If it exits:**
         - stderr contains `breaks older versions`;
         - the number N named there has `breaks_older = 1` in `schema_migrations` (`sqlite3` CLI or a tiny Go helper under `tests/e2e/upgrade-check`);
         - CHANGELOG's `Unreleased` section contains `Breaking upgrade` and `migration N`.
  - **Part B, notice:**
    1. Build HEAD with `-ldflags "-X main.version=1.0.0"`.
    2. Start `release-feed.mjs` serving `fixtures/releases.json` (`v1.0.1` stable, `v1.1.0-rc.1` prerelease) on `https://localhost:3444/releases`.
    3. Start the server with `ZEROAUTHY_UPDATE_CHECK__URL=https://localhost:3444/releases`, `ZEROAUTHY_UPDATE_CHECK__ALLOW_PRIVATE_NETWORKS=true` and `SSL_CERT_DIR` trusting the test certificate (as `run-browser.sh` does).
    4. Run a hidden test hook, `ZA_TEST_MODE=1` plus `ZA_TEST_UPDATE_CHECK_DELAY=1s` (read only in test mode, like `ZA_TEST_PHONE_ENDPOINTS`), so the first poll happens fast.
    5. Run `E2E_M50=1 npx playwright test m50-update-notice.spec.mjs`. The spec signs in an operator (setup link from `zeroauthy admin create`) and expects `getByTestId('update-available')` to contain `zeroauthy 1.0.1 is available. You are running 1.0.0.`, with a link to the fixture's `html_url`.
- [ ] **Step 2: Run** `TMPDIR=/dev/shm/up GOTMPDIR=/dev/shm/up make e2e-upgrade` in the background. Expected: Part A prints the skip line, and Part B passes.
- [ ] **Step 3: Prove Part A both ways locally, without committing the test migrations.**
  1. Set `upgrade-compat-base` aside. Point `COMPAT_BASE_BINARY=<path>` (a script override, documented in its header) at a binary built from this branch.
  2. Add a temporary additive `0066_compat_probe.sql` (`CREATE TABLE compat_probe (id INTEGER)` in each dialect) and run. Expected: base starts and the smoke passes.
  3. Replace it with `-- zeroauthy:breaks-older compat probe` plus `DROP TABLE compat_probe`, and add `Breaking upgrade … migration 66` to a scratch CHANGELOG copy (`COMPAT_CHANGELOG=<path>` override). Expected: the refusal path passes.
  4. Delete the probe files, and record both runs in the ledger.
- [ ] **Step 4: Workflow.** Add `e2e-upgrade` to the matrix; it needs no podman. Run `uvx zizmor .` and expect no new findings.
- [ ] **Step 5: Commit** — `test(e2e): upgrade lane (previous-release compatibility and new-version notice)`

### Task 7: Docs, local verification, PR

**Files:**
- Modify: `docs/upgrading.md` (a "Rolling upgrades" section, as in the spec §5); `CONTRIBUTING.md` (a "Database migrations" section: expand/contract, the header, the Go-conversion rule, the lint); `docs/deployment.md` (an "Update check" section under outbound connections: what it sends and how to turn it off); `RELEASING.md` (after a release that ships the floor, set `tests/e2e/upgrade-compat-base` to its tag; list breaking migrations under "Breaking upgrade"); `docs/management-api.md` (the system API table: `/api/system/version`; the `/readyz` fields wherever health endpoints are documented); `CHANGELOG.md`.

- [ ] **Step 1: Write the docs.**
- [ ] **Step 2: Run the fast tier** in the background: `TMPDIR=/dev/shm/up GOTMPDIR=/dev/shm/up go test ./...` to a log. Expected: exit 0. Also `gofmt -l` on tracked files: no output.
- [ ] **Step 3: Run the affected E2E suites:** `make e2e-upgrade`, `./tests/e2e/run-browser.sh m13-console.spec.mjs` (Home still renders), `make e2e-a11y` (banner absent; a11y unchanged). Expected: all pass.
- [ ] **Step 4: Final whole-branch review** per the executing skill.
- [ ] **Step 5: Push and open the PR.** Push `plan-upgrades` and open a PR naming the security-sensitive packages: `internal/store` (migration rules), `internal/server` (readyz, new route), `internal/mgmt` (system API auth), and the new outbound client `internal/updatecheck` (guarded dialer). Report the CI results; merge only with approval.
