# Contributing to zeroauthy

Thanks for your interest in zeroauthy. This guide covers how to propose
changes and what every contribution must agree to.

New to the code? [How the code is organised](docs/architecture.md) follows a
login through it and says what each Go package is for. Update it when you
add, remove or repurpose a package.

## Before you start

1. **Read [`CLEAN_ROOM.md`](CLEAN_ROOM.md).** zeroauthy is a clean-room,
   Auth0-compatible implementation. Every contribution must follow that
   policy, and the pull request template asks you to confirm it.
2. **Read [`AGENTS.md`](AGENTS.md).** It holds the repository rules for AI
   agents and anyone else running tests: how to run long test suites and how
   plans are verified in CI.
3. **Agree on the work first.** Open an issue, or ask the maintainer, before
   starting anything substantial, so effort isn't spent on changes that
   can't be merged. Reviews may take a while.
4. **Report security issues privately** as described in
   [`SECURITY.md`](SECURITY.md), not in a public issue or pull request.

## How work is planned and built

zeroauthy is built with AI coding agents, following a roadmap Claude
created:

- [Management API roadmap](docs/superpowers/specs/2026-10-19-zeroauthy-management-roadmap-design.md):
  the numbered plans and the coverage table of completed and remaining work.
- [v1.0 release scope](docs/superpowers/specs/2026-11-02-zeroauthy-v1-release-scope.md):
  which plans must ship in v1.0, which ship only if ready, and which come
  after 1.0.

Specs and plans that already exist are under `docs/superpowers/specs/` and
`docs/superpowers/plans/`, with implementation records in
`docs/superpowers/`. Check them before starting, and pick up the next
unfinished item rather than starting a new one.

**Every remaining roadmap item already has a spec and a plan** (written
2026-11-16, not yet implemented). The index is
[`docs/superpowers/README.md`](docs/superpowers/README.md); it links each
spec and plan and points to the roadmap table of rulings still needed.

### 1. Set up Claude Code with the Superpowers plugin

Install [Claude Code](https://claude.com/claude-code), then install the
Superpowers plugin, which provides the brainstorming and planning skills:

```
/plugin install superpowers@claude-plugins-official
```

### 2. Write a spec and an implementation plan for each roadmap item

For each item, in roadmap order:

1. **Spec:** run the brainstorming skill (`superpowers:brainstorming`) to
   produce a design spec in `docs/superpowers/specs/`.
2. **Implementation plan:** turn the reviewed spec into a step-by-step plan
   in `docs/superpowers/plans/` using the writing-plans skill
   (`superpowers:writing-plans`).

Follow the existing naming pattern
(`YYYY-MM-DD-zeroauthy-<topic>-design.md` for specs,
`YYYY-MM-DD-zeroauthy-plan-<n>-<topic>.md` for plans).

### 3. Use a strong model for specs and plans

Write and review every spec and every implementation plan with a strong
model at **medium effort or higher**. Strong models are Claude Opus 5.5 or
later, Claude Fable 5.2 or later, Astra, or newer models. Address the review
findings and commit the result before continuing.

### 4. Implement the reviewed plan

Implement the reviewed plan with Sol or Opus, for example using
`superpowers:subagent-driven-development` or `superpowers:executing-plans`.

### 5. Review the implementation

A strong model should review the code, but this is recommended rather than
required. Either option is fine:

- **Review it now** with a strong model, ideally a different one from the
  model that wrote the code. A second model brings a different perspective.
- **Finish the implementation and open the pull request.** A strong model
  can review it later, before it is merged.

## Workflow

Contributors work from a fork. Nobody pushes directly to this repository.

1. Fork the repository and create a branch from `main`. For roadmap work,
   name it `plan-<n>-<topic>`.
2. Make your change. Keep each pull request focused on one plan or fix.
3. Test as described in [`AGENTS.md`](AGENTS.md): run each task's focused
   tests while you work, and at the end of a plan run the fast local tier
   (`go test ./...` plus the plan's own E2E suite). The full suite runs in
   GitHub Actions (`.github/workflows/plan-branch.yml`) on `plan-*`
   branches. If Actions is enabled on your fork it runs there; otherwise the
   maintainer runs it before merging. Note the commands and results in the
   pull request.
4. Sign off every commit (see below).
5. Open a pull request against `main` and complete the template, including
   the clean-room checklist. Merging needs green CI and maintainer approval.

## Running from source

Building needs the Go version in `go.mod`; the console needs Node 22 or
later. The end-to-end test configuration (`tests/e2e/config.yaml`: memory
storage, debug logging, published test secrets and the tenants, apps and
users in `tests/e2e/seed.yaml`) is handy for development. Never use it for
real users.

```bash
go build -o bin/zeroauthy ./cmd/zeroauthy

# Self-signed certificate for localhost and the console's system host
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,DNS:system.localhost" \
  -keyout key.pem -out cert.pem

ZEROAUTHY_SERVER__TLS_CERT_FILE=cert.pem ZEROAUTHY_SERVER__TLS_KEY_FILE=key.pem \
ZEROAUTHY_BOOTSTRAP__ADMIN_EMAIL=you@example.com \
  ./bin/zeroauthy serve --config tests/e2e/config.yaml
```

- **Token:** `curl --cacert cert.pem https://localhost:8443/oauth/token -d grant_type=client_credentials -d client_id=e2e-m2m -d client_secret=e2e-m2m-secret-not-for-production -d audience=https://api.e2e.local`
- **Login page:** open
  `https://localhost:8443/authorize?client_id=e2e-spa&response_type=code&redirect_uri=https://localhost:3443/&scope=openid%20profile&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&state=demo`
  and sign in as `alice@e2e.local` / `Correct-Horse-Battery-9`.
- **Console:** with memory storage, only the server can create the first
  operator, so the command above sets `ZEROAUTHY_BOOTSTRAP__ADMIN_EMAIL`. The
  server writes the one-time setup link to an owner-only file in the
  temporary directory and logs its path as `setup_file`. Open the link,
  choose a password, then sign in at `https://system.localhost:8443/admin/`.
  `zeroauthy admin create` works only with persistent storage, because it
  opens the database directly.
- **API reference:** `https://localhost:8443/docs`; the contracts are in
  [api/](api/).

The console (`console/dist`) is embedded in the binary at build time: after
changing it, run `make console`, then rebuild the binary.

### Make targets

```bash
make test           # unit, contract and storage conformance tests (memory and SQLite)
make test-sql       # SQL driver tests against PostgreSQL and MySQL containers (podman or docker)
make generate       # regenerate code from api/authentication.yaml and api/management.yaml
make console        # lint, test and rebuild the admin console
make e2e            # Auth0 SDKs against a live zeroauthy (Node 22+, openssl); other e2e-* targets run one area each
make check-sources  # verify every x-source provenance link
make conformance    # OpenID conformance suite in containers (Linux; about 10-20 minutes)
```

## Database migrations

Hosted deployments upgrade with rolling deploys, so for a while the previous
release runs on the schema your migration produces. Migrations under
`internal/store/sqlstore/migrations/` (one copy per dialect) must keep it
working:

- **Expand, then contract.** Add tables, nullable or defaulted columns,
  indexes and rows. To rename or remove something, add the new shape in one
  release, move the code to it, and drop the old shape in a later release.
- **Allowed without a header** (migrations after 0063): `CREATE TABLE`,
  `CREATE INDEX`, `CREATE UNIQUE INDEX` on a table created in the same
  migration, `ALTER TABLE ... ADD COLUMN` that is nullable or has a default,
  `ADD INDEX`, and `INSERT`. `TestMigrationsAreCompatible` refuses anything
  else and names the statement.
- **Breaking changes** need a first line
  `-- zeroauthy:breaks-older <reason>` in every dialect's copy. Older
  binaries then refuse the database, so add a **Breaking upgrade** entry
  naming the migration to the changelog's `Unreleased` section; the upgrade
  E2E lane (`make e2e-upgrade`) checks it.
- **Go conversions at startup** (rewriting stored data in a format older
  releases cannot read) ship with a breaking-marked migration in the same
  release, an empty one with only the header if no schema changes.

## Running tests by area

`go test ./...` runs everything. To run the area you are working on, use the
same groups CI uses (`scripts/test-group.sh`):

```bash
make test-groups                      # groups and their packages
make test-group G=protocol            # oauth, oidc, authz, login, hostedlogin, webauthn
make test-group G=mgmt ARGS=-race     # mgmt, server, app, seed, api
make test-group G=tenant-code         # actions, noderunner, customdb, dbconn, federation
make test-group G=store-sqlite        # the SQL store (SQLite; see scripts/test-sql.sh for the servers)
make test-group G=store-grpc          # the gRPC storage plugin
make test-group G=rest                # every package no other group names
```

CI runs each group as its own `go test -race` job. The two store groups are
split further into shards (`store-sqlite:1` … `:3` and `:other`): shards 1–3
run the shared `pkg/storetest` conformance suite by area, `:other` runs the
package's remaining tests. To run one storetest area against a driver:

```bash
ZA_STORETEST_AREAS=oauth go test -run '^TestConformance$' ./internal/store/sqlstore
```

The areas are `identity`, `oauth`, `orgs`, `runtime` and `tenancy`
(`storetest.Areas`); `ZA_STORETEST_SKIP_AREAS` runs every area except the
ones named. A new suite must be added to an area, or `pkg/storetest`'s own
test fails.

## Reviewing translations

Run `cd console && npm test -- src/locales/parity.test.ts` after installing
the console dependencies. The same tests run under `make console`. They use
only checked-in catalogs. They cover the console and the hosted login, error
and email messages in `internal/i18n/locales`.

For a side-by-side review, run the following from the repository root,
substituting the target locale for `es`.

```sh
cd console
VITE_REVIEW_TRANSLATIONS=es npm test -- --silent=false src/locales/parity.test.ts > /tmp/review-es.log
```

Each review row shows the surface, locale, message key, English source and
translation. Search for the key in the UI or template to see the action a
reader takes. Have a fluent reviewer check ambiguous words when adding a
locale or changing a feature. Check the meaning of the whole sentence,
including negation, time limits and placeholders.

| Context | Intended meaning |
| --- | --- |
| Forms and Actions execution | A run of software |
| Encryption key state | Lifecycle status |
| Refresh button | Reload displayed data |
| OAuth scope | Requested or granted access |
| Security key | A physical authenticator |
| Token, secret, signing key | A credential, confidential value or cryptographic key, respectively |
| Claim, grant, realm | An assertion, authorization or authentication domain, respectively |

`console/src/locales/terminology.json` records preferred standalone labels.
The groups in `parity.test.ts` bind each meaning to specific keys. Add a
regression example there for confirmed mistranslations. Keep different
meanings separate, such as a refresh button and a refresh token. Allow
inflection in sentences and preserve provider brand names.

The tests catch selected known errors and likely English copies. They cannot
judge every translation. Shared log inventory descriptions are excluded
from the prose check and review output because they come from one source.

## Wall-clock checks

A test that asserts something finished within a real-time limit can fail on a
slow or busy CI runner when nothing is wrong. Write such upper limits with
`internal/testutil/wallclock` (`wallclock.Max` or `wallclock.Since`), called
from the top-level `Test` function, and keep the behaviour around them (which
error came back, lower limits) as ordinary assertions:

```go
start := time.Now()
if _, err := r.Lookup(ctx, "slow.test"); !errors.Is(err, ErrTimeout) {
	t.Fatalf("err = %v", err)
}
wallclock.Since(t, "slow lookup", start, 2*time.Second)
```

`ZA_WALLCLOCK=enforce` (the default) fails the test when a limit is missed;
`ZA_WALLCLOCK=report` only logs a `WALLCLOCK:` line. The E2E suites read the
same variable. CI's required jobs run with `report`; the advisory
`timing (advisory)` job runs only these tests with `enforce`
(`make test-wallclock`, or `scripts/test-wallclock.sh --list` to see them),
so a missed limit is reported there by name and never blocks a merge. The
`checks` job fails on a limit written directly against `time.Since`
(`scripts/test-wallclock.sh --lint`).

## Licence and sign-off (DCO)

zeroauthy is licensed under the [Apache License 2.0](LICENSE). Under section 5
of that licence, any contribution you submit is licensed under the same
terms.

Every commit must also carry a `Signed-off-by` line certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/):
that you wrote the change, or otherwise have the right to submit it under
the project's licence. Add it with `-s`:

```bash
git commit -s -m "your message"
```

which appends:

```
Signed-off-by: Your Name <you@example.com>
```

Use your real name and an email address you control. Pull requests with
unsigned commits will not be merged.

Dependabot's own commits are exempt, but only in pull requests Dependabot
opened, since the bot doesn't sign off. Any other commit pushed to a
Dependabot pull request still needs a sign-off.

The commands below take `upstream/main`: this repository's `main`, fetched
with `git fetch upstream` after
`git remote add upstream https://github.com/occupysaas/zeroauthy.git`. A
local `main` in your fork may be behind, which would also select commits you
didn't write.

- To sign off commits you've already made, run
  `git rebase --signoff upstream/main` and force-push your branch.
- The `dco` check on every pull request fails when a commit has no
  `Signed-off-by` line matching its author email. Run
  `scripts/check-dco.sh upstream/main HEAD` to check locally before you push.
- Commits made in the GitHub web interface, such as accepted review
  suggestions, need a sign-off too; GitHub adds one when this repository
  requires it for web-based commits.
