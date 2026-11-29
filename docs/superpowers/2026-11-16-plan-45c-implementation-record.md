# Plan 45c implementation record

Status: **implemented** 2026-11-29 on `plan-45c-infrastructure` (worktree
`/mnt/nvme2/code/zeroauthy-plan45c`), based on Plan 38d's head and merged with
`main` after PR #115. Migrations 0059 (client revisions), 0060 (phone backoff),
0061 (certificate retry).

Plan: [Plan 45c](plans/2026-11-16-zeroauthy-plan-45c-infrastructure-hardening.md). Spec:
[Infrastructure hardening](specs/2026-11-16-zeroauthy-infrastructure-hardening-design.md).
Decision: D-0280 (LR45c-1…10). Observation points I1–I5 in
[plan-1-followups.md](plan-1-followups.md#plan-45c-observation-points).

Rulings (2026-11-29): delegated by the maintainer to the design's recommendations:
Cloudflare, Route 53 and RFC 2136 with CNAME delegation; the design §3 backoff; the
dev-only `@axe-core/playwright` 4.14.0 pin (Deque's package, checked on npm).

## How it was built

Codex workers (allowed 2026-11-29): `codex2` Tasks 2–3, `codex3` Tasks 8–10;
Claude Tasks 1, 4–7, docs, merges and review. Each worker had its own worktree and
branch, did not push, and reported its tests and decisions; Claude merged,
renumbered migrations and re-ran affected suites.

| Task | Item | Where |
|---|---|---|
| 1 | D-0280, I1–I5 | docs |
| 2 | durable certificate retries (reserve before I/O, Retry-After honoured) | `internal/certificates`, TLS assets |
| 3 | DNS-01 providers (DigitalOcean, Cloudflare, Route 53, RFC 2136 + TSIG on the standard library), CNAME delegation | `internal/dnsprovider` |
| 4 | custom public signing keys on marked custom domains | `internal/oidc` |
| 5 | per-tenant CORS origin cache keyed by a client revision | `internal/server/cors_index.go`, `store.ClientRevisions` |
| 6 | orphaned upstream token sweep | `store.FederationTokenSweeper`, sweeper |
| 7 | Try / Action test-run limit per caller and tenant | `internal/mgmt` |
| 8 | exponential MFA phone backoff | `internal/mfa`, `phone_backoff` |
| 9 | serialized Actions deploy / bind / delete on MySQL | `internal/store/sqlstore` |
| 10 | axe audit of every console route (light and dark), fixes | `tests/e2e`, `console/src` |

## Rulings beyond the plan

D-0280 LR45c-5…10 and the ledger. Observation I2 (Plan 17 `Connections.Delete` gap
lock) is a different failure class (range-delete deadlock) and stays open.

## Review

Claude reviewed the workers' security-sensitive code: DNS provider credentials are
file references, never logged (logscrub gained AWS key names); outbound DNS-provider
HTTP uses the guarded dialer without redirects; the CORS cache answers exactly as the
scan (randomized property test, mutation-checked); custom keys are published only,
never trusted (tests on `/userinfo` and the Management API). Deferred minor: the
hosted backoff error paths save the MFA page twice (extra CAS write, no bypass).

## Verification

Local toolchain: Go `1.27.4-X:nodwarf5`; Node 26.8.1; Chromium.

- Fast tier: `TMPDIR=/dev/shm/za45c GOTMPDIR=/dev/shm/za45c go test -p 4 ./...` at
  `2f1f49ad` → exit 0, 130 packages (later: the console a11y fixes).
- MySQL 8.4 and PostgreSQL 17: TLS assets, ClientRevisions, Federation, Clients,
  Phone, Actions, CustomDomain suites → pass (and codex3's Actions/Phone runs with
  `-race` on all three dialects).
- `make e2e-a11y`: 71 pages per theme, zero violations, empty allowlist.
- Console: lint, typecheck, Vitest (107 files, 795 tests); two clean-clone builds
  identical (codex3), committed.
- E2E lanes `e2e-domains`, `e2e-mfa`, `e2e-actions`: see the PR.
- Final review: by Claude only (no separate reviewer).
