# Plan 38d implementation record

Status: **implemented** 2026-11-29 on `plan-38d-management-gaps` (worktree
`/mnt/nvme2/code/zeroauthy-plan38d`), based on Plan 38c's head and merged
with `main` after PR #114. Migration 0058.

Plan: [Plan 38d](plans/2026-11-16-zeroauthy-plan-38d-management-gaps.md). Spec:
[Management API gaps](specs/2026-11-16-zeroauthy-management-gaps-design.md).
Decision: D-0240 (LR38d-1…11). Guide: [Management API](../management-api.md).
Observation points G2–G9 in [plan-1-followups.md](plan-1-followups.md#plan-38d-observation-points).
Source: Auth0's Management OpenAPI (read 2026-11-29, SHA-256 in D-0240); no
live Auth0 call.

Rulings (2026-11-29): delegated by the maintainer to the design's
recommendations: verifiable-credential templates not planned (§8.1);
`/keys/encryption*` is Plan 45a's (§8.2).

## How it was built

The maintainer allowed Codex workers (2026-11-29). Claude wrote Task 1 (the
contracts and the audit) and Tasks 2, 3, 4, 7 and the console; Codex
(`codex2`) wrote Tasks 5 and 6 and the E2E script; Codex (`codex3`) wrote
Task 8. Each worker had its own worktree and branch, did not push, and
reported its tests and decisions; Claude merged, reviewed the
security-sensitive parts and re-ran the affected packages.

1. Task 1: the GA operations no other plan owns in `api/management.yaml`;
   `scripts/extract-list-params.py` and `TestListParameterAudit`; D-0240.
2. Task 2: effective roles and permissions, including group sources (Plan
   37c), equal to the token-time snapshot (randomized test).
3. Task 3: `revoke-access`.
4. Task 4: `/clients/{id}/connections`.
5. Task 5: device credentials (`device_credentials.v1`, migration 0058) and
   user-scoped current-user Management tokens (LR38d-8).
6. Task 6: risk assessment settings, connection-bound known devices,
   `clear`.
7. Task 7: the remaining retired Rules, rules-configs and Hooks routes.
8. Task 8: every documented list parameter on served routes (only two
   Early Access gaps remain in the audit).
9. Task 9: console (effective access, Revoke all access, Risk assessment),
   `m38d-node-auth0.mjs` in `make e2e`, docs.

## Rulings beyond the plan

See D-0240 LR38d-6…11 and the ledger. Also: the application Connections tab
keeps listing every connection (its switches need the disabled ones).

## Review

Controller review of the workers' security-sensitive changes:
- The new `User` caller (LR38d-8) is reached only after signature, expiry,
  audience, issuer and DPoP-binding checks; it holds only the current-user
  device scopes; every operator check compares to `Operator`.
- Device-credential deletes: a token without a user and without
  `delete:device_credentials` is refused.
- Log `sort` interpolates only field names from the static log inventory.
- Re-running the affected packages found one missed test
  (`TestMFARecordWireRoundTripsAllFields`, new `Connection` field) — fixed.

## Verification

Local toolchain: Go `1.27.4-X:nodwarf5`; Node 26.8.1; Chromium.

- Fast tier: `TMPDIR=/dev/shm/za38d GOTMPDIR=/dev/shm/za38d go test -p 4 ./...`
  at `667ad4c3` → exit 0, 129 packages ok (later commits: console dist and
  the E2E script).
- MySQL 8.4 and PostgreSQL 17 conformance: DeviceCredentials, MFA, Clients,
  ExternalClients, RBAC, UserDelete, TenantsDelete → pass; codex3 also ran
  Clients/ExternalClients/RBAC and TestLogs on all three dialects with `-race`.
- `make e2e` with `m38d-node-auth0.mjs` (run by codex2 on `559d3dea` plus the
  script; no server code changed after it) → exit 0, browser phase 25 passed
  and 94 skipped (harness-gated suites).
- Console: lint, typecheck, Vitest (107 files, 795 tests) → pass; two
  clean-clone `make console` builds identical, committed.
- `gofmt -l .` → clean.
- Final review: by Claude, not a separate reviewer; the workers' code was
  reviewed by Claude.

Not covered by E2E: single-session `revoke-access` and public-key
POST/DELETE with a user's own token (handler tests cover them).
