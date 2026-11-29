# Plan 38c implementation record

Status: **implemented** 2026-11-29 on `plan-38c-network-acls` (worktree
`/mnt/nvme2/code/zeroauthy-plan38c`), based on `main` at `da425972`
(after Plans 38b and 43). Migration 0057.

Plan: [Plan 38c](plans/2026-11-16-zeroauthy-plan-38c-network-acls.md). Spec:
[Tenant network ACLs](specs/2026-11-16-zeroauthy-network-acls-design.md).
Decision: D-0250 (LR38c-1…15). Operator guide:
[Network ACLs](../network-acls.md). Observation points N1–N9 in
[plan-1-followups.md](plan-1-followups.md#plan-38c-observation-points).
Sources: Auth0's Management OpenAPI (read 2026-11-29, SHA-256 in D-0250)
and the tenant access control list pages; no live Auth0 call.

Rulings (2026-11-29): the maintainer delegated the open rulings to the
design's recommendations ("whatever you recommend is fine"): geo and ASN
signals are stored and never match (§8.1); the system tenant is exempt
(§8.2).

## What was built

1. Task 1: the six `/api/v2/network-acls` operations and schemas, D-0250,
   N1–N7, `acls_summary` moved to this plan.
2. Task 2: `internal/netacl`: strict rule parsing, validation (limits,
   CIDRs, hostnames, redirect URLs, the Early Access signature refused,
   warnings for unevaluable signals), priority-ordered first-match
   evaluation with monitoring rules, scope classification. Allocation-free:
   10 ACLs × 20 entries in about 640 ns.
3. Task 3: `store.NetworkACLStore` (`network_acls.v1`) in memory, SQL
   (migration 0057), gRPC and the plugin SDK; the Management handlers; the
   four scopes in the Management API catalog.
4. Task 4: `netacl.Enforcer` on the Authentication API, Management API and
   export routers, right after tenant resolution.
5. Task 5: the per-tenant revision cache (10 s) and `acls_summary` logs.
6. Task 6: console page with a local test panel, seed `network_acls`,
   `make e2e-network-acls` (enforcement and the Deploy CLI round trip),
   docs.

## Rulings beyond the plan

- Priorities are unique (`409`), from the OpenAPI's documented `409`; the
  design's tie rule (LR38c-6) is replaced.
- IDs are UUIDs; JA3/JA4 come only from the trusted headers.
- `authentication` covers every tenant endpoint except `/api/v2/`,
  `/oidc/register` and SCIM, instead of a route list, so new endpoints are
  never left out.
- `/healthz` and `/readyz` are exempt.
- The connecting-IP lists count as one signal, like the client-IP lists;
  user agents match exactly and hostnames case-insensitively.
- Over the limit is `400 too_many_network_acls`; an unknown ACL is
  `404 inexistent_network_acl`.
- The revision lives in its own table, so tenant rows are not contended;
  its row lock serializes a tenant's ACL writes and keeps the limit exact.
- A store failure keeps the last rules (fail open when none loaded): a
  store outage should not become a tenant-wide block.
- The E2E lane is its own (`e2e-network-acls`) rather than an extension of
  `make e2e`, as for the other plans.
- The summary's IP sample is the first 5 distinct client IPs of a window.

## Test notes

Mutation checks: dropping `not_match` fails two evaluation cases; removing
the system-tenant exemption fails `TestACLSystemExempt`; unmounting the
middleware from the Management router fails `TestNetworkACLEnforcedOnWrite`
(that test was written after the wiring). The propagation test
(`TestACLPropagation`) landed with the middleware, which needs the cache.

## Verification

Local toolchain: Go `1.27.4-X:nodwarf5`; Node 26.8.1; Chromium.

- Fast tier: `TMPDIR=/dev/shm/za38c GOTMPDIR=/dev/shm/za38c go test -p 4 ./...`
  at `472a8974` → exit 0, 129 packages ok (later commits are docs and the
  console build).
- `NetworkACLs` conformance on memory, SQLite, gRPC, the plugin process,
  MySQL 8.4 and PostgreSQL 17 → pass.
- `go test -race ./internal/netacl` → ok.
- E2E: `make e2e-network-acls` (enforcement plus four Deploy CLI cells),
  `make e2e-deploy` and `make e2e` (25 passed, 94 conditional suites
  skipped as on `main`) → exit 0.
- Console: lint, typecheck and Vitest (106 files, 793 tests) → pass; two
  clean-clone `make console` builds identical, committed.
- `gofmt -l .` → clean.
- Final review: self-review by the implementer (no separate reviewer).
