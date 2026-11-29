# Plan 43 implementation record

Status: **implemented** 2026-11-28 on `plan-43-token-vault` (worktree
`/mnt/nvme2/code/zeroauthy-plan43`), based on `main` at `78a8919c`. The
migration is numbered 0055 provisionally: Plan 38b (PR #111) also adds 0055,
and whichever merges second renumbers.

Plan: [Plan 43](plans/2026-11-16-zeroauthy-plan-43-token-vault.md). Spec:
[Token Vault](specs/2026-11-16-zeroauthy-token-vault-design.md). Decision:
D-0110 (LR43-1…7), amending D-0039 and D-0181. Operator guide:
[Token Vault](../token-vault.md). Observation points T1–T11 in
[plan-1-followups.md](plan-1-followups.md#plan-43-observation-points).
Sources: Auth0's My Account and Management OpenAPI documents and the Token
Vault pages, read 2026-11-28; no live Auth0 call.

Maintainer rulings (2026-11-28): first-party applications only (§9.1),
best-effort revocation (§9.2), a vault separate from login identities
(§9.3).

## What was built

1. Task 1: contracts — the five My Account connected-accounts routes,
   `GET /api/v2/users/{id}/connected-accounts`, the connection's
   `connected_accounts`, the exchange grant; D-0110.
2. Task 2: `store.TokenVaultStore` (`token_vault.v1`) in memory, SQL
   (migration 0055, three dialects), gRPC and the plugin SDK; cascades with
   tenants, users and connections; the expired connect-session sweep; the
   `TokenVault` conformance suite.
3. Task 3: the connect flow (`internal/tokenvault`, `internal/federation`
   connect helpers, `/connect`, the `/login/callback` branch, My Account
   routes), sealed tokens bound to tenant, connection and upstream account.
4. Task 4: the `federated-connection-access-token` grant with refresh-token
   and access-token subjects, provider refresh under a per-account lock and
   a version compare-and-swap.
5. Task 5: the Management listing and revocation on My Account delete, user
   deletion and connection deletion.
6. Task 6: console (application grant, user tab, Token Vault hint), seed
   `connected_accounts`, `make e2e-token-vault`, the `seta`/`feta` log
   events, docs.

## Rulings beyond the plan

- Connect sessions are their own record, not federation login attempts;
  `/login/callback` checks connect sessions by state hash first.
- The connect URI is `https://{host}/connect?ticket=` (LR43-6; Auth0 does
  not document its shape).
- LR43-5 enables `connected_accounts` on `github` (reverses D-0181's
  refusal; the spec lists GitHub as a provider). `connected_accounts` is
  validated for every strategy in `connrules.normalize`, so database and
  other connections refuse `active: true`.
- LR43-7: an access-token subject is a tenant API token (not Management or
  My Account) issued to the exchanging client.
- Without `login_hint`, the newest of several accounts on the connection is
  used.
- Refresh once is per process (lock) plus a version compare-and-swap across
  replicas; across replicas two refreshes can race and the loser adopts the
  winner's token.
- The Plan 45c orphan-sweep hook is not added (45c is not on `main`); store
  cascades and the connect-session sweep cover cleanup.
- Deleting a connection revokes that connection's accounts only.
- The console keeps the connection's `connected_accounts` JSON setting with a
  hint instead of a dedicated switch; the user tab is read only (the Management
  OpenAPI has no disconnect route).
- `seta`/`feta` are emitted (spec §4); the `connected_accounts_*` types stay
  inventoried and not emitted, like Plan 42a's My Account types.

## Bugs found by tests

- Issuer pinning bumps the connection revision between connect and
  callback: start records the pinned revision (service tests).
- The SQL store did not write the connect session's revision when advancing
  it, so the callback answered "The connection changed during the request"
  (found by the E2E lane; the conformance suite now advances with a bumped
  revision and failed on SQLite before the fix).
- `TestActionsBodyStripsEveryGrant` required the new grant's credential
  fields.

## Test notes

The Token Vault service tests were written after the service code. Mutation
checks confirmed they catch their bugs: removing the `redirect_uri` binding
or the other-user check fails `TestCompleteBindings` and
`TestConnectOwnedElsewhere`; removing the refresh lock makes
`TestExchangeRefreshOnce` see 10 refreshes; accepting rotating subjects fails
`TestFederatedExchangeGrant`.

## Verification

Local toolchain: Go `1.27.4-X:nodwarf5`; Node 26.8.1; Chromium.

- Fast tier: `TMPDIR=/dev/shm/za43 GOTMPDIR=/dev/shm/za43 go test -p 4 ./...`
  at `ae855a74` → exit 0, 125 packages ok, no failures (SQL databases other
  than SQLite and `-race` run in CI).
- Conformance: the `TokenVault` suite on memory, SQLite, gRPC and the
  plugin process → ok.
- E2E: `make e2e-token-vault`, `e2e-social`, `e2e-enterprise-oidc` and
  `e2e-github` → pass.
- Console: lint, typecheck and Vitest (103 files, 782 tests) → pass; two
  clean-clone `make console` builds identical, committed as `console/dist`.
- `gofmt -l .` → clean.
- Final review: self-review by the implementer (no separate reviewer).
