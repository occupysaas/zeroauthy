# Plan 45a implementation record

Plan: [Plan 45a](plans/2026-11-16-zeroauthy-plan-45a-security-hardening.md);
spec: [security hardening](specs/2026-11-16-zeroauthy-security-hardening-design.md);
decision D-0260. Branch `plan-45a-security-hardening` (2026-11-29), started
from `plan-45c-infrastructure` before that merged (PR #116).

## Who did what

- **Part A, Tasks 2–6** (envelope v2, tenant master keys, SQL/gRPC drivers,
  root rotation, `/keys/encryption*`, rekey and customer key removal; plus
  the Task 1 sealing inventory): a Codex worker (codex2) on `plan-45a-w2`,
  five commits, reviewed and merged by the controller.
- **Part B, Tasks 7–9** (shared runner prelude, Linux sandbox, retirement):
  a Codex worker (codex3) on `plan-45a-w3`, three commits, reviewed and
  merged by the controller.
- **Tasks 1 (D-0260), 10, 11 and 12** and the fix below: the controller.

## Rulings

Maintainer delegation (2026-11-29): §9.1 hierarchy confirmed; §9.2 refuse
without `runner.unsandboxed`; §9.3 warn in 1.x, `storage.require_tls`
refuses; §9.4 external KMS a later plan. Local rulings LR45a-1…20 are in
D-0260; LR45a-8…10 are the controller's (Tasks 10–11), LR45a-11…20 record
the workers' decisions, accepted at review:

- K1 implemented as the OpenAPI's `CKM_RSA_AES_KEY_WRAP`; the OpenSSL recipe
  in `docs/encryption-keys.md` was checked against `unwrapCustomer` with
  OpenSSL 4.1 (424-byte blob opens to the original key).
- K4: TCP destinations are not filtered in the kernel. The spec assumed an
  existing private-address guard in the runners; there is none (TCP was
  always open, documented as an operator responsibility). The status API and
  docs say so; a network policy for tenant code is a follow-up (below).
- `RLIMIT_NPROC=1` is not implementable with Node (Linux counts threads):
  ceiling 4096 plus a seccomp thread-only `clone` filter.

## Fixes made at review

- `withKeyStore` (Part A) copied `mgmt.Handlers` per transaction, including
  the Try throttle's `sync.Once` and the SSE connection mutex and map: a copy
  taken before first use kept its own Try budget (LR45c-1). Found by `go
  vet` copylocks; `TestWithKeyStoreSharesRuntimeState` failed first, the
  runtime state now sits behind one shared pointer.
- `api/management.yaml`: the seven key operations lacked `x-source`
  (`TestEveryOperationHasProvenance`).
- `logscrub.ScrubLine` (Task 10): the first version let `failed:
  password=…` through (the outer pair swallowed the inner one); found by its
  own test before commit, now scanned per key position, fuzzed for
  idempotence.

## Local verification (2026-11-29)

| Command | Result |
|---|---|
| `go vet ./...` | clean after the copylocks fix |
| `TMPDIR=GOTMPDIR=/dev/shm/za45a/tmp go test -p 4 ./...` | 130 packages ok; `./api` failed (missing `x-source`), fixed, `go test ./api` ok |
| `make e2e` (custom DB and browser lanes) | exit 0: 25 passed, 94 skipped |
| `make e2e-actions` (Auth0 CLI 1.37.0 release, checksum-verified) | exit 0: 9 passed, node-auth0 and CLI scenarios passed, under the Linux sandbox |
| Console `gen`, `lint`, `typecheck`, `npm test` | 109 files, 800 tests passed |
| Workers' focused runs | Part A: keys under `-race`, three-dialect SQL conformance `KeyHierarchy`, drivers, Management, `govulncheck`; Part B: runner packages, sandbox probes, retirement under `-race`, arm64/darwin cross-compiles (see their reports) |

The first `make e2e-actions` attempts failed at prerequisites only (no CLI in
this worktree; a `go install` build has no version stamp); no scenario ran
until the release binary was used.

## Follow-ups (deferred)

- Tenant-code network policy: TCP to loopback and private addresses is open
  (K4); a seccomp notifier or an egress proxy for the runners.
- `TenantWrapper` reads the hierarchy from the store on every seal and open
  (no cache, by design for replica safety); measure and add a short,
  revision-checked cache if it shows in profiles.
- `sealTenant`/`unsealTenant` use `context.Background()` for hierarchy reads;
  thread the request context through the sealing helpers.
- v1 values with external AAD and records over 1 MiB stop `keys rewrap`
  (LR45a-17); a chunked record transport.
