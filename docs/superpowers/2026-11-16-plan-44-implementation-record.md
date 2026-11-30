# Plan 44 implementation record

Plan: [Plan 44](plans/2026-11-16-zeroauthy-plan-44-acul.md); spec:
[ACUL design](specs/2026-11-16-zeroauthy-acul-design.md); decision D-0230. Branch
`plan-44-acul` (2026-11-30), started from Plan 46 before it merged (PR #119), then
merged with main.

## Who did what

- Controller: Task 1 (contract: the four rendering operations and 32 `Acul*` schemas
  from Auth0's OpenAPI, D-0230, Z1–Z6), Task 5 (host page, CSP, the login render hook,
  `acul.Select`), Task 6 (form contract: CSRF exception and action mapping), Task 10
  (E2E lane, docs), integration of every worker slice, and the fixes below.
- Codex (default account): the screen map (81 SDK screens), Task 2 (rendering rules),
  most of Task 4 (context builder, `ui.ScreenView`, snapshots); hit its usage limit
  before committing Task 4, finished by the controller.
- codex2: Task 3 (storage on memory, three SQL dialects, gRPC, plugin, events;
  Management API; migration 0063; client metadata), Task 9 (Deploy CLI four-cell
  round trip, `auth0 acul config list`), Task 8 (console rendering editor).
- codex3: Task 7 (social layout, secondary slots, custom-domain Liquid context,
  passkey-first, phone tickets); hit its usage limit before its final run and commit,
  integrated by the controller.

## Rulings

D-0230: §11.1–11.4 (delegated), LR44-1…13. Notable controller rulings:
LR44-7 (missing Origin refused), LR44-8 (`Referrer-Policy: same-origin`, found by the
E2E lane: `no-referrer` makes browsers send `Origin: null`), LR44-10 (reset ticket
pages stay standard), LR44-11 (`client_metadata` stored, amends D-0039), LR44-12
(validation messages name the rule). `RenderHost` also takes the status, the
transaction's callback (form-action), the language and the title; the transaction's
`ACULScreen` is not cleared when a later page renders standard (clearing bumps the
hosted revision the standard form carries; origin + cookie stay required).

## Fixes made at integration

- `client_metadata` returned `null` for clients without metadata (contract test);
  now `{}`.
- Rendering validation errors were generic, so the console could not place them.
- Filter entries with `"id": ""` or `"id": null` were accepted (raw-document check).
- The screen map cited a third-party copy of the OpenAPI; now Auth0's.
- Host page referrer policy (above).
- The page-template code was shared between the standard and ACUL paths
  (`ui.applyPageTemplate`), merging codex3's `transaction` template variable.

## Local verification (2026-11-30)

| Command | Result |
|---|---|
| `go vet ./...` | clean |
| `go test` on acul, ui, login, mgmt, server, hostedlogin, authz, store/..., seed, deploymigration, pkg/... | ok (per slice and after each merge) |
| `make e2e-acul` | 2 passed: SDK bundle rendered login from `window.universal_login_context`, wrong-password error code, SDK post signed in, SRI-less script refused, standard page restored |
| codex2: `./scripts/test-sql.sh … PromptRenderings` (SQLite, PostgreSQL 17, MySQL 8.4), Deploy CLI lane four cells | ok |
| Console lint, typecheck, `npm test` (codex2) | 1166 tests passed |

The fast tier and remaining lanes are recorded in the PR.

## Follow-ups

- ACUL on reset ticket pages (needs a ticket-bound post check).
- SDK actions zeroauthy does not implement (LR44-9).
- The console's synthetic-context preview (not built; the editor validates against
  the server).
