# Plan 39e implementation record

Status: **implemented** 2026-12-01 on `plan-39e-github-enterprise` (cut from
`docs-github-enterprise-spec`, which carries the spec and plan, based on
`main` at `95e343f9`). Plan-branch CI: pending.

Plan: [Plan 39e](plans/2026-12-01-zeroauthy-plan-39e-github-enterprise.md).
Spec: [GitHub Enterprise recipes](specs/2026-12-01-zeroauthy-github-enterprise-design.md).
Decision: D-0183. Guides: [social connections](../social-connections.md#github-enterprise),
[SAML](../saml.md#github-enterprise). No live GitHub or Auth0 call was made.

Maintainer ruling (2026-12-01): close the GitHub Enterprise gap with
documented and tested recipes, not with host options on `github` (Auth0's
`github` connection has none).

## What was built

1. Task 1: GitHub Enterprise Server (`/ghes/…`, API `/ghes/api/v3/…`) and
   GHE.com (`/ghecom/…`, API `/ghecom-api/…`) routes on the social fixture
   provider, sharing the GitHub fixture's accounts; their API needs
   `User-Agent` but no API version. `tests/e2e/social/recipe.mjs` loads a
   guide's recipe block and fails on a missing marker, an unused placeholder
   or an unsubstituted host (`recipe.test.mjs`, run by `make e2e-github`).
2. Task 2: the `oauth2` recipe in the social-connections guide and
   `tests/e2e/m39e-github-enterprise.spec.mjs` in `make e2e-github`: for both
   hosts, connection creation from the guide's JSON, a verified account
   (user ID, email, nickname), a renamed login (same user), an account with
   no verified email (no email) and a refused `/user/emails` (generic error,
   no upstream detail, no user).
3. Task 3: the SAML recipe in the SAML guide, seeded verbatim as client
   `m39e-ghes` by `run-m37a-saml.sh`, and `tests/e2e/m39e-github-saml.spec.mjs`
   in `make e2e-saml`: a GitHub Enterprise Server-shaped node-saml service
   provider checks the persistent NameID (the full `user_id`), `username`,
   `full_name`, `emails`, RSA-SHA256/SHA-256, destination, recipient and
   audience. The guide's existing mapping example, which had the direction
   reversed, is corrected.
4. Task 4: `FEATURES.md`, `docs/compatibility.md`, the matrix, D-0183, the
   changelog, the roadmap and the plans index.

## Rulings made during implementation

- The plan branch is cut from `docs-github-enterprise-spec`, so the spec and
  plan travel with the implementation.
- `recipe.test.mjs` runs from `run-m39c-github.sh`, as other lanes run their
  `node --test` files.
- GitHub documents the GHE.com API host but not its OAuth app URLs; the
  recipe assumes `https://SUBDOMAIN.ghe.com/login/oauth/*` and says so.
- The SAML guide's reversed mapping example is fixed in this plan.

## Verification

Fast local tier on source `6563f641` plus the Task 4 docs (docs-only on top):

| Command | Exit | Result |
|---|---|---|
| `TMPDIR=/dev/shm/z39e GOTMPDIR=/dev/shm/z39e go test ./...` | 0 | 132 packages ok, none failed |
| `make e2e-github` | 0 | recipe loader 4/4; GitHub browser lane 11 passed; GitHub Enterprise recipes 8 passed; Deploy CLI YAML and directory passed; no skips |
| `make e2e-saml` | 0 | Plan 37a browser lane 3 passed; GitHub Enterprise SAML 1 passed; secret scan passed; Deploy CLI four cells passed; no skips |
| `gofmt -l .` | 0 | no files |

Red runs observed before each green: the Go stand-in tests (404 on the new
prefixes), the loader test (module missing), `make e2e-github` with the
`ghes-oauth2` marker renamed (`recipe:ghes-oauth2 not found`) and
`make e2e-saml` before the client was seeded (no metadata for `m39e-ghes`).
`go test` doesn't run the E2E lanes; the full plan-branch CI runs every
suite.
