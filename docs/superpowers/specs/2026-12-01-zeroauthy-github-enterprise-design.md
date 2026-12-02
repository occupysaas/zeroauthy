# GitHub Enterprise: documented and tested recipes (design)

Date: 2026-12-01. Plan 39e (small). Decision block: D-0183.

## Why

`FEATURES.md` and `docs/compatibility.md` list GitHub Enterprise as a gap.
The maintainer wants the gap closed. Auth0's `github` connection has no
GitHub Enterprise support: its guide covers github.com only and the
connection takes no host or base URL (read 2026-12-01). Auth0 customers
reach GitHub Enterprise in two other ways, and zeroauthy already has both:

1. **Sign in with a GitHub Enterprise account**: a custom social connection
   (`oauth2`) with a `fetchUserProfile` script pointed at the enterprise host.
2. **GitHub Enterprise signs people in through the identity server**: the
   SAML2 Web App add-on (`addons.samlp`) with GitHub as the service provider.

So the gap is mislabeled, not missing. Closing it means writing both recipes
down, proving them with tests, and correcting the parity docs.

## Goals

- A copyable `oauth2` connection for GitHub Enterprise Server (GHES) and
  GHE.com (data residency), in `docs/social-connections.md`.
- A copyable `addons.samlp` setup for GitHub Enterprise Cloud (organization
  or enterprise SSO) and GHES, in `docs/saml.md`.
- Tests that run the exact documented recipes, so the guides can't drift.
- Parity docs say GitHub Enterprise is covered the way Auth0 covers it.

## Non-goals and anti-goals

- No host, base-URL or enterprise option on the `github` strategy. That would
  go beyond Auth0 (a recorded deviation) and would let an operator-supplied
  host reach the outbound transport, which D-0181 deliberately prevents.
  `github` keeps refusing `github_enterprise_url`, `api_host`,
  `authorizationURL`, `tokenURL` and `device_flow`.
- No production code change. If a recipe turns out to need one, stop and
  bring it back as a separate decision.
- No relaxed network policy. A GHES reachable only on a private address
  can't be used, the same as from Auth0's cloud. The guide says so.
- No live GitHub calls in tests.

## Approaches considered

| Approach | Trade-off | Outcome |
|---|---|---|
| Docs only | An hour of work; recipes unproven and can drift | Rejected |
| **Docs plus tests of the documented recipes** | Small; proves the recipes with the same stand-in harnesses other lanes use | **Chosen (maintainer, 2026-12-01)** |
| Enterprise host options on `github` | Beyond Auth0, a deviation; widens the outbound attack surface; exports from Auth0 already round-trip without it | Rejected |

## Design

### Recipe 1: `oauth2` connection

Endpoints, from GitHub's documentation (verify during implementation and cite
the pages read in D-0183):

| Host type | Authorize | Token | User API |
|---|---|---|---|
| GHES | `https://HOST/login/oauth/authorize` | `https://HOST/login/oauth/access_token` | `https://HOST/api/v3/user`, `/api/v3/user/emails` |
| GHE.com | `https://SUBDOMAIN.ghe.com/login/oauth/authorize` | `https://SUBDOMAIN.ghe.com/login/oauth/access_token` | `https://api.SUBDOMAIN.ghe.com/user`, `/user/emails` |

The script follows the `github` connection's own rules (D-0181) so users get
the same identity either way:

- `user_id`: the numeric `id` from `/user`, as a string. zeroauthy prefixes
  the connection name, giving `oauth2|<connection>|<id>`; the guide says this
  differs from the `github|<id>` format and that moving users between the two
  needs linking or an import.
- Email: the verified primary address from `/user/emails`, with
  `email_verified: true`; no email when none is verified (the guide shows how
  to refuse the login instead, as `github` does).
- `nickname` from `login`, `name`, `picture` from `avatar_url`.
- Two calls, inside the runtime's four-call limit; `Accept:
  application/vnd.github+json`; `Authorization: Bearer <token>`.
- Scope `read:user user:email`.

The guide states the OAuth app's callback (`https://<tenant host>/login/callback`
for every host users sign in on), and that the GHES host must be publicly
reachable over HTTPS with a publicly trusted certificate.

### Recipe 2: SAML add-on

GitHub's published service-provider requirements (Auth0's own GitHub SAML
guides are no longer published; record this in D-0183):

| Target | ACS (callback) | Audience / entity ID |
|---|---|---|
| Cloud, organization | `https://github.com/orgs/ORG/saml/consume` | `https://github.com/orgs/ORG` |
| Cloud, enterprise | `https://github.com/enterprises/ENTERPRISE/saml/consume` | `https://github.com/enterprises/ENTERPRISE` |
| GHES | `https://HOST/saml/consume` | `https://HOST` |

Add-on settings: persistent `NameID` from `user_id` (GHES also maps
`username`, `full_name`, `emails`, optionally `administrator`), RSA-SHA256 with
SHA-256 digest. GitHub-side values: sign-on URL
`https://<tenant host>/samlp/<client_id>`, issuer `urn:<tenant host>` (or the
add-on's configured issuer), and the tenant signing certificate from
`/samlp/metadata/<client_id>`. Verify every value against zeroauthy's SAML
guide and GitHub's docs while writing; correct this table if either differs.

### Tests

- **oauth2 lane**: extend `make e2e-github` (`tests/e2e/run-m39c-github.sh`,
  its stand-in under `tests/e2e/social/provider`) with GHES- and
  GHE.com-shaped endpoints. The test reads the recipe's JSON block from
  `docs/social-connections.md`, swaps the placeholder host for the stand-in,
  creates the connection through the Management API, and logs in in
  Chromium. Assert the user ID, verified email, nickname, and that an account
  with no verified email gets no email (or is refused, per the recipe).
- **`github` stays closed**: a Go test (or the existing one, if it already
  covers this) that each refused option on `github` is still a 400.
- **SAML lane**: extend `make e2e-saml` with a service provider configured as
  GitHub expects (ACS, audience, persistent NameID, SHA-256). Read the add-on
  JSON from `docs/saml.md`, log in, and assert the response GitHub would
  validate: destination, audience, NameID format and value, signature
  algorithm, the GHES attributes.

Both lanes stay on fixture hosts; no live GitHub contact.

### Docs

- `docs/social-connections.md`: a "GitHub Enterprise" section (both recipes'
  pointers; the oauth2 JSON); the GitHub "Not supported" list points to it.
- `docs/saml.md`: a "GitHub Enterprise" section with the add-on JSON and
  GitHub-side values.
- `FEATURES.md` and `docs/compatibility.md`: GitHub Enterprise leaves the
  gap tables; the Connections and add-on entries mention it. GitHub device
  flow and token refresh stay listed.
- `docs/compat/matrix.md` row, D-0183, the roadmap and
  `docs/superpowers/README.md` entries, `CHANGELOG.md` under Unreleased.

## Left to the builder

- The exact stand-in shape and how the spec extracts the doc JSON block.
- Whether the SAML test reuses samlify or `@node-saml/node-saml` (both pinned).
- Wording of the guides, following the repo's existing style.

## Verification

Focused: `make e2e-github`, `make e2e-saml`, `go test ./internal/federation/...`.
Fast local tier per `AGENTS.md` on tmpfs. Then push `plan-39e-github-enterprise`
for full CI and open a pull request.
