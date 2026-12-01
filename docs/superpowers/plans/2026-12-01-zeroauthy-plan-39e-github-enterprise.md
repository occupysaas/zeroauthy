# Plan 39e: GitHub Enterprise recipes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Document and prove the two ways GitHub Enterprise works with zeroauthy, matching Auth0: an `oauth2` connection for signing in with a GitHub Enterprise account, and the SAML2 Web App add-on for GitHub Enterprise signing people in. Then remove GitHub Enterprise from the parity gap lists.

**Architecture:** No production code changes. Each recipe lives in a guide as a JSON block with a marker comment. The E2E lanes load that block from the guide, swap in the fixture hosts, and run it: the `oauth2` recipe against new GitHub Enterprise-shaped routes on the existing social stand-in (`make e2e-github`), and the SAML recipe as a GitHub Enterprise Server-shaped service provider in `make e2e-saml`.

**Tech Stack:** Go (fixture stand-in), Playwright and Node 25 (E2E), `@node-saml/node-saml` (pinned, already used by the SAML lane).

**Spec:** `docs/superpowers/specs/2026-12-01-zeroauthy-github-enterprise-design.md`

**Worktree and branch:** `.worktrees/plan-39e-github-enterprise`, branch `plan-39e-github-enterprise` from `main`. Decision block: D-0183.

## Global Constraints

- No production code change. If a recipe can't work without one, stop and report; don't change `internal/`.
- `github` keeps refusing `authorizationURL`, `tokenURL`, `api_host`, `github_enterprise_url` and `device_flow` (`TestGitHubRejections` in `internal/federation/rules/github_test.go` already covers this; keep it passing and unchanged).
- No relaxed network policy; no live GitHub calls; fixture hosts only.
- Recipe placeholders, exactly: GHES host `ghe.example.com`; GHE.com web host `example.ghe.com`, API host `api.example.ghe.com`.
- Recipe user ID: the `/user` `id` as a string, so users are `oauth2|<connection>|<id>`.
- Recipe email: only the verified primary address from `/user/emails?per_page=100`, `email_verified: true`; none verified means no email.
- Recipe requests: `Authorization: Bearer <token>`, `Accept: application/vnd.github+json`, `User-Agent: zeroauthy`, `json: true`; any non-200 → `callback(new Error('profile'))`. Two calls. Scope `read:user user:email`.
- SAML recipe: persistent NameID (`urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`), RSA-SHA256 signature and SHA-256 digest; GHES ACS `https://HOST/saml/consume`, audience `https://HOST`; Cloud ACS `https://github.com/orgs/ORG/saml/consume` (audience `https://github.com/orgs/ORG`) or `https://github.com/enterprises/ENTERPRISE/saml/consume` (audience `https://github.com/enterprises/ENTERPRISE`). Sign-on URL `https://<tenant host>/samlp/<client_id>`, issuer `urn:<tenant host>`, certificate from `/samlp/metadata/<client_id>`.
- Before writing either guide, check every GitHub endpoint and SAML value above against GitHub's own documentation and record the URLs read in D-0183. Correct the plan's values if GitHub's docs differ, and say so in the record.
- Sign off every commit (`git commit -s`), with the session's attribution lines. Run `gofmt -l .` repo-wide before pushing.
- Never push to `main`.

## Review Focus

1. **Account with no verified email.** Expect sign-in to succeed with no email set. Covered in Task 2, `unverified` account.
2. **`/user/emails` refuses (403) or GitHub Enterprise returns an error.** Expect the generic provider-failed page with no upstream detail. Covered in Task 2, `no-scope-403` account.
3. **A login rename on GitHub Enterprise.** Expect the same zeroauthy user and an updated `nickname`. Covered in Task 2, `rename` account.
4. **A placeholder the substitution missed.** Expect the test to fail loudly rather than call a placeholder host. Covered in Task 1 (`docRecipe` substitution check).
5. **A `user_id` containing `|` as the SAML NameID.** Expect NameID to equal the full user ID while `username` carries the nickname. Covered in Task 3.

---

### Task 1: GitHub Enterprise routes on the social stand-in, and the recipe loader

**Files:**
- Create: `tests/e2e/social/provider/github_enterprise.go`
- Modify: `tests/e2e/social/provider/provider.go:105` (route the new prefixes)
- Modify: `tests/e2e/social/provider/github.go:183` (`gitHubAPI` gains a version switch)
- Create: `tests/e2e/social/recipe.mjs`
- Test: `tests/e2e/social/provider/github_test.go`, `tests/e2e/social/recipe.test.mjs`

**Interfaces:**
- Produces, Go: the prefixes `/ghes/` and `/ghecom/` (web: `login/oauth/authorize`, `login/oauth/access_token`) and `/ghes/api/v3/` and `/ghecom-api/` (API: `user`, `user/emails`), all served by `func (p *Provider) serveGitHubEnterprise(w http.ResponseWriter, r *http.Request)`. They share the GitHub account, code and token maps, so `POST /github/account` registers accounts for all three.
- Produces, Go: `func (p *Provider) gitHubAPI(w http.ResponseWriter, r *http.Request, requireVersion bool) (GitHubAccount, []string, bool)`. With `requireVersion` false, it still requires `Accept: application/vnd.github+json` and `User-Agent: zeroauthy`, and doesn't check `X-GitHub-Api-Version`. GitHub Enterprise Server releases accept different API versions, so the recipe sends none.
- Produces, JS: `export async function docRecipe(file: string, id: string, hosts: Record<string,string>): Promise<object>`. It reads `file` (repo-relative), finds `<!-- recipe:${id} -->`, takes the first ```` ```json ```` fence after it, applies `hosts` (placeholder origin → fixture origin, longest key first) to the raw text, and returns `JSON.parse` of the result. It throws if the marker or fence is missing, if a key in `hosts` doesn't occur, or if `example.com` or `ghe.com` remains after substitution.

- [ ] **Step 1: Write the failing Go tests** in `github_test.go`:
  - `TestGitHubEnterpriseRoutes`: register account `{ID:"123456789012",Login:"octo",Email:"octo@ghe.e2e.test",Mode:"verified"}`. Drive authorize POST → token → API for both prefixes (`/ghes/...` with API base `/ghes/api/v3/`, `/ghecom/...` with API base `/ghecom-api/`). Assert `/user` returns `"id":123456789012` and `"login":"octo"`, and that `/user/emails?per_page=100` lists the primary verified address.
  - `TestGitHubEnterpriseHeaders`: on the GitHub Enterprise API, a request without `X-GitHub-Api-Version` gets 200; a request without `User-Agent: zeroauthy` gets 400; the `/github/api/user` route still needs the version (400 without it).
- [ ] **Step 2: Run them and confirm they fail.** Run: `go test ./tests/e2e/social/provider/ -run 'GitHubEnterprise' -v`. Expected: FAIL (404 from the unknown prefixes).
- [ ] **Step 3: Implement** `serveGitHubEnterprise` in `github_enterprise.go`, reusing `gitHubAuthorizePage`, `gitHubAuthorizeSubmit`, `gitHubToken`, `gitHubUser` and `gitHubEmails`. Thread `requireVersion` through `gitHubUser`/`gitHubEmails` (true on `/github/`, false on the enterprise prefixes). Route the prefixes in `provider.go` next to `/github/`.
- [ ] **Step 4: Run them and confirm they pass.** Run: `go test ./tests/e2e/social/provider/ -v`. Expected: PASS, including the existing GitHub tests.
- [ ] **Step 5: Write the failing loader test** `tests/e2e/social/recipe.test.mjs` (`node --test`), against a temporary markdown file. Assert:
  - the block parses and substitution applies;
  - a missing marker throws `/recipe:missing not found/`;
  - an unused `hosts` key throws `/placeholder .* not found/`;
  - a leftover `example.com` throws `/unsubstituted host/`.
- [ ] **Step 6: Run it, confirm it fails, implement `docRecipe`, then run it and confirm it passes.** Run: `node --test tests/e2e/social/recipe.test.mjs`. Expected: FAIL, then PASS.
- [ ] **Step 7: Commit.** `git add tests/e2e/social && git commit -s -m "test(e2e): GitHub Enterprise stand-in routes and doc recipe loader"`

### Task 2: The `oauth2` recipe in the social-connections guide, proved in `make e2e-github`

**Files:**
- Modify: `docs/social-connections.md` (new `### GitHub Enterprise` under `## GitHub`, before `### Not supported`; the "Not supported" list points to it)
- Create: `tests/e2e/m39e-github-enterprise.spec.mjs`
- Modify: `tests/e2e/run-m39c-github.sh:66` (also run the new spec; extend the final summary line)

**Interfaces:**
- Consumes: the Task 1 routes, `docRecipe`, and `api`, `token`, `READER`, `upstream` from `tests/e2e/social/client.mjs`, plus `authorization` and `complete` from `tests/e2e/social/browser.mjs`. Accounts are registered through `POST http://127.0.0.1:9173/github/account`, as in `m39c-github.spec.mjs`.
- Produces: guide markers `<!-- recipe:ghes-oauth2 -->` and `<!-- recipe:ghecom-oauth2 -->`, each followed by a complete `POST /api/v2/connections` body (`strategy: "oauth2"`, `name` `github-enterprise`, `client_id`/`client_secret` placeholders `<OAuth app client ID>`/`<OAuth app client secret>`, `authorizationURL`, `tokenURL`, `scope`, `scripts.fetchUserProfile`) that follows the Global Constraints.

- [ ] **Step 1: Write the guide section.** Include:
  - both JSON blocks;
  - OAuth app setup on the enterprise host, with callback `https://<tenant host>/login/callback` for every host users sign in on;
  - that the host must be reachable over public HTTPS with a publicly trusted certificate (private-network servers can't be used, the same as from Auth0's cloud);
  - the `oauth2|<connection>|<id>` format, how it differs from `github|<id>`, and that moving users between the two needs linking or an import;
  - how to refuse sign-in without a verified email (`return callback(new Error('email'))` instead of omitting it);
  - that IDs above 2⁵³ lose precision in the script's JSON (GitHub IDs are far below that).
- [ ] **Step 2: Write the failing spec** `m39e-github-enterprise.spec.mjs`. Throw unless `E2E_M39C==='1'`, use the `127.0.0.1:9198` proxy and run serially. For each of `[['ghes-oauth2',{'https://ghe.example.com':'https://idp.e2e.test/ghes'}],['ghecom-oauth2',{'https://api.example.ghe.com':'https://idp.e2e.test/ghecom-api','https://example.ghe.com':'https://idp.e2e.test/ghecom'}]]`, load the recipe. Set `client_id`/`client_secret` to `upstream.id`/`upstream.secret`, a unique `name` per recipe and `enabled_clients:['m24-spa']`. `POST connections` (expect 201). Then:
  - `verified` account `123456789012`/`octo`: the browser login completes. The user `oauth2|<name>|123456789012` has `email` `octo@ghe.e2e.test`, `email_verified` true and `nickname` `octo`. The upstream authorize URL has `scope` `read:user user:email`.
  - `rename` (same ID): a second login gives the same user with `nickname` `octo-renamed`.
  - `unverified` account `223456789012`: login completes and the user has no `email`.
  - `no-scope-403` account `323456789012`: the callback page shows `We could not sign you in with that provider.`, no user is created, and the page text contains neither `Resource not accessible` nor `idp.e2e.test`.
- [ ] **Step 3: Run it and confirm it fails before the guide is complete.** Temporarily rename a marker in the guide. Run: `make e2e-github`. Expected: FAIL with `recipe:ghes-oauth2 not found`. Restore the marker.
- [ ] **Step 4: Run the lane and confirm it passes.** Run: `make e2e-github`. Expected: the existing GitHub tests and both recipes pass, and the summary line names the GitHub Enterprise recipes.
- [ ] **Step 5: Commit.** `git add docs/social-connections.md tests/e2e/m39e-github-enterprise.spec.mjs tests/e2e/run-m39c-github.sh && git commit -s -m "docs(social): GitHub Enterprise oauth2 recipe, proved in e2e-github"`

### Task 3: The SAML recipe in the SAML guide, proved in `make e2e-saml`

**Files:**
- Modify: `docs/saml.md` (new `## GitHub Enterprise` section)
- Modify: `tests/e2e/run-m37a-saml.sh:41-53` (seed client `m39e-ghes` from the guide's block)
- Create: `tests/e2e/m39e-github-saml.spec.mjs`
- Modify: `tests/e2e/run-m37a-saml.sh` (run the new spec after `m37a-saml.spec.mjs`)

**Interfaces:**
- Consumes: `docRecipe` (Task 1), imported by the runner's seed script and by the spec; the lane's existing `alice@example.test` DB user and `credentials.password`; `sp='https://127.0.0.1:9653'`.
- Produces: guide marker `<!-- recipe:ghes-samlp -->` followed by a client body: `name`, `app_type: "regular_web"`, `callbacks: ["https://ghe.example.com/saml/consume"]` and `addons.samlp` with `audience: "https://ghe.example.com"`, `recipient` and `destination` equal to the ACS, `nameIdentifierFormat` persistent, `nameIdentifierProbes` selecting `user_id`, `signatureAlgorithm: "rsa-sha256"`, `digestAlgorithm: "sha256"`, and `mappings` `{"nickname":"username","name":"full_name","email":"emails"}`. Check each member name against the add-on members listed in `docs/saml.md` before writing.

- [ ] **Step 1: Write the guide section.** Include:
  - the GHES JSON block;
  - a table of the Cloud organization and enterprise ACS/audience values (same block, two values changed);
  - the GitHub-side values (sign-on URL, issuer, certificate from metadata, RSA-SHA256/SHA-256);
  - that GitHub takes the username from `username` (else from NameID);
  - that `administrator` can be mapped from `app_metadata` with an explicit dotted mapping;
  - that Auth0 no longer publishes its own GitHub SAML guides, with the values coming from GitHub's documentation.
- [ ] **Step 2: Seed the client.** In the runner's seed JS, load `docRecipe('docs/saml.md','ghes-samlp',{'https://ghe.example.com':sp})`, set `client_id:'m39e-ghes'` and a random secret, and add `m39e-ghes` to the `DB` connection's `enabled_clients`.
- [ ] **Step 3: Write the failing spec** `m39e-github-saml.spec.mjs`. Skip unless `E2E_M37A_WORK`. Configure a node-saml `SAML` as GHES would: `entryPoint` `${origin}/samlp/m39e-ghes`, `issuer` and `audience` `sp`, `callbackUrl` `${sp}/saml/consume`, `idpCert` from `/samlp/metadata/m39e-ghes`, `wantAssertionsSigned` true. Log in as alice in the browser, POST the response to a fixture `/saml/consume`, and validate with `validatePostResponseAsync`. Assert:
  - `nameIDFormat` is persistent, and `nameID` equals alice's `user_id` (contains `|`, unchanged);
  - the attributes `username` (alice's nickname), `full_name` `Fixture Alice` and `emails` `alice@example.test` are present;
  - the assertion XML has `SignatureMethod` `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` and `DigestMethod` `http://www.w3.org/2001/04/xmlenc#sha256`;
  - `Destination` and `Recipient` are `${sp}/saml/consume`, and `Audience` is `sp`.
- [ ] **Step 4: Run it and confirm it fails before seeding.** Run: `make e2e-saml` with Step 2 reverted. Expected: FAIL (unknown client `m39e-ghes`). Restore Step 2.
- [ ] **Step 5: Run the lane and confirm it passes.** Run: `make e2e-saml`. Expected: the original SAML tests and the GitHub Enterprise test pass.
- [ ] **Step 6: Commit.** `git add docs/saml.md tests/e2e/run-m37a-saml.sh tests/e2e/m39e-github-saml.spec.mjs && git commit -s -m "docs(saml): GitHub Enterprise add-on recipe, proved in e2e-saml"`

### Task 4: Parity docs, decision, record and verification

**Files:**
- Modify: `FEATURES.md`, `docs/compatibility.md`, `docs/compat/matrix.md` (the GitHub row's "GitHub Enterprise … unsupported" becomes a pointer to the recipes; new row "GitHub Enterprise (recipes, Plan 39e)"), `docs/compat/decisions.md` (new `## D-0183 — Plan 39e GitHub Enterprise recipes (2026-12-01)`), `CHANGELOG.md` (Unreleased → Added), `docs/superpowers/README.md` and the roadmap §0 table (row for 39e)
- Create: `docs/superpowers/2026-12-01-plan-39e-implementation-record.md`

- [ ] **Step 1: Update parity docs.**
  - `FEATURES.md`: drop "GitHub Enterprise isn't supported" from Connections and "GitHub Enterprise" from the Social row of "Not at parity" (device flow and token refresh stay). Add "GitHub Enterprise Server and GHE.com through an `oauth2` recipe" under Social, and "GitHub Enterprise Cloud and Server" under the SAML2 Web App add-on.
  - `docs/compatibility.md`: in the Social login gap row, remove GitHub Enterprise and keep the rest.
- [ ] **Step 2: Write D-0183.** Record:
  - that Auth0's `github` connection has no enterprise option and Auth0's GitHub SAML guides are no longer published (pages read 2026-12-01);
  - the GitHub documentation URLs read, and any value corrected from this plan;
  - the user ID format difference and the private-network limit;
  - that `github` stays closed (D-0181 unchanged).
- [ ] **Step 3: Verify links.** Run the relative-link check over every changed markdown file: `for f in $(git diff --name-only main -- '*.md'); do d=$(dirname $f); grep -o '](\([^)#: ]*\)' $f | sed 's/](//' | grep -v '^http' | sort -u | while read l; do [ -z "$l" ] || [ -e "$d/$l" ] || echo "MISSING in $f: $l"; done; done`. Expected: no output.
- [ ] **Step 4: Run the fast local tier.** Run: `TMPDIR=/dev/shm/z39e GOTMPDIR=/dev/shm/z39e go test ./...` (create the directory first), then `make e2e-github` and `make e2e-saml`, then `gofmt -l .`. Expected: all exit 0 and `gofmt` prints nothing. Record the commands, exit codes and any skips in the implementation record.
- [ ] **Step 5: Final review.** Request a whole-branch review (superpowers:requesting-code-review), fix what it finds, and rerun the affected lane.
- [ ] **Step 6: Commit, push the plan branch and open the PR.** `git commit -s -m "docs: GitHub Enterprise is covered by recipes (Plan 39e)"`, then `git push -u origin plan-39e-github-enterprise` and open a PR. Report the CI run URL and each failed job with its actual failure. Merge only with the maintainer's approval and green checks.
