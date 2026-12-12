# Console Loading States Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every part of the console filled by a GET request shows a spinner in that part while the request is in flight, and a Playwright suite proves it for every route under held requests and slow-3G throttling.

**Architecture:** A CSS-only `Spinner` and a `LoadingRegion` wrapper (first load: spinner replaces content; reload: content stays dimmed with `aria-busy` and an overlaid spinner) in `console/src/ui/`. A read-only `useLoad` composable in `console/src/ui/useLoad.ts` (the read half of `usePanel`, with its stale-response guard); `usePanel` is rebuilt on it. A vitest guard test fails on any component that reads API data without a spinner, starting with an allowlist of today's offenders that each task shrinks to empty. A new `m51-loading` Playwright suite reuses the accessibility harness.

**Tech Stack:** Vue 3.5, vue-router 5, pinia, reka-ui 2.11, Tailwind 4, vitest + happy-dom, Playwright (Chromium, CDP network emulation).

**Spec:** `docs/superpowers/specs/2026-12-12-zeroauthy-console-loading-states-design.md`

## Global Constraints

- No new npm dependency.
- No new i18n key unless a task needs one; the spinner label is the existing root `loading` key ("Loading…"). Any new key goes into all 30 locales, translated, and `parity.test.ts` passes.
- Never render `t('loading')` as plain text again; use `Spinner` (with `label` when visible text is wanted).
- Keep each component's existing stale-response guards (`seq`, `epoch`, `current(c)`); a superseded request must never clear a newer request's spinner.
- Errors and empty states stay as they are: error banner with Retry, empty message.
- Writes (POST, PATCH, PUT, DELETE) keep their busy button; this plan doesn't touch them.
- `console/dist` is committed: rebuild with `make console` at the end and commit it.
- Commits are signed off (`git commit -s`) on branch `plan-console-loading-states`. No push until Task 14 is complete.
- Per task: `cd console && npx vitest run <the task's test files> src/ui/loading-guard.test.ts` and `npx vue-tsc --noEmit`.

## Review Focus

1. **Superseded request** (type in the users search, then type again before the first answer): the spinner stays until the second answer, and the first answer never shows. Pinned in Task 1 (`useLoad`) and Task 6 (users list).
2. **Reload keeps content** (next page of users, a new log filter, list reload after a modal closes): rows stay, dimmed, `aria-busy="true"`, no layout jump. Pinned in Task 1 and the E2E suite.
3. **Tab with its own request** (user detail → Organizations tab): the user header stays usable while only the tab panel shows the spinner. Pinned in Task 6 and the E2E suite.
4. **Background polling** (live logs, domain status, job progress): content is not dimmed on automatic polls; a small spinner sits beside the heading. Pinned in Tasks 3 and 11.
5. **Reduced motion:** the ring stops and "Loading…" shows. Pinned in Task 1 and the E2E suite.

---

### Task 1: `Spinner`, `LoadingRegion`, `useLoad`

**Files:**
- Create: `console/src/ui/Spinner.vue`, `console/src/ui/LoadingRegion.vue`, `console/src/ui/useLoad.ts`
- Modify: `console/src/ui/app.css` (`.spinner`, `.spinner-sm|md|lg`, `.loading-region`, `.loading-overlay`, `@media (prefers-reduced-motion: reduce)`), `console/src/pages/organizations/context.ts` (`usePanel` builds on `useLoad`, same API)
- Test: `console/src/ui/loading.test.ts`

- [ ] **Step 1: Write failing tests.** `Spinner` renders `role="status"`, an `aria-live="polite"` label "Loading…" visually hidden by default, visible with `label`; size classes. `LoadingRegion` with `loading && !loaded` renders only the spinner; with `loading && loaded` renders the slot, `aria-busy="true"`, the overlay spinner, and a `min-height` from its `minHeight` prop; with `!loading` renders the slot and no spinner. `useLoad(key, read)` sets `loading` before the request, `loaded` and `data` after success, `error` after failure, clears `loading` in both, ignores a superseded response (two loads, first resolves last), re-runs when `key` changes, and exposes `load()` for Retry. Existing `usePanel` tests (organizations, settings) still pass.
- [ ] **Step 2: Run `npx vitest run src/ui/loading.test.ts`** — expect failures (files missing).
- [ ] **Step 3: Implement.** Ring: `border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .8s linear infinite`. Under reduced motion: `animation: none` and the label becomes visible. Overlay: `position: absolute; inset: 0; display: grid; place-items: center` over a `position: relative` region; dimmed content `opacity: .5; pointer-events: none`. No inline styles (the CSP nonce rules in `styleNonce.ts`/`nostyle.test.ts` apply): `minHeight` maps to a fixed set of classes (`min-h-panel`, `min-h-page`, `min-h-row`).
- [ ] **Step 4: Run the tests and `npx vue-tsc --noEmit`** — expect pass.
- [ ] **Step 5: Commit** `feat(console): spinner, loading region and useLoad`.

### Task 2: Guard test and inventory

**Files:**
- Create: `console/src/ui/loading-guard.test.ts`, `console/src/ui/loading-allowlist.json`

- [ ] **Step 1: Write the guard.** It reads every `.vue` file under `console/src` (walking `src` with `node:fs`, as `nostyle.test.ts` does) and fails when a file (a) renders `t('loading')` outside a `Spinner`/`LoadingRegion` `label`, or (b) calls an API read (`api\.(get|list|search|read|check|fetch)\w*\(` or `usePanel(`/`useLoad(`) and renders neither `<Spinner` nor `<LoadingRegion`. Also scan `pages/settings/panels.ts`, `pages/branding/phone.ts` and `stores/tenants.ts`: their consumers must render a spinner. Files in `loading-allowlist.json` are skipped, each with a reason; entries that would now pass fail the test ("remove from allowlist") so the list only shrinks.
- [ ] **Step 2: Seed the allowlist** with every file the guard flags today (about 91: the 81 with "Loading…" text and the 10 with nothing; see Appendix), reason `"pending: plan console-loading-states Task N"` with the task that fixes it. Components that only receive data from a parent are allowlisted permanently with reason `"data from parent: <Parent.vue>"`.
- [ ] **Step 3: Run the guard** — pass with the seeded list.
- [ ] **Step 4: Commit** `test(console): guard against reads without a spinner`.

**Every task from 3 to 12 follows the same steps:** for each component in its list, (1) add or extend a unit test that holds the read (a never-resolving promise from the mocked API) and asserts the `Spinner` with `role="status"` sits inside the area the data fills, and that it goes away on resolve and on reject; (2) run it — fail; (3) replace the "Loading…" text or the missing state with `LoadingRegion`/`Spinner` (switching hand-rolled refs to `useLoad` where mechanical); (4) give every separate request its own region (a detail page with tabs: page spinner for the object, tab spinner for the tab's request; a typeahead or select filled from the API: `sm` spinner in its dropdown or beside the field, field disabled until loaded); (5) remove the fixed files from the allowlist; (6) run the task's tests, the guard and `vue-tsc`; (7) commit `feat(console): loading spinners for <section>`.

### Task 3: Shell, tenant switcher, Home, update notice, callback

- `layout/Shell.vue`, `layout/TenantSwitcher.vue` (`stores/tenants.ts`: spinner in the menu while tenants load), `layout/CreateTenantDialog.vue`, `pages/Home.vue` (domains, discovery URL and counts each in their own region; domain status checks show a `sm` spinner per domain row in place of the check/X while probing, including **Check domain connection status**), `tenants/useDomainStatus.ts`, `pages/UpdateBanner.vue`, `pages/Callback.vue` (`lg` spinner with visible label), `pages/Root.vue`.
- Tests: `layout/Shell.test.ts`, `layout/TenantSwitcher.test.ts`, `pages/home.test.ts`, `pages/updateBanner.test.ts`.

### Task 4: Applications and APIs

- `pages/applications/*` (list, detail and every tab: Settings, Credentials, Connections, APIs, Organizations, Refresh tokens with its APIs select, Advanced, QuickStart), `pages/apis/*` (list, detail, Permissions, Machine-to-machine applications `ClientsTab`), `pages/token-settings/*` where they read.
- Note: `applications/AdvancedTab.vue` has no loading state today.

### Task 5: Connections

- `pages/connections/*` (database, passwordless email and SMS, social, enterprise lists and details; `Create.vue` and `social/Create.vue` have no loading state today; enterprise `AdSettings.vue` has none), the connection-type typeaheads where they read, and the applications-enabled lists on each connection.

### Task 6: Users and groups

- `pages/users/*` (14 reading components: list with search and pager, detail, Details, Identities, Roles, Groups, Organizations, Permissions, Effective permissions, Sessions, Apps, Connected accounts, MFA, Blocks, Jobs list and job errors, Import/Export forms' connection selects), `pages/groups/*`.
- The users search is the Review Focus 1 case: unit test types twice and resolves the first request last.

### Task 7: Roles and organizations

- `pages/roles/*` (list, detail, Permissions, Users, Groups, the delete dialog's user count, which shows `t('loading')` as a description today: use a `sm` spinner), `pages/organizations/*` (11 reading components: list, detail, members, member roles, invitations, connections, client grants, discovery domains, and the role/connection pickers).

### Task 8: Security and settings

- `pages/security/*` (MFA, MFA configuration), `pages/attack-protection/*` (`panels.ts` consumers), `pages/settings/*` (`panels.ts` consumers, Tenant settings, Token defaults, Signing keys, Custom signing keys, Relying party IDs, Tenant domains, hosted locales), `pages/network-acls/*` (`NetworkAclEdit.vue` has none today), `pages/encryption-keys/*`, `pages/operators/*`.

### Task 9: Actions

- `pages/actions/*` (library, editor via `useDraftEditor.ts`, versions with pager, triggers and flows, Test, deployment status: background poll rule from Task 3), `pages/actions/modules/*`, token exchange profiles.

### Task 10: Branding, phone, email, custom domains, self-service

- `pages/branding/*` (Universal Login, `phone.ts` consumers: Phone providers and Phone templates), `pages/emails/*` (Provider, Templates; `emails.loading` "Loading email settings…" becomes the `Spinner` `label`), `pages/custom-domains/*` (`DomainDetail.vue` has none today; verification polling per Task 3), `pages/self-service/*` (both tabs, detail, connection profile pickers).

### Task 11: Monitoring

- `pages/logs/*` (search with filters: reload overlay; live tail: background poll spinner beside the heading), `pages/log-streams/*`, `pages/event-streams/*` (deliveries list, redelivery status), Actions logs and executions.

### Task 12: Forms, flows and vault connections

- `pages/forms/*` (list tabs, `FormEdit.vue`, `FlowEdit.vue` and `VaultEdit.vue` have none today; the builders show a page spinner until the document loads and keep the unsaved-changes guard inactive until then).
- After this task the allowlist holds only `"data from parent"` entries. Check each one by reading its parent.

### Task 13: `m51-loading` E2E suite

**Files:**
- Create: `tests/e2e/m51-loading.spec.mjs`, `tests/e2e/run-loading.sh`
- Modify: `tests/e2e/playwright.config.mjs` (ignore `m51-loading.spec.mjs` unless `E2E_LOADING=1`), `Makefile` (`e2e-loading`, add to `.PHONY`), `.github/workflows/ci.yml` and `.github/workflows/plan-branch.yml` (add `e2e-loading` wherever `e2e-a11y` is listed)

- [ ] **Step 1: Harness.** `run-loading.sh` copies `run-a11y.sh` (TLS, SQLite, `a11y-seed.mjs`, operator setup), with its own lock file and `E2E_LOADING=1`. Keep the run on tmpfs paths (`TMPDIR=/dev/shm/...`) locally.
- [ ] **Step 2: Route list.** Read `router.ts` and discover detail routes from seeded objects exactly as `m45c-a11y.spec.mjs` does; factor that code into `tests/e2e/console-routes.mjs` and import it from both specs.
- [ ] **Step 3: Held-request pass.** After sign-in, for each route: `page.route('**/api/v2/**', …)` and `'**/api/system/**'` hold every GET in a queue (other methods continue). Navigate client-side (`history.pushState` + `popstate`, or click the sidebar link) so the app shell is already loaded. Assert `main [role=status]` is visible. Release the queue one request at a time; after each release, wait for that response, and assert no spinner remains in any region whose requests have all finished. After the last release, assert no `[role=status].spinner` remains and `main` has content. Repeat for each tab of tabbed detail screens and for each API-filled typeahead (open it, assert the spinner in the listbox).
- [ ] **Step 4: Slow-3G pass.** `const cdp = await page.context().newCDPSession(page); await cdp.send('Network.enable'); await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 2000, downloadThroughput: 50000, uploadThroughput: 50000 })` (Chrome DevTools Slow 3G: 400 kbit/s = 50 000 bytes/s). Navigate client-side to each route; assert a spinner is visible within 1 s and before the route's content; attach a screenshot of the loading state (`testInfo.attach`); wait for network idle and assert no spinner remains. Clear the emulation in `finally`.
- [ ] **Step 5: Reduced motion.** `page.emulateMedia({ reducedMotion: 'reduce' })`, hold a users-list request, assert the visible "Loading…" text and `getComputedStyle(ring).animationName === 'none'`.
- [ ] **Step 6: Run `make e2e-loading`** (log to a file, one run, per AGENTS.md long-running rules) — expect pass. Fix real failures in the components, not the test.
- [ ] **Step 7: Commit** `test(e2e): loading states under held requests and slow 3G`.

### Task 14: Docs, build, verification, review

- [ ] **Step 1: Docs.** `docs/console.md` Screens gets a **Loading** bullet: each area shows a spinner while its data loads; reloads keep content dimmed under a spinner; background polls show a small spinner by the heading; reduced motion shows "Loading…" without animation. Add the plan's row to `docs/superpowers/README.md` and the roadmap, and write `docs/superpowers/2026-12-12-plan-console-loading-states-implementation-record.md`.
- [ ] **Step 2: Build.** `make console`; commit `console/dist`.
- [ ] **Step 3: Local fast tier.** `cd console && npx vitest run && npx vue-tsc --noEmit && npm run lint`; `TMPDIR=/dev/shm/za-loading GOTMPDIR=/dev/shm/za-loading go test ./...`; `make e2e-loading`; `make e2e-a11y` (the spinner must pass axe in both themes). `gofmt -l .` is empty.
- [ ] **Step 4: Final review** (superpowers:requesting-code-review) against the Review Focus list; fix findings.
- [ ] **Step 5: Push** `plan-console-loading-states`, open the PR (mention no security-sensitive Go packages change; the console is in `console/`), report the CI run.

## Appendix: inventory on 2026-12-12 (`main` @ 2be8e594)

Components that read API data, by folder, with a "Loading…" text line today
(not always covering every request): actions 8, actions/modules 3, apis 2,
applications 3, branding 1, connections 5, connections/enterprise 3,
connections/social 1, custom-domains 1, emails 3, encryption-keys 1,
event-streams 3, forms 1, groups 2, logs 2, log-streams 2, network-acls 1,
operators 1, organizations 11, roles 5, security 2, self-service 2,
settings 4, users 14.

With no loading state at all: `pages/Home.vue`,
`pages/applications/AdvancedTab.vue`, `pages/connections/Create.vue`,
`pages/connections/social/Create.vue`,
`pages/connections/enterprise/AdSettings.vue`,
`pages/custom-domains/DomainDetail.vue`, `pages/forms/FormEdit.vue`,
`pages/forms/FlowEdit.vue`, `pages/forms/VaultEdit.vue`,
`pages/network-acls/NetworkAclEdit.vue`.

Shared readers whose consumers need checking: `stores/tenants.ts`,
`pages/settings/panels.ts`, `pages/branding/phone.ts`,
`tenants/useDomainStatus.ts`. Task 2's guard produces the exact list.
