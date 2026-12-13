# Console loading states implementation record

Status: **implemented** 2026-12-12 on `plan-console-loading-states`, based
on `main` at `21b3dea9`. Plan-branch CI: pending.

Plan: [console loading states](plans/2026-12-12-zeroauthy-console-loading-states.md).
Spec: [console loading states](specs/2026-12-12-zeroauthy-console-loading-states-design.md).
Rule: AGENTS.md, console UI ("a GET that fills an area shows a spinner").
Guide: [console → Loading](../console.md).

## What was built

1. Task 1: `ui/Spinner.vue` (`role="status"`, visually hidden "Loading…"
   unless `label`; three sizes), `ui/LoadingRegion.vue` (first load: a
   spinner in place of the content; reload: content kept, dimmed and
   `inert`, under an overlay spinner; `aria-busy`), `ui/useLoad.ts` (keyed
   reads with a request-sequence guard), and a `loaded` flag on the
   organizations `usePanel`. Reduced motion stops the ring and shows the
   label.
2. Task 2: `ui/loading-guard.test.ts` fails when a component reads API data
   without `Spinner` or `LoadingRegion`, or still prints the old
   "Loading…" text. `ui/loading-allowlist.json` started at 111 files and
   could only shrink; it now holds one "write flow" entry
   (`apis/PermissionsTab.vue`, whose read runs inside a save behind the
   busy button).
3. Task 3: test helpers in `test/mount.ts` (every mount checks that no
   spinner is left once its requests settle; `expectLoadingStates` holds
   reads and checks the spinner, then fails them and checks none is left;
   `expectReloadKeepsRows`), Home, the shell, the tenant switcher, the
   sign-in callback and domain status icons.
4. Tasks 4–12, by section: applications and APIs; connections; users and
   groups; roles and organizations; security and settings; Actions;
   branding, email, custom domains and self-service; monitoring; forms,
   flows and vault connections. Paged and filtered lists keep their rows
   under a dimmed overlay on reload; background polls (Action and module
   builds, custom domain verification, live log tails) show a small
   `data-background` spinner by the status or heading; the form and flow
   builders show a page spinner and no form until the document loads.
5. Task 13: `make e2e-loading` (`tests/e2e/m51-loading.spec.mjs`,
   `run-loading.sh`), in the CI matrix. Route discovery is shared with the
   accessibility suite in `tests/e2e/console-routes.mjs`. Three passes:
   every route and tab with its API reads held (spinner while held, none
   after release), Chrome's Slow 3G profile over CDP (spinner within 1 s,
   a screenshot of each loading state, none once loaded), and reduced
   motion (label shown, no animation).

## Rulings

The ledger's rulings, in order:

- Task 1: `usePanel` keeps its own epoch and sequence logic and gains a
  `loaded` flag instead of being rebuilt on `useLoad` (26 consumers depend
  on its write epoch and `reloadRequired`).
- Task 2: the tenants store is not a read marker for the guard; the shell
  and switcher are covered by their own tests.
- Task 3: one shared helper instead of bespoke per-component fixtures;
  `mountAt` checks every existing test's success path for a stuck spinner.
  UpdateBanner and the My Account / My Organization activation cards get
  no spinner (they show only when there is something to say).
  CreateTenantDialog has no read. The tenant switcher menu shows a small
  spinner in place of the list while the store reloads.
- Task 4: a third allowlist reason, "write flow", for reads inside a save.
  Paged lists converted to `LoadingRegion` gained a request-sequence guard.
- Task 5: codemodded lists use `:loaded="items.length > 0"`; where a
  component doesn't clear its list on a tenant switch, the old rows can
  show dimmed until the new ones arrive.
- Task 6: TicketDialog's "Loading…" was a write; it is now a spinner. The
  user Identities tab reads only on search.
- Task 7: the role delete dialog shows a small spinner in its body while it
  counts affected users.
- Task 8: the guard names the shared reads (`panel.load(`, `providers(api`,
  `useDomainStatus(`, `api.read*`) instead of module imports;
  `DomainStatusIcon` and `DomainRows` count as spinner renderers. The IP
  blocks panel reads only when an address is checked.
- Task 9: background-poll spinners carry `data-background`, and the test
  helpers ignore them.
- Task 10: one self-service read fills both tabs behind one spinner.
- Task 11: a new log search keeps the shown rows dimmed (same tenant) and
  clears them on a failed read or tenant switch.
- Task 12: the builders hide the form until the document loads and after a
  failed read; the vault picker spinner uses the default label.
- Task 13: no console typeahead is filled from the API (the strategy
  picker's options are static), so the typeahead step has nothing to
  cover. The held-request pass checks that no spinner is left after all
  of a route's reads have finished, not after each one: mapping requests
  to screen regions would need per-route knowledge.

## Verification

Pending.
