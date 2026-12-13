# Console loading states: design

Date: 2026-12-12. Status: written; rulings below made under the 2026-11-29
delegation, open to the maintainer to overturn.

## Intent

The maintainer asked (2026-12-12) that every part of the console filled by a
GET request show a spinner while its data loads, and that the screens that
don't do this yet be brought in line. They suggested testing with Playwright
under slow-3G throttling.

Today the console is inconsistent. About 81 components that read data show a
plain `<p role="status">Loading…</p>` line (sometimes only for one of
several requests), and 10 show nothing at all while they wait. On a slow
link the page looks empty or broken until data arrives, and a reload (next
page, a new filter) gives no sign that anything is happening.

The rule now lives in `AGENTS.md` ("Console UI rules"). This design says how
the console meets it.

## Scope

- **In:** the Management console (`console/src`), every request it makes to
  read data: page data, detail screens, tabs, panels, tables, pagers,
  filters and search, selects and typeaheads filled from the API (roles,
  connections, applications, APIs, organizations, Actions), the tenant
  switcher, the Home domain status checks, polling views (logs, job
  progress, deployments, event deliveries) and the update notice.
- **Out:** requests that change data (POST, PATCH, PUT, DELETE) keep their
  busy button and disabled form. Hosted login, My Account and the other
  server-rendered pages have no client-side GETs today (no `fetch(` in their
  templates); the rule applies to them if one is added later. The sign-in
  redirect to the system tenant (`Callback.vue`) already has its own screen
  and is left alone, apart from using the spinner.

## Rulings (Claude, 2026-12-12, delegated)

1. **One component.** `console/src/ui/Spinner.vue`, CSS only (a rotating
   ring in `currentColor`, no new dependency). Sizes `sm` (1rem, inline in
   fields, selects and buttons), `md` (1.5rem, panels, tables, tabs) and `lg`
   (2.5rem, page body). It renders `role="status"` with the translated
   `loading` label ("Loading…", already in all 30 locales) as visually
   hidden text, or as visible text beside the ring when `label` is set.
2. **Where it shows.** In the area the data fills, with that area's normal
   minimum height so the page doesn't collapse and jump: the page body for
   page data, the tab panel for a tab, the table body for a list, the
   dropdown for a typeahead or select. Areas that already have their data
   stay usable while another area loads.
3. **First load versus reload.** First load: the spinner replaces the
   content. Reload of content already on screen (pager, filter, search,
   refresh, polling, list reload after a modal closes): the old content
   stays, dimmed, the region gets `aria-busy="true"`, and the spinner
   overlays it. This is `LoadingRegion.vue`, a wrapper with `loading` and
   `loaded` props.
4. **No delay.** The spinner appears as soon as the request starts, as the
   "Loading…" text does now. A delay to avoid a flash on fast links makes
   the tests timing-dependent, and a brief spinner on a fast link is
   harmless.
5. **Reduced motion.** Under `prefers-reduced-motion: reduce` the ring stops
   rotating and shows the "Loading…" text, so the state is still visible.
   This also closes one of the open accessibility follow-ups from PR #151
   (no reduced-motion handling).
6. **Errors and empty states unchanged.** When the request fails, the
   spinner gives way to the existing error banner with Retry; when it
   returns nothing, to the existing empty message. A spinner never stays up
   after the request settles, and stale requests (the existing `seq`/`epoch`
   guards) never stop a newer request's spinner.
7. **Polling.** Polling views (live logs, job progress, deployment status,
   domain status) show the overlay on refreshes only when the user asked for
   the refresh. Automatic background polls show a `sm` spinner next to the
   area's heading instead, so the content doesn't dim every few seconds.
8. **Shared state.** `usePanel` (`pages/organizations/context.ts`) moves to
   `console/src/ui/useLoad.ts` and becomes the standard way to read data:
   it returns `loading`, `loaded`, `error`, `data` and `load`, and keeps the
   stale-response guard. Components with hand-rolled `loading` refs switch
   to it where the change is mechanical; others keep their logic and just
   render `LoadingRegion`/`Spinner`.

## Testing

- **Unit (vitest).** `Spinner` and `LoadingRegion` render the right roles,
  labels, `aria-busy` and reduced-motion class. `useLoad` sets and clears
  `loading` around success, failure and a superseded request. A guard test
  (`console/src/ui/loading-guard.test.ts`) fails on any `.vue` file that
  renders `t('loading')` as text outside `Spinner`, or that calls a read
  method of the API client without rendering `Spinner` or `LoadingRegion`
  (with a short, commented allowlist for components that get their data
  from a parent).
- **E2E (Playwright, new `m51-loading` suite, `make e2e-loading`).** Reuses
  the accessibility harness (real operator login, SQLite, seeded tenant,
  route list read from `router.ts`, detail routes found from seeded
  objects). For every route, two passes:
  - **Held requests (deterministic).** `page.route('**/api/**')` holds every
    GET until the test has checked that a spinner with `role="status"` is
    visible inside `main`, then releases them one at a time and checks each
    area's spinner goes away and its content appears. Each tab of a tabbed
    detail screen and each data-filled typeahead is checked the same way.
  - **Slow 3G.** A CDP session sets
    `Network.emulateNetworkConditions` to Chrome DevTools' Slow 3G profile
    (2000 ms latency, 400 kbit/s down and up after DevTools' 0.8 factor),
    then the test navigates client-side to each route, asserts a spinner is
    visible before the content, records a screenshot of the loading state as
    a test attachment, and asserts no spinner is left once the network is
    idle. Slow 3G runs only in Chromium, which is what the suite uses.
  - A reduced-motion run (`page.emulateMedia({ reducedMotion: 'reduce' })`)
    checks a held request shows the "Loading…" text and no animation.
- The suite joins the E2E matrix in `.github/workflows/ci.yml` and
  `plan-branch.yml` beside `e2e-a11y`.

## Documentation

`docs/console.md` gets a **Loading** bullet under Screens that describes the
behaviour, and `AGENTS.md` keeps the rule for future screens.

## Risks

- **Flaky timing.** The held-request pass is the gate; the slow-3G pass
  only asserts what is true however slow the link is (a spinner before
  content, none after idle).
- **Layout shift.** Minimum heights per area are part of the component
  props; the overlay keeps reloads from shifting the page.
- **Size of the change.** About 90 components. The work is mostly
  mechanical and goes section by section, each with its unit test, so a
  reviewer can follow it.
