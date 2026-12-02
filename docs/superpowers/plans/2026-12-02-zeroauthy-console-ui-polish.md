# Console UI Polish Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make every console section create and edit in modals behind a standard top-right button, add tabs to Self-Service SSO and Forms, turn the enterprise type picker into a typeahead, and make the sidebar collapsible with accent-red category headings.

**Architecture:** Standalone create/edit routes become child routes of their list (absolute child paths keep every URL unchanged) and their pages render inside the existing `RouteModal`. A `PageHeader` component and a `CreateLink` give every list page the same title row. Tabs reuse reka-ui `TabsRoot` with the existing `tabs`/`tab` classes, plus a `useTabQuery` composable that keeps the tab in `?tab=`. The sidebar state lives in the preferences store, persisted to `localStorage`.

**Tech Stack:** Vue 3.5, vue-router 5, pinia, reka-ui 2.11 (Tabs, Collapsible, Combobox), Tailwind 4, vitest + happy-dom, Playwright E2E.

**Spec:** `docs/superpowers/specs/2026-12-02-zeroauthy-console-ui-polish-design.md`

## Global Constraints

- No new npm dependency. reka-ui already ships Tabs, Collapsible and Combobox.
- Every existing URL keeps working and opens the same form, now as a modal over its list.
- Every new i18n key goes into all 29 locales in `console/src/locales/`, translated (not English copies). `parity.test.ts` must pass.
- Modals never close on an outside click (`Modal.vue` behaviour unchanged).
- Collapsible headings and the sidebar toggle are `<button>`s with `aria-expanded` and `aria-controls`. Tabs and the combobox are keyboard-operable (reka-ui gives this; don't break it).
- Sidebar headings: bold, `text-accent` (`--accent`: `#d7141a` light, `#ff3b40` dark).
- localStorage keys: `zeroauthy.console.sidebar` (`"collapsed"` or absent) and `zeroauthy.console.navGroups` (JSON array of collapsed group i18n keys). Storage errors are swallowed, as in `theme.ts`.
- `console/dist` is committed: rebuild with `make console` at the end and commit it.
- Commits are signed off (`git commit -s`) on branch `plan-console-ui-polish`. No push until Task 9 is complete.

## Review Focus

1. **Deep link to a moved edit URL** (e.g. `/t/acme/network-acls/acl_1` opened in a fresh tab): the list renders behind and the edit modal opens over it. Pinned in Tasks 3–7 by a router test per section.
2. **Saving a create modal:** after create, the user lands on the new object's edit modal (or back on the list where the section has no edit route), and the list behind it shows the new row without a manual reload (`onModalClosed`). Pinned in Tasks 3–7.
3. **Current page inside a collapsed group:** a user who collapsed "Security" and then follows a link to Network ACLs still sees the group open with the link marked. Pinned in Task 2.
4. **Unavailable storage** (private mode or quota: `localStorage` throws): the sidebar still works and defaults to open. Pinned in Task 2.
5. **Enterprise typeahead with no match** (types "zzz"): an empty-state row shows, nothing is selected, and no configuration fields appear. Pinned in Task 8.

---

### Task 1: Shared page header, create link, tab query, full-size modal

**Files:**
- Create: `console/src/ui/PageHeader.vue`, `console/src/ui/CreateLink.vue`, `console/src/ui/tabQuery.ts`
- Modify: `console/src/ui/Modal.vue` (add `full` prop), `console/src/ui/RouteModal.vue` (pass `full` through), `console/src/ui/app.css` (`.dialog.full`)
- Test: `console/src/ui/ui-polish.test.ts`

**Interfaces:**
- Produces:
  - `<PageHeader :title="string">` with a default slot for actions. It renders `<div class="row mb-4"><h1 class="m-0">{{title}}</h1><span class="flex-1" /><slot /></div>`.
  - `<CreateLink :to="RouteLocationRaw" :disabled?="boolean">label</CreateLink>`: a `RouterLink` styled with the primary-button classes the Applications create link uses today. When `disabled` it renders a disabled primary `Button` instead (no link).
  - `useTabQuery<T extends string>(tabs: readonly T[], fallback: T): WritableComputedRef<T>` reads `route.query.tab`. An unknown or missing value gives `fallback`. Setting it does `router.replace({ query: { ...route.query, tab } })`, and drops `tab` when it equals `fallback`.
  - `Modal` and `RouteModal` accept `full?: boolean`. `.dialog.full` is `top: 2vh; width: calc(100vw - 2rem); max-height: 96vh`.

- [ ] **Step 1: Write failing tests** in `ui-polish.test.ts`:
  - `PageHeader renders the title as h1 and the slot after it`: the `h1` text equals the title, and the slot button follows the `h1` in DOM order.
  - `CreateLink renders a link with the primary classes`: an `a[href]` whose class contains `bg-accent`. With `disabled` there is no `a`, and the `button` is `disabled`.
  - `useTabQuery falls back and round-trips`: with `?tab=bogus` the value is the fallback. Setting `'flows'` makes `route.query.tab === 'flows'`. Setting the fallback removes `tab` from the query.
  - `Modal full adds the full class`: `.dialog.full` exists when `full` is true.
- [ ] **Step 2: Run** `cd console && npx vitest run src/ui/ui-polish.test.ts`. Expected: FAIL (modules missing).
- [ ] **Step 3: Implement** the three files and the `full` prop.
- [ ] **Step 4: Run** the same command. Expected: PASS. Then `npm run lint && npm run typecheck`.
- [ ] **Step 5: Commit** `feat(console): page header, create link, tab query and full modal`.

### Task 2: Collapsible sidebar groups and sidebar toggle

**Files:**
- Create: `console/src/layout/sidebarState.ts`
- Modify: `console/src/stores/preferences.ts`, `console/src/layout/Shell.vue`, all 29 `console/src/locales/*.ts`
- Test: `console/src/layout/Shell.test.ts` (extend), `console/src/stores/stores.test.ts` (extend)

**Interfaces:**
- Produces:
  - `sidebarState.ts`: `savedSidebarCollapsed(): boolean`, `saveSidebarCollapsed(v: boolean): void`, `savedCollapsedGroups(): string[]`, `saveCollapsedGroups(g: string[]): void`. The keys are in Global Constraints. Every function try/catches storage. A malformed JSON value or a non-string array entry reads as `[]`.
  - Preferences store state gains `sidebarCollapsed: boolean` and `collapsedGroups: string[]`. Actions: `setSidebarCollapsed(v: boolean)` and `toggleGroup(group: string)`. Both persist through `sidebarState.ts`.
  - New i18n keys: `sidebar.collapse` ("Close sidebar"), `sidebar.open` ("Open sidebar"), `sidebar.toggleGroup` ("Show or hide {group}"). Remove `menu` only if nothing else uses it (grep first).

Behaviour (Shell.vue):
- Each group heading `h2` contains a `<button type="button" class="... font-bold text-accent ...">` with a chevron, plus `aria-expanded` and `aria-controls="nav-group-<n>"`. Its items' `<ul id="nav-group-<n>">` is hidden when the group is collapsed. A group is shown open when it isn't in `collapsedGroups` **or** it contains `current`. Toggling one group never changes another.
- The Home row gets a trailing icon button (`‹`, `aria-label` = `sidebar.collapse`) on `md` and wider. Clicking it calls `setSidebarCollapsed(true)`, which hides the `nav` at `md+`.
- While collapsed at `md+`, the header shows a leading `☰` button (`aria-label` = `sidebar.open`, `aria-controls="sections-nav"`, `aria-expanded="false"`) that calls `setSidebarCollapsed(false)` and focuses the first sidebar link.
- Below `md`, the existing drawer button shows `☰` with `aria-label` = `sidebar.open` instead of the "Menu" text. The drawer logic is unchanged.

- [ ] **Step 1: Write failing tests** (Shell.test.ts):
  - `group headings are accent buttons`: each `nav h2 button` has class `text-accent` and `aria-expanded="true"` by default, and the group names equal the existing `groups` array.
  - `collapsing one group leaves the others open`: click the "Security" button. The Security `ul` is hidden, its `aria-expanded` is `"false"`, and "Monitoring" stays expanded. `localStorage['zeroauthy.console.navGroups']` contains `"navGroup.security"`.
  - `the current page's group stays open`: with `navGroups` pre-set to `["navGroup.security"]`, mounting at `/t/acme/network-acls` shows the Network ACLs link.
  - `close and reopen the sidebar`: click `button[aria-label="Close sidebar"]`. The nav gets the class that hides it at md+, and `localStorage['zeroauthy.console.sidebar'] === 'collapsed'`. Click `button[aria-label="Open sidebar"]` in the header and the nav is shown again.
  - `storage failures leave the sidebar open` (stores.test.ts): stub `localStorage.getItem`/`setItem` to throw. The store starts with `sidebarCollapsed === false` and `collapsedGroups` `[]`, and `toggleGroup` doesn't throw.
- [ ] **Step 2: Run** `npx vitest run src/layout/Shell.test.ts src/stores/stores.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement** `sidebarState.ts`, the store fields and actions, and the Shell template. Add the three keys to all 29 locales, translated.
- [ ] **Step 4: Run** the tests, then `npx vitest run src/locales` (parity) and lint/typecheck. Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): collapsible sidebar groups and sidebar toggle`.

### Task 3: Network ACLs create/edit modal

**Files:**
- Modify: `console/src/router.ts` (lines for `network-acls*`), `console/src/pages/network-acls/NetworkAcls.vue`, `console/src/pages/network-acls/NetworkAclEdit.vue`
- Test: `console/src/pages/network-acls/network-acls-modal.test.ts`

**Interfaces:**
- Consumes: `PageHeader`, `CreateLink` (Task 1), `RouteModal`, `onModalClosed`.
- Produces: route `network-acls` with children `{ path: 'new', name: 'network-acl-new' }` and `{ path: ':id', name: 'network-acl-edit' }`. `NetworkAcls.vue` renders `<RouterView />` and calls `onModalClosed(load)`.

- [ ] **Step 1: Write failing tests:**
  - `create opens as a modal over the list`: push `/t/acme/network-acls/new`. The list `h1` "Network ACLs" and a `[role=dialog]` titled with `acl.create` text are both present.
  - `deep link to an edit opens the modal`: push `/t/acme/network-acls/acl_1` (fake API returns that ACL). The dialog shows its description field filled in.
  - `the create button is a standard primary link`: an `a.bg-accent` with the `acl.create` text, in the header row. At 10 ACLs it is a disabled button (keep the existing limit).
  - `saving returns to the list and reloads it`: submit a create. The router leaves `network-acl-new`, and the list fetch runs a second time.
- [ ] **Step 2: Run** `npx vitest run src/pages/network-acls`. Expected: FAIL.
- [ ] **Step 3: Implement.** Nest the routes. Wrap the `NetworkAclEdit` template in `<RouteModal v-slot="{ close }" :title back="network-acls">`, drop its `h1` and back link, and add a Cancel `Button` calling `close`. After saving, `router.push({ name: 'network-acls' })`. Replace the list's header row with `PageHeader` + `CreateLink`.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): network ACL create and edit in modals`.

### Task 4: Log Streams create/edit modal

**Files:**
- Modify: `console/src/router.ts` (`log-streams`, `stream-new`, `stream-edit`), `console/src/pages/log-streams/StreamsList.vue`, `console/src/pages/log-streams/StreamEdit.vue`
- Test: `console/src/pages/log-streams/log-streams-modal.test.ts`

**Interfaces:**
- Consumes: as Task 3.
- Produces: route `log-streams` with children `new` (`stream-new`) and `:id` (`stream-edit`). Edit renders in a `wide` RouteModal.

- [ ] **Step 1: Write failing tests:** the same four cases as Task 3, for `/t/acme/log-streams/new` and `/t/acme/log-streams/ls_1`. The create button text is `monitor.createStream`. After create, the URL is the new stream's `stream-edit` route (keep today's post-create behaviour) and the list has reloaded once the modal closes.
- [ ] **Step 2: Run** `npx vitest run src/pages/log-streams`. Expected: FAIL.
- [ ] **Step 3: Implement** as Task 3. Remove the `monitor.backStreams` link (delete the key from all locales if it's now unused).
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): log stream create and edit in modals`.

### Task 5: Event Streams create/edit modal

**Files:**
- Modify: `console/src/router.ts` (`event-streams*`), `console/src/pages/event-streams/StreamsList.vue`, `console/src/pages/event-streams/StreamEdit.vue`, `tests/e2e/m32-event-streams.spec.mjs:32`
- Test: `console/src/pages/event-streams/event-streams-modal.test.ts`

**Interfaces:**
- Produces: route `event-streams` with children `new` (`event-stream-new`) and `:id` (`event-stream-edit`). `event-deliveries` stays a top-level route `/t/:tenant/event-streams/:id/deliveries`.

- [ ] **Step 1: Write failing tests:** the same four cases as Task 3 for `/t/acme/event-streams/new` and `/t/acme/event-streams/est_1`, plus `deliveries is still a page`: pushing `/t/acme/event-streams/est_1/deliveries` renders no dialog.
- [ ] **Step 2: Run** `npx vitest run src/pages/event-streams`. Expected: FAIL.
- [ ] **Step 3: Implement** as Task 3 (wide modal). Remove the `events.back` link. In `m32-event-streams.spec.mjs`, keep the `getByRole('link',{name:'Create event stream'})` click (still a link), and scope the field fills to `page.getByRole('dialog')`. Keep `waitForURL(/event-streams\/est_/)`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): event stream create and edit in modals`.

### Task 6: Forms tabs and modals

**Files:**
- Modify: `console/src/router.ts` (`forms`, `form-new`, `form-edit`, `flow-new`, `flow-edit`, `vault-new`, `vault-edit`), `console/src/pages/forms/FormsHome.vue`, `FormEdit.vue`, `FlowEdit.vue`, `VaultEdit.vue`, locales (new keys only if needed: `forms.vault` may already serve as the tab label)
- Test: `console/src/pages/forms/forms-home.test.ts`

**Interfaces:**
- Consumes: `PageHeader`, `CreateLink`, `useTabQuery`, `RouteModal` `full`.
- Produces: route `forms` with children (absolute paths, so URLs don't change) `/t/:tenant/forms/new`, `/t/:tenant/forms/:id`, `/t/:tenant/flows/new`, `/t/:tenant/flows/vault/new`, `/t/:tenant/flows/vault/:id`, `/t/:tenant/flows/:id`, in that order, keeping their names. Tabs are `forms | flows | vault`, with fallback `forms`.

- [ ] **Step 1: Write failing tests:**
  - `three tabs and three create buttons in the header`: `role=tab` texts are Forms, Flows, Vault connections (the existing labels). Three `a.bg-accent` sit in the header row: create form, flow and vault.
  - `?tab=flows selects the Flows tab`, and clicking Vault sets `?tab=vault`.
  - `form edit opens full-size over the list`: push `/t/acme/forms/ap_1`. The `h1` "Forms" plus `.dialog.full` are present.
  - `flow and vault URLs still resolve`: `/t/acme/flows/af_1` and `/t/acme/flows/vault/ac_1` each open a dialog over the Forms list.
  - `closing a modal returns to the tab it came from`: open a flow from the Flows tab (`?tab=flows`), close it, and the URL is the list with `tab=flows`.
- [ ] **Step 2: Run** `npx vitest run src/pages/forms`. Expected: FAIL.
- [ ] **Step 3: Implement.** In `RouteModal`, add an optional `backQuery?: Record<string,string>` prop passed to `router.push`. Form/Flow edit use `full`, Vault uses `wide`, and creates use the default size where the form is short (builder's call). The list links pass `tab` through via `backQuery` (the edit page reads the source tab from its own route name: flows → `flows`, vault → `vault`).
- [ ] **Step 4: Run.** Expected: PASS. Also run `npx vitest run src/pages/forms/builder` (the builders still mount).
- [ ] **Step 5: Commit** `feat(console): forms, flows and vault tabs with modal editors`.

### Task 7: Self-Service SSO tabs and create modals

**Files:**
- Create: `console/src/pages/self-service/CreateProfile.vue`, `console/src/pages/self-service/CreateConnectionProfile.vue`
- Modify: `console/src/router.ts` (`self-service`), `console/src/pages/self-service/List.vue`, locales (add `ssso.profilesTab` only if `ssso.profiles` doesn't fit as a tab label)
- Test: `console/src/pages/self-service/self-service.test.ts`

**Interfaces:**
- Produces: `self-service` children `{ path: 'new', name: 'self-service-new' }` and `{ path: 'connection-profiles/new', name: 'connection-profile-new' }`, before `:id`. Tabs `profiles | connection-profiles`, fallback `profiles`. Creating a profile pushes `self-service-profile` for the new id. Creating a connection profile pushes `self-service` with `tab=connection-profiles`.

- [ ] **Step 1: Write failing tests:**
  - `two tabs, two header buttons`: tabs Profiles and Connection profiles. The two `a.bg-accent` in the header link to `self-service-new` and `connection-profile-new`. There's no inline create form (`#ssso-name` is absent on the list).
  - `seeded tenants get disabled create buttons`: with `tenant.seeded`, both are disabled buttons.
  - `create profile modal`: at `/t/acme/self-service/new`, fill `#ssso-name` and submit. The API receives `{ name }` and the router lands on `/t/acme/self-service/<new id>`.
  - `create connection profile modal`: at `/t/acme/self-service/connection-profiles/new`, fill name and prefix and submit. The API receives `{ name, connection_name_prefix_template }`, the URL is the list with `?tab=connection-profiles`, and the list has reloaded.
- [ ] **Step 2: Run** `npx vitest run src/pages/self-service`. Expected: FAIL.
- [ ] **Step 3: Implement.** Move the two inline forms into the two modal pages (same field ids, limits and API calls). The List gets `PageHeader`, two `CreateLink`s and the tabs. Delete-connection-profile stays in the Connection profiles tab.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): self-service SSO tabs and create modals`.

### Task 8: Enterprise connection typeahead

**Files:**
- Create: `console/src/pages/connections/social/StrategyPicker.vue`
- Modify: `console/src/pages/connections/social/Create.vue`, locales (`social.typeSearch` "Search connection types", `social.typeNone` "No matching connection type", `social.typePick` "Choose a connection type to configure it.")
- Test: `console/src/pages/connections/social/strategy-picker.test.ts`

**Interfaces:**
- Produces: `<StrategyPicker v-model="string" :strategies="readonly string[]" :label="string" />`, built on reka-ui `ComboboxRoot`/`ComboboxInput`/`ComboboxContent`/`ComboboxItem`/`ComboboxEmpty`. Items show `t('social.strategies.<s>')`, filtering is a case-insensitive substring match on the translated label and on the strategy id, and the model is `''` until something is chosen. Project 2 extends it with button previews, so keep each item's content in a named slot `item` (default: the label).
- `Create.vue`: for enterprise, `draft.strategy` starts as `''` (type `FederatedStrategy | ''`) and `StrategyPicker` replaces the radio fieldset. Every field after the picker, including name, display name, callbacks and enable-on-create, renders only when `draft.strategy !== ''`. Otherwise `social.typePick` shows. Social keeps its radios for now (project 2).

- [ ] **Step 1: Write failing tests:**
  - `enterprise create shows only the picker`: at `/t/acme/enterprise/new`, `#social-name` is absent, the `social.typePick` text shows, and the submit button is absent or disabled.
  - `typing filters and choosing reveals fields`: type "saml", and exactly one option shows (SAML). Choose it, and `#social-name` and `#saml-source` appear.
  - `no match shows the empty row`: type "zzz", and `social.typeNone` shows with no option. `#social-name` stays absent.
  - `keyboard choose`: focus the input, press ArrowDown then Enter, and the first strategy (`oidc`) is selected.
  - `social create is unchanged`: at `/t/acme/social/new`, the radios exist and `google-oauth2` is checked.
- [ ] **Step 2: Run** `npx vitest run src/pages/connections/social`. Expected: FAIL (new tests). Existing tests stay green.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npx vitest run src/pages/connections`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): enterprise connection type typeahead`.

### Task 9: E2E, build, docs, verification

**Files:**
- Modify: `tests/e2e/m13-console.spec.mjs` (new test), `console/dist/**` (rebuild), `docs/` pages that describe these screens (grep `docs/` for "Create ACL", "Create log stream", "Self-service SSO", sidebar). `CHANGELOG.md` gets an Unreleased entry.

- [ ] **Step 1: Add the E2E test** `console polish: sidebar and modals` to `m13-console.spec.mjs`. It collapses the Security group (the Network ACLs link is hidden), reloads (still collapsed), closes the sidebar with "Close sidebar", reopens it with "Open sidebar", then opens Network ACLs → "Create ACL" and expects `getByRole('dialog')` with the list heading behind it. Then Forms → the Flows tab sets `?tab=flows`.
- [ ] **Step 2: Console checks:** `cd console && npm run lint && npm run typecheck && npx vitest run`. Expected: all pass.
- [ ] **Step 3: Build:** run `make console` twice and confirm `git status console/dist` is identical after the second run. Commit `console/dist`.
- [ ] **Step 4: Fast tier** (AGENTS.md): `TMPDIR=/dev/shm/cuip GOTMPDIR=/dev/shm/cuip go test ./...`. Expected: ok (the embed tests see the new dist). Record any failures verbatim.
- [ ] **Step 5: E2E suites touching the changed screens:** `make e2e` (m13/m14 console), `make e2e-events`, `make e2e-a11y` (it audits the moved routes and the new tabs in both themes). Run each once with output to a log, and record the exit codes.
- [ ] **Step 6: Screenshots** of the sidebar (expanded, one group collapsed, sidebar closed) and each changed page in light and dark, saved to `.superpowers/sdd/2026-12-02-console-ui-polish/` for the maintainer.
- [ ] **Step 7: Final review** of the whole branch diff against the spec. Then `gofmt -l .` (expect nothing), and commit docs and CHANGELOG.
- [ ] **Step 8: Push** `plan-console-ui-polish` and open a PR that notes "console only, no security-sensitive packages changed". Report the CI run URL.
