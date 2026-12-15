# Console navigation and layout fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the email and phone providers into the Settings sidebar group, merge Passwordless into one tabbed page, turn the Actions links into a tab bar, split MFA into tabs, and fix inline-button and pager spacing.

**Architecture:** Console-only Vue changes. Sidebar placement comes from `console/src/layout/sections.ts` and routes from `console/src/router.ts`. The Passwordless and MFA tabs use reka-ui `Tabs` with `useTabQuery` (`ui/tabQuery.ts`). The Actions bar is route links styled with the existing `.tabs` / `.tab` CSS.

**Tech Stack:** Vue 3, vue-router, reka-ui, vue-i18n, vitest with @vue/test-utils (`test/mount.ts` `mountAt`), and Playwright E2E specs in `tests/e2e`.

**Spec:** `docs/superpowers/specs/2026-12-15-zeroauthy-console-nav-reorg-design.md`

## Global Constraints

- **Old URLs.** No redirects: `/phone-providers` and `/passwordless/email|sms` are simply removed.
- **New route paths:**
  - `/t/:tenant/email-provider` (name `email-provider`)
  - `/t/:tenant/phone-provider` (name `phone-provider`)
  - `/t/:tenant/passwordless` (name `passwordless`)
- **Settings sidebar group order:** `settings`, `email-provider`, `phone-provider`. `operators` stays last.
- **Branding sidebar group order:** `branding`, `phone-templates`, `emails`, `custom-domains`.
- **Translations.** Every new or renamed i18n key is added to `locales/en.ts` and all 31 other locale files with a real translation. `locales/parity.test.ts` must pass.
- **Loading rules (AGENTS.md "Console UI rules").** Data areas use the shared `Spinner`. No new plain "Loading…" text.
- **Commits.** Sign off every commit with `git commit -s`. The branch is `fix-console-nav-reorg`.
- **Unit tests.** Run them from `console/` with `npx vitest run <file>`.

## Review Focus

1. **A tab picked through `?tab=` with an unknown value** falls back to the first tab instead of showing an empty page. This covers the Passwordless and MFA tabs.
2. **Tenant switch while a non-default tab is open:** the page reloads for the new tenant and keeps the tab. The existing Mfa stale-tenant tests must still pass.
3. **The MFA SMS factor checkbox** still lives in the Phone tab and stays disabled without a provider. The "Refresh provider availability" button on the Settings tab reloads provider readiness that the Phone tab uses.
4. **Actions tab bar active state on child pages:**
   - action editor, versions and test pages → Library
   - module editor and module versions → Modules
   - execution view → Execution lookup
5. **Inline-button rows with a field hint or error:** the button still lines up with the input box, not with the bottom of the hint.

---

### Task 1: Shared inline-button alignment

**Files:**
- Modify: `console/src/ui/app.css` (add a rule next to `.row`, around line 225)
- Modify: `console/src/pages/actions/DraftConfiguration.vue:13,22`
- Modify: `console/src/pages/actions/Execution.vue:40`
- Modify: `console/src/pages/actions/Triggers.vue:77`
- Modify: `console/src/pages/organizations/MemberRoles.vue:23`
- Modify: `console/src/pages/log-streams/StreamEdit.vue:77`, only if its row puts a button beside labelled fields
- Modify: any other `.row` that holds both a `<Field>` and a `<Button>`. Sweep with `grep -rn "<Field" pages | grep -n "<Button"` and also check multi-line rows by hand.
- Test: `console/src/ui/ui-polish.test.ts`

**Interfaces:**
- Produces: CSS class `field-row`. Put it on the `.row` element that holds the `<Field>`s and the button. The class aligns the row's children to the top and offsets each direct `button` / `a.button` child by the label's height plus the Field gap. Use `margin-top: calc(1lh + 0.25rem)`; the Field label is one line of `font-bold`. This keeps the button level with the input even when a Field below it has a hint or error.

- [ ] **Step 1: Write the failing test** `it('aligns buttons in field rows with the inputs, not the labels')` in `ui-polish.test.ts`. It reads `app.css` the same way the other CSS assertions in that file do, if any; otherwise it uses `fs.readFileSync(new URL('./app.css', import.meta.url))`. It asserts:
  - the stylesheet contains a `.field-row` rule with `align-items: flex-start`
  - a `.field-row > :is(button, a)` rule with `margin-top: calc(1lh + 0.25rem)`
  - each of `DraftConfiguration.vue`, `Execution.vue`, `Triggers.vue` and `MemberRoles.vue` contains `field-row`
- [ ] **Step 2:** Run `npx vitest run src/ui/ui-polish.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Add the CSS rules and put the `field-row` class on every swept row.
- [ ] **Step 4:** Run `npx vitest run src/ui/ui-polish.test.ts src/pages/actions src/pages/organizations`. Expected: PASS.
- [ ] **Step 5:** Commit: `fix(console): line up inline buttons with field inputs`.

### Task 2: Email Provider and Phone Provider under Settings

**Files:**
- Create: `console/src/pages/emails/EmailProvider.vue`. It holds an `<h1>{{ t('nav.emailProvider') }}</h1>` and renders `Provider` keyed by `tenant.name + ':email-provider'`, plus the unknown-tenant Banner as `Emails.vue` has it.
- Modify: `console/src/pages/emails/Emails.vue`. Drop the Provider tab and default `tab` to `'templates'`. Its `<h1>` uses `nav.emails` ("Email templates").
- Modify: `console/src/router.ts`. Replace the `phone-providers` route with `{ path: '/t/:tenant/phone-provider', name: 'phone-provider', component: PhoneProviders }` and add the `email-provider` route.
- Modify: `console/src/layout/sections.ts`. Remove the `phone-providers` entry and add these after `settings`:
  - `{ key: 'email-provider', label: 'nav.emailProvider', group: 'navGroup.settings', path: 'email-provider', status: 'live' }`
  - `{ key: 'phone-provider', label: 'phone.provider', group: 'navGroup.settings', path: 'phone-provider', status: 'live' }`
- Modify: `console/src/pages/branding/PhoneProviders.vue`. Its heading uses `phone.provider`.
- Modify: every `{ name: 'phone-providers' }` link, including the one in `pages/connections/PasswordlessSettings.vue:245`. Find them all with `grep -rn "phone-providers" src`.
- Modify: `locales/*.ts` (32 files):
  - add `nav.emailProvider` ("Email provider")
  - rename the key `phone.providers` to `phone.provider` ("Phone provider")
  - remove `emails.providerTab` if nothing uses it any more
- Test: `console/src/layout/sections.test.ts`, `console/src/pages/emails/Provider.test.ts`, `console/src/pages/phone.test.ts`, `console/src/pages/branding/loading.test.ts`, `console/src/pages/settings/loading.test.ts`

**Interfaces:**
- Produces: route names `email-provider` and `phone-provider`, and i18n keys `nav.emailProvider` and `phone.provider`. Task 3 uses all four.

- [ ] **Step 1: Write the failing tests** in `sections.test.ts`. They assert:
  - `sections.filter(s => s.group === 'navGroup.settings').map(s => s.key)` equals `['settings', 'email-provider', 'phone-provider']`
  - the `navGroup.branding` keys equal `['branding', 'phone-templates', 'emails', 'custom-domains']`
  - the routes `email-provider` and `phone-provider` have paths `/t/:tenant/email-provider` and `/t/:tenant/phone-provider`
  - there is no route named `phone-providers`

  In `Provider.test.ts`, add a test that mounts `EmailProvider` at `/t/acme/email-provider` and finds the provider form and an `h1` reading "Email provider". Also add a test that `Emails` at `/t/acme/emails` has exactly the tabs `['Templates', 'Preview']`.
- [ ] **Step 2:** Run `npx vitest run src/layout/sections.test.ts src/pages/emails`. Expected: FAIL.
- [ ] **Step 3:** Make the route, section, page, link and locale changes listed under Files. Update the existing tests that mount `/phone-providers` or open the Provider tab of Emails so they use the new routes and component.
- [ ] **Step 4:** Run `npx vitest run src/layout src/pages/emails src/pages/phone.test.ts src/pages/branding src/pages/settings src/locales src/router.test.ts src/links.test.ts`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(console): move email and phone provider to Settings`.

### Task 3: One Passwordless page with Email and SMS tabs

**Files:**
- Create: `console/src/pages/connections/Passwordless.vue`
  - `<h1>{{ t('nav.passwordless') }}</h1>`
  - `const tab = useTabQuery(['email', 'sms'] as const, 'email')`
  - reka-ui `TabsRoot` / `TabsList class="tabs flex-wrap"` with `TabsTrigger`s labelled `t('mfa.factorNames.email')` and `t('passwordless.smsTab')`
  - each `TabsContent` renders `<PasswordlessSettings :strategy="…" embedded />`
- Delete: `console/src/pages/connections/PasswordlessEmail.vue` and `PasswordlessSMS.vue`
- Modify: `console/src/pages/connections/PasswordlessSettings.vue`
  - add the prop `embedded?: boolean`; when it is set, drop the page's own `<h1>` (the tab names the strategy)
  - add a paragraph with a text link before the form: `<RouterLink data-provider-link :to="{ name: strategy === 'email' ? 'email-provider' : 'phone-provider', params: { tenant: tenant.name } }">{{ t(strategy === 'email' ? 'passwordless.emailProviderLink' : 'passwordless.phoneProviderLink') }}</RouterLink>`
- Modify: `console/src/router.ts`. Replace the two passwordless routes with `{ path: '/t/:tenant/passwordless', name: 'passwordless', component: Passwordless }`.
- Modify: `console/src/layout/sections.ts`. Replace the two entries with `{ key: 'passwordless', label: 'nav.passwordless', group: 'navGroup.authentication', path: 'passwordless', status: 'live' }`, in the same position.
- Modify: `locales/*.ts`
  - add `nav.passwordless` ("Passwordless")
  - add `passwordless.smsTab` ("SMS")
  - add `passwordless.emailProviderLink` ("Email provider settings")
  - add `passwordless.phoneProviderLink` ("Phone provider settings")
  - remove `phone.passwordlessEmail` / `phone.passwordlessSMS` if nothing uses them any more

  If a top-level `passwordless` namespace already exists in `en.ts`, add the keys there; otherwise create it.
- Test: `console/src/pages/phone.test.ts` (passwordless tests), `console/src/pages/connections/loading.test.ts`, `console/src/layout/sections.test.ts`

**Interfaces:**
- Consumes: the route names `email-provider` and `phone-provider` from Task 2.

- [ ] **Step 1: Write the failing tests** in a new `console/src/pages/connections/Passwordless.test.ts`:
  - `it('shows Email first and links to the email provider')`: mount at `/t/acme/passwordless`. The tab triggers read `['Email', 'SMS']`, and `[data-provider-link]` has an href ending in `/t/acme/email-provider`.
  - `it('opens the SMS tab from ?tab=sms and links to the phone provider')`: the active trigger is SMS and the href ends in `/t/acme/phone-provider`.
  - `it('falls back to Email for an unknown tab')`: `?tab=bogus` makes Email active.

  Use the same `respond` stub as the existing passwordless tests in `phone.test.ts`. In `sections.test.ts`, assert that the `navGroup.authentication` keys contain `passwordless` and none of `passwordless-email` or `passwordless-sms`.
- [ ] **Step 2:** Run `npx vitest run src/pages/connections/Passwordless.test.ts src/layout/sections.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement the changes listed under Files. Change the existing tests that mount `PasswordlessEmail` / `PasswordlessSMS` so they mount `Passwordless` with `?tab=`.
- [ ] **Step 4:** Run `npx vitest run src/pages src/layout src/locales src/router.test.ts`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(console): merge passwordless email and SMS into one tabbed page`.

### Task 4: Actions tab bar

**Files:**
- Modify: `console/src/pages/actions/ActionNav.vue`
  - The top level becomes `<nav class="tabs flex-wrap" :aria-label="t('actions.navigation')">` with five `RouterLink class="tab"` entries: Library, Triggers, Execution lookup, Token exchange profiles, Modules. The Actions logs link is removed.
  - The active link gets `aria-current="page"` from `activeTab(route.name)`.
  - The per-action Editor / Versions / Test links render in a separate `<nav class="row" :aria-label="t('actions.editorNavigation')">` below the tab bar, under the same condition as today.
- Create: `console/src/pages/actions/activeTab.ts`
- Modify: `console/src/pages/actions/ActionsLogs.vue:53`. Remove `<ActionNav />` and its import.
- Modify: `console/src/ui/app.css:483`. Extend the selector to `.tab[data-state='active'], .tab[aria-current='page']`, and give `a.tab` `text-decoration: none`.
- Modify: `locales/*.ts`. Add `actions.editorNavigation` ("Action pages").
- Test: `console/src/pages/actions/actions.test.ts`, or a new `console/src/pages/actions/ActionNav.test.ts`

**Interfaces:**
- Produces: `activeTab(name: string): 'library' | 'triggers' | 'execution' | 'tep' | 'modules'` in `console/src/pages/actions/activeTab.ts`. It maps:
  - `action-execution` and `execution-view` → `execution`
  - names starting with `action-module` → `modules`
  - `token-exchange-profiles` → `tep`
  - `action-triggers` → `triggers`
  - everything else → `library`

- [ ] **Step 1: Write the failing tests** in `ActionNav.test.ts`:
  - `activeTab` returns the mapping above for `'actions'`, `'action-editor'`, `'action-versions'`, `'action-test'`, `'action-triggers'`, `'action-execution'`, `'execution-view'`, `'token-exchange-profiles'`, `'action-modules'`, `'action-module-editor'` and `'action-module-versions'`.
  - Mounting `Library` at `/t/acme/actions` gives a `nav.tabs` with link texts `['Library', 'Triggers', 'Execution lookup', 'Token exchange profiles', 'Modules']`. Only Library has `aria-current="page"`. No link reads "Actions logs".
  - Mounting `ActionsLogs` at `/t/acme/actions-logs` finds no `nav.tabs`.
- [ ] **Step 2:** Run `npx vitest run src/pages/actions/ActionNav.test.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement the changes listed under Files.
- [ ] **Step 4:** Run `npx vitest run src/pages/actions src/pages/logs src/ui src/locales`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(console): show Actions sections as a tab bar`.

### Task 5: MFA tabs

**Files:**
- Modify: `console/src/pages/security/configuration.ts`. Add `factor: 'sms' | 'push-notification' | 'duo'` to `Configuration`:
  - `sms/*` and `phone/*` routes → `'sms'`
  - `push-notification/*` → `'push-notification'`
  - `duo/settings` → `'duo'`
- Modify: `console/src/pages/security/Mfa.vue`
  - `const tabs = ['settings', 'webauthn-roaming', 'webauthn-platform', 'otp', 'sms', 'email', 'recovery-code', 'push-notification', 'duo'] as const` and `const tab = useTabQuery(tabs, 'settings')`. Use reka-ui Tabs with `class="tabs flex-wrap"`. The trigger labels are `t('nav.settings')` and then `t('mfa.factorNames.<name>')`.
  - **Settings tab:** in this order, a policy fieldset, the two flag checkboxes, the `webauthn-uv` Field, the `platformAlone` warning, and `<Button @click="load">{{ t('phone.refreshProvider') }}</Button>` with the default (bordered) variant instead of `ghost`.
  - **Each factor tab:** the existing `[data-factor]` block for that factor: checkbox, status and trial note.
  - **Phone (`sms`) tab:** also the delivery fieldset (text/voice checkboxes and their provider notes, without the refresh button), then every `configurations` entry whose `factor === 'sms'` except `phone/message-types`.
  - **Push and Duo tabs:** their matching `MfaConfiguration`s.
  - **Spacing.** Wrap each tab's forms in `<div class="stack">` so that `.stack`'s 1rem gap separates the forms.
  - Remove the `<details>` "Provider, template and phone settings" block, and `phone.mfaSettings` from the locales if nothing uses it any more.
- Test: `console/src/pages/security/Mfa.test.ts`, `console/src/pages/phone.test.ts` (the SMS/voice factor tests), `console/src/pages/passkeys.test.ts`

**Interfaces:**
- Consumes: `useTabQuery` from `ui/tabQuery.ts`.

- [ ] **Step 1: Write the failing tests** in `Mfa.test.ts`:
  - `it('lists Settings then each factor as tabs')`: the trigger texts equal `['Settings', 'WebAuthn security keys', 'WebAuthn device biometrics', 'Authenticator app (TOTP)', 'SMS and voice', 'Email', 'Recovery code', 'Push notification', 'Duo']`.
  - `it('puts policy, flags, user verification and a refresh button on the Settings tab')`: at `/t/acme/mfa`, find `input[name="mfa-policy"]`, `#mfa_show_factor_list_on_enrollment`, `#webauthn-uv`, and a `button` reading "Refresh provider availability" without the ghost variant class. Clicking it re-requests `/guardian/factors`.
  - `it('shows each factor tab with only its own configuration forms')`:
    - `?tab=sms` has `#factor-sms`, `#phone-sms` and `[data-config]` values equal to the `sms/*` and `phone/*` routes except `phone/message-types`. It has no `push-notification` config.
    - `?tab=push-notification` has only `push-notification/*` configs.
    - `?tab=otp` has `#factor-otp` and no `[data-config]`.
  - `it('falls back to Settings for an unknown tab')`.

  Rewrite the existing tests so they reach their elements through `?tab=`. For example, the first test iterates over the factor tabs and collects `data-factor`, and the provider-credential test mounts `?tab=sms`. In `phone.test.ts` and `passkeys.test.ts`, mount the MFA page at the tab that holds the asserted element.
- [ ] **Step 2:** Run `npx vitest run src/pages/security`. Expected: the new tests FAIL.
- [ ] **Step 3:** Implement the changes listed under Files.
- [ ] **Step 4:** Run `npx vitest run src/pages/security src/pages/phone.test.ts src/pages/passkeys.test.ts src/locales`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(console): split MFA into a settings tab and one tab per factor`.

### Task 6: Organizations pager spacing

**Files:**
- Modify: `console/src/pages/organizations/List.vue:40`. Change the pager `div` to `class="row mt-4"`, or use the margin utility the other list pagers use. Check `pages/users/List.vue` and `pages/logs` first and match them.
- Test: `console/src/pages/organizations/organizations.test.ts`

- [ ] **Step 1:** Write the failing test `it('spaces the pager from the table')`: the parent of the "First page" button has the chosen margin class.
- [ ] **Step 2:** Run `npx vitest run src/pages/organizations`. Expected: FAIL.
- [ ] **Step 3:** Add the class.
- [ ] **Step 4:** Run `npx vitest run src/pages/organizations`. Expected: PASS.
- [ ] **Step 5:** Commit: `fix(console): space the organizations pager from the table`.

### Task 7: E2E specs, build, verification and PR

**Files:**
- Modify: `tests/e2e/m34-passwordless.spec.mjs:477,483`. Use `/phone-provider` and `/passwordless?tab=email`.
- Modify: `tests/e2e/console-routes.mjs`, `m21-console.spec.mjs`, `m28-actions-ii.spec.mjs`, `m39e-github-enterprise.spec.mjs` and any spec that uses the removed paths, the "Phone providers" label, the Emails "Provider" tab, the "Actions logs" link inside Actions, or MFA elements that are now in a non-default tab. Find them with:
  - `grep -rn "phone-providers\|passwordless/\|'Provider'\|Actions logs\|factor-\|data-config\|Provider, template" tests/e2e/*.mjs`
- Modify: `console/dist`, rebuilt.

- [ ] **Step 1:** Update the E2E references found by the grep.
- [ ] **Step 2:** Run the full console unit suite from `console/`: `npx vitest run`, then `npx vue-tsc --noEmit` or the repo's typecheck script from `package.json`. Expected: all pass.
- [ ] **Step 3:** Run the affected E2E suites, one log each, on tmpfs (`TMPDIR=/dev/shm/navreorg GOTMPDIR=/dev/shm/navreorg`): `make e2e-passwordless`, `make e2e-mfa`, `make e2e-actions`, `make e2e-loading`, plus `make e2e` if `m21-console` or `console-routes` changed. Expected: all pass. Record the exit codes.
- [ ] **Step 4:** Run `make console` twice and confirm the two `console/dist` outputs match (`git status console/dist` and a diff between the builds). Commit the build: `build(console): rebuild dist`.
- [ ] **Step 5:** Run `gofmt -l .` (expected: empty). Push `fix-console-nav-reorg` and open the PR. Its body says the change touches no security-sensitive packages, lists the spec, and records the E2E results.
