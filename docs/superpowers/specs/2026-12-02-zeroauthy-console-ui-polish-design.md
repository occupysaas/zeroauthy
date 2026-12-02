# Console UI polish (project 1 of 2): design

Date: 2026-12-02. Status: awaiting maintainer approval.

## Intent

The maintainer reviewed the Management console and judged it "fairly good" but
inconsistent: some sections create and edit in modals behind a standard
top-right button, others use plain links to full pages or inline forms, and
the sidebar's category headings read as sub-items. This pass makes every
section behave like the good ones (Applications, APIs, Social). Project 2,
official provider login buttons (items 3, 3b, 3c), has its own design.

## Goals (maintainer's items)

1. **Sidebar categories** collapse and expand on click, and opening one never
   collapses another. Headings are bold and in the accent red (`--accent`,
   `#d7141a` light / `#ff3b40` dark), so they no longer look like the
   black sidebar links underneath.
2. **Sidebar toggle.** A left-arrow button to the right of Home closes the
   sidebar. While it's closed, a three-bar (hamburger) button opens it again.
4. **Enterprise connection type** is a typeahead. The configuration fields
   appear only after a type is chosen.
5. **Self-Service SSO:** Profiles and Connection Profiles are tabs.
   "Create profile" and "Create connection profile" are standard buttons on
   the page's title row, and each opens a create modal.
6. **Network ACLs:** "Create ACL" is a standard button that opens a modal.
   Editing an ACL is a modal too.
7. **Forms:** Forms, Flows and Vault Connections are tabs. "Create form",
   "Create flow" and "Create vault connection" are standard buttons on the
   Forms title row. Create and edit open modals.
8. **Log Streams:** create and edit are modals behind a standard button.
9. **Event Streams:** create and edit are modals behind a standard button.

General rule from the maintainer: every create action and every edit in these
sections opens in a modal, and buttons line up the same way on every page.

## Non-goals

- Provider button assets and the hosted login page (project 2).
- Changes to other sections, which already follow the pattern.
- New Management API behaviour. This is console-only.
- Translating "APIs" to anything other than the acronym it already uses in
  every locale (ruled 2026-12-02: keep it).

## Anti-goals

- Breaking deep links. Every existing URL (`/t/:tenant/network-acls/new`,
  `/t/:tenant/forms/:id`, ...) must still open the same form, now as a modal
  over its list.
- A modal that loses a half-filled form on an outside click. `Modal.vue`
  already refuses outside clicks; keep it that way.
- Losing accessibility: the sidebar toggle and the collapsible headings need
  real buttons with `aria-expanded` and `aria-controls`. The tabs and the
  typeahead need keyboard support and must be announced to screen readers.

## Constraints

- Vue 3 + reka-ui + Tailwind, as now. reka-ui already ships Tabs,
  Collapsible and Combobox, so no new dependency is needed.
- `console/dist` is committed. Rebuild with `make console` and commit the
  output.
- Every new string goes into all 29 locales (the parity test enforces this),
  translated rather than copied from English.
- The existing `RouteModal` pattern: create and edit are child routes of the
  list route, and `onModalClosed` reloads the list.

## Approaches considered

- **Child-route modals (picked).** Turn each standalone create or edit route
  into a child of its list route, wrapped in `RouteModal`, the way
  Applications already works. URLs stay the same, the back button works,
  and the existing tests can navigate by URL. The cost is touching the
  router and each edit page's outer template.
- **Local-state modals** opened by a button without a route. Less router
  change, but it breaks deep links and the browser back button, and works
  differently from the sections that already exist. Rejected.

## Design

### Shared pieces

- A small `PageHeader` component: the `h1`, a flexible gap, then a slot for
  the action buttons. It replaces the hand-written `row` blocks and the
  inline-styled create `RouterLink` on the touched pages, so every create
  button has the same look and position. (Builder's call: apply it to the
  other list pages only where that's a mechanical swap.)
- Create buttons are `RouterLink`s styled as the primary `Button` (the
  Applications `create` class), so they stay real links.
- A `Tabs` wrapper over reka-ui Tabs, in the console's style (bold labels
  with the accent underline used elsewhere). The selected tab is kept in
  the `?tab=` query, so a reload or a link returns to the same tab.

### Sidebar (items 1, 2)

- Each group heading becomes a button (bold, `text-accent`, chevron) that
  toggles its list. Several groups can be open at once. All are open by
  default. The open/closed state of each group is saved in
  `localStorage` through the preferences store, and the group holding the
  current page is always shown open.
- Home's row gets a `‹` button on its right that collapses the sidebar
  (desktop). When the sidebar is collapsed, a `☰` button sits at the left
  of the header and opens it. That state persists too.
- Below the `md` breakpoint the existing drawer stays. Its "Menu" text
  button becomes the same `☰` icon, with an accessible label.

### Enterprise typeahead (item 4)

- The enterprise create modal shows a reka-ui Combobox listing the
  enterprise strategies with their translated names, filtered as the user
  types. Nothing is selected at first, and the name, credentials and
  callback fields stay hidden until a type is chosen.
- Social create keeps its current picker until project 2 replaces it with
  the button-preview typeahead. The "nothing until selected" behaviour is
  shared code so project 2 can reuse it.

### Self-Service SSO (items 5, 5b)

- `List.vue` gets two tabs: Profiles and Connection Profiles. The inline
  create forms move into create modals (child routes `self-service/new` and
  `self-service/connection-profiles/new`), opened by two buttons on the
  title row. The disabled state for seeded tenants stays.

### Network ACLs, Log Streams, Event Streams (items 6, 8, 9)

- `new` and `:id` become child routes of the list, and the edit pages are
  wrapped in `RouteModal`. Their "back to list" links go away, because
  closing the modal does that. The Event Streams deliveries page stays a
  page of its own (it's a log view, not an edit).
- Use the wide modal where the form has many fields (log and event stream
  destinations). Builder's call per form.

### Forms (items 7, 7a)

- `FormsHome` gets three tabs: Forms, Flows and Vault Connections. The three
  create buttons sit on the Forms title row. (Builder's call: show all three
  buttons, or only the current tab's. Default to all three, as the item
  asks.)
- Create and edit open as wide modals over the list. The Form and Flow
  builders are dense, so on large screens the wide modal may grow to nearly
  the whole window (a `full` size on `Modal`).

## Verification

- Unit tests (vitest) for the sidebar (collapse, persistence, toggle,
  aria), the tabs (`?tab=` round trip), the typeahead (hidden fields until
  chosen), and each moved route opening as a modal over its list.
- Existing console E2E suites that touch these pages are updated for the
  modal layout, and pass.
- `make console` output committed; lint, typecheck, locale parity green.
- Screenshots of each changed page in light and dark mode for the
  maintainer.

## Left to the builder

The visual details within the console's existing style, test structure,
and the calls marked above.
