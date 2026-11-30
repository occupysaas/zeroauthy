# Forms and Flows Phase 2 — structured visual builder and Stripe customers

Date: 2026-11-29. Follows [Phase 1](2026-11-16-zeroauthy-forms-flows-design.md)
(Plan 38b, D-0200, merged 2026-11-29). Decision block D-0201.

## 1. Intent

zeroauthy has no users yet; they are waiting for the product to be nearly
finished. Phase 1 made Auth0 forms and flows work end to end, edited as
validated JSON. Phase 2 finishes the part that people will touch: a
visual way to build forms and flows that does not intimidate, and a
documented path for the vendor steps without building them.

The maintainer also wants, for their own site, every new user to get a
Stripe customer whose ID is stored on the account and carried in the
tokens. Payment itself stays in the site (free tiers exist; paying is
optional for subscribers). Research showed this belongs in a post-login
Action, not in a flow: Auth0 flows run only when a form is submitted, so a
flow cannot act silently for every new user.

## 2. Goals

1. **Structured visual builder** in the console for forms and flows: an
   outline editor with property panels, a live preview and a read-only
   diagram. No drag-and-drop canvas (maintainer: the canvas "feels
   intimidating").
2. **Vendor steps on request:** documentation that each of the 18 vendor
   integrations can be built when someone needs it, and how to do the
   same today with the `HTTP` step and a vault connection (worked
   examples: Slack, Mailchimp).
3. **Stripe customer template:** a ready-made post-login Action that
   creates a Stripe customer for each user once, stores its ID in
   `app_metadata.stripe_customer_id` and adds it to the ID and access
   tokens; a guide; tests against a fake Stripe API and an opt-in live
   check with a Stripe sandbox (test) key.

## 3. Non-goals (deferred, each built on request with its own design)

- **Vendor flow actions and vault apps** (ActiveCampaign, Airtable,
  BigQuery, Clearbit, DocuSign, Google Sheets, HubSpot, Mailchimp,
  Mailjet, Pipedrive, Salesforce, SendGrid, Slack, Stripe, Telegram,
  Twilio, WhatsApp, Zapier). They stay accepted, stored and exported, and
  fail at run time with "integration not available" (LR38b-2).
- **Form components** `CUSTOM` (tenant JavaScript in the browser; the
  maintainer prefers to avoid iframes, and Phase 1's anti-goal forbids
  tenant scripts on hosted pages), `FILE` (needs a file store) and
  `SOCIAL` (a nested login): still stored and shown as unavailable
  (LR38b-8).
- `PAYMENT` and `GMAPS_ADDRESS` fields: need third-party scripts in
  hosted pages; wait on Plan 44's boundary (LR38b-3).
- **Buying roles through Stripe** (webhooks granting roles): Auth0 has no
  such feature; a site does it through the Management API.

## 4. Anti-goals

- **A canvas.** No free-form dragging of boxes and arrows, no zoom/pan
  surface. The diagram is a picture, not an editor.
- **Losing data.** Opening and saving a form or flow in the builder must
  never drop or reorder what it does not understand: unknown members,
  `coordinates`, vendor actions, unavailable components and Auth0-only
  fields all survive a round trip byte-for-meaning.
- **Inaccessible editing.** Every action (add, move, remove, connect,
  edit) works with the keyboard and a screen reader; the 45c axe audit
  covers the builder routes with zero violations.
- **A second validator that disagrees.** The server's validation against
  the frozen catalog (LR38b-5) stays the authority; the console's checks
  only help earlier and must not reject what the server accepts.
- **Secrets in the browser or the logs.** The Stripe secret key is an
  Action secret; it never reaches tokens, metadata, logs or the console.

## 5. Constraints

- Console: Vue 3 + TypeScript as today; **no new npm dependency**
  (no canvas, graph or JSON-Schema library). Strings in `en.ts` and in
  all 29 beta catalogs (parity test).
- Schemas come from `internal/ffschema/catalog.json` (522 schemas,
  209 KB, 15 KB gzipped), shipped to the console as a lazily loaded
  chunk, generated at build time so it cannot drift from the server's.
- The Management API contract does not change; the builder uses the
  Phase 1 routes.
- The Stripe template uses only `fetch` (no npm dependency needed), the
  existing Actions secrets, `api.user.setAppMetadata` and
  `api.idToken`/`api.accessToken.setCustomClaim`.
- Tests never need a real Stripe key; CI never sees one.

## 6. Approaches considered (builder)

| Approach | Trade-off | Outcome |
|---|---|---|
| Canvas library (e.g. Vue Flow) | Closest to Auth0's look; large new dependency; canvases are hard to make accessible; the maintainer finds canvases intimidating | rejected |
| Hand-built SVG canvas | Same look, no dependency; most code (drag, connect, zoom, a11y) | rejected |
| **Structured editor**: outline + schema-generated property panels + preview + read-only diagram | No dependency; accessible; every node, component and action type gets a validated form; no free dragging | **chosen by the maintainer** |

## 7. Design — builder

### 7.1 Form editor

Layout, left to right on wide screens, stacked on narrow ones:

```
┌ Outline ─────────────┐ ┌ Properties ─────────────┐ ┌ Preview ──────────┐
│ Start  (2 hidden)    │ │ Step "Profile"           │ │ [rendered step]   │
│ ▾ Step: Profile      │ │ Alias  [Profile      ]   │ │                   │
│    ≡ Text: full_name │ │ Next   [Flow: Save ▾]    │ │                   │
│    ≡ Email: email    │ │ Components (2)           │ │                   │
│    + Add component   │ │                          │ │                   │
│ ▸ Flow: Save profile │ └──────────────────────────┘ └───────────────────┘
│ ▸ Router: Plan?      │   Diagram (read-only): Start → Profile → Save → Router ⇉ …
│ Ending               │
│ + Add step/flow/router│
└──────────────────────┘
```

- **Outline:** Start (hidden fields, next node), every node in `nodes`
  (Step, Flow, Router) in a stable order (reachable from Start first,
  then unreachable ones flagged), Ending. Steps expand to their
  components. Selecting an item opens its property panel.
- **Adding:** "Add component" opens a grouped picker (Blocks, Fields,
  Widgets) listing every type in the catalog; unavailable types
  (LR38b-3/8) are listed, marked unavailable and explained. "Add node"
  adds a Step, Flow or Router with a generated identifier
  (`forms-custom-identifier` format) and auto coordinates.
- **Moving:** components reorder within a step and move between steps by
  a drag handle *and* by keyboard (focus the handle, Space to pick up,
  arrows to move, Space to drop, Escape to cancel), with a live region
  announcing the position; "Move to step…" in each item's menu for long
  forms. Nodes are not ordered by position (their order is the graph), so
  they are not dragged; their `next_node` pointers are edited in the
  property panel.
- **Connecting:** every pointer (`start.next_node`, a step's `next_node`,
  a flow's `next_node`, router rules and fallback) is a select of
  existing nodes plus `$ending`; deleting a node offers to repoint what
  pointed at it.
- **Duplicating and removing** components and nodes, with an undo of the
  last change (session-only, a small history stack).
- **Property panels** are generated from the catalog (§7.3); the step's
  components list, translations and messages have dedicated panels.
- **Preview** reuses Phase 1's preview of the selected step.
- **Diagram:** an SVG drawn from the graph with a layered layout
  (Start on the left, by distance from Start), read-only; clicking a box
  selects it in the outline. Saved `coordinates` are kept; nodes without
  coordinates get them from the layout on save, so Auth0 imports and
  exports keep a sensible picture.
- **JSON tab:** the Phase 1 JSON editor stays as "Advanced", editing the
  same document; switching tabs keeps changes.

### 7.2 Flow editor

Auth0's flow editor is a vertical list, which this keeps:

- An ordered list of actions with their alias and type; add (grouped
  picker by app: core apps first; vendor actions listed as "not
  available — use the HTTP step", linking the guide), reorder by handle
  or keyboard as above, duplicate, remove, undo.
- Property panels generated from each action's schema (§7.3); `HTTP`,
  `JSON`, `JWT`, `OTP`, `EMAIL`, `AUTH0`, `FLOW` and `XML` actions get the
  full form. Vault connection fields are a select of the tenant's
  connections of the matching app.
- Conditions (`BOOLEAN_CONDITION`, router rules) use the LR38b-7 shapes:
  an expression input, or a small rule builder for `{operator, operands}`
  with `AND`/`OR` groups.
- The execution list (Phase 1) stays beside the editor.

### 7.3 Schema-driven panels

- A build step writes the catalog's `$defs` to a console asset; the
  builder loads it on demand.
- A small interpreter turns a schema into a form: `object` with
  `properties` (fields in schema order, `required` marked), `string`
  (text; `enum` → select; `format` hints), `integer`/`number` (with
  `minimum`/`maximum`), `boolean` (checkbox), `array` (list with add/remove
  and reorder), `const` (fixed, hidden), `$ref`, and `oneOf` keyed by a
  discriminator (`type`, `action`, `category`) as a type select.
  Anything it cannot render (free-form objects such as
  `additionalProperties: true` maps, unknown keywords) falls back to an
  inline JSON editor for that subtree, never a dead end.
- Values the interpreter does not know about stay in the document
  untouched (anti-goal "losing data").
- Client checks: required, enum, length and range. Server errors from
  LR38b-5 name a location; the builder maps it to the item and field and
  focuses it.

### 7.4 Accessibility and i18n

- Outline is a tree (`role="tree"`) with roving focus; menus and
  dialogs reuse the console's existing components.
- All strings in the catalogs; the 29 beta locales get the new keys
  (machine-assisted, still beta).
- The axe audit visits the form and flow builders with a seeded form and
  flow.

## 8. Design — vendor steps on request

A section in `docs/forms-and-flows.md`, "Vendor steps":

- The 18 vendors are accepted and exported but not executed; each can be
  built when someone needs it (open an issue naming the vendor and the
  actions).
- Doing it today: an `HTTP` vault connection holding the vendor's API key
  as a bearer or basic credential, and an `HTTP` `SEND_REQUEST` action.
  Worked examples with exact request shapes: **Slack** (post a message to
  an incoming webhook or `chat.postMessage`), **Mailchimp** (add or update
  a list member with `PUT /lists/{id}/members/{hash}`).
- The builder's vendor entries link to this section.

## 9. Design — Stripe customer template

- **Where:** the console's Actions "Create" dialog gains "Start from a
  template", with "Blank" and "Stripe customer (post-login)"; the template
  sets the trigger, code and the secret names to fill. The same code is
  in the guide for seed files and the Deploy CLI.
- **Behaviour** (post-login):
  1. If `event.user.app_metadata.stripe_customer_id` is set, only add the
     claims.
  2. Otherwise create a customer with `POST /v1/customers` (form-encoded:
     `email`, `name`, `metadata[zeroauthy_user_id]`), sending
     `Idempotency-Key: zeroauthy-customer-<user_id>` so concurrent first
     logins create one customer.
  3. `api.user.setAppMetadata('stripe_customer_id', id)`.
  4. Add the ID to the ID token and access token under a claim name the
     template defines in one constant (default
     `https://example.com/stripe_customer_id`, to be replaced by the
     site's namespace).
  5. If Stripe is unreachable or answers an error, log the status (never
     the key or the body) and let the login continue without the claim;
     the next login retries. A setting in the code switches this to
     denying the login instead.
- **Secrets:** `STRIPE_SECRET_KEY`; optional `STRIPE_API_BASE` (default
  `https://api.stripe.com`), used by tests to point at a fake.
- **Existing users** get their customer on their next login; the guide
  notes a one-off backfill is the site's choice (Management API +
  Stripe).
- **Guide:** `docs/stripe-customers.md`: setup, claims, failure policy,
  migrating a site that already creates Stripe customers (set
  `app_metadata.stripe_customer_id` through the Management API or a user
  import so the template reuses it), and removing the template.
- **Tests:**
  - E2E lane: a fake Stripe API on loopback (records requests, checks
    the form body and idempotency key), a seeded tenant with the
    template bound to post-login; first login creates exactly one customer
    and the claim appears in both tokens; second login creates none;
    concurrent first logins create one; Stripe failure lets login
    continue without the claim; the key never appears in logs or tokens.
  - Opt-in live check, run only when `E2E_STRIPE_TEST_KEY` is set and
    starts with `sk_test_` (refuses `sk_live_`): runs the template against
    the real Stripe test mode, then deletes the customer it made.

## 10. Rulings (D-0201)

| ID | Ruling |
|---|---|
| LRFF2-1 | The builder is a structured editor; no canvas (maintainer, 2026-11-29). |
| LRFF2-2 | Vendor steps and the `CUSTOM`, `FILE`, `SOCIAL` components are built on request (maintainer, 2026-11-29); no iframes for tenant code. |
| LRFF2-3 | Automatic Stripe customers are a post-login Action template, not a flow (flows run only from forms). |
| LRFF2-4 | The template's failure policy defaults to letting the login continue. |
| LRFF2-5 | The builder preserves every member it does not edit; the JSON tab stays. |
| LRFF2-6 | Console checks never reject what the server's catalog validation accepts. |

## 11. Left to the builder (implementer)

- Exact panel layouts, wording, which schema members get dedicated
  widgets beyond the generic ones.
- The diagram's layout details and styling within the console's theme.
- Undo depth (a few dozen steps is enough).
- Whether the catalog asset is JSON or a generated TS module.

## 12. Acceptance

| ID | Evidence |
|---|---|
| A1 | Round trip: every Phase 1 fixture form/flow and a sample of Auth0 export shapes open and save unchanged (deep-equal after normalising key order). |
| A2 | Every catalog component, node and core action type can be added and edited without the JSON tab; unrenderable subtrees fall back to inline JSON. |
| A3 | Keyboard-only E2E: build a two-step form with a flow and router, reorder components, repoint nodes, save; axe: 0 violations on builder routes in both themes. |
| A4 | Server validation errors focus the right item and field. |
| A5 | Stripe template E2E (fake API) as in §9; opt-in live check documented and refusing live keys. |
| A6 | Vendor guide with the Slack and Mailchimp examples, linked from the builder. |
