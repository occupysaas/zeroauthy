# Plan 38e — Forms and Flows Phase 2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A structured, accessible visual builder for forms and flows, a
"vendor steps on request" guide, and a Stripe customer post-login Action
template with its tests.

**Architecture:** Console-only for the builder: a document model that
edits the Phase 1 form/flow JSON in place (preserving everything it does
not touch), a small interpreter that renders property panels from the
frozen catalog, and outline/flow-list/diagram components over them. The
Stripe part is an Action template in the console plus a guide and an E2E
lane with a fake Stripe API. No server API change.

**Tech Stack:** Vue 3 + TypeScript (existing console), Vitest, Playwright
with `@axe-core/playwright` (existing), Go only for the E2E fake.

**Spec:** [Forms and Flows Phase 2 design](../specs/2026-11-29-zeroauthy-forms-flows-phase2-design.md). § refers to it.

## Global Constraints

- **No new npm dependency** and no new Go module (§5).
- **No canvas**: the diagram is read-only (§4, LRFF2-1).
- **Never lose data:** a form/flow opened and saved unchanged is
  deep-equal to what was loaded; untouched members survive every edit (§4, LRFF2-5).
- **Console checks never reject what the server accepts** (LRFF2-6); the
  server's catalog validation (LR38b-5) is the authority.
- **Keyboard and screen reader** for every edit; axe 0 violations on the
  builder routes in both themes (§4, §7.4).
- **Strings:** every new key in `console/src/locales/en.ts` and all 29
  beta catalogs (`parity.test.ts`, placeholder parity).
- **Stripe secret** only as the Action secret `STRIPE_SECRET_KEY`; never in
  tokens, metadata, logs or console (§4). Tests never need a real key;
  the live check refuses anything not starting with `sk_test_`.
- **Worktree** `/mnt/nvme2/code/zeroauthy-plan38e`, branch
  `plan-38e-forms-flows-phase2`; record in
  `docs/superpowers/2026-11-29-plan-38e-implementation-record.md`;
  commits signed off; verification per `AGENTS.md` (focused tests,
  console checks, `make e2e-forms`, `make e2e-a11y`, the new
  `make e2e-stripe`, then push for CI).

## Review Focus

1. **Auth0-exported forms with unknown members, `coordinates`, vendor
   actions and unavailable components** → open and save unchanged. Task 3
   `roundTrip` fixtures.
2. **Deleting a node others point at** → the user chooses a new target;
   no dangling `next_node`, router rule or fallback is ever saved. Task 3
   `removeNode repoints`.
3. **Identifier collisions** when adding or duplicating (ids must stay
   unique within the form and match `forms-custom-identifier`) → a fresh
   valid id. Task 3 `duplicate gives unique ids`.
4. **Large forms** (20 steps × 30 components) → the outline and panels
   stay responsive (render under 200 ms in Vitest/jsdom). Task 5.
5. **Stripe concurrency and failure**: two first logins at once create
   one customer; a Stripe 500 or timeout lets the login continue without
   the claim and logs no key or body. Task 8.

---

### Task 1: Decisions and status

**Files:** `docs/compat/decisions.md` (D-0201: LRFF2-1…6 from §10,
"Implemented on `plan-38e-…`"); `docs/superpowers/specs/2026-10-19-zeroauthy-management-roadmap-design.md`
and `README.md` (Forms and Flows Phase 2: builder and Stripe template in
progress; vendor steps, `CUSTOM`/`FILE`/`SOCIAL`, `PAYMENT`/`GMAPS` and
role purchase deferred, "built on request"); `docs/superpowers/README.md`
(index row).

- [ ] **Step 1:** Write the entries. **Step 2:** Commit `docs: D-0201 and Forms and Flows Phase 2 status`.

### Task 2: Catalog asset and schema interpreter

**Files:** Create `console/scripts/forms-catalog.mjs` (writes
`console/src/pages/forms/builder/catalog.json` from
`internal/ffschema/catalog.json` `$defs`, run by `npm run gen` and
`make console`); `console/src/pages/forms/builder/schema.ts`; test
`schema.test.ts`; a test in `console/src/build.test.ts` that the asset
equals the generator's output.

**Interfaces — Produces:**
- `loadCatalog(): Promise<Catalog>` (dynamic import; one chunk).
- `type Field = { kind: 'object'|'string'|'number'|'boolean'|'enum'|'array'|'const'|'oneOf'|'json'; path: string[]; label: string; required: boolean; enum?: string[]; min?: number; max?: number; minLength?: number; maxLength?: number; children?: Field[]; variants?: { key: string; value: string; schema: string }[]; item?: Field }`
- `fieldsFor(catalog: Catalog, schemaName: string): Field` — resolves `$ref`; `oneOf` with a common discriminator (`type`, `action`, `category`, `app`) → `oneOf` with `variants`; `additionalProperties` objects without `properties`, and unknown keywords → `json`.
- `variantOf(catalog, schemaName, value: unknown): string | undefined` — the `oneOf` branch a value belongs to.
- `check(field: Field, value: unknown): { path: string[]; key: string }[]` — required, enum, range and length only (LRFF2-6).

- [ ] **Step 1: Failing tests** `schema.test.ts`:
  - `FormStep` → object with `id` (required string), `alias` (maxLength 150), `coordinates` object with integers −999999…999999.
  - `FormComponent` → `oneOf` keyed by `category` then `type`; `variantOf(… , { category: 'FIELD', type: 'EMAIL' })` is `FormFieldEmail`.
  - `FlowAction` → `oneOf` keyed by `type`/`action`; `variantOf` finds `FlowActionHttpSendRequest` for `{ type: 'HTTP', action: 'SEND_REQUEST' }`.
  - `FormFieldCustomConfigSchema` (`additionalProperties: true`) → `json`.
  - every `$defs` name renders without throwing (loop over all 522).
  - `check` never reports a value the schema allows: for each form and flow in the Phase 1 seeds and tests (`tests/e2e/m38b-*`, `internal/ffschema/ffschema_test.go` valid cases, `console/src/pages/forms/forms.test.ts`) `check` is empty.
- [ ] **Step 2:** Run `npx vitest run src/pages/forms/builder/schema.test.ts` → FAIL (module missing).
- [ ] **Step 3:** Implement the generator, `loadCatalog`, `fieldsFor`, `variantOf`, `check`.
- [ ] **Step 4:** Tests PASS; `npm run typecheck` clean.
- [ ] **Step 5:** Commit `feat(console): forms catalog asset and schema interpreter`.

### Task 3: Document model

**Files:** `console/src/pages/forms/builder/model.ts`, `model.test.ts`,
`console/src/pages/forms/builder/fixtures/` (Phase 1 fixtures plus three
Auth0-export-shaped forms with unknown top-level and node members,
coordinates, vendor actions and `CUSTOM`/`PAYMENT` components).

**Interfaces — Produces:**
- `type FormDoc = Record<string, unknown>` (the Phase 1 body: `messages`, `languages`, `translations`, `nodes`, `start`, `ending`, `style`).
- `class FormModel { constructor(doc: FormDoc); doc(): FormDoc; nodes(): NodeRef[]; outline(): OutlineItem[]; addNode(kind: 'STEP'|'FLOW'|'ROUTER'): string; removeNode(id: string, repointTo: string): void; pointersTo(id: string): PointerRef[]; setPointer(p: PointerRef, target: string): void; addComponent(stepId: string, variant: string, at?: number): string; moveComponent(from: CompRef, to: { stepId: string; index: number }): void; duplicate(ref: CompRef | string): string; remove(ref: CompRef): void; set(path: (string|number)[], value: unknown): void; undo(): boolean; layout(): Map<string, { x: number; y: number; depth: number }> }`
- `class FlowModel` with `actions()`, `add(variant, at?)`, `move(from, to)`, `duplicate(i)`, `remove(i)`, `set(path, value)`, `undo()`, `doc()`.
- `newId(existing: Set<string>, base: string): string` — matches `forms-custom-identifier`, `^[A-Za-z0-9_-]{1,100}$` (`internal/ffschema/ffschema.go`).
- `PointerRef = { kind: 'start'|'step'|'flow'|'router-rule'|'router-fallback'; nodeId?: string; rule?: number }`; `$ending` is a valid target.
- `OutlineItem = { id: string; kind: string; label: string; reachable: boolean; children?: OutlineItem[] }` — reachable from `start` first (BFS), then unreachable.

- [ ] **Step 1: Failing tests** `model.test.ts`: `roundTrip` (every fixture: `new FormModel(d).doc()` deep-equals `d`; same for `FlowModel`); `edits keep unknown members` (an edit to one component leaves every other member, including unknown ones and `coordinates`, unchanged); `removeNode repoints` (all `pointersTo` move to the chosen target; none dangle; removing with target equal to the removed node throws); `duplicate gives unique ids`; `moveComponent across steps`; `undo restores the previous doc`; `layout` (depth by distance from start; existing `coordinates` kept; nodes without them get `x = 300 × depth`, `y = 150 × row`); `outline flags unreachable nodes`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement (copy-on-write over the parsed JSON; edits by path; undo as a stack of prior docs, depth 50). **Step 4:** PASS. **Step 5:** Commit `feat(console): form and flow document models`.

### Task 4: Property panels

**Files:** `console/src/pages/forms/builder/SchemaForm.vue` (renders a
`Field` against a value, emits `set(path, value)`), `JsonField.vue`
(inline JSON fallback), `errors.ts` (`locate(serverError, model): { itemId: string; path: string[] } | undefined` from the LR38b-5 location format), tests `panels.test.ts`.

- [ ] **Step 1: Failing tests:** each `kind` renders the right control with a label and `aria-describedby` for hints and errors; a `oneOf` type select switches variant and keeps shared members; `json` fallback edits a subtree and refuses invalid JSON without emitting; `locate` maps a Phase 1 400 (`nodes[1].config.components[0].label`) to that component and field.
- [ ] **Steps 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(console): schema-generated property panels`.

### Task 5: Form builder

**Files:** `console/src/pages/forms/builder/FormBuilder.vue`, `Outline.vue`
(`role="tree"`, roving focus, keyboard reorder: Space pick up, arrows,
Space drop, Escape cancel, `aria-live` announcements), `Picker.vue`
(grouped Blocks/Fields/Widgets; unavailable types listed and explained,
LR38b-3/8), `Diagram.vue` (SVG from `layout()`, read-only, click selects);
modify `FormEdit.vue` (tabs "Builder" and "Advanced (JSON)" over one
model; the preview stays); tests `builder.test.ts`.

- [ ] **Step 1: Failing tests:** build a two-step form with a flow and a router through the UI only (add nodes, add components, set pointers, save) → the saved body is what the model produces and passes `check`; keyboard reorder moves a component and announces it; deleting a pointed-at node opens the repoint dialog; switching tabs keeps edits; a 20 × 30 form mounts and renders the outline in under 200 ms; unavailable components show the explanation; the diagram click selects the outline item.
- [ ] **Steps 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(console): structured form builder`.

### Task 6: Flow builder

**Files:** `console/src/pages/forms/builder/FlowBuilder.vue`,
`ConditionEditor.vue` (expression input or `{operator, operands}` rule
builder with `AND`/`OR`, LR38b-7); modify `FlowEdit.vue` (Builder/JSON
tabs); vault fields as selects of the tenant's connections of the matching
app; vendor actions listed as "not available — use the HTTP step" linking
`docs/forms-and-flows.md#vendor-steps`; tests `flow-builder.test.ts`.

- [ ] **Step 1: Failing tests:** add an `HTTP` `SEND_REQUEST` action with a vault connection, a `BOOLEAN_CONDITION` with an `AND` of two rules, reorder, duplicate, save → body passes `check` and the server fixture; a vendor action already in the flow stays untouched and is labelled unavailable; the vendor picker entry links the guide.
- [ ] **Steps 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(console): structured flow builder`.

### Task 7: Strings in every locale

**Files:** `console/src/locales/*.ts` (29 beta catalogs).

- [ ] **Step 1:** `npx vitest run src/locales` fails on the new `en.ts` keys. **Step 2:** Translate them (machine-assisted, no external services; keep placeholders). **Step 3:** parity and placeholder tests PASS. **Step 4:** Commit `feat(console): Phase 2 builder strings in all locales`.

### Task 8: Stripe customer template

**Files:** modify `console/src/pages/actions/templates.ts` (`actionTemplates: { id: 'blank'|'stripe-customer'; trigger: string; titleKey: string; code: string; secrets: string[] }[]`), `Library.vue` (create dialog: "Start from a template"); create `docs/stripe-customers.md`; `tests/e2e/fakestripe/` (Go: `POST /v1/customers`, `DELETE /v1/customers/{id}`, records requests, can be told to fail), `tests/e2e/m38e-stripe.spec.mjs`, `tests/e2e/run-m38e-stripe.sh`, Makefile `e2e-stripe`, CI matrix entry in `.github/workflows/ci.yml`; tests in `actions.test.ts`.

Template behaviour is §9 exactly: claim constant `CLAIM = 'https://example.com/stripe_customer_id'`; `FAIL_OPEN = true`; `Idempotency-Key: zeroauthy-customer-<user_id>`; form body `email`, `name`, `metadata[zeroauthy_user_id]`; base `event.secrets.STRIPE_API_BASE || 'https://api.stripe.com'`; logs `stripe customer: HTTP <status>` only.

- [ ] **Step 1: Failing tests:** console — choosing the template creates a post-login Action with that code and lists `STRIPE_SECRET_KEY` (and optional `STRIPE_API_BASE`) to fill; E2E (`make e2e-stripe`) — first login creates one customer (request has the idempotency key and form fields) and both tokens carry the claim and `app_metadata.stripe_customer_id` is set; second login creates none; two concurrent first logins → the fake sees the same idempotency key and one customer; fake 500 → login succeeds without the claim; the key appears in no server log, token or Action log; opt-in live check runs only with `E2E_STRIPE_TEST_KEY` matching `^sk_test_` (refuses others with a clear message), creates then deletes the customer.
- [ ] **Steps 2–4:** FAIL → implement → PASS (`make e2e-stripe`; live check run once by the maintainer, result recorded). **Step 5:** Commit `feat: Stripe customer Action template`.

### Task 9: Vendor guide and links

**Files:** `docs/forms-and-flows.md` ("Vendor steps": built on request,
how to ask; HTTP vault connection + `SEND_REQUEST` worked examples for
**Slack** `chat.postMessage` or an incoming webhook, and **Mailchimp**
`PUT /3.0/lists/{list_id}/members/{subscriber_hash}`), the builder's
vendor entries link it (Task 6), `docs/compat/matrix.md` row updated.

- [ ] **Step 1:** A `links.test.ts` entry for the anchor (the console docs-link existence test). **Step 2:** Write the section. **Step 3:** Commit `docs: vendor steps on request with HTTP examples`.

### Task 10: E2E, accessibility, docs and verification

- [ ] **Step 1:** `tests/e2e/m38b-forms.spec.mjs` gains a keyboard-only builder scenario (A3); `tests/e2e/a11y-seed.mjs` seeds a two-step form with a router and a flow with two actions so the axe audit covers both builders.
- [ ] **Step 2:** Docs: `docs/forms-and-flows.md` builder section, `docs/console.md`, `CHANGELOG.md`, roadmap/README status, D-0201 status, implementation record.
- [ ] **Step 3:** `make console` twice in clean clones (no dependency change, but the catalog asset is new) and commit `console/dist` only if identical.
- [ ] **Step 4:** Fast tier `go test ./...`, console checks, `make e2e-forms`, `make e2e-a11y`, `make e2e-stripe`; push `plan-38e-forms-flows-phase2`; record CI; whole-branch review; maintainer approval.
