# Plan 38b implementation record

Status: **in review** (PR #111) on `plan-38b-forms-flows`, with `main` after
PR #110 merged in. Not merged.

Plan: [Plan 38b](plans/2026-11-16-zeroauthy-plan-38b-forms-flows.md). Spec:
[Forms and Flows](specs/2026-11-16-zeroauthy-forms-flows-design.md).
Decision: D-0200 (LR38b-1…9, FF-1…8). Guide:
[Forms and Flows](../forms-and-flows.md). No live Auth0 call was made.

Maintainer rulings (2026-11-28): the console edits forms and flows as JSON
with server validation and a static preview (no visual builder); Phase 1
only, vendor integrations deferred with no vendor chosen.

## What was built

1. Task 1: the Auth0 Management OpenAPI's 18 Forms and Flows operations and
   the 522 schemas they reach frozen in `internal/ffschema/catalog.json`,
   with custom formats (FF-8); routes in `api/management.yaml`; D-0200.
2. Task 2: `store.FormsFlowsRepo` (capability `forms_flows.v1`) in memory,
   SQL (migration 0056; 0055 is Plan 43's) and gRPC; storetest; execution retention 7 days.
3. Task 3: the Management handlers and 14 scopes; vault setups sealed with
   the master key and write-only; a flow in use cannot be deleted.
4. Task 4: the `{{ }}` expression evaluator, functions and conditions.
5. Task 5: the flow engine and the core actions (FLOW, JSON, XML, JWT, OTP,
   EMAIL, HTTP, AUTH0), limits and debug scrubbing.
6. Task 6: form sessions: node routing, server-side validation, journeys.
7. Task 7: hosted form rendering with sanitized content, the tenant theme
   and English/French messages.
8. Task 8: `api.prompt.render` in post-login and
   password-reset-post-challenge; `/u/forms/{id}`; `event.prompt`; AUTH0
   actions call the tenant's Management API in process.
9. Task 9: console editors, seed support, the browser and Deploy CLI E2E
   lanes (`make e2e-forms`, `make e2e-forms-deploy`, in the CI matrix),
   documentation.

A Codex session reviewed the whole branch on 2026-11-28 and fixed six
Important findings, each with a regression test it saw fail first:
replace/split bounded before allocation, OTP and Basic credentials rescrubbed
from execution debug, the final-submission navigation bridge (LR38b-9),
reCAPTCHA CSP allowances, blank duplicate choice values no longer panic, and
executions update only `executed_at` (a concurrent flow edit survives).

The browser lane found two more defects, fixed with regression tests:

- `AdvancePrompt` held a transaction while the form step ran its flow; on
  SQLite a flow that wrote to the database waited about 60 s. The state is
  now consumed atomically, the step runs outside the transaction, and the
  state is restored on failure (`TestAdvancePromptStepCanWrite`).
- In-process Management calls inherited the hosted page's chi route
  context and matched the wrong route, so `UPDATE_USER` answered 404
  (`TestInProcessManagementInsideRoutedRequest`).

Flows referenced by a `RESEND_BUTTON` or an ending's `after_submit` are now
in use too (`TestFlowDeleteInUseByEndingAndResend`).

## Rulings confirmed by the maintainer (2026-11-28)

- LR38b-4: `AUTH0` `MAKE_CALL` fails like a vendor action (the design
  listed it via Plan 34 voice).
- LR38b-8: `CUSTOM`, `FILE` and `SOCIAL` components render as unavailable
  (the design listed them as supported).
- LR38b-9: the ending's `redirection` and `resume_flow: false` have no
  effect for a form shown by `api.prompt.render`.

## Verification

Local, 2026-11-28, at `1dddaa87` (later commits are docs only),
TMPDIR/GOTMPDIR on `/dev/shm`:

- `go test -p 4 ./...` (no `-race`): exit 0, 127 packages ok.
- `make e2e-forms`: exit 0; the Chromium progressive-profiling journey
  (sanitized rich text, server-side validation, flow `UPDATE_USER` through
  the in-process Management API, `event.prompt` claims, node-auth0 reads of
  forms and executions with scrubbed debug, silent SSO skipping the form)
  and the Deploy CLI 9.1.0 cells (YAML and directory, fresh and existing
  target).
- Two clean-clone `make console` builds identical and equal to the
  committed `console/dist`.
- Final review: Codex whole-branch review (six Important findings fixed)
  plus a self-review (subagents only on request); no open Critical or
  Important findings.

## Follow-ups

- Vendor vault apps and actions (Phase 2), `MAKE_CALL`, and the `CUSTOM`,
  `FILE` and `SOCIAL` components.
- E2E coverage of reCAPTCHA in a browser, the password-reset browser
  continuation and secret-bearing debug across executions (unit and
  handler tests cover them).
- `AdvancePrompt` does not restore the consumed state when storing the
  next state fails after a successful step (the user restarts the login).
- FF-1…FF-8 observation points stay open until checked against Auth0.
