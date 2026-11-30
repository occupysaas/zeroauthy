# Forms and Flows

zeroauthy implements Auth0's Forms for Actions (Plan 38b, decision D-0200):
forms collect information during login, flows run server-side steps between a
form's screens, and an Action shows a form with `api.prompt.render`. Forms,
flows and Flows Vault connections use Auth0's JSON, so definitions exported
from Auth0 or by the Deploy CLI import unchanged.

This is Phase 1. Vendor integrations (Slack, HubSpot, Stripe and the other
vault apps) are deferred to a later plan: their actions and connections are
accepted, stored and exported, but a flow that reaches one fails (see
[Limits](#limits-and-differences)).

## Management API

| Resource | Routes | Scopes |
|---|---|---|
| Forms | `GET/POST /api/v2/forms`, `GET/PATCH/DELETE /api/v2/forms/{id}` | `read:forms`, `create:forms`, `update:forms`, `delete:forms` |
| Flows | `GET/POST /api/v2/flows`, `GET/PATCH/DELETE /api/v2/flows/{id}` | `read:flows`, `create:flows`, `update:flows`, `delete:flows` |
| Executions | `GET /api/v2/flows/{flow_id}/executions`, `GET/DELETE …/executions/{execution_id}` | `read:flows_executions`, `delete:flows_executions` |
| Vault connections | `GET/POST /api/v2/flows/vault/connections`, `GET/PATCH/DELETE …/{id}` | `read:flows_vault_connections`, `create:…`, `update:…`, `delete:…` |

Request bodies are validated against the Auth0 Management OpenAPI schemas
frozen in `internal/ffschema/catalog.json` (every node, component, flow
action and vault setup). A failure is a 400 that names the failing location
and never echoes values. `PATCH` replaces the members it names; `null` clears
a member. A flow that a form uses (a FLOW node, a `RESEND_BUTTON` or the
ending's `after_submit`) cannot be deleted (409).

Executions list as a bare array, with `include_totals`, or by checkpoint
(`from`, `take`; `next` is an opaque cursor). The `debug` member is only
returned with `hydrate=debug`. Executions are kept for 7 days.

Vault connection setups (tokens, passwords, keys) are sealed with the master
key, bound to the tenant and connection. They are write-only: no read
returns them, no log records them, and the `fingerprint` changes when the
setup does. `ready` is true for a configured `HTTP`, `JWT` or `AUTH0`
connection.

## Rendering a form from an Action

```js
exports.onExecutePostLogin = async (event, api) => {
  if (!event.user.user_metadata.full_name) {
    api.prompt.render('ap_9pV6aLx2', { fields: { full_name: event.user.name }, vars: { plan: 'gold' } });
  }
};
exports.onContinuePostLogin = async (event, api) => {
  api.user.setUserMetadata('full_name', event.prompt.fields.full_name);
};
```

`api.prompt.render(formId, { fields, vars })` works in post-login and
password-reset-post-challenge. It suspends the flow like a redirect and sends
the user to `/u/forms/{form_id}?state=…` on the tenant host. When the form
ends, the Action resumes in `onContinuePostLogin` (or
`onContinuePostChallenge`) with `event.prompt` = `{ id, fields, vars }`.

- One form per Action, and never a redirect and a form in the same Action.
- `fields` prefill fields and hidden fields and are visible to the browser;
  `vars` are server-side shared variables. Each is limited to 24 KB.
- The form needs an interactive login: with `prompt=none` it fails with
  `interaction_required`.

The form's journey lives in the suspended flow's sealed state, bound to the
login session (or the reset ticket and page) and to the origin. A refresh
shows the same step; the server alone decides the next node, so a forged or
replayed submission cannot skip a step; the Action resumes exactly once.

## Forms

Nodes are `STEP`, `FLOW` and `ROUTER`, with `start` and `ending`:

- **Steps** render their components: blocks (`DIVIDER`, `HTML`, `IMAGE`,
  `JUMP_BUTTON`, `NEXT_BUTTON`, `PREVIOUS_BUTTON`, `RESEND_BUTTON`,
  `RICH_TEXT`), fields (`BOOLEAN`, `CARDS`, `CHOICE`, `DATE`, `DROPDOWN`,
  `EMAIL`, `LEGAL`, `NUMBER`, `PASSWORD`, `TEL`, `TEXT`, `URL`) and the
  `RECAPTCHA` widget (verified with the widget's own keys). Submissions are
  validated server-side as the field's config says (required, lengths,
  ranges, options, formats). `PASSWORD` values are stored with the
  configured `hash` and hidden from execution debug.
- **FLOW** nodes run a flow when the user moves past the previous step; a
  failure returns to that step with the flow's `ERROR_MESSAGE` text.
- **ROUTER** nodes take the first rule whose condition matches, else the
  fallback.
- **Ending** runs the `after_submit` flow, then resumes the Action.

Labels, hints and content may use `{{ … }}` expressions. Values inserted
into HTML are escaped, and `HTML`, `RICH_TEXT` and `LEGAL` content keeps only
formatting elements and `https` or `mailto` links: scripts, event handlers
and `javascript:` URLs are removed. `style.css` is applied with the page
nonce and cut before any `<`. Pages use the tenant's Universal Login theme
and language (English and French messages; `messages.errors` overrides them;
`translations["<lang>"]["<component id>"]` overrides component texts).

## Flows and expressions

A flow runs its `actions` in order. Expressions are `{{ … }}` with the roots
`fields`, `vars`, `actions.<id>` (earlier action outputs), `context` (`user`,
`organization`, `client`, `tenant`, `transaction`) and `functions`. The
nullish operator `??`, list and object literals and `name[0]` indexing work;
unknown or undefined references are empty. A value that is exactly one
expression keeps its type; other strings interpolate.

Functions: `toArray`, `toBoolean`, `length`, `mask`, `toNumber`, `random`,
`slice`, `substring`, `toString`, `toTimestamp`, `toLowerCase`,
`toUpperCase`, `replaceAll`, `replace`, `split`, `now`, `includes`,
`indexOf`, `merge`, `md5`, `sha1`, `sha256`, `sha512`, `uuid`.
`functions.mask` and `mask_output: true` hide values from execution debug.

Supported actions:

| Type | Actions | Output |
|---|---|---|
| `FLOW` | `STORE_VARS`, `MAP_VALUE`, `BOOLEAN_CONDITION` (with `then`/`else`), `DELAY_FLOW`, `ERROR_MESSAGE`, `RETURN_JSON`, `DO_NOTHING` | the stored vars, the mapped value, the boolean, … |
| `JSON` | `CREATE_JSON`, `PARSE_JSON`, `SERIALIZE_JSON` | the value or string |
| `XML` | `PARSE_XML`, `SERIALIZE_XML` | an object (attributes `@name`) or string |
| `JWT` | `SIGN_JWT`, `VERIFY_JWT`, `DECODE_JWT` | `{token}`, `{header, payload}` |
| `OTP` | `GENERATE_CODE`, `VERIFY_CODE` | `{code}`, `{valid}` |
| `EMAIL` | `VERIFY_EMAIL` | `{email, valid, reasons}` |
| `HTTP` | `SEND_REQUEST` | `{status, headers, body}` |
| `AUTH0` | `CREATE_USER`, `GET_USER`, `UPDATE_USER`, `SEND_REQUEST`, `SEND_EMAIL`, `SEND_SMS` | the Management API response |

Conditions (`BOOLEAN_CONDITION.if`, router rules) are a boolean, an
expression, or `{"operator": OP, "operands": [...]}` trees with `AND`, `OR`
and the router operators `EQUAL`, `NOT_EQUAL`, `GREATER_THAN`,
`GREATER_OR_EQUAL`, `LESS_THAN`, `LESS_OR_EQUAL`, `INCLUDES`,
`NOT_INCLUDES`, `STARTS_WITH`, `ENDS_WITH`, `EXISTS`, `NOT_EXISTS`,
`IS_NULL`, `IS_NOT_NULL`, `HAS_NOT_VALUE`, `IS_TRUE`, `IS_FALSE` (LR38b-7).
Any other shape fails the execution.

`allow_failure: true` records `{error: {message}}` and continues.

- **HTTP** requests go to `https` URLs only, through the outbound policy
  (private, loopback and link-local addresses are refused) and follow no
  redirects. A vault `HTTP` connection adds bearer, basic, API-key or
  client-credentials authentication server-side.
- **JWT** connections hold `algorithm` and `secret` (HMAC, at least 32
  bytes) or `private_key`/`public_key` PEM.
- **OTP** codes are kept as keyed hashes in the journey for 5 minutes, 5
  attempts, and verify once.
- **AUTH0** actions call this tenant's own Management API in process, as the
  vault connection's client with exactly its client grant's scopes. The
  connection's `domain` must be one of the tenant's domains and its secret a
  current client secret. `SEND_EMAIL` and `SEND_SMS` use the tenant's email
  and phone providers.

## Console

**Actions → Forms** lists forms, flows and vault connections.
Each form and flow has two tabs over the same document:

- **Builder** (Plan 38e, D-0201). A form is an outline: Start (hidden
  fields), its steps with their components, flows and routers (reachable
  ones first; unreachable ones are flagged), and the ending. Add components
  from a picker grouped into blocks, fields and widgets; reorder them with
  the drag handle or the keyboard (focus the handle, Space, arrows, Space;
  Escape cancels), or move them to another step. Links between nodes are
  selects; deleting a node others point at asks where to send them. Every
  property is a form generated from Auth0's frozen schemas; parts that have
  no form of their own are edited as JSON. A read-only diagram shows how
  the nodes connect; clicking a box selects it. Undo reverts the last
  changes. A flow is an ordered list of actions with the same editing, a
  condition editor (an expression, or AND/OR rules) and vault connections
  offered by app. A server validation error selects the item and focuses
  the field. Saving never drops what the builder does not edit: unknown
  members, positions, vendor actions and unavailable components stay as
  they were.
- **Advanced (JSON)**: the whole document as JSON, validated by the server
  on save.

The form page also has a static preview of each step that never interprets
tenant HTML; a flow page lists executions and shows their scrubbed debug
output. Vault setups are write-only: leave the field blank to keep the
stored setup.

## Seed and Deploy CLI

The seed accepts `forms`, `flows` and `flows_vault_connections` per tenant in
Auth0's create shape plus an optional `id` (`ap_…`, `af_…`, `ac_…`). Entries
are create-only. Vault setup credentials must be `${ENV}` references.

Deploy CLI 9.1.0 exports and imports `forms`, `flows` and
`flowVaultConnections`. References travel by name (`flow_id` and
`connection_id` become names in the export); vault setups are never
exported, so imported connections need their setup entered again.
`make e2e-forms-deploy` runs the YAML and directory round trips.

## Vendor steps

Auth0's vendor steps (ActiveCampaign, Airtable, BigQuery, Clearbit,
DocuSign, Google Sheets, HubSpot, Mailchimp, Mailjet, Pipedrive,
Salesforce, SendGrid, Slack, Stripe, Telegram, Twilio, WhatsApp, Zapier)
are accepted, stored and exported, but not executed: such an action fails
the execution with "integration not available". **Each can be built on
request:** open an issue naming the vendor and the actions you need
(D-0201).

Until then, every vendor step is an HTTP call you can make yourself with an
`HTTP` vault connection (it holds the vendor's key; the key never appears
in execution debug or logs) and an `HTTP` `SEND_REQUEST` action.

**Slack: post a message.** Vault connection `slack-bot`, app `HTTP`, setup
`{"type": "BEARER", "token": "xoxb-…"}` (a bot token with `chat:write`).
Action:

```json
{
  "id": "notify_slack", "type": "HTTP", "action": "SEND_REQUEST",
  "params": {
    "connection_id": "<the slack-bot connection id>",
    "url": "https://slack.com/api/chat.postMessage",
    "method": "POST", "content_type": "JSON",
    "payload": {"channel": "C0123456789", "text": "New signup: {{fields.email}}"}
  }
}
```

Slack answers `200` with `{"ok": false, …}` on errors: follow it with a
`BOOLEAN_CONDITION` on `{{actions.notify_slack.body.ok}}` if the flow must
react.

**Mailchimp: add or update a list member.** Vault connection
`mailchimp`, app `HTTP`, setup `{"type": "BASIC_AUTH", "username": "zeroauthy",
"password": "<API key>"}` (Mailchimp ignores the user name). Use your data
center from the end of the key (`us21` in `…-us21`). Action:

```json
{
  "id": "subscribe", "type": "HTTP", "action": "SEND_REQUEST",
  "params": {
    "connection_id": "<the mailchimp connection id>",
    "url": "https://us21.api.mailchimp.com/3.0/lists/<list id>/members/{{functions.md5(functions.toLowerCase(fields.email))}}",
    "method": "PUT", "content_type": "JSON",
    "payload": {"email_address": "{{fields.email}}", "status_if_new": "subscribed", "merge_fields": {"FNAME": "{{fields.first_name}}"}}
  }
}
```

`PUT` on the member's hash adds the address or updates it, so a repeat
signup is not an error.

The console's flow builder lists the vendor steps as "not available — use
the HTTP step" and links here.

## Limits and differences

- Per execution: 50 actions (nested ones included), 30 seconds (a longer
  `DELAY_FLOW` fails without waiting), 1 MiB of variables.
- Vendor actions and the `AUTH0` `MAKE_CALL` action fail with "integration
  not available"; vendor vault connections are stored with `ready: false`.
- `PAYMENT`, `GMAPS_ADDRESS`, `AUTH0_VERIFIABLE_CREDENTIALS`, `CUSTOM`
  (tenant JavaScript in the browser), `FILE` and `SOCIAL` components are
  stored and render as unavailable; a required one blocks its step
  (LR38b-3, LR38b-8).
- A form shown by `api.prompt.render` always resumes the Action when it
  ends: the ending's `redirection` and `resume_flow: false` are stored and
  exported but have no effect.
- `hydrate` on forms and flows is accepted and adds nothing; only
  `hydrate=debug` on an execution has an effect.
- Auth0 does not publish the stored condition shape, the action output
  shapes, the form page path or the custom identifier grammar; zeroauthy's
  choices are recorded as observation points FF-1…FF-8 (D-0200).
