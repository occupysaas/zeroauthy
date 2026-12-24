# Actions

zeroauthy runs tenant JavaScript at eleven supported triggers: `post-login`,
`credentials-exchange`, `pre-user-registration`, `post-user-registration`,
`post-change-password`, `password-reset-post-challenge`,
`custom-email-provider`, `custom-phone-provider`, `send-phone-message` and
`event-stream` and `custom-token-exchange`. Post-login Actions can require MFA through `api.multifactor`
and `api.authentication` (see [MFA](mfa.md#actions)); the phone triggers are
described in [phone providers](phone-providers.md).
Use the console's Actions library to save a draft, wait for its build, deploy
it, then add it to an ordered trigger flow. Saving alone does not change the
running version. The Management API exposes twenty-four operations under
`/api/v2/actions`; see [the compatibility decision](compat/decisions.md#d-0053--plan-27-actions-contract-2026-10-27)
and [verification record](superpowers/2026-10-27-plan-27-implementation-record.md).
Actions II adds the triggers and Modules described below; see its
[verification record](superpowers/2026-10-28-plan-28-implementation-record.md).

## Handlers and events

```js
exports.onExecutePostLogin = async (event, api) => {
  api.idToken.setCustomClaim('https://app.example.com/roles', event.authorization.roles);
  api.accessToken.setCustomClaim('https://app.example.com/customer', event.user.app_metadata.customer);
};
```

Post-login runs after authentication and before consent and code/token
issuance, for browser authorization, device approval, password,
password-realm and refresh grants. Authorization-code and device exchanges
apply the sealed approval effects without rerunning the flow. Refresh runs
it again. Credentials exchange uses `exports.onExecuteCredentialsExchange`
after client authentication and client-grant validation, before minting.
Redirects resume in `exports.onContinuePostLogin`.

The post-login event includes user, client, connection, request, transaction,
resource server, role names, login count, tenant and secrets, plus
`event.user.enrolledFactors` and `event.authentication.methods`. Since Plan
33b, `methods` lists the session's recorded first factor (`pwd`, `passkey`,
`federated`, `email` or `sms`) with its time, then `mfa` once a second factor
completed; sessions created before that record no first factor.
`enrolledFactors` includes confirmed `webauthn-roaming` and
`webauthn-platform` enrollments; passkeys are not MFA factors and are not
listed. A passkey login alone leaves the ID token `amr` unchanged (see
[passkeys](passkeys.md)).
`event.session` appears wherever a live login session exists, including
refreshes with a live session; `event.refresh_token` describes the presented
refresh token. `request.geoip`, `asn`, prompt, agent and session-transfer data
are omitted. Earlier
Actions' target scopes, transaction metadata and user/app metadata overlays
are visible to later Actions. Absent features are not synthesized.

Protocols are `oidc-basic-profile`, `oauth2-device-code`, `oauth2-password`
(plain password), `oauth2-resource-owner` (password-realm),
`oauth2-refresh-token`, `oauth2-client-credentials`, `oauth2-webauthn`
(the native passkey grant) and `oauth2-token-exchange` (custom token exchange). Browser authorization
passes the authorization query and an empty body. Internal `za_*` query keys
are omitted. Token request bodies omit password, client secret/assertion,
PKCE verifier, refresh token, device code and authorization code credentials.

For an organization login, `event.organization` contains `id`, `name`,
`display_name` and `metadata`. Organization signup provides the same fields to
pre-user-registration and post-user-registration; queued jobs seal the snapshot.
It is absent for individual flows. Organization role permissions join tenant
roles and direct permissions in the frozen authorization snapshot. `org_id`
and `org_name` are reserved claims; Actions cannot overwrite them. See
[Organizations](organizations.md) for membership and refresh enforcement.

## API support

| Post-login member | Behavior |
|---|---|
| `access.deny(reason)` | Stop the flow with `access_denied` |
| `accessToken.setCustomClaim`, `idToken.setCustomClaim` | Add filtered custom claims |
| `accessToken.addScope`, `accessToken.removeScope` | Edit final access-token scopes after policy/RBAC/consent |
| `transaction.addTargetScope`, `removeTargetScope`, `setTargetScopes`, `clearTargetScopes` | Edit target scopes before policy filtering |
| `transaction.setMetadata` | Share scalar metadata within this transaction, including continuation |
| `user.setAppMetadata`, `user.setUserMetadata` | Batch validated metadata patches |
| `roles.getUserEffectiveRoles`, `getUserEffectiveRolesByIds`, `getUserEffectiveRolesByNames` | Read the user's effective roles as the flow started, including roles from groups |
| `redirect.canRedirect`, `sendUserTo`, `encodeToken`, `validateToken` | Browser redirect and signed continuation tokens |
| `cache.get`, `set`, `delete` | Best-effort cache per tenant and trigger, local to this server |
| `validation.error(code, message)` | Stop the flow with the supplied error |
| `groups.getUserGroups`, `groups.hasGroupMembership` | List the user's directory groups (`take`, `from`), or test membership of any of the given group names or IDs |
| `rules.wasExecuted` | Always false |
| `multifactor.enable` | Require MFA for this login ([MFA](mfa.md#actions)) |
| `authentication.challengeWith`, `challengeWithAny`, `enrollWith`, `enrollWithAny` | Choose the MFA factor to challenge or enroll, including `webauthn-roaming` and `webauthn-platform` ([MFA](mfa.md#actions)) |

`session.*`, `refreshToken.*` and the linking/method APIs are described below.
`prompt.render` shows a form ([Forms](#forms-apipromptrender)). SAML response setters apply on SAML logins.
Unsupported calls fail the flow closed even if the Action catches the exception.
Unknown methods and invalid arguments also fail closed.

Credentials-exchange supports only `access.deny(code, reason)`,
`accessToken.setCustomClaim`, the four target-scope methods, and cache methods.
Its deny codes are `invalid_request` (400), `invalid_scope` (400) and
`server_error` (500). It has no `accessToken.addScope` or user/ID-token APIs.
Target edits are intersected with the client grant.

## Scopes, roles and claims

The user-token order is requested scopes → Action target edits → API
and application policy/RBAC filtering → consent → `addScope`/`removeScope` →
mint. Consent lists the filtered target scopes. **`addScope` bypasses those
policy, RBAC and consent filters**, as Auth0 documents; grant that API to
trusted Action authors. The response `scope` equals the JWT's `scope`, even
when empty. Final edits affect only the access token: they cannot enable an
ID token or issue a refresh token by adding `offline_access`.

A refresh family's ceiling is the issued, consented target set intersected
with the authorized set before Action edits. Neither target additions nor
`addScope` additions enlarge it. Actions rerun on refresh and must re-add
those scopes each time. Target additions are rechecked against current
policy/RBAC; for clients requiring consent, stored audience grants also cap
them. Refresh target edits can restore scopes inside the family even when
the individual refresh request downscoped them. Removing final
`offline_access` with `removeScope` suppresses refresh-token return/rotation;
removing it only from target scopes does not by itself prevent rotation of
an existing family.

Roles read by an Action are fixed at flow start. A bound post-login flow
for an RBAC-enabled API also freezes effective permission assignments before
execution, carrying that snapshot through consent, code/device exchange and
redirects. Assigning a default role through `require('auth0')` and M2M secrets
therefore affects the next issuance. Current API definitions, RBAC settings
and application policy still apply at mint: captured permissions are
intersected with current declared API permissions. With no bound flow or no
captured RBAC snapshot, the normal issuance-time lookup remains in use.
RBAC-disabled APIs omit `permissions`; Actions cannot replace it.

Reserved JWT names (including `sub`, `aud`, `scope`, `permissions` and
`roles`) and claims already carried by the token are silently dropped.
Namespaces at `auth0.com`, `webtask.io`, `webtask.run`, `zeroauthy.dev` and their
subdomains, and prefixes `urn:auth0` / `urn:zeroauthy`, are dropped. Management
API access tokens also drop non-namespaced claims. Custom claims must fit
100,000 JSON bytes per token; oversize fails the flow. Action ID-token custom
claims are also available from `/userinfo` on live sessions (see below).

## Redirect and continue

Check `api.redirect.canRedirect()` before `sendUserTo(url, {query})`.
Post-login redirects are available only for interactive browser authorization,
never for device approval or token-endpoint grants. The reset-page trigger has
its own ticket-bound redirect flow, described below. With `prompt=none`, an attempted
redirect returns `interaction_required`; other unavailable redirects fail
closed. The URL must be absolute HTTP(S).

The calling Action finishes, then the flow suspends. The redirect URL gets a
random `state` overriding any caller-supplied state. Return the browser to
`GET /continue?state=…` or form `POST /continue` on the same canonical/custom
origin. State is encrypted at rest, bound to tenant, browser session and
origin, single-use and valid for 15 minutes. Missing, expired, replayed or
mismatched state returns `400 invalid_request`. POST forms are limited to
64 KiB. The original client, callback, grant and connection are revalidated
before resumed code runs.

`onContinuePostLogin` receives fresh continuation query/body, then the pinned
remaining versions run. Binding, deploy and role changes during suspension
do not replace the captured flow. Five redirects are allowed per login;
the sixth fails closed. The cumulative execution budget remains 20 seconds;
browser waiting time is excluded.

`encodeToken({payload, secret, expiresInSeconds: 900})` creates HS256 with
user `sub`, tenant-hostname `iss`, `iat`, `exp` and request `ip`.
`validateToken({secret, tokenParameterName: 'session_token'})` reads the
continuation query/form, verifies HS256 and expiry, and requires a `state`
claim equal to the current continuation state. Include that state in the
signed payload returned by the redirect service.

## Forms (`api.prompt.render`)

`api.prompt.render(formId, {fields, vars})` (Plan 38b) suspends the flow like
`api.redirect.sendUserTo` and shows the hosted form at `/u/forms/{form_id}`.
When the form ends, `onContinuePostLogin` runs with `event.prompt` =
`{id, fields, vars}`. One form per Action, never with a redirect in the same
Action, and only in interactive logins (`prompt=none` fails with
`interaction_required`). See [Forms and Flows](forms-and-flows.md).

## Metadata, failures and execution references

User/app metadata merges once at flow end on success, deny or
`validation.error`, atomically with the execution record. Errors, timeouts,
invalid arguments and unsupported calls discard patches. Redirects hold
patches until the final phase; abandonment/expiry discards them. Concurrent
unrelated metadata is retained by a reload under lock. Metadata committed
before consent remains even if the user later declines consent or issuance
fails. Transaction metadata expires with the transaction.

Post-login deny and `validation.error` return 403 at the token endpoint;
authorization uses the original client's redirect/error-page policy.
Validation codes are 1–128 bytes in RFC 6749's error charset (printable ASCII
excluding quote and backslash). Reasons/messages replace disallowed bytes
with `?` and truncate at 512 bytes. Throws/timeouts/internal errors yield
generic `server_error`, issuing no code/token.

Failed/denied flows log tenant, trigger, Action name and execution ID.
Hosted error pages show a reference; OAuth `error_description` never includes
it. Look up persisted IDs in the console or
`GET /api/v2/actions/executions/{id}` with `read:actions`. Each suspended or
resumed phase has its own record; correlate phase IDs separately. Records
contain per-Action timings and masked errors. Flows without bindings create
no execution, and pre-execution store failures may have no reference.
Executions are retained ten days and swept hourly; expired continuation
states are swept every minute by the jobs worker.

**Console capture limit (1.0).** To keep secrets out of captured output, a
tenant's runner process captures `console` lines and runner diagnostics only
during its first 60 seconds or until it has masked 256 distinct values,
whichever comes first. The process is then replaced before the next call,
so capture starts again; an Action already running when that happens can lose
its later lines. Explicit `api.access.deny` reasons and thrown errors are
always recorded.

The console's **Logs → event detail → execution** journey and **Actions logs**
show persisted console lines (256 Unicode characters per Action, including separators and the truncation marker) and a separate **Denial reason**
for explicit `api.access.deny` outcomes. Denials remain normal outcomes;
throws/timeouts retain error IDs/messages. Denial display text is scrubbed
before bounding to 512 characters. The local operator execution endpoints
under `/api/system/tenants/{tenant}/actions/executions` expose these optional
fields with the tenant grant and `read:actions`. The Auth0-compatible public
execution response keeps its existing shape. Older records have no denial
metadata. See [tenant logs](logs.md) for Live, retention and the complete event
inventory.

The draft test endpoint returns `{payload: {commands, logs, error?,
duration_ms, execution_id}}`. It requires a built draft (400 otherwise).
It uses real `fetch`, records rather than applies metadata/redirects/denials,
and uses a throwaway cache. Roles come from the real tenant user when found,
otherwise empty. Its execution ID is ephemeral: **no execution lookup record
is written**. Secrets are write-only, envelope-encrypted and snapshotted at
deploy; responses expose names/update times. Known secret values are masked
in output/errors, but arbitrary tokens fetched or printed by code are not
automatically known to the redactor.

## Dependency builds, replicas and configuration

`runtime: node22` is the API label; the host executes Node ≥22.13. Pure
JavaScript registry dependencies support exact semver, empty version or
`latest`; the latter two resolve to exact versions at build. Ranges, git,
file, URL/tarball specs, per-dependency `registry_url` and binding secrets
are refused. Modules use their own pinned dependency builds. Native addons cannot load.

Saving queues `pending → building → built|failed`. Deploy requires a built
draft, creates an immutable version, and snapshots code, resolved dependencies
and secrets. Redeploying an old version creates a new version number;
`update_draft` optionally restores its draft. Bound Action deletion requires
`force=true`, which removes its bindings. Lists default to 20 per page, max
100. Read/create/update/delete use the corresponding `*:actions` scopes;
deploy, rollback and test require `create:actions`.

Builds install with `--ignore-scripts`, no supplied lockfile, no bin links,
private HOME/cache and empty private user/global npm configs. Registry
authentication through operator `.npmrc` is not supported. npm's installation
root, including its built-in npmrc, is readable: keep that installation free
of credentials. Resolver processes have a 15-second limit and a separate
semaphore of the configured build concurrency; waiting for a slot is bounded
by the caller context. Resolver timeout maps to 503; other registry failures
produce failed builds. Registry access is needed only for builds, never at
login. Use `actions.registry` for a mirror containing metadata and tarballs.

Build IDs address runtime plus resolved dependencies within a tenant. The
store holds packed artifacts and SHA-256 hashes. A replica extracts a missing
local tree under the flow's budget and verifies the artifact; missing/corrupt
artifacts fail closed. Startup/deploy prewarm deployed artifacts. Pending or
building records recover when saved, viewed, deployed or tested; there is no
startup scan of all unfinished builds. Concurrent replica rebuilds are
allowed. Nodes require compatible Node installations and the same master
key/store; npm is needed only where builds run. Existing extracted trees
are trusted, so protect the cache from outside modification.

Configure YAML `actions` or `ZEROAUTHY_ACTIONS__*` (see also
[configuration](../README.md#configuration)):

| Key | Default | Meaning |
|---|---|---|
| `node` | `node` | Node ≥22.13 executable |
| `npm_cli` | npm beside Node | Absolute path to `bin/npm-cli.js`, executed through Node |
| `registry` | `https://registry.npmjs.org/` | HTTP(S) registry or offline mirror |
| `cache_dir` | user cache dir + `/zeroauthy/actions-cache` | Absolute private extraction/build directory; set explicitly in services |
| `max_memory_mb` | 256 | Runner JavaScript heap, minimum 32 |
| `idle_timeout` | `5m` | Idle runner lifetime |
| `build_timeout` | `2m` | npm install time limit |
| `max_artifact_mb` | 50 | Installed/packed cap in decimal MB, range 1–50 |
| `max_concurrent_builds` | 2 | Concurrent builds and, separately, resolvers per server |
| `job_workers` | 2 | Durable Actions job workers per server |
| `job_poll_interval` | `1s` | Delay when no due job is available |

On Linux the default cache base is `$XDG_CACHE_HOME` or `$HOME/.cache`. Without
either, startup warns and builds fail until `cache_dir` is set. Missing Node
or npm does not prevent ordinary server startup; affected execution/builds
fail rather than silently skipping Actions.

## Isolation and limits

Actions and custom databases share the sandbox implementation but own separate
per-tenant processes. An Action timeout kills that tenant's Actions process,
including its other in-flight calls, while other tenants/custom databases
continue. A version gets its own VM context; the process/tenant is the trust
boundary. Node permissions restrict reads to the runner and that tenant's
build root; execution has no writes, child processes, workers, addons or
WASI. Builds can read npm and their private work directory and write only
there. Execution inherits no server environment; builds receive only their
private HOME. Process signalling methods are locked out. Node's permission
model does not cover connecting to a unix-domain socket path, so the runner
refuses path connections through `net`, `tls` and `http` (`socketPath`);
otherwise Action code running as the server's uid could reach peer-auth
database sockets or a rootless container-runtime API. TCP stays open. VM
isolation alone is not the security boundary.

### Linux sandbox

On Linux each runner process (Actions and custom databases) starts through
`zeroauthy __runner-sandbox`, which re-executes Node with, in addition to
Node's permission model (Plan 45a, D-0260):

- `PR_SET_NO_NEW_PRIVS` and an empty environment;
- Landlock: read-only access to the Node binary and the shared libraries,
  DNS, TLS and time-zone files it needs, and that tenant's script and
  dependency directories; read-write access only to a private temporary
  directory removed when the process exits. Another tenant's directory,
  `/etc/passwd` and `/proc/1/environ` are unreadable;
- a seccomp allowlist: no `execve` (only the initial exec of Node), no new
  processes (threads only), no raw or packet sockets, no `ptrace`, no
  `chmod`/timestamp changes, no filesystem ioctls;
- resource limits: at most 256 open files, no core dumps, address space and
  writable memory bounded to the heap limit plus 1 GiB (plus Node's virtual
  reservation), and a thread ceiling.

At startup each pool runs a self-test that tries the forbidden operations.
When Landlock or seccomp cannot be applied (an old kernel, a container
runtime's own seccomp profile that blocks them), the runner refuses to start
tenant code (ruling §9.2) unless `runner.unsandboxed: true`
(`ZEROAUTHY_RUNNER__UNSANDBOXED=1`) explicitly opts out. The result is shown
on the console's Actions page and at `GET /api/system/runner-sandbox`. Other
platforms keep Node's permission model only and report `unsandboxed
(platform)`.

**Network:** seccomp cannot inspect a connect address without a user-space
notifier, so outbound policy is still the JavaScript guard: unix-domain
sockets are refused and **TCP is open, including loopback and private
addresses** (K4). Apply egress policy as below.

When a process's log-capture window or mask table is spent, it is retired:
calls already running finish, the next call starts a fresh process with
masking working again, instead of muting that process's logs.

For untrusted tenants, run under a dedicated uid or in a container. Apply
network egress policy (including internal/link-local metadata services),
cgroup/container memory limits and disk quotas. A database reached over TCP
on loopback, or any local service without authentication, remains reachable:
give the server's database role a password rather than peer/trust
authentication. Network access (TCP) is open;
`max_memory_mb` caps the runner heap, not Buffers or total RSS, and npm has no
heap cap. Install size monitoring polls every 250 ms and can overshoot before
termination; the final artifact cap is exact. This is not a hard disk quota.

| Limit | Value |
|---|---|
| Name / source | 1–128 Unicode code points, case-sensitive unique per tenant / 100,000 bytes |
| Secrets | 64; names `[A-Za-z0-9_]{1,128}`; values 4096 bytes |
| Dependencies / bindings | 50 per Action / 20 per trigger |
| Flow / process concurrency | 20 seconds cumulative / 64 in-flight calls per tenant process |
| Artifact | 50,000,000 bytes maximum, configurable downward |
| Cache | 20 entries; key 64 bytes; value 4096 bytes; total 8192 bytes |
| Cache expiry | Default 15 minutes; earlier of TTL/expiry; maximum 24 hours; node-local and evictable |
| Transaction metadata | Key 64 characters; scalar value 8192 JSON bytes; total 16,384 JSON bytes |
| Role lookups | Page `take` ≤100; IDs ≤100; names ≤50 |
| Custom claims | 100,000 JSON bytes per token |
| Continuation / retention | 15 minutes, five redirects / ten-day executions |

The **Test** button shows up to 100 console entries of 2048 characters each
(plus level prefix). Saved executions keep 256 characters per Action.

## Seed and migration

Seed Actions use the public-style code/dependencies/secrets/deploy fields and
ordered trigger bindings by Action name or ID; see
[the working seed](../tests/e2e/seed.yaml). Named Actions and initialized
trigger lists are create-only in both seed modes. A durable tenant/trigger
marker preserves management replacement with `[]` across restart. Atomic
initialization keeps an interrupted first seed retryable; existing unmarked
nonempty lists are preserved. `seed.ApplyWithActions` applies ordinary seed
data in one transaction, then builds outside it and atomically creates/deploys
each ready Action. A failed build can leave ordinary data applied; retry the
seed. Legacy `Apply` rejects Action-bearing seeds.

Memory, SQLite, PostgreSQL, MySQL and gRPC storage support Actions. Plugins
must advertise Actions capability **3**; older plugins refuse startup.
Upgrade all plugin writers before running this server. Deleting a tenant
removes its stored Actions, artifacts, executions, states and binding markers.
Deleting an Action retains shared build artifacts until tenant deletion.
Deploy CLI round trips cover Actions/triggers in YAML and directory formats
with generated/preserved credentials and secret keyword replacements;
exported secret values are never required. Database connection migration is
excluded from that demonstrated matrix.

## Signup, password and email triggers

| Trigger | Handler | When it runs | API members |
|---|---|---|---|
| `pre-user-registration` | `onExecutePreUserRegistration` | Before database or legacy custom-DB signup creates a user, including hosted and native passkey signups | `access.deny`, `validation.error`, metadata setters, cache |
| `post-user-registration` | `onExecutePostUserRegistration` | Queued with the new signup user, including passkey signups | Cache |
| `post-change-password` | `onExecutePostChangePassword` | Queued with a hosted reset, a Management password PATCH or a My Account password change | Cache |
| `password-reset-post-challenge` | `onExecutePostChallenge`, `onContinuePostChallenge` | Before the hosted new-password form | Deny, redirect, cache, `transaction.setResultUrl`, `authentication.challengeWith` and `challengeWithAny`, `prompt.render` |
| `custom-email-provider` | `onExecuteCustomEmailProvider` | Queued instead of a provider transport when `custom` is enabled | Cache, `notification.retry`, `notification.drop` |

Pre-registration receives the submitted profile without a user ID or password.
Metadata setters merge validated metadata into the user insert. For a legacy
custom database, `user_metadata` goes to the create script and `app_metadata`
remains on the local user. Deny and validation stop signup before any insert or
create script. Database signup returns HTTP 400 `ExtensibilityError`; deny uses
`extensibility_error` and the supplied user message, while validation uses its
code. Hosted signup displays the escaped message. Throws, timeouts and
unsupported calls fail closed with a generic error and execution reference.
Management user creation and bulk import do not run registration triggers.

Post-change events include `last_password_reset`, recorded with the local
password change. A custom-DB script reporting no change queues no job. Bulk
import and password-hash migration do not fire this trigger. New events omit
password-like request fields and unavailable geo/security/authentication data.
These firing/error defaults are local D-0054 choices where live upstream
observation was unavailable.

Opening a valid reset ticket runs its challenge before showing the password
form. A completed pass and optional result URL are saved on the ticket; any
browser holding that bearer ticket then skips the challenge. Deny/error leaves
the ticket unpassed and unused; reopening tries again. POST checks current
bindings and refuses an unpassed ticket, including bindings added after the
form loaded. With no bindings the existing reset flow applies.

Reset redirects resume through `/continue` on the original origin. State is
single-use and bound to tenant, ticket hash, page-cookie hash and origin rather
than a login session. `transaction.setResultUrl(url, {query})` overrides the
post-reset destination; only absolute HTTPS or HTTP localhost is accepted.
`authentication.challengeWith` and `challengeWithAny` ask for a second factor
before the reset ([MFA](mfa.md#actions)). `api.prompt.render` shows a form, then the Action
resumes in `onContinuePostChallenge` with `event.prompt` (Plan 38b, see
[Forms and Flows](forms-and-flows.md)). A passing challenge does not consume the
ticket; a later reset attempt retains the existing ticket-consumption rules.

## Durable jobs and custom email

Non-blocking triggers snapshot bound Action versions, module versions and the
event into an encrypted job in the same local transaction as the user/password
change or email hand-off. No runner executes before commit. Jobs survive server
restarts and can be claimed by any server sharing the store and master key.
Workers claim one due job with a 60-second lease. Normally a job runs once;
a worker crash or expired lease can cause another run, so external side effects
must tolerate this at-least-once case.

Post-registration/password jobs do not retry. Failure leaves an execution record
and an operator log with its execution ID, without undoing the successful user
operation. Custom-email Actions finish as sent unless they request retry/drop.
Only the final notification call counts; reasons truncate to 1024 characters.
Retry and uncaught errors/timeouts schedule at 30 seconds, 1, 2, 4 and 8 minutes,
then fail after five retries. Drop is terminal, even if a later Action in the
same attempt fails. An attempt in which an Action completed without asking to
retry is never retried, because a retry would run that Action (and send the
email) again; such a job is marked failed. A job envelope that cannot open is
failed at once. Terminal jobs and executions
expire after ten days. The console links an execution to its persisted job ID
and attempt number through the operator-only local endpoint
`GET /api/system/tenants/{tenant}/actions/executions/{id}/attempt` (204 for
a non-job execution). This metadata is separate from the Auth0-compatible
execution response; it does not claim a current queue status or future retry
count. The pending cap is 10,000 jobs per tenant: registration
and password changes still succeed with a logged drop; email send reports a
provider failure.

Configure an enabled `custom` email provider and bind an Action to
`custom-email-provider`. As in Auth0, at most one Action can be bound to this
trigger; a second binding is refused with 400 by the Management API, the seed
and the console. There is no provider-transport fallback when that
provider is enabled, and missing bindings are a provider configuration error.
The Action receives rendered `event.notification` from/to/subject/html/text,
locale and message type. The type is the template's name, such as
`verify_email`, `reset_email`, `welcome_email`, `blocked_account`,
`stolen_credentials`, `mfa_oob_code`, `enrollment_email`, `user_invitation` or
`async_approval`; a test send uses
`try_provider_configuration_email`. Ordinary send returns after enqueue, not
after external delivery. Test send waits for the first attempt and queues no
job. A disabled provider keeps the configured server mailer fallback.

## Actions Modules

Create reusable modules through `/api/v2/actions/modules` or the console.
Saving changes the draft and queues its dependency build. Publishing requires
a built draft and creates an immutable numbered version; unchanged publish is
409, an unbuilt draft is 400, version-limit and in-use deletion are 412.
Rollback copies a published version into the draft without publishing it.
PATCH secrets replaces the whole list; values are write-only and encrypted.
Module names are immutable and unique among visible modules in a tenant.
The optional `api_version` input is accepted as opaque compatibility metadata
without runtime effect; the execution runtime remains `node22`.

```js
// Module named greetings
module.exports.greet = name => `${actions.secrets.PREFIX} ${name}`;
// Importing Action, referencing an exact published module version
const greetings = require('actions:greetings');
```

Each module has its own VM context, npm dependency tree and `actions.secrets`,
and cannot require another `actions:*` module. The VM context separates
secrets by convention only. It is not a security boundary. Action code,
module code and npm dependencies of one tenant share that tenant's Node
process, and code can reach the process's host realm (for example through
`console`, `process`, `Buffer`, `require` or Node built-ins). From there it can
read other Actions' and modules' secrets in the same tenant. Treat every
Action, module and dependency in a tenant as one trust domain (D-0054). Known
Action and module secrets are masked in captured logs. Module objects are
evaluated once per importing Action version and module version; they are not
shared across Actions. The tenant process remains the trust boundary described
above: no server environment variables, no other tenant's processes, and file
reads limited to the runner and that tenant's build root.

Action references accept `{module_id, module_version_id}` or
`{module_name, module_version_number}` and return both pairs. Deploy freezes
them: republishing a module does not upgrade existing Action versions or queued
jobs. Delete is refused while a draft or currently deployed Action references
the module. Older Action versions/jobs retain hidden immutable tombstones after
delete, so their pinned runs continue. Tombstones purge when their last pin is
removed. A recreated name receives a new ID.

Local limits: 100 modules per tenant, 100 versions per module, 10 modules per
Action; module name 255 Unicode characters, source 65,536 characters and secret
value 4096 bytes. These limits and the queue defaults are D-0054 choices.
Seed modules publish before Actions resolve references by name/number; ownership
is create-only, like seeded Actions. The pinned Deploy CLI supports modules in
YAML and directory exports; see the implementation record for demonstrated
matrix coverage and limitations. Its staged secret restoration can publish
additional equivalent module versions at the destination. Migration comparison
therefore ignores the module's latest-publication counter while checking exact
Action version pins, source code and the imported private-secret runtime claim.

Password-hash migration and identifier/credential validation triggers remain
deferred.

## Custom token exchange

The `custom-token-exchange` trigger (version `v1`, handler
`onExecuteCustomTokenExchange`) is blocking. It runs when an application
presents the RFC 8693 token-exchange grant with a `subject_token_type` that a
token exchange profile binds to the Action; post-login Actions run after it.
The grant, profiles and setup are in [Custom token exchange](token-exchange.md);
this section lists what the Action sees.

A profile binds exactly one Action, and the Action must be deployed with this
trigger. An Action cannot be deleted while a profile binds it. Bindings in the
trigger flow are not used: the profile decides which Action runs.

| Event member | Notes |
|---|---|
| `client`, `tenant.id`, `secrets`, `request` | `request.body` is empty |
| `organization` | When an `organization` is requested and valid |
| `resource_server.identifier` | The requested audience |
| `transaction` | `subject_token`, `subject_token_type`, `actor_token`, `actor_token_type`, `actor_token_user` (only for an unexpired ID token this tenant signed for one of its applications), `requested_scopes`, `requested_token_type` |

| API member | Behavior |
|---|---|
| `access.deny(code, reason)` | Fail the exchange with that code; a code containing a secret value is refused |
| `access.rejectInvalidSubjectToken(reason)` | `invalid_request`, and one count against the suspicious-IP budget |
| `authentication.setUserById`, `setUserByConnection` | Select the user; exactly one call is required |
| `authentication.setOrganization`, `setActor` | Select the organization; add an `act` claim |
| `user.setAppMetadata`, `user.setUserMetadata` | Batch validated metadata patches |
| `cache.get`, `set`, `delete` | Best-effort cache, as elsewhere |

Unsupported: `api.transaction.setMetadata` and `event.transaction.metadata`
(Early Access upstream) fail as unknown members. Every other API fails
closed, as in the other triggers. The event's protocol in later post-login
Actions is `oauth2-token-exchange`.

## Event-stream destination

An `event-stream` Action receives the CloudEvent as `event.message`, with
`event.secrets` and `api.cache`, through `exports.onExecuteEventStream`. Returning
succeeds; throwing causes stream retries and, after exhaustion, a failed delivery
that the operator can redeliver after repairing and deploying the Action. Runs
use the durable queue and appear in Actions execution logs. Each attempt uses a
bounded isolated Node process; globals do not persist, while `api.cache` does.
See [Event streams](event-streams.md) for the ten-second delivery budget and
failure recovery.

## Session and refresh-token effects (Actions III)

Post-login exposes `api.session.revoke(reason, {preserveRefreshTokens})`,
`setExpiresAt(milliseconds)`, `setIdleExpiresAt(milliseconds)`,
`setCookieMode('persistent'|'non-persistent')`, `setMetadata(key,value)`,
`deleteMetadata(key)` and `evictMetadata()`.
Revocation stops the flow with `access_denied`, ends the session and queues
back-channel logout; refresh families end too unless explicitly preserved.
Later Actions do not run after revocation. Expiry setters only shorten the
current absolute/idle limits and never exceed tenant policy. An ephemeral
cookie has no Expires attribute. Metadata calls apply in call order, with at
most 25 keys and string keys/values of at most 255 characters per Plan 48.
Metadata values and token contents are never recorded as effect diagnostics.

On refresh exchanges `api.refreshToken` exposes the same expiry and metadata
methods, plus `revoke(reason)`. Revocation ends the family with `invalid_grant`;
online tokens also end their session. Outside refresh exchanges the object
is undefined. The event contains public IDs, client/user/session IDs, device
information, resource-server scopes, rotation/access mode, timestamps and
metadata, never the refresh-token value or hash. Offline refreshes also expose
a live original session when one still exists.

`api.authentication.setPrimaryUser(id)` requests linking into an existing,
unblocked primary in the same tenant. The browser session keeps its ID/cookie
and moves to the primary; codes and tokens carry the primary subject. The
secondary must have one identity; absent/self/blocked primaries, an already
linked secondary and duplicate identities are refused. Other Actions in the
flow still see the original user. Token grants refuse linking with
`access_denied`. A concurrent losing login is refused; see D-0190 for its error
mapping. Actions choose whether the evidence for linking is sufficient.

`api.authentication.recordMethod(providerURL)` is available only inside
`onContinuePostLogin`; it accepts an absolute HTTPS URL up to 2048 bytes.
It records the method on the session, includes it in later authentication
method events and adds `mfa` to the ID token's `amr`.

## Event signals and custom claims

`event.authentication.riskAssessment` uses local signals: known devices give
NewDevice `match`/`high`, unknown devices `unknown_device`/`low`; currently
blocked suspicious IPs give UntrustedIP `found_on_deny_list`/`low`, otherwise
`not_found_on_deny_list`/`high`. Tenant allowlists take precedence. Overall
confidence is the lowest non-neutral assessment. ImpossibleTravel and
AgentDetection remain neutral; zeroauthy supplies no GeoIP or bot intelligence.

`event.custom_domain` contains domain and public domain metadata only on a
custom-domain request. `event.security_context.ja3` and `.ja4` default to null.
Operators may set top-level configuration `trusted_ja3_header` and
`trusted_ja4_header` (`ZEROAUTHY_TRUSTED_JA3_HEADER` and
`ZEROAUTHY_TRUSTED_JA4_HEADER`) to headers their terminating proxy overwrites.
Values are bounded to 1024 printable ASCII bytes. Merely sending `X-JA3` does
not enable this feature.

`transaction.linking_id` is random and stable across the flow's Actions and
continuations. A printable `X-Correlation-ID` of at most 64 bytes becomes
`transaction.correlation_id`. Database users expose `last_password_reset`
when known; `user.multifactor` lists enrolled factors using legacy names
(`google-authenticator` for TOTP, `guardian` for phone/push). Session events
include public ID/user/client, cookie mode, device, expiry and activity data.
Delegated actors/session transfers and unavailable ASN fields are omitted.

ID-token custom claims also appear at `/userinfo`, with reserved and existing
standard claims taking precedence. Claims are bounded to 100,000 JSON bytes
per session/client, with a 1,000,000-byte bound on the complete serialized
claims map. Empty replacements remove that client entry. Claims are stored on
the live session and replaced by the latest successful login or refresh flow. A different client sees its own claims only; tokens without a
session, or with an expired or deleted session, have none. This intentionally means older tokens for the same
session/client see the newest flow's claims. Both namespaced and private
claims follow the existing ID-token filter (LR40-6, X9).

## Signup and database script context

Pre-registration sees admitted transient `ulp-` fields in `event.request.body`,
including fields from earlier signup steps. They are not copied into the user,
logs or tokens. Passwords, internal CSRF/state fields and passkey proofs are
excluded. `api.validation.error(code,message)` redisplays the signup page with
the supplied message and retains custom fields.

`api.user.setUserId(id)` overrides the generated database identity during
pre-registration; the normalized subject is `auth0|id`. The ID is a nonempty
string of at most 255 Unicode characters without whitespace. Passwordless and
social identities refuse it; duplicate normalized subjects fail signup.
Legacy external-only databases also refuse an override: the external profile
remains authoritative; local database and import-mode signup paths support it.
The existing tenant-wide subject uniqueness constraint also refuses collisions
across database connections. Bulk imports and Management creates retain their
existing registration-hook bypass.

Custom database connections may enable `options.enable_script_context` (one
way: it cannot be turned off). Scripts declaring the extra parameter receive
a recursively frozen context immediately before callback. It contains only
the validated organization's id, name, display_name and metadata; without an
organization, and for delete scripts, it is empty. Existing callback signatures
continue to work. Declare positional parameters explicitly, for example
`function(email, password, context, callback)`: signature detection uses
JavaScript function arity, so default or rest parameters do not opt a script
into context delivery. Request IP, client ID and language are not part of the
currently documented database-script context (LR40-7).

The execution viewer shows requested effect operation names only. A successful
Action execution records a request; use the enclosing login outcome to confirm
that transactional session changes or linking committed. Persisted console
output is capped after masking; transient Test output keeps its 64 KiB bound.
See [D-0190](compat/decisions.md#d-0190--plan-40-actions-iii-2026-11-28) and
[the implementation record](superpowers/2026-11-16-plan-40-implementation-record.md).
