# Plan 1 follow-ups

Deferred findings from the Plan 1 reviews (2026-10-13). Items under
"Prerequisites" must be resolved before the named milestone starts.

## Prerequisites

| Before | Item |
|---|---|
| Management API (sub-project 3) | Tenants created at runtime need `keys.Manager.Ensure`; domains must be normalized with `tenant.NormalizeHost` and must not fall under `server.base_domain`. |
| Management API (sub-project 3) | Use a pinned auth0-cli as a black-box E2E client against zeroauthy, and run the same commands against the maintainer's own Auth0 tenant to compare behavior (CLEAN_ROOM.md, "Behavior testing against the maintainer's own tenant"). Record differences as observation notes or fact-only assertions. Its MIT source may be read (CLEAN_ROOM.md, "Open-source Auth0 code"); confirm anything learned only from it before building. |

## Nice to have

- `oauth`: verify errors are logged as "bad secret" (log `secrets.Verify` errors separately); unknown-client timing differs from known-client; no-store not asserted on every error case; no nil-`Minter` guard.
- `keys`: signer cache never evicts revoked keys; tests index keys by position; missing tamper / wrong-master / version / concurrent-Sign tests.
- `config`: `MasterKey` would leak if the config struct were ever logged with `%+v` (it is not today).
- `seed`: `Load` and update paths untested.
- `tests/e2e/run-m3.sh`: port 8443 hardcoded in three files.
- Spec §1.2 item 3 sub-bullets still name node-auth0 methods.

## Plan 2 follow-ups

| Before | Item |
|---|---|
| Multi-instance deployments | **Closed in Plan 19:** password-login counters are shared in the store. Device and general rate limits remain open. |
| Large tenants | CORS origin checks list all clients per cross-origin request; index origins. |
| Hosted login (spec §7) | Template override directory. Imported bcrypt verification and upgrade closed in Plan 18. |

## Plan 2 deferred review findings

- **Closed in Plan 19:** password-login counters and bounded expiry cleanup use shared storage.
- CORS: OPTIONS/CORS are not in the OpenAPI contract.
- Untested branches: fragment/form_post error delivery; `Resume` re-validation failure; public client without PKCE; deleted audience; default ID token lifetime; `auth_time` value; store-error throttle refund; signup error re-render CSP.

## Plan 3 follow-ups

| Before | Item |
|---|---|
| Multi-instance deployments | The sweeper runs in every `serve` process; harmless (deletes are idempotent) but redundant. |

## Plan 3 deferred review findings

- `sweepLoop` is untested and not awaited on shutdown; SQL drivers must honour context cancellation in `DeleteExpired`.
- No test for sweep error aggregation.
- `session.Manager.AddClient` returns `ErrNotFound` when a logout races `/authorize`: a 500 and no code, which fails safe.
- `RefreshTokens.Rotate` checks for a conflict before checking for reuse, so a malformed successor skips reuse revocation; only a caller bug can reach this.
- The `form_post` check uses a case-sensitive `https://` prefix; this fails closed.
- Seed validation does not tie the `refresh_token` policy to the `refresh_token` grant type.
- `newRefreshToken` reads its own clock rather than the grant's `now`.
- `refreshLifetimes` and the idle clamp have no direct unit tests; the seed accepts an `idle_token_lifetime` above the 31557600 default when `token_lifetime` is 0, and the value is then silently capped.
- Refresh tests: no deleted-user case; the leeway test does not assert the second successor's family or its revocation; test setup discards errors; the "family revoked" log line also fires on the already-revoked race.
- The refresh grant does not re-check `allow_offline_access`, so tokens survive the API disabling offline access; undecided.
- Revoked tokens that never expire are never purged; the memory store's hash lookups scan all tokens under the write lock.
- Revoke tests: no `OPTIONS /oauth/revoke` CORS test.
- Repeated query parameters on the logout endpoints get a JSON 400 from the generated wrapper rather than the HTML error page.
- A single `za_logout` confirmation cookie per browser means two tabs confirming at once fail closed.
- `idTokenHint` accepts any tenant-signed single-audience JWT, including an access token; harmless, but token type is not checked.
- The logout confirmation page has no "stay logged in" action.
- `/oidc/logout` tests do not cover a hint with multiple `aud` values, a GET carrying `confirm=yes`, or a confirmed POST after the session is gone.
- Flow test gaps: it does not check that logout leaves refresh tokens valid; it does not drive `/oidc/logout` through `server.New`; revoke asserts only the status code; there is an unchecked type assertion.
- The nextjs E2E uses `AUTH0_DOMAIN=https://localhost:8443` with `allowInsecureRequests` because the SDK rejects a domain with a port or localhost; the documented production setup (port 443 with a real hostname) is not exercised.
- A code replayed mid-exchange without `offline_access` still returns the first exchange's access and ID tokens (JWTs are not revocable); the `ReplayedAt` re-check runs only when a refresh token is issued.
- The `server_error` branch for a failed `AuthCodes().Get` after the refresh token is stored has no test.

## Plan 4 follow-ups

- `PUT /prompts/{prompt}/custom-text/{language}` and `GET /prompts/{prompt}/custom-text/{language}` are planned for sub-project 3; storage is ready.
- RTL layout needs a visual review once an RTL catalog exists.
- Email templates must use the catalog in milestone 6.

## Plan 4 deferred review findings

- No tests for Accept-Language q ties, or for a key-specific variable (such as `${min}`) used in an override of a different key.
- `i18n.New` iterates custom-text languages in map order, so if duplicates that differ only by case ever bypassed validation, the winner would be arbitrary.
- Invalid `enabled_locales` also produce noisy duplicate errors from custom-text validation.
- No re-apply test for the seed's locale and custom-text update branch.
- The catalog test treats "used" as "present in keys.go", and keys written in template pipeline form are invisible to its regex.
- `login.load` does not log non-NotFound errors from `Clients().Get`.
- The custom-text escape test lacks a positive assertion that the escaped text is present.
- No negative test for a bad `state` combined with `ui_locales`.
- The POST no-connection localization test lacks a status assertion.
- `load`'s `(flow, err)` contract (flow returned alongside errNoConnection) is documented only by an inline comment.
- The store-error `fail` paths in the login package have no dedicated test.
- `${clientName}` renders empty on the logout and error pages.
- Languages are matched only exactly or by base language; there is no `zh-TW` → `zh-Hant` style matching.
- The password-policy alias (`signup.signup.password-policy-not-conformant`) is not variable-checked; a value made only of unknown variables renders an empty alert. Fall back to the specific key when the rendered alias is blank.
- The strict-key check for the `zeroauthy` prompt is case-sensitive, so `Zeroauthy`/`ZEROAUTHY` typos are accepted and ignored.

## Plan 5 follow-ups

- Email verification emails. **Closed in Plan 17** (signup and user creation send the verification email; `/u/email-verification` consumes the ticket).
- MFA (`mfa_required`).
- **Closed in Plan 19:** configured range/file breach checks. Plan 21 adds user blocked-account and stolen-credential notices; administrator notices and email unblock links remain deferred.
- The `organization` parameter on `change_password`.
- **Closed in Plan 19:** reset-email sends share the store-backed three/hour budget.

## Plan 5 deferred review findings

- Access tokens issued before a reset stay valid until they expire (stateless JWT).
- **Fixed in Plan 17 Task 11 (`fix: user version closes the reset, block and import-login races`):** a password grant that verified the old password just before a reset could still mint a refresh token after `RevokeByUser`. Grants now mint inside a transaction that re-reads the user and refuses a changed `Version`.
- SMTP implicit TLS (port 465) is not supported.
- Background reset sends are untracked goroutines; sends in flight at shutdown are lost (documented in D-0018/D-0019).
- No storetest mutates a returned ticket's `UsedAt` to prove the driver returns a copy; memory `cloneJSON` shares non-JSON container types.
- Email tests lack coverage of dir-driver file modes, credential withholding on non-TLS non-localhost SMTP, and the STARTTLS success path; `TestBodyCRLFNotDoubled` is vacuous (the old bug shows as a doubled blank line, not `\r\r`).
- SMTP accepts a username without a password, does not honour context cancellation after dialing, and the dir driver does not tighten permissions on an existing directory.
- Password grants call `RecordLogin` before the audience check, look up the identifier twice, and duplicate the code grant's refresh-token issuance block.
- Password grants lack edge tests: realm not enabled for the client, no default directory, non-database connection, `offline_access` without the refresh grant; `auth0-forwarded-for` is described only in prose, not as an OpenAPI header parameter.
- `SignupFormRequest` duplicates the `SignupRequest` schema; `parseBody` has a redundant `dec.More()` check; no test for `picture` rune counting.
- `change_password` lacks tests for a non-database connection and for the detached send context; import grouping in `server_test.go`; `KeyEmailResetSubject` placement in `keys.go`.
- E2E: the node reset-email check does not assert the recipient or link; the auth-js `signUp` result is unasserted; the browser reset spec uses an opaque `match()[0]`, is not retry-safe, and picks the newest email by mtime.

## Plan 6 follow-ups

- MariaDB support (it lacks the `utf8mb4_0900_bin` collation that MySQL 8.0.17+ provides).
- Down-migrations; today migrations only move forward.
- **Closed in Plan 19:** login and reset-email limits use shared storage.
- MySQL stores several user-supplied values in `VARCHAR(255)` columns (wider or `TEXT` elsewhere), so a longer value fails only on MySQL. Email addresses are now capped at 254 bytes (D-0020); add validation-layer length limits for the rest so every driver accepts the same values: `resource_servers.identifier` and `client_grants.audience` (`TEXT` on SQLite and PostgreSQL), the seed's `client_id`, connection names and tenant names.
- Tenant reads (`Tenants().Get`/`GetByName`/`GetByDomain` and `List`) take separate statements for the tenant rows and their domains, outside a transaction, so a read concurrent with `Update` can see the new row with the old domains (a torn read).
- `storetest.Suites` and `RunSuites` are unused in the repository since the SQL drivers run the full suite; keep them for plugin authors bringing suites up one at a time, or unexport them.
- Concurrent `SigningKeys.Rotate` calls for a tenant that does not exist are not serialized (the lock is the tenant row); acceptable because keys are only rotated for existing tenants.

## Plan 7 follow-ups

- Automatic plugin restart with backoff; today a plugin crash fails storage calls until the server restarts.
- Binary checksum pinning for plugins (go-plugin `SecureConfig`).
- Plugin-side schema migration hooks (plugins are not `storage.Migrator`s).
- A reference plugin in a language other than Go.
- A closed plugin client reports `context.Canceled` for calls made after `Close`; a dedicated "store closed" error would be clearer.
- Theoretical lost-`BeginTx`-response window: if the response is lost after the plugin registered the transaction, the host cannot name it, so it waits for the idle timer. Client-proposed transaction ids would close it; decide before protocol v1 is frozen.
- Route plugin logs through `slog` instead of go-plugin's stderr logger, so levels and format match the host.
- `storeplugin.Serve` reads the parent pid inside its watcher goroutine; read it synchronously before starting the goroutine so a host that dies during plugin startup is still detected.

## Plan 8 follow-ups

- **Closed in Plan 17:** the callers for the stored `verify`, `delete` and `change_email` scripts exist. `verify` runs when a verification ticket is opened, `delete` on a Management API delete and `change_email` on an email change; `customdb.Client` now exposes them. (The runner `Executor.Execute` could already execute any of the seven scripts.)
- `mfa_factors` in profiles (MFA, sub-project 2).
- Custom signup prompt fields passed to `create` (changelog 2026-04-02, sub-project 2).
- Custom user IDs at signup (changelog 2026-09-17, early access).
- Passkeys on custom databases. Plan 33b offers them only in import mode;
  a custom database without import mode stays open.
- Bcrypt hashes from bulk import.
- An egress allowlist for scripts. Network access is open; operators firewall it.
- Pinning the Node version through a config option; today any Node 22.13 or later is accepted.

## Plan 8 deferred review findings

- **Fixed in Plan 17 Task 11 (`fix: user version closes the reset, block and import-login races`):** a late first import login could overwrite a password hash that a concurrent reset completion just set (it now uses `SetPasswordHashIfEmpty` and checks the password against the hash that won), and two concurrent submits of one reset ticket could both run `change_password` (the ticket is now used before the script runs).
- Import mode: the length check uses the normalized login while the script receives the trimmed form; `profileUser` reads the clock separately from `upsertProfile`; a comment in `importLogin` should say the script can still run for a migrated user reached through a changed login (the local hash wins).
- Legacy mode: usernames from a legacy store must match the local username pattern; a legacy sign-up that lands on a locally blocked user returns a bare `ErrUserBlocked` (a 500); a `ValidationError` with an empty message renders a doubled period.
- Scripts that hang or crash the runner are refunded: per tenant, up to 64 concurrent attempts per 20 s, immediately for a runner crash; cancelled requests are refunded while the script keeps running. Suggested fix: count cancellations and timeouts against the IP throttle only.
- Runner hardening left open (D-0022 addendum): Buffers are not bounded by `max_memory_mb`; `os.hostname`, `userInfo` and `networkInterfaces` are readable; per-process script caches and console output are unbounded and unthrottled; a script can forge response and log lines within its own tenant; the compile cache ignores the script name on the fallback path and fallback globals are shared; a last stderr line without a newline is dropped at EOF; `PDEATHSIG` is tied to the forking OS thread; a cancelled request holds its concurrency slot until the 20 s limit.
- The `require` denylist can be bypassed through `process.getBuiltinModule`; only `--permission` is a control, and it must not be described as one.
- Minors: the seed does not require `get_user`/`create`/`change_password` on legacy connections (runtime-only failure); store plugins built before proto fields 10-14/18 drop them (fails closed); `pkg/store.ScriptNames` is an exported mutable slice; script failures are logged twice; client disconnects are logged at Error.
- The seed re-seals the configuration and updates the connection on every apply, even when nothing changed.
- Test gaps: `Apply` with no wrapper plus a configuration (the error must not leak the value); exact boundary accepts (102400 bytes, 64 keys, 4096 bytes) and the config checks for an empty `node` and `idle_timeout <= 0`; `TestRunnerRequireAllowlist` accepts any error kind; `process._linkedBinding` is not probed by the isolation test; `TestImportConcurrentFirstLogin` does not assert that the conflict path ran; `TestLatestVersionIsTwo` hard-codes 2.
- Cosmetic: an overlong comment line in `store.proto`; the constant `maxConfigValueBy` should be `maxConfigValueBytes`; the comment on `TestRunnerEscapedContextStillIsolated` overstates what it proves; a last stderr line without a newline.
- E2E (m9): `LEGACY_PORT` is used throughout `run-m3.sh` but stays 8099, because `seed.yaml`, `m9-custom-db.mjs` and `m9-import.spec.mjs` hard-code it; the spec cannot be re-run against the same server; a missing legacy-store field prints "undefined"; the 409 check does not isolate the `get_user` path.

## Plan 9 follow-ups

- Organizations: `third_party_client_access` and consent per organization.
- `default_for: third_party_clients` default permissions, which arrive with dynamic client registration.
- `allow_all_scopes` and `authorization_details_types` on client grants.
- RBAC and its intersection with granted scopes.
- `/api/v2/grants` and `/api/v2/client-grants`, and revoking refresh tokens when a grant is deleted (sub-project 3).
- The `tpc_` client ID prefix for generated strict client IDs (sub-project 3).
- Device flow (`/activate`, which will reuse the consent page) and PAR, which strict clients reject (Plans 10 and 11).
- Auth0 stored a user grant for a first-party client after a login that showed no screen (observation check 1). zeroauthy stores grants only on accepted consent (D-0026); revisit once the grants Management API exists. **Closed in Plan 17 (U9):** Auth0 stores the grant in this case and so does zeroauthy.
- Re-check the Management API defaults (O1) with a machine (client-credentials) login of auth0-cli; the observations used a user login. **Closed in Plan 17 (O1):** a client-credentials login gives the same defaults.

## Plan 9 deferred review findings

- Storage: `UserGrants.Upsert` inside an outer transaction cannot recover from a PostgreSQL unique violation (nothing calls it inside a transaction today). The MySQL `grant_key` column joins its parts with a newline, so identifiers containing newlines could collide. `TestMigration0003Defaults` does not check the tenant and connection defaults or the uniqueness constraint after migration.
- Plugin protocol: no test covers the server mapping an empty `subject_type` to `client` (a host from before Plan 9). The signing-keys section banner in `client_repos.go` lost its title.
- Seed: `TestApplyRefusesPartyChange` covers only first-party to third-party; a security-mode change, the reverse flip and re-applying a tenant flag are untested.
- Decision table (`internal/access`): no rows cover partial user-grant coverage, an empty `ThirdPartySecurityMode`, an unknown policy, a permissive client with a grant, client credentials under a stored `allow_all`, `prompt=none` with a screen shown, or empty scopes; the O4 expectations are derived from the constant rather than written as literals. `ShowErrorPage` redirects for an unknown `RedirectionPolicy` string (unreachable, because the seed validates it). `Decide` always passes `offline_access` through and relies on callers to gate it (`userScopes`, `offlineAllowed`); confirm this in a review of the token handlers.
- Hosted login: protected error pages are all titled "access denied"; map the error code to a title key. `TestThirdPartySessionOnNonDomainConnectionLogsInAgain` does not tell old logic from new, the protected-page tests do not assert the description, and no login test covers domain-connection resolution for a third-party client. `ConsentView` sets `Confirmation` when nothing at all is needed. The scope-merge test requests the same scope twice (weak), and there is no `max_age` re-check test for the consent page.
- Domain connections: `/dbconnections/signup`, `/dbconnections/change_password` and the password grant still check `enabled_clients` directly, so a third-party client on a domain connection is refused there. Auth0's behaviour is unknown; decide before the Management API.
- Consent page: `postedFlow` now checks the CSRF token before the connection (an order change), and `TestConsentDeclineProtected`, `TestConsentWrongCookie` and the grant-absence check use weak assertions (any error passes).
- Token endpoint: the client-credentials path repeats the client-grant lookup instead of calling `h.decide`; the `partner` fixture is unused; `TestRefreshGrantRechecksPolicy` needs a comment on rotation; `TestClientCredentialsDenyAll` does not assert the description; the `store` import in `token_test.go` sits in the standard-library group.
- E2E (m10): the decline assertion cannot fail (the URL `/u/consent` with the main element visible is also true of the consent page); assert the error text, a 400 and no callback. The confirmation check only counts `ul.scopes` items (zero); add a positive assertion. `blackbox-clients.md` lists node-auth0 under m10 although its check runs in m3. The suite uses fixed port 3001, does not await `server.close` and leaves its `framenavigated` listener attached. Run evidence is a summary only.

## Plan 10 follow-ups

- `private_key_jwt` client authentication, with the 2025-10-10 changelog item (issuer string as the assertion `aud`).
- JAR: signed `request` objects at `/authorize` and in PAR; the client's `signed_request_object` settings.
- RAR: `authorization_details` and the resource server's `authorization_details` types.
- mTLS client authentication and `mtls_endpoint_aliases`.
- PAR for public clients (Auth0 does not support it today).
- Actions access to `ext-*` parameters (sub-project 2).
- A general Authentication API rate limiter covering `/oauth/par` (zeroauthy has per-identity throttles only).
- The `iss` authorization response parameter (RFC 9207), which Auth0 sends (tenant setting `authorization_response_iss_parameter_supported`; observations/par.md).
- Repeated query parameters on `/authorize` get a JSON 400 from the generated wrapper (existing item; it also applies to `request_uri`).

## Plan 11 follow-ups

- A sample Android TV app: the Android Studio TV emulator reaching zeroauthy at `10.0.2.2`, then a sideloaded Fire TV.
- `auth0-cli` as a device-flow client. It hardcodes `auth0.auth0.com`, its client ID and issuer, so testing it needs that host mapped to zeroauthy in a container with a trusted test certificate.
- Management API for `device_flow` (sub-project 3). Tenant log events `fdeaz`, `fdeac`, `fdecc`, `fede`, `sede`. Actions/Rules `oauth2-device-code` protocol.
- An Authentication API rate limiter covering `/oauth/device/code`, and throttle state shared across instances.
- Running `m10-device` with `E2E_IN_CONTAINER=1` (it needs podman on the host to start the .NET client).
- OpenID Foundation certification: a local dry run of the open-source OIDF conformance suite against zeroauthy (Basic OP, Config OP, Form Post OP and RP-initiated logout; not Implicit, Hybrid or Dynamic, which zeroauthy lacks), then a fee-waiver request to certification@oidf.org under https://openid.net/certification/open-source-project-certification-policy/ (decided case by case; maintainers must not be paid by an employer for the project). Any Auth0-copied behaviour that fails a spec test becomes a parity-versus-spec decision for the maintainer. Planned as its own plan after Plan 11.

## Plan 11 deferred review findings

- Storage: `DeviceCodes.Decide` does not validate `dec.Status` (callers pass only approved or denied). The memory driver looks user codes up by scanning. The SQL `Poll` returns full-precision times while the stored values are microseconds. No 4→5 upgrade test checks the new tenant columns' `''` default. The gRPC client does not validate a decoded `DeviceCode.status`, and no gRPC-level test covers `Decide` returning the record with `ErrAlreadyUsed` or an unknown poll outcome over the wire.
- User codes and seed: the default-mask logic in seed validation duplicates `devicecode.Settings`. A strict third-party device client gets several overlapping errors. `devicecode.Normalize` keeps any Unicode letter or digit; restricting it to ASCII `A-Z0-9` would avoid surprises such as full-width digits or `ß` becoming `SS`.
- `/oauth/device/code`: any `Authorization` header gives `403 unauthorized_client` (inferred, not observed). `TestDiscoveryDeviceEndpoint` only calls `TestDiscovery`. The stored `UserCodeHash` is only checked to differ from the plaintext. The no-default-audience branch is untested.
- Device grant: a non-rotating device refresh token is untested, and so is the deleted-user case (it shares the blocked-user path).
- Access and authz: `TestDecideDeviceDenyAll` cannot tell `codeAuthorizeDenied` from `codeTokenDenied` (both `invalid_request`). `Decide` on the device code does not recheck expiry after `validateFlow`, leaving a window of milliseconds. A device consent that fails on a server error ends the transaction, so the user starts again.
- Throttle: under concurrent requests from one IP bucket, a `Refund` can lift a lockout that a parallel miss just set, letting one extra miss through per race. The `ClientIP` value from a trusted `X-Forwarded-For` that carries a port or brackets does not parse, so it is keyed raw rather than by /64.
- E2E (`m10-device`): the spec pins `interval` and `expires_in`. A failed .NET build does not print the server logs. The container-branch skip message always prints. The wrong-codes test uses 6 of the 10 per-IP misses. The `za-e2e-device-` cleanup filter applies to the whole host. The `afterAll` `podman rm` has no timeout.

## Plan 12 follow-ups

- Release pipeline: a conformance gate (`make conformance` must exit 0) as the last milestone, after the management UI.
- A `client_secret_post` variant run of Basic and Form Post (the certification runs use `client_secret_basic`).
- Future profiles once the features exist: Implicit and Hybrid, Dynamic OP (client registration), front-channel and back-channel logout.
- Recertify when the suite or zeroauthy changes significantly.
- Request objects (JAR), together with `private_key_jwt` client authentication. Until then `request` is refused with `request_not_supported` (D-0035).
- The extra `profile` attributes (`website`, `zoneinfo`, `birthdate`, and so on); accepted warning in `oidcc-scope-profile` (D-0036).
- The `claims` request parameter; accepted warning in `oidcc-claims-essential`.
- `acr` and `acr_values`; accepted warning in `oidcc-ensure-request-with-acr-values-succeeds`.
- The `address` and `phone` scopes and claims; accepted skips of `oidcc-scope-address`, `-phone` and `-all`.
- `run.sh` robustness: apply the expected-file filtering earlier (before the suite starts), and make the `PLANS` input safe against newlines.

## Plan 13 follow-ups

- **Slices 2–6** of the Management API and console (design §2): APIs and client grants, connections (including enabling applications on them: an application created in the console or through the API is enabled on no connection until slice 3), users with import and forced reset, tenant settings with an `auth0-deploy-cli` round trip, social connections.
- **Pushed down the road** (design §2), each needing its own design: passwordless and phone reset, organizations and RBAC, MFA, branding and email-template editors, custom domains, logs and log streams, event streams, Actions and Forms, enterprise connections, the marketplace and integration catalogues.
- **Per-tenant admins:** operators carry a tenant list already (`["*"]` today); the system API cannot set it yet, and tenant-scoped operator tokens need a design.
- **Store-level client pagination and filtering:** `GET /api/v2/clients` pages in memory over `Clients.List`; users (slice 4) need it in the store. **Closed in Plan 17:** `Clients.List` filters and pages in the store.
- **Keeping client IDs and secrets on migration (D-0039):** Plan 20 implements an offline fresh-target credential bootstrap and matching rerun preflight. Local YAML/directory generated/preserved-ID import, repeat-import and runtime credential checks pass. Upstream Auth0 export parity remains unverified.
- **Client fields** accepted and ignored today (`description`, `client_metadata`, `logo_uri`, organizations and others, D-0039) could be stored and returned.
- **Rate-limit headers** on the Management API once a limiter exists.
- **Tenant log** for Management API writes; they go to the server log today.
- **Console:** translations beyond English; a Playwright accessibility audit (axe); `auth0 login` (device flow) against zeroauthy needs Auth0's host mapped and stays a follow-up.
- **E2E:** m13-console cannot reach `cli.e2e.test` from the browser, so it switches to the system tenant.

## Plan 14 follow-ups

- **SQL suite and conformance:** the cloud session ran the Postgres suite for migrations 0010 to 0012 (from installed binaries) but not MySQL, and could not run `make conformance` (no container runtime). Run `scripts/test-sql.sh` and `make conformance` where containers exist.
- **Store plugins:** the `ResourceServers.Delete` cascade (client grants, user grants, refresh tokens for the audience) is part of the store contract; third-party store plugins must implement it.
- **System API name (D-0041):** Plan 20 renames only the known built-in API to `Auth0 Management API`, checks for user API name collisions before export/bootstrap, and records the finite exclusion. Local preflight collision checks and pinned CLI round trips pass for the supported families; upstream observations remain unavailable.
- **Signing algorithms:** `HS256` and `PS256` (and `signing_secret`) are not supported.
- **Fields accepted but inert:** the organization, rich authorization, `consent_policy`, `proof_of_possession` and `token_encryption` fields; `token_lifetime_for_web`.
- **Connections** for new applications: still slice 3; a console-created application logs no user in until then.
- **E2E environment:** the browser specs need `E2E_CHROMIUM` (path to a Chromium) in a container without Playwright's own. `scripts/test-sql.sh` (now with `ZEROAUTHY_TEST_PG_PORT` and `ZEROAUTHY_TEST_MYSQL_PORT`) and the podman branch of `m10-device` were not run in the cloud session.

## Next: Plan 15 kickoff (slice 3, connections)

Notes for the session that writes Plan 15 (design §2 slice 3: `/api/v2/connections`, the database connection and its settings, enabling clients, the custom-DB options). Slices 2–6 get a short design before their plan (design §9), so start with superpowers brainstorming, then writing-plans, in the format of Plans 13 and 14.

- **Observation (CLEAN_ROOM.md):** the observer M2M application on the maintainer's dev tenant already holds the connection scopes (`read/create/update/delete:connections`, `read/update:connections_options`, `read:connections_keys`) and `read/update:tenant_settings`, and its credentials are the `OBS_AUTH0_*` environment secrets, so the observation task can run with option A as in Plan 14. Pace requests (a burst gave `429`), restore anything changed, and keep the observer session separate from the implementers.
- **Black-box client:** `auth0-cli` v1.37.0 has `connections list/show/create/update/delete` and `connections enabled-clients show/update`; the E2E should cover them as m13/m14 do, plus `auth0 api` for anything those commands do not reach.
- **Starting points:** `internal/store` connections and enabled clients, the seed's connection rules (`internal/seed/validate.go`), custom databases (Plan 8, D-0022), consent and domain connections (Plan 9), the console's application detail (an application is enabled on no connection until this slice).
- **Open maintainer decisions carried over:** the system API name (D-0041), `HS256`/`PS256` support.

## Plan 15 follow-ups

- **SQL suite and conformance:** the cloud session ran the Postgres suite for the connection migrations but not MySQL, and could not run `make conformance` (no container runtime). Run `scripts/test-sql.sh` and `make conformance` where containers exist.
- **Stored, not enforced** (D-0042): `authentication_methods` and `passkey_options` (enforced for passkeys since Plan 33b when their prerequisites hold; `password.api_behavior` and `signup_behavior` stay stored only, LR33b-3), `attributes` and `precedence`, `mfa`, `disable_self_service_change_password`, `non_persistent_attrs`, `display_name`, `show_as_button`, `metadata`, `realms` beyond the default, `connected_accounts`, `authentication`, unknown option keys, and `set_user_root_attributes: never_on_login` (behaves as `on_each_login`). Each becomes work when the feature behind it exists (passwordless and passkeys, MFA, attributes, social and enterprise connections).
- **Closed in Plan 19:** `brute_force_protection` gates only the connection's shared brute-force policy; tenant thresholds and independent protection settings are live.
- **Users API (slice 4):** `/api/v2/users` would let the E2E checks confirm that deleting a connection deleted its users through the API instead of through sign-in.
- **Seed vs API rules:** seeded connections keep the seed's defaults (minimum length 8) and skip the API-only checks (name pattern, 72-character cap, the `set_user_root_attributes` rule). Tightening the seed is open.
- **Connection delete:** the cascade scans all users (O(users), several statements each) and the scan is not locked, so a user created while a delete runs can be left behind. Authorization codes, transactions, device codes and pushed requests for the connection's users are not deleted (they expire).
- **Name ordering:** names with non-ASCII characters can sort differently between store drivers (Unicode in memory, ASCII `LOWER` in SQLite), and the checkpoint cursor uses Go's lower-casing against SQL's, so page boundaries can differ. The checkpoint list also reads the whole set into memory.
- **Unrelated `PATCH`:** a `PATCH` that does not send `options` still re-validates the stored options under the API's limits, which a seeded connection might not meet.
- **Explicit empty lists:** `blocked_fields` or `custom` sent empty come back as the defaults.
- **Console:** The application quick start shows its connection note whether or not a connection is enabled.
- **Connection option scopes:** `read:connections_options` and `update:connections_options` are not enforced by any operation yet; enforce them (connection routes that touch `options`).
- **Script try:** a missing script runtime (503) still uses a rate-limit slot; console output is lost on a timeout.
- **Masking:** matching is by exact substring (encoded or split secrets pass), and a long line ending in the first byte of a value may be over-masked.

## Plan 16 follow-ups

- **Second language:** only English ships. A second catalog (`console/src/locales/<tag>.ts`) plus an entry in `console/src/i18n.ts` adds one; locale display names stay endonyms outside the catalog. The tenant settings preview lists languages from the same list.
- **More themes:** only light, dark and system exist; further themes are new token sets in `app.css`.
- **Actions design:** Actions is a placeholder. Triggers, the code editor and the deploy flow need their own design before a slice.
- **Preview fields:** the previews follow spec section 7; none were trimmed. Confirm field names against Auth0's reference as each slice ships.
- **Font name:** the WOFF2 files keep the family name "Glacial Indifference", which the OFL's Reserved Font Name clause may cover for a modified version; maintainer to decide whether to rename the family. `OFL.txt` now ships in `dist/assets`.
- **Brand contrast:** closed. The red AUTHY in the header is a logotype, which WCAG 1.4.3 exempts from the contrast minimum. Toggle track contrast: closed (1px ink border, checked in the browser).
- **Disabled radios (Multi-factor policy):** the disabled radios are very faint, and the fieldset legend sits on the border.
- **Disabled text contrast:** `--disabled-text` `#5f5f5f` on `--disabled` `#d6d6d6` is about 4.4:1; accepted because WCAG exempts inactive controls.
- **Planned tooltip case:** the `plannedWhen` catalog values are lowercase, so the sidebar tooltip reads "slice 4: ..." where the banner reads "Planned · slice 4".
- **Mobile breakpoint:** the drawer starts below 768px (Tailwind `md`), not the spec's 720px.
- **Deferred minors:** the theme radio lacks a component test; `typeLabel` and `strategyLabel` are duplicated in the List and Detail pages; `activeI18n()` is a module singleton, so the store locale and `i18n.global.locale` are two sources of truth; `main.ts` applies the theme twice (also in the preferences store); the CSS URL check in `build.test.ts` matches only `url(http...)`.
- **Locale persistence (fixed in the final review):** startup no longer saves the detected language; only an explicit choice in the language menu does (saved, then browser, then `en`).
- **E2E:** the console specs use the section links by text (`Database`); the sidebar now has more items, and the E2E does not yet cover the planned pages or the language menu.

## Plan 17 follow-ups

Closed from the users design section 7: verification emails, the store-level user version (closes the reset, block and import-login races), the set-if-empty hash write, callers for the `delete`, `change_email` and `verify` scripts, store-level client paging, the Plan 9 grant re-check (U9 confirmed), the O1 re-check, and the Plan 15 check that deleting a connection deletes its users (m17-mgmt-cli, through `/api/v2/users`). Closed in Plan 18: bcrypt hash verification and upgrade for imported users.

- **Hosted login is not version-guarded:** `/u/login` creates the session without the grants' version check, so a login whose password check finished before a reset completed can still create a session after the reset revoked the others. The code grant that follows checks only that the user exists and is not blocked (D-0043).
- **Jobs (Plan 18): closed.** User import with Auth0's hash formats and first-sign-in upgrade, export, `jobs/verification-email`, and the console's email-sending action are implemented.
- **Search and store:**
  - Metadata numbers above 2^53 compare differently in the memory driver and the SQL drivers; MySQL's Unicode 9.0 case mapping differs from Go's for rare characters; the MySQL `JSON_TABLE` column for identity values is `VARCHAR(1024)`, so longer values fail to match.
  - `users_last_login` cannot serve the default order (the order is a `CASE` expression); there is no `(tenant_id, email)` index for `FindByEmail`; the list's `COUNT` and `SELECT` do not share a snapshot.
  - Parser edge cases without a test: the `!` escape, a lone backslash before a glob, metadata keys containing a space, `'` or `[`. A literal backslash is not escaped in the bare-term email globs. A leading `-` or `!` inside a field group negates.
  - `user_metadata: null` empties the metadata (not observed on Auth0). The store has two near-identical client filters (`grpcstore.filterClients` and the memory predicate), and `pageClause` is not used by `client_grants.go` or `userquery.go`; a `WritePage` helper would replace the hand-written totals envelopes (users, clients).
- **Data hygiene:**
  - The session user agent is stored unbounded; the MySQL `phone_number` column is `VARCHAR(255)` while the others are `TEXT`; MySQL 0014 has a `LONGTEXT NOT NULL` without a default.
  - Old storage plugins silently ignore `Version` bumps, `ProfileData`, the new password-reset ticket fields and the session device fields; a plugin must add them (Go SDK note).
- **Management API users:**
  - A legacy custom-database create has no local `FindByLogin` pre-check (an orphan can stay in the legacy store) and `ErrBadProfile` answers 500; a script failure is logged twice; the `Info` line for a sent verification email is noisy; `userConnection` blocks a metadata `PATCH` for a non-database identity; `GetUsers` writes its own totals envelope.
  - `mark_email_as_verified` that fails after the password change is only logged; a password-change ticket ignores `email` when `user_id` is also sent.
  - `link_with` does not check `typ`, `nbf` or `iat`; an import-mode linked identity with an empty hash strands its login; `OwnIdentityOn` is unused.
  - Link scanners in email clients consume verification tickets on `GET`, as on Auth0 (D-0043).
- **Races and tests:**
  - A token session swallows store errors; an `invalid_grant` message is not asserted; reuse detection is skipped on a version race; an import profile upsert whose re-read finds nothing answers 500.
  - The memory driver deep-copies the store per grant and its non-transaction writes wait on the transaction mutex without honouring cancellation (it is for tests and demos).
  - `TestImportLoginRacingReset` has a weak assertion, and three tests call `t.Fatal` or `f.call` off the test goroutine; `GetForUpdateSerializesRevocation` sleeps 200 ms instead of synchronizing.
- **Console users:**
  - The actions menu keeps a stale error banner; the Metadata and Details tabs drop unsaved edits when the user refreshes; Show more uses a short-page heuristic and its error replaces the table; the ticket dialog can race a close and reopen; the TTL is hard-coded (send `ttl_sec`); clearing a profile field sends an empty string; tests lack the ticket dialog error, Escape and focus, and show-more error cases.
  - The search help examples are static, the popover does not close on an outside click or return focus, and the sort headers are duplicated.
- **Locks left after the final review:**
  - The last-operator check (system API and `/api/v2/users` on the reserved tenant) counts operators without a lock, so two concurrent removals of different operators can both succeed.
  - Link reads the secondary with a plain `Get`; a PATCH or reset on the secondary that commits before the link locks it can be lost (use `GetForUpdate`).
  - Two simultaneous cross-links (A takes B while B takes A), a link racing `Connections.Delete`, and `DELETE /users/{id}` racing the system API's operator removal can deadlock; the database aborts one side and `WithTx` does not retry, so that request answers 500.
  - On MySQL, `Connections.Delete` (REPEATABLE READ) can deadlock with a mint for another user through gap locks; the mint then answers `server_error`.
  - `Connections.Delete` builds its affected list from an unlocked scan, so a user who gains a linked identity on the connection meanwhile keeps a dangling one.
  - A `PATCH` sending `blocked:true` to an already blocked last operator answers 409 instead of 200.
- **E2E:** the auth0-cli script leaks the `cli-users-web` client and a temporary `HOME`; the request helper is copied from m15; one selector uses DOM order (`nth(1)`); the "emailed" assertion is trivial; the blocked check accepts any alert.

## Plan 18 follow-ups

Plan 18 closes bulk import, hash verification and first-sign-in upgrade,
exports and signed downloads, and verification-email jobs in the console.
MFA factors are accepted and ignored until Plan 33. Completion emails use
English because operators have no locale. As recorded in D-0044, unusable
imported hashes require reset, and cleartext password schemes are refused.


## Plan 19 follow-ups

- **Closed in Plan 21:** user notifications for authoritative blocked-account and breach events. Administrator notices and email unblock links remain deferred; current user messages do not contain unblock links.
- General Authentication API rate limiting, shared device activation counters
  and custom-script Try limiting remain open.
- Stored-only tenant fields/flags retain the per-field owners in
  `compat/observations/management-tenant-settings.md`; Plan 34 owns passwordless
  bot policy, Plan 35 custom-token-exchange protection.
- Arkose/Auth Challenge/Simple CAPTCHA verification and proprietary bot/corpus
  equivalence remain unsupported. Real-provider widget/account smoke tests
  are separate from the local mocked browser/provider suite.

## Plan 20 compatibility follow-ups

- The authorized Auth0 observer export/import comparison remains unavailable.
- Deploy CLI 9.1.0 database migration requires Actions API support; its generic
  connections handler excludes `auth0`, so external-provider migration waits
  for those providers. Its attack-protection handler also requires the future
  phone-provider-protection API. The versioned manifest records all three as
  tool-unsupported, with direct API and inert parser fixture coverage retained.
- Custom public-key publication belongs to Plan 23. Custom sets remain stored
  only and never authorize tokens. Additional signing algorithms, root-key
  encryption controls, automatic rotation and per-tenant operator-role design
  remain outside this milestone.

## Plan 22 disposition

- The Plan 2 hosted-template override directory is superseded by tenant-scoped
  Universal Login template management. There is no filesystem template loader.
- Actions validation of transient `ulp-` fields remains future work. Captured
  values are never added to custom-database script arguments; the changelog's
  custom-DB prompt-context feature requires a separate documented contract.
- Classic, WebAuthn-first, social controls, organizations, ACUL and custom-domain
  provisioning remain deferred. Recognized future fields can be stored without
  claiming those workflows run.
- Deploy CLI template export remains limited by custom-domain discovery. Keep
  the explicit omission assertion until that handler's real prerequisite exists;
  do not add a fabricated domain or empty success response.

## Plan 23 disposition

Custom-domain registry, console administration, shared automatic TLS and public
origin binding supersede the earlier generic custom-domain deferral. See
[operator guide](../custom-domains.md). WebAuthn RP enforcement is closed by
Plan 33b. Keep custom public signing JWKS publication, ACUL, additional DNS providers and challenge delegation
open. Full-page hosted/email context includes public domain metadata; prompt
partials do not yet receive it. Hosted wildcard retry backoff is per worker and
can restart early; a durable deployment-resource retry schedule remains a follow-up.

## Plan 24 disposition

Google, custom OAuth 2 and basic back-channel OIDC login, identity index,
explicit linking and scoped upstream tokens shipped; see the
[operator guide](../social-connections.md). Open follow-ups:

- ~~A strict Deploy CLI social fixture lane~~ Done in Plan 25: `make
  e2e-deploy` covers all five federated strategies with explicit
  secret reinjection and post-import logins.
- Orphaned sealed token records (an identity removed by update without a new
  owner) remain until connection deletion; add a sweep.
- Social flows reuse the login bot-detection kind; a social-specific policy may
  be wanted.
- Certificate eligibility at commit relies on host-binding activeness only.
- Plan 36 enterprise OIDC builds on `internal/federation`; it must not
  reimplement Plan 25's `waad` sign-in subset.
- Plan 25: live Microsoft/Google provider checks were not run (no registered
  apps available); only local fixtures are evidenced.
- Plan 25: domain-isolation OAuth2/OIDC tests should use valid baselines so
  the forbidden-option rejection is the only failure cause.

## Plan 29 carried compatibility follow-up

`/authorize` still refuses an unknown or application-disabled `connection=`
before hosted login. D-0055 observation places the upstream refusal in the
hosted flow. Plan 29 preserves this existing behavior because changing it
would affect every individual login as well. Organization requests with an
application-enabled connection outside their organization are already refused
in the hosted step. A future core-authentication fix should move the generic
error timing with focused regression coverage; callers depending on the later
upstream error currently receive an earlier `invalid_request`.

## Plan 32 and Plan 33 observation follow-ups (not 1.0 blockers)

Maintainer ruling (2026-11-02): these do not need observation for a good
1.0. The documented-evidence local rulings (D-0058, D-0059) ship as they
are. Observe later, one firewalled observer session per group, and change
behaviour only where Auth0 is shown to differ.

- **Plan 32 event streams (E1–E8, unobserved):** webhook request headers
  and timeout (10 s local); which user changes emit `user.updated` and
  whether `previous_object` is partial; delivery ID format and the failure
  record after a successful redelivery; whether test events are synchronous
  and stored, and the disabled-stream response; the meaning of the "three
  consecutive attempts" auto-disable bullet; the stream limit (10 local),
  duplicate names and PATCH of the destination; SSE heartbeat/cycle/cursor
  validity and the connection limit (4 local); the EventBridge
  `aws_partner_event_source` value.
- **Plan 33 MFA (M1–M9, observation optional):** authentication method and
  enrollment ID formats and the `multifactor` value; `PUT
  /guardian/factors` for push/Duo/SMS without providers; enrolment ticket
  lifetime and reuse (7 days local); `mfa_token`, email code and
  remember-browser lifetimes (10 min / 5 min / 30 days local) and code
  lengths; the wrong-code throttle (10 per 15 min local); the `prompt=none`
  error (`interaction_required` local); email factor availability;
  `/mfa/associate` and `/mfa/challenge` response details; when MFA changes
  emit `user.updated`.

- **Plan 33 Deploy CLI provider export (resolved as tool-unsupported, 2026-11-03):**
  Deploy CLI 9.1.0 and 9.2.0 export an empty `guardianFactorProviders` list
  because the handler reads `provider.data` from an already unwrapped SDK
  body; the same happens against Auth0. The maintainer chose to classify the
  handler `tool-unsupported`; the server wire is asserted directly and the E2E
  lane fails once the handler changes, so re-include it then. Optional: report
  the bug upstream to auth0/auth0-deploy-cli. See D-0059.

- **Plan 33 review M1 (fixed Plan 45b Task 2, 2026-11-17):** consent
  follows MFA, and its grant commits atomically with login completion.
  `TestConsentAfterMFA` and `TestSideEffectsOneTransactionAfterConsent` pass
  in the focused login suite. See the [verification record](2026-11-16-plan-45b-implementation-record.md).

- **Plan 33 review M3, M6 and M7 (fixed by Plan 45b Task 13).** The bounded
  sweep removes unconfirmed authenticators over 24 hours old. Current stores
  load factor presence once per user page. Codes retain the MFA evidence
  present when issued. See the [implementation record](2026-11-16-plan-45b-implementation-record.md).
- **Plan 33 review M8 (deferred).** The
  `totp_secret` write-only scrub for array bodies relies on key-name
  scrubbing without a pinning test. See the Plan 33 implementation record,
  Task 14c.

- **Timing-sensitive tests under full race load (resolved 2026-11-04):**
  `TestSSEEventTypeFilter` was made deterministic in Plan 34 Task 16;
  `TestRecorderNeverBlocks`, `TestRecorderNeverWaitsForTenantLookup` and the
  event-stream cancellation test now assert "returns while blocked" with
  generous deadlines instead of tight wall-clock bounds.

## Plan 34 follow-ups

### Passwordless and phone observation gaps (P1–P24, observation optional)

Task 1 (D-0060) froze a local answer for each point; observe later in a
firewalled observer session (`docs/compat/observations/passwordless-phone.md`)
and change behaviour only where Auth0 is shown to differ.

- **P1** `/passwordless/start` success bodies, `_id` format and per-strategy errors.
- **P2** brute-force interplay: wrong passwordless codes also count toward the Plan 19 rule (`limit_wc`).
- **P3** magic links: lifetime (= `totp.time_step`), same-browser binding only for browser-started flows, GET confirmation page with POST consumption.
- **P4** passwordless identifier and signup-verification budgets (10/hour local); email exhaustion logs `api_limit`.
- **P5** phone masking beyond authenticator names (Management enrollments, profile `phone_number`, logs).
- **P6** passwordless `user_id` format (`email|`/`sms|` + 24 hex local).
- **P7** consolidated experience: passwordless SMS template (`otp_verify` local) and overridden connection fields.
- **P8** Guardian `auth0` provider routed to the branding provider.
- **P9** default `phone_consolidated_experience` for new tenants (true local) and existing tenants (false).
- **P10** bot detection on `/passwordless/start` (auth0.js captcha, `/passwordless/challenge`) not implemented.
- **P11** OTP grant `redirect_uri` optional (docs say required); grant not advertised in discovery.
- **P12** `send-phone-message` trigger version (`v2` local).
- **P13** `/passwordless/verify-redirect` spelling in docs prose; only `verify_redirect` served.
- **P14** phone-provider-protection availability (no plan gate), unset read, exponential backoff parameters.
- **P15** `sns` extension provider fields.
- **P16** provider response schema `credentials` contradiction in the published OpenAPI.
- **P17** `twilio_token` never returned (Auth0 guide shows it returned).
- **P18** passwordless connection naming (= strategy, one per tenant).
- **P19** when `auth_email_by_code` replaces the connection email body.
- **P20** `country_codes` applied to every SMS/voice destination.
- **P21** phone uniqueness per connection (docs: across connection types).
- **P22** `disable_signup` start error for unknown users (403 `access_denied` local).
- **P23** passwordless on database connections (`/otp/challenge`), `/passwordless/verify`, `/oauth/ro`: out of scope.
- **P24** magic links not offered by the hosted prompt (docs: not supported in Universal Login); narrows spec §3.

### Plan 34 Task 1 carry-overs

- Console types (`console/src/api/schema.d.ts`) were not regenerated in
  Task 1 (no console toolchain installed in the worktree); the console task
  regenerates them with `make console`.
- The phone trigger dry-run cases in `internal/mgmt` skip until the runner
  learns the handlers (Task 9).

## Plan 33b follow-ups

### Passkeys and WebAuthn observation gaps (W1–W12, observation optional)

D-0062 froze a local answer for each point; observe later and change
behaviour only where Auth0 is shown to differ: W1 passkey/WebAuthn method ID
formats and the passkey object in `GET /users/{id}/authentication-methods`;
W2 Management API refusal of passkey enablement with unmet prerequisites; W3
`POST` passkey create defaults and errors; W4 native endpoint error bodies,
the 404 condition and grant error status; W5 progressive/local snooze
semantics; W6 when local enrollment is offered; W7 `/mfa/authenticators`
output for WebAuthn; W8 exact log `details`; W9 `DELETE`/`PUT`
authentication methods on passkeys; W10 `amr` and
`event.authentication.methods` after a passkey login; W11 linking and
unlinking effects on passkeys; W12 hosted challenge lifetime.

- **Deploy CLI and security-key user verification (LR33b-22).** Auth0 sets
  it only in its Dashboard, so no pinned handler exports it; the manifest's
  `noHandler` list records it. Revisit if Auth0 documents an API field or the
  Deploy CLI gains a handler.
- **Deploy CLI database connections.** The `databases` handler stays
  excluded from the four-cell matrix; only a focused pinned test proves the
  passkey options round trip. Including it needs database-connection
  migration acceptance (roadmap owner unchanged).
- **Operator guide:** [passkeys](../passkeys.md).
- **MFA cleanups (Plan 35 Task 15).** Done: one `store.WebAuthnAvailable`
  for the four identical capability checks (mfa, mgmt, passkey service, native
  passkey endpoint); the WebAuthn browser error names live in
  `webauthnrules.BrowserErrorNames`; the native passkey `timeout` comes from
  `webauthnrules.Limits.NativeTimeout`; `TestLoginPageViewNoWrite` pins that a
  repeated login page view writes nothing (the form-state write was already
  skipped when unchanged). Still open, each because it is not behaviour-neutral:
  - `mfa.Decide` once per finish or approve: the decisions run in separate
    requests (page view, submit, completion) or are deliberately re-run inside
    a transaction, and their inputs change in between (session `MFAAt`,
    enrolled factors, the completed-enrollment effects). Sharing one decision
    would skip those freshness checks.
  - The remaining capability copies in `internal/session` (`AddMethod`, session
    create), `internal/seed/passkeys.go` and `internal/events/webauthn.go`
    differ from the helper: they skip the `UnimplementedWebAuthn` probe or
    delegate the supporter methods themselves.
  - The hosted passkey retry snapshot is stored as a user-less `webauthn`
    row in the MFA challenge table. Moving it needs a purpose column or a new
    `Kind` the SQL, memory and plugin stores all handle, so a schema change
    (migration 0036 is frozen).

- **Actions MFA ordering (after Plan 33b).** Maintainer observation of real
  Auth0 (2026-11-07): `api.multifactor.enable('none')` in a later post-login
  Action is accepted but has no effect once an earlier Action triggered MFA
  ("it's too late"). zeroauthy decides MFA after the whole flow: `none`
  skips MFA from any position and, after an earlier `challengeWith`,
  `challengeWithAny`, `enrollWith` or `enrollWithAny`, fails the login as
  "cannot be combined" (`internal/actions/mfa.go`). Proposed: make that later
  `none` a silent no-op; separately, Auth0 runs the challenge mid-flow, so
  later Actions see the completed factor in `event.authentication.methods`.
  Confirm the exact cutoff with the maintainer before building.
  **Maintainer ruling (2026-11-08): leave as is.** A small issue; revisit only
  if a user reports it.

## Plan 35 follow-ups

**Open points for the maintainer (whole-branch review, 2026-11-15):**

1. Tenant MFA policy on custom token exchange: keep it not applied (current,
   documented), or fail closed.
2. JWKS without `alg`: **ruled 2026-11-19: keep it without `alg`.** `alg` is
   optional (RFC 7517 §4.4), and RS256 and PS256 share the tenant key, so a
   second PS256 entry for the same key would confuse key selection.
3. Discovery `id_token_signing_alg_values_supported`: **ruled 2026-11-19:
   list `["HS256","RS256","PS256"]`** once ID tokens can use them per client;
   built by Plan 41a Task 5 (spec §5).
4. HS256 minimum secret length: **ruled 2026-11-19: 32 characters** for a
   supplied API `signing_secret` (RFC 7518 §3.2 requires at least 256 bits;
   standing spec-compliant-by-default rule). Applies on write (Management API
   and seed); stored shorter secrets keep signing. Built by Plan 41a Task 5.
   Client secrets already need 48 characters, so HS256 ID tokens are covered.
5. Seed apply deleting API-added keys on seed-owned clients.

**Deferred review findings** (minor; none blocks the release):

- *clientcred:* confirm by test that a request object signed without a `typ`
  header cannot be accepted as a client assertion (it should fail the `iss` =
  `sub` check); `ParsePEM` accepts text before the PEM block; `jti` length is
  counted in bytes; assertion size and algorithm bounds are repeated outside
  the package; a mismatch of `iss` alone answers 401, not 400; `aud` is
  accepted as an array (RFC 7523 allows it; Auth0 unobserved); the endpoint
  `aud` comes from the raw request path.
- *store and SQL:* `UseJTI` and `UpdateExpiry` read the wall clock, not the
  store clock; `ListProfiles` with a limit of 0; the sweeper has no wiring
  test; memory and SQL differ in credential key shape; duplicate credential
  ids or `kid`s are accepted; created and updated times use different clocks;
  the conformance test builds an extra fixture for the capability check.
- *gRPC:* no mixed test of a plugin that lacks the capability while the
  client also carries mobile and new fields.
- *Management API:* a `signed_request_object` patch merges credentials (note
  in D-0063); create and update answer different errors without the
  capability; no rollback test for inline credentials on create; a failed
  signing-secret write returns an unlogged bare 500; reads of `signing_secret`
  are not audited; `signing_secret` has no upper length bound; the Action
  delete guard checks before it deletes (narrow race); no name-only profile
  PATCH test; reserved-prefix tests for `http://` pass on the scheme check.
- *authz and JAR:* the JAR replay test moves only the handler clock;
  `ApplyRequestObject` sets `objectErr` implicitly and loads the client twice;
  a client that requires signed requests cannot use passwordless magic links
  (fails closed).
- *token exchange:* the deny branch repeats the credentials-exchange branch;
  very short subject tokens become log masks; the Action's rejection reason is
  not returned; log redaction matches only exact registered credentials;
  `checkActor` has no UTF-8 check; `fecte` has no description; no tests for
  the MFA-API and unknown-audience refusals; user creation and metadata persist
  when a later step fails (documented; moving the writes later is open).
- *console:* the credentials tab leaves a stale list when the refresh after a
  delete fails; the exchange toggle is disabled without the unavailable
  notice; HS256 on a plugin without the capability shows a generic 501; no
  past-date check on `expires_at`; the console tests have no recorded failing
  run.
- *seed:* no further items beyond open point 5.
- *docs:* the `logs.md` and `matrix.md` emitted-event counts look stale;
  a dangling clause in the D-0063 seed bullet; `decisions.md` still says quota
  controls stay in Plan 35 (moved to Plan 48); `logs.md` rows for on-behalf-of,
  ID-JAG and jwt-bearer types name Plan 35 as owner (out of scope); the claims
  about `jti` consumed on a later failure, the magic-link refusal and the
  secret-deny-code refusal were not re-verified.
- *E2E test strictness:* the JAR-required check accepts a redirect or an error
  page; the unsigned PAR push only expects a rejection; `assert.rejects` with
  a message string accepts any rejection (`m35-node.mjs`, `m35-cli.mjs`); the
  "Action does not run" comment is unasserted; a CLI-created `signing_secret`
  is outside the secret audit; Deploy CLI prints "may be destructive"
  warnings; the run script header says the memory backend works (untested).
- *other:* the m20 Deploy CLI matrix lacks token exchange profiles (above).

### Client credentials, JAR and custom token exchange observation gaps (C1 to C22, observation optional)

D-0063 froze a local answer for each point; observe later and change
behaviour only where Auth0 is shown to differ: C1 whether the credential PEM
is returned; C2 the error for a third credential; C3 deleting an attached
credential; C4 `private_key_jwt` with a non-null `token_endpoint_auth_method`;
C5 the `token_exchange` write rule; C6 the client-authentication log type; C7
the JAR lifetime cap; C8 the token exchange profile limit; C9 the Action
delete wording when a profile binds it; C10 public clients and custom token
exchange; C11 the consent-skip error; C12 neither `setUser` call made; C13
login counters after an exchange; C14 the `setUserByConnection` defaults; C15
the minimum HS256 secret length; C16 whether the secret is returned on read;
C17 tokens after a `signing_alg` change; C18 the `/userinfo` audience on HS256
tokens; C19 the JWK `alg` for PS256 signing (resolved locally 2026-11-15: JWKs are
published without `alg`; still to observe what Auth0's JWKS carries for a
tenant with a PS256 API).
C20 whether the tenant's MFA policy applies to a custom token exchange (local:
it does not); C21 the connections `setUserByConnection` may target (local:
database connections only); C22 the description of a rejected subject token
(local: fixed, the Action's reason is not returned).

- **`verify_email`:** `setUserByConnection` accepts `verify_email` but sends no
  verification email yet.
- **Audit logging:** reads of an API's `signing_secret` are not audit-logged
  like `client_secret` reads.
- **Deploy CLI migration matrix:** the pinned 9.1.0 `tokenExchangeProfiles`
  handler works against zeroauthy (proved in `e2e-client-auth`), but the family
  is not yet in the four-cell export/import matrix: that needs a profile and a
  `custom-token-exchange` Action in the m20 source fixtures, the profile scopes
  in its seed, and `internal/deploymigration` to classify the family's
  directory. `clientAuthCredentials` stays out of the matrix by design (the
  PEM is never exported).

- **Moved to Plan 48:** `token_quota` on clients and organizations and its
  quota headers.
- **Not built (D-0063):** mTLS client authentication, RAR, JWE access tokens,
  DPoP, `api.transaction.setMetadata` for custom token exchange.


### Plan 39a — Sign in with Apple

D-0170 and [the implementation record](2026-11-16-plan-39a-implementation-record.md)
describe the implemented web and native flows merged to `main` through
`74752598`. A1–A7 remain optional upstream observations. Local contracts apply:

- **A1 (open):** Whether Auth0 consumes Apple server notifications. No
  notification endpoint is built (LR39a-2).
- **A2 (open):** Whether it revokes Apple tokens on user deletion/unlink.
  No automatic revocation; apps can retrieve upstream tokens with
  `read:user_idp_tokens` to revoke them (LR39a-3).
- **A3 (open):** Apple's native `subject_token_type` value. The design pins
  `http://auth0.com/oauth/token-type/apple-authz-code`; it is reserved for
  native dispatch and cannot invoke a custom exchange Action. This value
  has not been tenant-observed.
- **A4 (open):** PKCE support advertised by Apple metadata. The web
  flow sends S256 only when advertised, following Plan 36's `auto` rule.
- **A5 (open):** Native-exchange error wording. The local error codes
  are `invalid_request` for missing prerequisites and `invalid_grant` for
  refused/expired Apple codes; descriptions are local wording.
- **A6 (open):** Actions `event.transaction.protocol` for native exchanges.
  The local value is `oauth2-token-exchange`, strategy `apple`.
- **A7 (open):** Log types for native social exchanges. See D-0170 for the locally selected log types.

Sources: Auth0's [native Apple guide](https://auth0.com/docs/authenticate/identity-providers/social-identity-providers/apple-native)
and [native exchange reference](https://auth0.com/docs/api/authentication/token-exchange-for-native-social/token-exchange-native-social).

### Plan 45b — flow and API fixes (started 2026-11-16)

Implemented contracts and amendments are in D-0270; completion is tracked in
[the implementation record](2026-11-16-plan-45b-implementation-record.md).
Observation remains optional, and these points have not been observed:

- **B1:** Whether Auth0 emits `limit_wc` once per brute-force block or per denied attempt. Locally, Task 4 claims the first denied admission after settled failures reach the threshold.
- **B2:** Clearing a connection's required identifier with `null` (local: `400`).
- **B3:** The delivery triggered by `verify_phone_number` (local: Plan 34 phone verification code).
- **B4:** `stats.logins_count` as seen by post-login Actions (locally, hosted Actions see the prospective increment and native Actions see their original preincrement count).

Final whole-branch review (2026-11-17) found no Critical or Important issues.
Its Minors are deferred, not 1.0 blockers unless noted:

- **R1 (before 1.0):** `PATCH /users` runs a custom-database `change_email`/`change_password`
  script inside the user-row transaction. On SQLite (one connection) this stalls the
  server for the script's run time. Validate and capture the version under the lock,
  run the script outside it, then recheck before writing.
- **R2 (before 1.0):** `verify_phone_number` sends a `phone-verify` code that no flow
  redeems yet; Auth0 documents the flag only alongside a `phone_number` change.
- **R3:** Verification redirects omit Auth0's `organization_id`/`organization_name`
  query parameters when the ticket names an organization.
- **R4:** A policy refusal at final commit (user blocked, connection disabled, remember
  epoch bumped during MFA/consent) surfaces as `server_error`; it should be
  `access_denied`, and an epoch mismatch should only skip the remember cookie.
- **R5:** A second first factor on a transaction with pending evidence, or a ninth
  concurrent pending login per browser, ends in a generic error instead of replacing it.
- **R6:** Delayed completion records the first-factor time and IP as `last_login`, which
  can move it backward; use completion time or a forward-only guard.
- **R7:** `PasswordlessTryRequest` schema looseness, the `operatorTarget` pre-auth
  tenant-name probe (fix for all such routes together), and `consoleApi.updateUser`'s old
  profile type (blocks typed null/verify from the console).


## Plan 36 observation points


- **V1** Okta custom authorization servers through `domain`.
- **V2** `okta` identity `user_id` format.
- **V3** Whether `scopes` is still accepted by Auth0 as an alias of `scope`.
- **V4** PKCE `auto` when metadata omits `code_challenge_methods_supported`.
- **V5** Default `token_endpoint_auth_signing_alg`.
- **V6** Where `bind_all` non-root claims appear on the user.
- **V7** The exact restricted-claims list for mapping.
- **V8** Claim names containing dots in templates.
- **V9** HRD subdomain matching and multiple matches.
- **V10** Keys API message for unsupported strategies.
- **V11** `subject_dn` format.
- **V12** Lazy key creation when `private_key_jwt` is set first.
- **V13** Delete-by-email when several users of one connection share the
  email (local: all are deleted) and the answer for an unknown email
  (local: `204`).


## Plan 48 observation points

[D-0070](../compat/decisions.md#d-0070--refresh-tokens-ii-and-client-credentials-quotas-plan-48)
records the local policies and the state of each observation.

- **R1** Which sibling stays valid after a successful overlap exchange.
  Locally the former family head stays valid until rotated or revoked.
- **R2** Whether deleting a user grant without an audience revokes refresh
  tokens for all the user's audiences on that client. Locally it does.
- **R3** Online refresh tokens with ephemeral sessions when the API's
  ephemeral-session flag is false. Locally the response omits the online
  refresh token and `online_access` scope.
- **R4** Resolved on 2026-11-18. Requests for both `online_access` and
  `offline_access` return `invalid_request` before a login transaction is
  created. [Online refresh token scope conflicts](https://auth0.com/docs/secure/tokens/refresh-tokens/online-refresh-tokens/online-refresh-tokens#scope-conflicts).
- **R5** Whether the device ASN properties are returned and how they are
  populated. Locally both are empty strings.
- **R6** Upstream behavior of Actions metadata setters for sessions and
  refresh tokens. Plan 48's Actions metadata fields are read-only.
- **R7** Organization quota error description. Locally it is
  `Organization quota exceeded`.
- **R8** Quota warning log description. Locally it uses local wording.


## Plan 41a observation points

[D-0080](../compat/decisions.md#d-0080-oidc-extras-back-channel-logout-and-global-revocation-plan-41a)
records the local contracts. These gaps are not live-tenant observations.

- **L1** Whether extra standard profile claims can be set on database users.
- **L2** The upstream source for structured address claims.
- **L3** Upstream response when oidc_support disallows openid; locally drop it.
- **L4** Whether acr appears without an acr_values request; locally omit it.
- **L5** Logout token signing algorithm; locally always RS256.
- **L6** Conflicting audience/resource and repeated resource behavior.
- **L7** Callback selection when redirect_uri is omitted; local opt-in fallback requires exactly one non-wildcard callback.
- **L8** Supported organization placeholders in back-channel receiver URLs.
- **L9** Session metadata claim shape; Plan 48 metadata is available locally.
- **L10** When account-deactivated, mfa-phone-unenrolled and profile-changed are emitted; configuration accepted, no local emission.
- **L11** Logout token typ; locally logout+jwt, explicit compatibility switch for JWT.
- **L12** Upstream retry timing; locally ten-minute window with fresh tokens.
- **L13** Global revocation JWT typ, audience and supported subject formats.
- **L14** Public catalog rechecked 2026-11-20: Universal Logout uses universal_logout_succeeded/universal_logout_failed; back-channel logout uses oidc_backchannel_logout_succeeded/oidc_backchannel_logout_failed. No sslo/fslo aliases are invented.

**New roadmap follow-up (LR41a-2):** Session Transfer Tokens (Native to Web
SSO, client session_transfer) need their own scope, spec and plan. They are
outside Plan 41a.

## Plan 37a observation points

Recorded under [D-0130](../compat/decisions.md); observe on a live tenant when one is available.

- **S37-1** Add-on members beyond the OpenAPI list (`logout`, `binding`, `typedAttributes`, `includeAttributeNameFormat`, `signingCert`).
- **S37-2** The ACS URL form (`/login/callback?connection=`).
- **S37-3** Accepted key transport algorithms for encrypted assertions.
- **S37-4** How Auth0 matches the SP issuer to the add-on `audience` or callbacks.
- **S37-5** When Auth0 validates SP request signatures.
- **S37-6** Default IdP issuer (`urn:{tenant domain}`).
- **S37-7** Default `AuthnContextClassRef`.
- **S37-8** Signing certificate choice (tenant key versus Action-supplied key).
- **S37-9** Back-channel logout initiator for SAML SLO (`rp-logout`).
- **S37-10** `logout.slo_enabled` semantics.
- **S37-11** Metadata refresh interval.
- **S37-12** Full `requestTemplate` variable list.
- **S37-13** SAML user ID format (`samlp|{connection}|{id}`).
- **S37-14** SP logout response endpoint.
- **LR37a-6 follow-up:** global token revocation for `samlp` connections.
- **S37-15** Whether Auth0 requires an `AuthnStatement` in an upstream
  response. zeroauthy accepts a signed assertion without one (found by the
  samlify E2E fixture); SAML Profiles §4.1.4.2 requires one. Ruled
  2026-11-22: keep and document (LR37a-21); revisit if anyone asks or an
  Auth0 observation shows otherwise.
- **Review follow-ups (Plan 37a final review, minor):** an opt-in policy
  for AES-CBC data encryption like RSA-1_5; freshness (`IssueInstant`
  window), replay and `Issuer`/`Destination` checks for incoming
  LogoutRequests.
- **S37-16** `signingCert` forms: the Deploy CLI exports base64 of the
  PEM and imports it unchanged, so zeroauthy accepts that form beside PEM
  and base64 DER, and stores what it is sent.

## Plan 37b observation points

Recorded under [D-0140](../compat/decisions.md); observe on a live tenant when one is available.

- **W1** Entra ID `use_wsfed`: not documented for new connections
  (2026-11-22), so it stays refused.
- **W2** `api.samlResponse` applies to WS-Fed tokens (documented on the
  WS-Fed application page); whether every setter (lifetime, algorithms,
  NameID format) applies.
- **W3** ADFS user ID format and the default claim order behind
  `user_id_attribute` ("prepended to the default user_id mapping list").
- **W4** Whether Auth0 ever issues SAML 2.0 tokens on the WS-Fed IdP side
  (its metadata offers both; `node-wsfed` issues SAML 1.1 only).
- **W5** WS-Fed endpoint paths beyond the documented ones (realm-only
  `/wsfed?wtrealm=`, per-application metadata), the default `wreply`, and
  the sign-out (`wsignout1.0`, `wsignoutcleanup1.0`) responses.
- **W6** Whether Auth0 requires the sign-out `wreply` to be an allowed
  logout URL or a callback (zeroauthy: allowed logout URL, LR37b-9).
- **Follow-ups (Plan 37b):** front-channel `wsignoutcleanup1.0` to the other
  WS-Fed relying parties of a session; profile attributes from extra ADFS
  claim types (Auth0 uses the claim type's last segment); a scheduled
  refresh of `adfs_server` (and samlp `metadataUrl`) metadata; IdP-initiated
  WS-Fed login; encrypted WS-Fed tokens if Auth0 documents them.

## Plan 37c observation points

Recorded under [D-0150](../compat/decisions.md); observe on a live tenant when one is available.

- **Q1** `google-apps` availability for directory provisioning (Phase C).
- **Q2** The SSO ticket URL form and the assistant steps (Phase B).
- **Q3** The SCIM base path (zeroauthy: `/scim/v2/connections/{id}`).
- **Q4** The user ID of SCIM-provisioned users.
- **Q5** SCIM bulk (not supported).
- **Q6** Group events in event streams.
- **Q7** Strategies accepted in `allowed_strategies`.
- **Q8** The default SSO ticket TTL.
- **Q9** Domain verification in the self-service assistant.
- **Q10** Built-in connection profile templates.
- **Q11** The automatic directory sync interval; a live Google Workspace
  check (ruled 2026-11-22: fixture coverage ships first).
- **Q12** The default SCIM token lifetime (not documented; zeroauthy: no
  expiry unless `token_lifetime` is given).
- **Q13** `api.groups.hasGroupMembership(groups)`: whether it matches any or
  all of the listed groups, and by name or ID (zeroauthy: any, by name or
  ID). `api.groups.getUserGroups` paging parameters (zeroauthy: `take`/`from`
  like `api.roles.getUserEffectiveRoles`).
- **Q14** Whether a tenant-wide group role appears in an organization
  member's effective roles (zeroauthy: no; only organization group roles,
  matching direct roles, which are organization-scoped).
- **Q16** The assistant's test sign-in: Auth0 shows a test result inside
  the flow; zeroauthy logs in through the ticket's first application
  (LR37c-13).
- **Q17** Defaults of `enabled_features` on edit tickets (zeroauthy: sso on,
  domain verification and provisioning off).
- **Q18** Directory provisioning against a live Google Workspace (fixture
  coverage only, maintainer ruling 2026-11-22): Auth0's default mapping,
  `last_synchronization_status` values, the synchronization ID format,
  how Auth0 obtains the administrator grant (zeroauthy: LR37c-15) and
  whether it unblocks reinstated users (zeroauthy: only its own blocks).
- **Q19** `google-apps` in self-service profiles' `allowed_strategies`:
  still refused (Q7); the assistant has no Workspace step yet.
- **Q15** Checkpoint cursors of group lists (zeroauthy: opaque offsets; an
  insert or delete between pages can shift a later page by one).

## Plan 38a observation points

Recorded under [D-0160](../compat/decisions.md); observe on a live tenant when one is available.

- **D38-1** Ticket URL path (`/p/ad/{ticket}` assumed).
- **D38-2** `signingKey` in the registration response (the connector reads it; zeroauthy always sends one).
- **D38-3** AD user ID format (`ad|{connection}|{id}` assumed).
- **D38-4** Groups mapping (profile `groups`; directory groups after Plan 37c).
- **D38-5** Auth0's credential cache behind `disable_cache` (zeroauthy has none, LR38a-1).
- **D38-6** Auth0's request timeout (zeroauthy 10 s).
- **D38-7** Kerberos redirect details (parameters, host restrictions).
- **D38-8** Ticket information fields beyond what the connector reads, and Auth0's realm name.
- **D38-9** When Auth0 sends `search_users` (zeroauthy: never during login).
- **D38-10** Log event types Auth0 records for AD failures.
- **D38-11** Forwarding alternative through the store or a job queue.
- **D38-12** Several connectors per connection (two certificates kept, LR38a-5).
- **Follow-ups (Plan 38a):** `groups` as a root attribute
  and directory groups (Plan 37c) from the connector's groups (D38-4); a
  console view of `list_groups`; ticket rotation without recreating the
  connection; Kerberos on custom domains (the connector accepts one
  `postTokenUrl`, LR38a-10).

## Plan 42a observation points

Recorded under [D-0210](../compat/decisions.md); observe on a live tenant when one is available.

- **Y1** Status and wording for the WebAuthn limits and the last-factor guard (zeroauthy: `409`).
- **Y2** The system API's name (zeroauthy: `Auth0 My Account API`).
- **Y3** Its `allow_offline_access` default (zeroauthy: true).
- **Y4** Masking of phone numbers and emails in method listings (zeroauthy: shown in full to their owner).
- **Y5** TOTP and recovery-code `202` members beyond the OpenAPI's.
- **Y6** The error for a factor the tenant has not enabled (zeroauthy: `400`).
- **Y7** Log types for My Account enrollments and password changes.
- **Y8** Deleting the last MFA method under an "always" MFA policy (zeroauthy: allowed).
- **Y9** `usage` values per factor.
- **Y10** Whether `email` enrollment accepts an address other than the user's verified email (zeroauthy: no, LR42a-8).
- **Plan 42a finding (Plan 33b area):** with passkey `challenge_ui: both`,
  the hosted login page in headless Chromium without an authenticator
  POSTed `/u/login/passkey` about every 20 ms (1,555 requests in one
  E2E run) instead of waiting for the user. The passkey autofill retry
  needs a stop; the My Account lane uses `challenge_ui: button` meanwhile.

## Plan 42b observation points

Recorded under [D-0220](../compat/decisions.md); observe on a live tenant when one is available.

- **MO-1** How a tenant administrator makes roles visible to an organization for the My Organization API (zeroauthy: a role flag).
- **MO-2** Whether Auth0 guards the last administrator (zeroauthy: `409`).
- **MO-3** The system API's name (zeroauthy: `My Organization API`) and identifier.
- **MO-4** Token requirements beyond those documented (organization, 600 s).
- **MO-5** `GET /config` defaults when the application's configuration omits members.
- **MO-6** Which `PATCH /details` members Auth0 accepts in practice.
- **MO-7** Error `type` values (Auth0: `https://auth0.com/api-errors#A0E-…` URIs; zeroauthy: short type names).
- **MO-8** Log event payloads for `my_organization_api_*`.

## Plan 41c observation points

CIBA with the email channel (D-0100).

- **C41-1** The `/bc-authorize` answer for an unknown user or one without a verified email (Auth0: "rejects"; zeroauthy: the same `200`, LR41c-7).
- **C41-2** Resolved 2026-11-26: Auth0 documents the JSON `iss_sub` `login_hint`; other formats untested.
- **C41-3** Resolved 2026-11-26: `binding_message` is required (Auth0 docs).
- **C41-4** Resolved 2026-11-26: `requested_expiry` defaults to 300 s.
- **C41-5** The rate-limit error body (zeroauthy: `429 too_many_requests`).
- **C41-6** Resolved 2026-11-26: the link goes to `/bc-verify` with `consent`.
- **C41-7** Resolved 2026-11-26: `event.transaction.protocol` is `oidc-ciba-web-link`.
- **C41-8** Resolved 2026-11-26: log types `ciba_start_succeeded`, `ciba_start_failed`, `ciba_exchange_succeeded`, `ciba_exchange_failed`.
## Plan 41b observation points

Dynamic Client Registration and Client ID Metadata Documents (D-0090).

- **R41-1** The CIMD draft version Auth0 follows (zeroauthy: the draft current on 2026-11-26).
- **R41-2** The answer of `/oidc/register` when DCR is off (zeroauthy: `404`).
- **R41-3** The default `client_name` (zeroauthy: `My App`).
- **R41-4** Which RFC 7591 metadata Auth0 keeps (zeroauthy: none; clients have no `logo_uri`).
- **R41-5** The `app_type` of DCR clients (zeroauthy: `spa` for `none`, `regular_web` otherwise).
- **R41-6** The tenant log event type of a registration (zeroauthy: none, LR41b-9).
- **R41-7** Behaviour when a CIMD document becomes unreachable (zeroauthy: cached until 24 hours after the last good fetch).
- **R41-8** Resolved 2026-11-26: Auth0's default third-party permissions are client grants with `default_for: third_party_clients` (LR41b-4).
## Plan 39b observation points

Remaining social providers (D-0180).

- **SP-1** Auth0's sandbox strategy names (zeroauthy: `paypal-sandbox`, `salesforce-sandbox` from the OpenAPI strategy enum).
- **SP-2** `email_verified` per provider (zeroauthy: LR39b-4).
- **SP-3** The Google native `subject_token_type` and accepted audiences.
- **SP-4** The Facebook native `subject_token_type` and token validation.
- **SP-5** Auth0's documented profile fields per provider (zeroauthy: the descriptor profile maps).
- **SP-6** The Graph API version Auth0 uses (zeroauthy: v24.0).
- **SP-7** Twitter email (zeroauthy: none on OAuth 2.0; `include_email` on OAuth 1.0a).
- **SP-8** Whether Auth0 still serves LinkedIn versions 1 and 2 (zeroauthy: refused at login).
- **SP-9** Shopify shop selection (zeroauthy: `login_hint`).

## Plan 39d observation points

Tier 2 social providers (D-0182).

- **SD-1** Endpoints not confirmed from public provider documentation (listed per strategy in the inventory `status`).
- **SD-2** d Account Connect endpoints and claims.
- **SD-3** Whether Dwolla still offers user sign-in through OAuth (its current docs show only the client credentials flow).
- **SD-4** Whether Evernote still issues new API keys.
- **SD-5** Untappd API status (docs reference v4).
- **SD-6** VK legacy `oauth.vk.com` versus VK ID.
- **SD-7** Whether Auth0 still lists Fitbit and Instagram and what its sign-in does now.

## Plan 38b observation points

Forms and Flows, Phase 1 (D-0200).

- **FF-1** Node type names and the semantics of `FLOW` and `ROUTER` nodes.
- **FF-2** What `VERIFY_EMAIL` checks (syntax, disposable lists, MX).
- **FF-3** The expression helper functions and their coercions.
- **FF-4** The hosted form page path.
- **FF-5** The `DELAY_FLOW` cap.
- **FF-6** Execution retention.
- **FF-7** ID prefixes (`ap_`, `af_`, `ac_`, `afe_` assumed).
- **FF-8** The grammars of the OpenAPI's custom formats (`forms-custom-identifier` taken as 1–100 of `[A-Za-z0-9_-]`).

## Plan 43 observation points

Token Vault and connected accounts (D-0110). Check each against Auth0.

- **T1** `cross_app_access` behaviour (zeroauthy: stored only).
- **T2** The error for a rotating refresh token as subject (zeroauthy: `400 invalid_request`).
- **T3** Access-token exchange details: which audiences and clients (zeroauthy: LR43-7).
- **T4** `expires_in` of connect sessions and the connect URI (zeroauthy: 300 s, `/connect`).
- **T5** Reconnecting the same upstream account (zeroauthy: tokens replaced, scopes unioned).
- **T6** Connected accounts versus identities (zeroauthy: separate; no login).
- **T7** The client setting for the grant (zeroauthy: `grant_types`).
- **T8** The `401` body when no account matches.
- **T9** Provider refresh failure handling (zeroauthy: `invalid_grant` marks the account unavailable).
- **T10** Log event types for the exchange.
- **T11** Existing accounts when `connected_accounts.active` turns false (zeroauthy: kept, exchanges refused).

## Plan 40 observation points

Actions III (D-0190).

- **X1** `setPrimaryUser` refusals and when the change applies.
- **X2** Risk assessment codes and confidence values.
- **X3** The error returned after `session.revoke`.
- **X4** `api.refreshToken` outside refresh exchanges (zeroauthy: undefined).
- **X5** Whether `enableScriptContext` is documented.
- **X6** `recordMethod`'s effect on `amr` (zeroauthy: `mfa` added).
- **X7** Sources of `linking_id` and `correlation_id`.
- **X8** `user.multifactor` values.
- **X9** Which Action claims `/userinfo` echoes.
- **X10** Hosted-page display of `api.validation.error` on custom fields.

### Plan 27/28 carryover closure in Plan 40

The persistent console cap and sandbox addon/sibling assertions are closed by
Plan 40 Task 9. The cap is applied after masking; the transient Test response
retains its 64 KiB bound. The bypass tests now attach the engine to the counting
store. Result-URL options cover arrays, null and nested values; null options
are treated as omitted. Ticket challenge coverage now checks exact expiry and
timestamp aliasing. The ErrPrecondition codec sentinel assertion was already
present. Hosted internal fields and validation rendering are covered by Task 8.
Broader historical store/build/Deploy review polish remains in the originating
implementation records; it is not reported as completed here.

## Plan 38c observation points

Tenant network ACLs (D-0250). Check each against Auth0.

- **N1** Whether a `redirect` carries the original path or query (zeroauthy: neither).
- **N2** `match` combined with `not_match` (zeroauthy: LR38c-7).
- **N3** The blocked response body (zeroauthy: `403` with `access_denied` on APIs, a plain page on hosted pages).
- **N4** Whether `log` is the documented monitoring mode (zeroauthy: LR38c-8).
- **N5** The default when nothing matches (zeroauthy: allow).
- **N6** The routes the `authentication` scope covers.
- **N7** The `acls_summary` fields (zeroauthy: one log per rule per replica per 10-minute window).
- **N8** How `user_agents` and `hostnames` compare (zeroauthy: LR38c-13).
- **N9** The status for creating an 11th ACL (zeroauthy: `400 too_many_network_acls`).

## Plan 38d observation points

Management API gaps (D-0240). Check each against Auth0.

- **G2** Organization roles in a user's effective roles (zeroauthy: not included).
- **G3** `revoke-access` with another user's session ID (zeroauthy: `404`, nothing changes).
- **G4** Repeating `strategy` on `/clients/{id}/connections`.
- **G5** Risk assessment defaults (zeroauthy: `enabled` false, `remember_for` 30).
- **G6** Known devices when risk assessment is disabled.
- **G7** Assessor names `clear` accepts (the OpenAPI lists only `new-device`).
- **G8** Rules and hooks writes, reads and deletes on a tenant without them.
- **G9** The `/clients` `q` syntax Auth0 supports.

## Plan 45c observation points

Infrastructure hardening (D-0280). Check each against Auth0.

- **I1** Where Auth0 publishes custom signing keys (zeroauthy: marked custom domains only, LR45c-2).
- **I2** Whether the Plan 17 MySQL gap-lock case shares the Actions deploy fix.
- **I3** The backoff key before a user exists; whether passwordless and signup sends back off.
- **I4** Auth0's immediate-retry count and wait steps (zeroauthy: LR45c-3).
- **I5** The `/mfa/challenge` answer while backed off (zeroauthy: `429 too_many_requests` with `Retry-After`).

## Plan 45a observation points

Security hardening (D-0260). Check each against Auth0.

- **K1** Auth0's wrapping algorithm and imported key format for customer-managed keys (zeroauthy: see D-0260).
- **K2** How Auth0 lists `tenant-encryption-key` entries (one per tenant master key, or only the active one).
- **K3** Concurrent pre-activation customer keys: whether a second `create` replaces or refuses the first.
- **K4** Kernel-level outbound address filtering without a seccomp user notifier (zeroauthy: the runner's JavaScript guard stays).

## Plan 44 observation points

ACUL and the remaining Universal Login modes (D-0230). Check each against Auth0.

- **Z1** Which unblock and email-identifier screens exist on zeroauthy.
- **Z2** Auth0's answer for an unknown prompt/screen pair.
- **Z3** Auth0's head-tag and filter limits.
- **Z4** Context members learned only from the SDK.
- **Z5** `social_buttons_layout` default.
- **Z6** Passkey-first behaviour details with identifier-first.
