# Compatibility Matrix

Status of Auth0-compatible surfaces in zeroauthy. This page is the detailed
evidence log; the user-facing summary, with the gaps listed first, is
[docs/compatibility.md](../compatibility.md), and the list of features at
parity is [FEATURES.md](../../FEATURES.md).

| Surface | Status | Notes |
|---------|--------|-------|
| Discovery (`/.well-known/openid-configuration`) | Implemented | Advertises only implemented grants; `/authorize` is now served; advertises `end_session_endpoint` (`/oidc/logout`) and `revocation_endpoint` (`/oauth/revoke`) |
| JWKS (`/.well-known/jwks.json`) | Implemented | current, next, previous keys; published without `alg` so one key verifies RS256 and PS256 tokens (D-0063 C19; possible deviation if Auth0 publishes `alg`) |
| `/oauth/token`: `client_credentials` | Implemented | Verified with @auth0/auth0-auth-js 1.16.1, auth0/legacy 7.4.0, express-oauth2-jwt-bearer 1.11.0 |
| `/authorize`: `response_type=code`, PKCE (S256), `response_mode` query / fragment / form_post / web_message, `prompt` none / login, `max_age`, `connection`, `screen_hint=signup`, `login_hint` | Implemented | Verified with @auth0/auth0-spa-js 2.28.3 (login, silent auth, reload) |
| `/oauth/token`: `authorization_code` | Implemented | ID token with `at_hash`, `sid`, `nonce` |
| `/userinfo` (GET, POST) | Implemented | |
| Hosted login: `/u/login`, `/u/signup` | Implemented | Database, custom database, social and enterprise (OIDC, Google, Microsoft, Apple) connections, passwordless email and SMS codes, and MFA prompts (OTP, email, SMS, voice, recovery codes, security keys, device biometrics). Magic links come from the API only (D-0060). Passkey login, signup and enrollment prompts on database connections since Plan 33b ([passkeys](../passkeys.md)) |
| `/oauth/token`: `refresh_token` (rotation, reuse detection, leeway) | Implemented | Rotation verified with @auth0/auth0-react 2.28.2 (m5-react); reuse rejection is checked by a raw HTTP replay of the tokens the SDK rotated, not by an SDK call; @auth0/nextjs-auth0 4.32.0 obtains a refresh token via `offline_access` (observed in the server log, not asserted) but does not exchange it, and its server-side `/oauth/revoke` at logout was seen in the server log but is not asserted; leeway covered by server tests only. Opaque, stored hashed; no fixed length is promised (Auth0 lengthened its tokens in 2026-10) |
| `/oauth/revoke` | Implemented | Refresh tokens (whole family); JWT access tokens are not revocable |
| `/v2/logout`, `/oidc/logout` (RP-Initiated Logout with confirmation) | Implemented | `/v2/logout` verified with @auth0/auth0-react 2.28.2 (m5-react); `/oidc/logout` verified with @auth0/nextjs-auth0 4.32.0 (m5-nextjs, with `id_token_hint`, so no confirmation); the confirmation page and `returnTo`/`post_logout_redirect_uri` rejection are covered by server tests only; `federated` ignored; back-channel logout since Plan 41a ([logout](../logout.md)); no front-channel logout |
| `/oauth/token`: `password`, `http://auth0.com/oauth/grant-type/password-realm` | Implemented | Password-realm verified with auth0/legacy 7.4.0 (`oauth.passwordGrant` with `realm`: access, refresh and ID tokens; the refresh token then works with `oauth.refreshTokenGrant`) and @auth0/auth0-auth-js 1.16.1 (`getTokenByPassword` with `realm`, which sends `grant_type=password`: access token, verified against a non-default custom database connection in m9); the plain `password` grant without a realm (tenant `default_directory`) and brute-force throttling are covered by server tests only (D-0017) |
| `/dbconnections/signup` | Implemented | Verified with auth0/legacy 7.4.0 (`database.signUp` returns `_id`) and @auth0/auth0-auth-js 1.16.1 (`database.signUp`); undocumented error bodies use `{error, error_description}` (D-0018), covered by server tests only |
| `/dbconnections/change_password` and hosted password reset (`/u/reset-password`) | Implemented | Verified with auth0/legacy 7.4.0 (`database.changePassword` succeeds and a reset email is written; an unknown address also succeeds) and @auth0/auth0-auth-js 1.16.1 (`database.changePassword` returns the plain-text confirmation, the same for an unknown address). An unknown user gets the same 200 and no email (D-0018: the auth0-auth-js README's behaviour, chosen over the API reference's 404); server tests assert identical bodies and that no email is sent. Hosted flow verified in Chromium (m7-reset): "Forgot password?" link, emailed single-use link, new password, sign-in with it. Ending all sessions and refresh tokens on reset is covered by server tests only (D-0019) |
| Breached-password protection | Implemented with local fallbacks | Fixed HTTPS range lookup or indexed operator corpus; server mode defaults off. Checks verified login before issuance, signup, reset completion and plaintext Management writes. Blocking checker outages return a temporary failure; monitoring emits redacted events. Local A5 errors and corpus do not claim upstream or Credential Guard parity. Plan 21 adds user breach notifications; administrator notices and email unblock links remain deferred (D-0045). No real breach service call is required. |
| Custom database connections (`enabledDatabaseCustomization`, `import_mode`, `customScripts`, `configuration`) | Implemented | Scripts run in Node.js 22.13 or later (D-0022); guide: `docs/custom-db.md`. `login`, `get_user`, `create` and `change_password` are called by hosted login, the password grants, `/dbconnections/*` and the reset flow. `verify` runs when a verification ticket is opened, `delete` when a user is deleted through the Management API and `change_email` when its email changes (D-0043). Error responses: D-0023. Profiles: D-0024. Verified with auth0/legacy 7.4.0, @auth0/auth0-auth-js 1.16.1 and Chromium (m9) |
| Consent and user grants (`/u/consent`, `prompt=consent`, `use_scope_descriptions_for_consent`, `skip_consent_for_verifiable_first_party_clients`) | Implemented | Guide: `docs/consent.md`. Decisions D-0025 to D-0027. Verified with express-openid-connect 3.4.0 and Chromium (m10). A grant is stored only when the user accepts a consent screen (D-0026); grants are managed through `/api/v2/grants` (below) |
| Third-party applications: `strict` and `permissive` modes | Implemented | Strict verified by raw HTTP plus express-jwt 8.5.1 and jwks-rsa 4.1.0 (m10); permissive verified with express-openid-connect 3.4.0. Permissive behaviour follows Auth0's documentation because the maintainer's tenant cannot create permissive clients (D-0025) |
| API access policies (`subject_type_authorization`, client grant `subject_type`) | Implemented | `deny_all` verified with node-auth0 (password grant refused, m3); the other policies, scope capping and refresh re-checks are covered by server tests only. Client credentials always need a client grant (Auth0 offers no `allow_all` for clients) |
| Confirmation prompt for non-verifiable callbacks and `prompt=none` limits | Implemented | Verified with auth0-spa-js 2.28.3 (m10). Tenant and client `skip_non_verifiable_callback_uri_confirmation_prompt`; `consent_required` for `prompt=none` (D-0027) |
| `redirection_policy` (`open_redirect_protection`, `allow_always`) | Implemented | Decline error page verified in Chromium (m10); `allow_always` redirects are covered by server tests only (D-0027) |
| Domain connections (`is_domain_connection`) | Implemented | Third-party clients log in only through them; covered by server tests (and used by the m10 E2E tenant). `/dbconnections/*` still checks `enabled_clients` only |
| Storage drivers: memory, SQLite, PostgreSQL 14+, MySQL 8.0.17+ | Implemented | All pass `pkg/storetest` (SQLite in every test run; PostgreSQL 17 and MySQL 8.4 via `make test-sql` and CI); E2E runs on SQLite |
| Client credentials: `/api/v2/clients/{id}/credentials` (list, create, get, patch `expires_at`, delete) and the client settings `client_authentication_methods`, `signed_request_object`, `token_exchange` | Implemented | Public keys and X.509 certificates, `RS256`, `RS384`, `PS256`, at most two per application; `cert_subject_dn` and mutual TLS refused; the PEM is never returned; guide: `docs/client-authentication.md`. Decision D-0063 (LR35-1 to LR35-14, C1 to C22); unobserved points keep local answers |
| `private_key_jwt` client authentication | Implemented | At `/oauth/token`, `/oauth/revoke`, `/oauth/par` (LR35-1), `/mfa/challenge`, `/passwordless/start` and the native passkey endpoints; replay-protected by `jti`; one shared `401 invalid_client`; discovery lists it only when the store supports `client_credentials.v1`. Covered by server tests and `make e2e-client-auth` (auth-js `clientAssertionSigningKey` for client credentials, code and refresh; replay refusal; two-key rotation without `kid`; JAR and signed PAR in the browser; HS256/PS256/RS256 tokens verified by express-oauth2-jwt-bearer) |
| JAR: signed `request` at `/authorize` and `/oauth/par`, `signed_request_object.required` | Implemented | Unsigned (`alg` none) objects stay `request_not_supported`; `request_parameter_supported` and the algorithm lists appear in discovery with the capability; `oidcc-ensure-request-object-with-redirect-uri` is an expected skip. D-0035 amended by D-0063 |
| Management API v2: `/api/v2/token-exchange-profiles` and grant `urn:ietf:params:oauth:grant-type:token-exchange` with the `custom-token-exchange` Action trigger | Implemented | Custom authentication profiles only; limit of 100 per tenant (local); throttle stage `pre-custom-token-exchange`; logs `secte` and `fecte`; guide: `docs/token-exchange.md`. Decision D-0063. The pinned Deploy CLI 9.1.0 `tokenExchangeProfiles` and `clientAuthCredentials` handlers are proved for direct deploys in `make e2e-client-auth`; neither is in the four-cell export/import matrix (credential PEMs are never exported; profile matrix wiring is a follow-up). auth0-cli 1.37.0 `token-exchange` commands verified; it has no client-credentials command |
| `POST /oauth/par` | Implemented | First-party confidential clients with client-secret or `private_key_jwt` authentication (LR35-1) and an optional signed `request` object (bad object: `400 invalid_request_object`); guide: `docs/par.md`. Decision D-0028. Verified with express-openid-connect 3.4.0, @auth0/nextjs-auth0 4.32.0 and @auth0/auth0-auth-js 1.16.1 (`pushedAuthorizationRequests: true`). `response_type=token` is `501`, and `response_mode`/`prompt` are checked at PAR (differences from Auth0). mTLS and RAR are not supported |
| `request_uri` at `/authorize` | Implemented | From PAR only; replaces every other parameter except `client_id`; failures are error pages (D-0029). Strict third-party clients still refuse it (D-0025) |
| Client `require_pushed_authorization_requests` and tenant `pushed_authorization_requests_supported` | Implemented | A plain `/authorize` from a requiring client redirects with `invalid_request`; the seed refuses the client setting without the tenant setting, on public clients and on third-party clients (D-0029, D-0030) |
| Discovery: `pushed_authorization_request_endpoint`, `request_uri_parameter_supported` | Implemented | The endpoint appears only while the tenant setting is on; `request_uri_parameter_supported` is always `false` (D-0030) |
| `POST /oauth/device/code` | Implemented | RFC 8628 for first-party native clients without a secret; guide: `docs/device-flow.md`. Decision D-0031. Verified with Auth0.AuthenticationApi (auth0.net) 7.49.0 and Chromium (m10-device). Form or JSON body; 15-minute codes, 5-second interval |
| Grant `urn:ietf:params:oauth:grant-type:device_code` | Implemented | `authorization_pending`, `slow_down` (polls under 1 s apart), `access_denied` and `expired_token` as `403`/`429` per observation; tokens once; refresh tokens rotate and revoke as usual; no `sid` in the ID token (D-0031) |
| Tenant `device_flow` (`charset`, `mask`) | Implemented | `base20` or `digits`; seed refuses invalid masks and device grants on non-native, secret-holding or third-party clients (D-0033). Management API access implemented in Plan 19; API-valid unusable masks refuse device authorization |
| Device screens: `/activate`, `/device/confirmation`, `/device/success`, `/device/denied` | Implemented | Entry, confirmation (always shown), success and denied pages with the four `device-code-*` custom text prompts; login and consent reuse `/u/login` and `/u/consent` (D-0032). Activation limits are zeroauthy's own numbers (D-0034) |
| Discovery: `device_authorization_endpoint` | Implemented | Advertised with the device grant in `grant_types_supported` (D-0033) |
| Implicit/hybrid flows | Not implemented | Considered in Plan 41 only where Auth0's behaviour passes the OIDF profiles |
| Sign in with Apple (`apple`) | Implemented (Plan 39a); final plan checks tracked in implementation record | Web cross-site `form_post`, ES256 client-secret JWT, verified RS256 ID tokens, private relay and string `email_verified`, first-login names, native iOS code exchange with bundle audience binding. Local fixture lane `make e2e-apple`: Chromium, raw Node, node-auth0 7.4.0, auth0-cli 1.37.0 and Deploy CLI 9.1.0 four-cell round trip. No live Apple/Auth0 observation or Apple certification. A1–A7 remain optional and unobserved; no notifications or automatic revocation. Google/Facebook native switches are stored-only until Plan 39b. Guide: [social connections](../social-connections.md), D-0170. |
| GitHub (`github`) | Implemented (Plan 39c); final plan checks tracked in the implementation record | OAuth app sign-in with S256 PKCE, exact per-origin `redirect_uri`, the Auth0 scope flags, numeric `github|<id>` identity, verified primary email from `/user/emails` (login refused without one when `email` is on), tokens through `read:user_idp_tokens`. Local fixture lane `make e2e-github`: Chromium, Deploy CLI 9.1.0 YAML and directory round trip. No live GitHub or Auth0 observation. Auth0 documents none of the email handling, `email_verified`, `scope` or user ID format (unavailable, not confirmed). GitHub App is sign-in only; GitHub Enterprise hosts are refused on this strategy (see the GitHub Enterprise row); device flow and token refresh are unsupported. Guide: [social connections](../social-connections.md), D-0181, [evidence](observations/github-connection.md). |
| GitHub `profile: false` and `scope` | Local difference | `profile` is stored and round-tripped only: it adds no scope and does not stop profile attributes from syncing, because `GET /user` needs no scope and the subject comes from it. An input `scope` is accepted only when it equals the scope the flags produce, and is returned on read as that effective scope (same rule as Google). D-0181. |
| Tier 1 social providers (`facebook`, `linkedin`, `twitter`, `amazon`, `paypal`, `paypal-sandbox`, `salesforce`, `salesforce-community`, `salesforce-sandbox`, `yahoo`, `line`, `dropbox`, `box`, `bitbucket`, `shopify`) | Implemented (Plan 39b) | Descriptor-driven: fixed endpoints, Auth0's flags, effective `scope` on read, `<strategy>|<id>` identities, `email_verified` only where the provider verifies (LR39b-4), store capability `social.v1`. Local fixture lane `make e2e-social-providers`: Chromium logins for every Tier 1 strategy, Deploy CLI 9.1.0 YAML and directory round trip. No live provider or Auth0 observation (maintainer ruling 2026-11-27). Tier 2 is a later plan. Guide: [social connections](../social-connections.md), D-0180. |
| Tier 2 social providers (`baidu`, `bitly`, `daccount`, `dwolla`, `evernote`, `evernote-sandbox`, `exact`, `planningcenter`, `soundcloud`, `thirtysevensignals`, `untappd`, `vkontakte`, `weibo`, `wordpress`, `yandex`) | Implemented (Plan 39d) | Descriptor-driven; free `scope` returned as stored (LR39d-1); Exact regional `baseUrl` (LR39d-2); Evernote on OAuth 1.0a with `edam_userId`. Fixture lane `make e2e-social-providers`. No live provider observation. Unconfirmed provider details: SD-1…6. D-0182. |
| GitHub Enterprise (recipes, Plan 39e) | Documented and tested | Auth0's `github` connection is github.com only. GitHub Enterprise Server and GHE.com sign-in uses a documented `oauth2` recipe (`oauth2|<connection>|<id>`, verified primary email); GitHub Enterprise Cloud and Server sign-in through zeroauthy uses a documented `addons.samlp` recipe (persistent NameID, `username`/`full_name`/`emails`). `make e2e-github` and `make e2e-saml` load both recipes verbatim from the guides against fixture GitHub Enterprise hosts. GHE.com OAuth web URLs are not in GitHub's documentation (unconfirmed). Guides: [social connections](../social-connections.md#github-enterprise), [SAML](../saml.md#github-enterprise); D-0183. |
| `fitbit`, `instagram` | Stored, sign-in refused (Plan 39d) | Their providers retired these sign-in APIs (Fitbit 2026-11-02, Instagram Basic Display 2024-12-04). Created, read, patched and exported normally; `/authorize` refuses with no upstream call (LR39d-3, SD-7). |
| LinkedIn `strategy_version` 1 and 2 | Local difference | Stored and returned; sign-in is refused because LinkedIn retired those APIs (SP-8). D-0180. |
| Generic `oauth1` | Implemented (Plan 39b) | HMAC-SHA1 or RSA-SHA1, sealed request-token secret, `fetchUserProfile(token, tokenSecret, context, callback)`, host-signed `request.get({oauth})`; PLAINTEXT refused. D-0180. |
| Native Google and Facebook token exchange | Implemented (Plan 39b) | Facebook uses Auth0's documented session-info type; the Google `subject_token_type` is a local URN because Auth0 documents none (SP-3). Google `aud` must be the connection's `client_id`. D-0180. |
| Social connections (`google-oauth2`, `oauth2`) and basic OIDC (`oidc`, back channel) | Implemented (Plan 24) | Guide: `docs/social-connections.md`; decisions in the Plan 24 contract and D-0049. Login buttons, explicit `connection=`, S256 PKCE, RS256 ID tokens, restricted profile scripts (Node 25+), identity index, explicit linking, scoped upstream tokens (`read:user_idp_tokens`, individual GET only). Verified with node-auth0 7.4.0, auth0-cli 1.37.0 (`api` verbs) and Chromium against local mock providers (m24); no live provider or Auth0 tenant observed. Not included: remaining social providers, Token Vault, federated logout, automatic linking, development keys |
| Enterprise OIDC/Okta, connection keys and HRD | Implemented and locally verified/reviewed on Plan 36 branch; CI pending | See [enterprise connections](../enterprise-connections.md), D-0120 and observation points V1–V13. Public certificates only; private keys sealed, stable upstream subject identity, guarded HTTPS, front-channel state/nonce binding. |
| Passwordless and phone (Plan 34) | Implemented (merged) | Email/SMS passwordless codes and magic links, the OTP grant, Twilio/Custom/native-extension SNS, templates, phone Actions, SMS/voice MFA, database phone identifiers/signup/reset, code-based email templates, console and seed/Deploy CLI. Guides: `docs/passwordless.md`, `docs/phone-providers.md`. D-0060 records local rulings. Phone-provider protection `exponential` is stored but not enforced (Plan 45). Phone v1 is separately negotiated; old plugins return 501 `phone_unavailable` |
| Passkeys and WebAuthn MFA (Plan 33b) | Implemented | Passkeys on database connections (autofill, button, signup, progressive and local enrollment), security-key and device-biometric MFA, the native Passkey APIs and grant, per-host relying party IDs. Contract frozen in `internal/webauthnrules`; D-0062 records local rulings. Seed (client `mobile`, the grant, `guardian.webauthn_roaming.user_verification`, alias `relying_party_identifier`) and pinned Deploy CLI 9.1.0 handlers (`clients`, `databases` passkey options, `customDomains`, `guardianFactors`) carry the settings; security-key user verification has no Auth0 API or handler (LR33b-22). Operator guide: [passkeys](../passkeys.md). End-to-end acceptance: `make e2e-passkeys` (browser journeys with CDP virtual authenticators, native passkey grant, node-auth0, auth0-cli, Deploy CLI round trip, representative-secret audit) |
| Actions I (post-login, credentials-exchange, npm dependencies) | Implemented; locally verified and reviewed (Plan 27) | Fourteen operations, runtime/continue/versions/secrets, console, seed and offline builds; SQL/plugin/race/SDK/CLI/browser/four-cell Deploy evidence in [record](../superpowers/2026-10-27-plan-27-implementation-record.md). [Guide](../actions.md), [review](observations/actions.md), D-0053. Plan 40 adds `/userinfo` claims; phone/token-exchange/event triggers are implemented by their later plans; no live tenant observed |
| Actions III (Plan 40) | Implemented; verification in progress | Session/refresh effects, browser account linking, external authentication methods, local risk/event signals, per-session/client userinfo claims, transient signup fields/custom IDs and organization database-script context. Four undocumented triggers and session-transfer data remain deferred. [Record](../superpowers/2026-11-16-plan-40-implementation-record.md), D-0190. |
| Actions II (registration, password/reset, custom email, Modules) | Implemented locally; final review pending (Plan 28) | Seven triggers, 24 operations, durable jobs, immutable Modules, console/seed/plugin support. Local SQL/race/SDK/CLI/browser/four-cell Deploy acceptance passed; [record](../superpowers/2026-10-28-plan-28-implementation-record.md) carries exact scope and limitations. D-0054 local defaults remain distinct from unobserved upstream behavior. Arbitrary historical module-version graph migration is not demonstrated. |
| Management API v2: authentication (machine-to-machine tokens for the canonical `https://<tenant>/api/v2/` audience, operator tokens), errors, pagination, `fields` | Implemented | Guide: `docs/management-api.md`. Decisions D-0038 to D-0040 |
| Management API v2: `/api/v2/clients` (list, create, get, update, delete, `rotate-secret`) | Implemented | Verified with auth0-cli 1.37.0 (m13-mgmt-cli: `apps create/list/show/update/delete`, `api get clients`) and a contract test against `api/management.yaml`. Secrets encrypted and revealed with `read:client_keys` (D-0038); defaults and differences in D-0039 |
| Management API v2: `/api/v2/resource-servers` (list, create, get by ID or identifier, update, delete) | Implemented | Verified with auth0-cli 1.37.0 (m14-mgmt-cli: `apis create/list/show/update/delete/scopes list`) and the console (m14-console); contract test against `api/management.yaml`. Decision D-0041. Differences from Auth0: `signing_alg` `RS256`, `HS256` (secret returned on read) and `PS256` (Plan 35, D-0063; HS256 tokens carry no `/userinfo` audience); `token_lifetime_for_web` stored but unused; Plan 26 enforces `enforce_policies` and all four supported `token_dialect` profiles for custom APIs; `proof_of_possession` supports downstream DPoP (see [guide](../dpop.md)); `consent_policy` and `token_encryption` accept only null; system APIs can be read and granted, never deleted, and only some settings change; the built-in API is named "Auth0 Management API" (Plan 20) |
| Management API v2: tenant roles, role permissions/members, user roles and direct/effective permissions | Implemented | Plan 26: 16 scoped operations, source-preserving direct/role union, atomic assignment batches and current user-token enforcement; four token profiles, console and local SDK/CLI/browser evidence. Group inheritance arrived with Plan 37c; Plan 38d adds `/users/{id}/effective-roles`, `/effective-permissions` and their role sources (direct and group), equal to token-time permissions (D-0240). Early-access role ownership stays deferred. See [RBAC](../rbac.md) and [implementation record](../superpowers/2026-10-27-plan-26-implementation-record.md). |
| Management API v2: remaining GA routes (Plan 38d) | Implemented | `revoke-access`, device credentials (current-user tokens, LR38d-8), risk assessment settings and `clear`, `/clients/{id}/connections`, retired Rules/Hooks answers (LR38d-7), every documented list parameter (LR38d-6, LR38d-10). Not served: verifiable-credential templates (not planned), Early Access routes. Guide: [Management API](../management-api.md), D-0240. |
| Management API v2: `/api/v2/keys/encryption*` (list, get, create, wrapping key, import, rekey, delete) | Implemented | Plan 45a, D-0260. Customer-provided root keys import with `CKM_RSA_AES_KEY_WRAP` (LR45a-11); one current customer key (LR45a-14); only `customer-provided-root-key` can be created; storage plugins without `key_hierarchy.v1` answer `501`. Guide: [encryption keys](../encryption-keys.md). Observation points K1–K3. |
| Management API v2: `/api/v2/prompts/rendering`, `/api/v2/prompts/{prompt}/screen/{screen}/rendering` (list, bulk update, get, update) and the ACUL host page | Implemented | Plan 44, D-0230. Served on canonical and custom hosts (LR44-5); screens zeroauthy lacks are stored, not served (LR44-1); reset ticket pages stay standard (LR44-10); SRI required (LR44-2); `Referrer-Policy: same-origin` (LR44-8). E2E with `@auth0/auth0-acul-js` 1.11.0 (`make e2e-acul`). Guide: [ACUL](../acul.md). |
| Management API v2: `/api/v2/client-grants` (list, create, get, update, delete) | Implemented | Verified with auth0-cli 1.37.0 (`client-grants create/show/list`, `api` verbs) and the console. Decision D-0041. Differences: scopes the API does not define are refused on create as well as update; grants to a Management API only for the tenant's own identifier and its scopes; `organization_usage`, `allow_any_organization`, `authorization_details_types` and `default_for` accept only inert values; checkpoint paging (`from`/`take`) is supported, the `allow_any_organization` and `default_for` list filters are not |
| Management API v2: `/api/v2/connections` (list, create, get, update, delete) and `/connections/{id}/clients` | Implemented | Database connections (strategy `auth0`) and, since Plan 24, `google-oauth2`, `oauth2` back-channel `oidc`, and Plan 39a `apple` (provider secrets write-only, immutable bindings; see `docs/social-connections.md`). Verified with auth0-cli 1.37.0 (m15-mgmt-cli: `connections create/list/show/update/delete`, `enabled-clients show/update`, sign-ups with refused and accepted passwords) and the console (m15-console); contract test against `api/management.yaml`. Decision D-0042; observations in `docs/compat/observations/management-connections.md`. Enforced: password complexity, history, dictionary (`en_10k`, `en_100k`, custom words), personal data, username limits, brute-force gating. Stored, not enforced: `authentication_methods`, `passkey_options`, `attributes`, `precedence`, `mfa`, `non_persistent_attrs`, `metadata`, `connected_accounts`, `never_on_login` and others (listed in D-0042). Differences: other strategies refused; script size limit is zeroauthy's; legacy `min_length` above 72 refused; history, dictionary and personal-data runtime behaviour was not observable on Auth0 and is zeroauthy's own |
| Operator-only script try (`POST /api/system/tenants/{tenant}/connections/{id}/scripts/{name}/try`) | Implemented | zeroauthy extension, not an Auth0 surface. Configuration values are masked in its response and in the server log (D-0042) |
| Management API v2: `/api/v2/users` (list and v3 search, create, get, update, delete) and `/api/v2/users-by-email` | Implemented | Verified with auth0-cli 1.37.0, node-auth0 and the console (m17); contract test against `api/management.yaml`. Decision D-0043; query guide `docs/user-search.md`; observations in `docs/compat/observations/management-users.md`. Differences: search is immediately consistent; default picture uses Gravatar `d=mp`; `device.*_asn` not returned; `blocked: false` is never shown; `search_engine=v1` refused |
| Management API v2: `/api/v2/users/{id}/identities` (link, unlink) | Implemented | By `provider`/`user_id` or `link_with` (an ID token of the calling client). Unlink recreates the secondary from `profileData` only (D-0043) |
| Management API v2: `/api/v2/users/{id}/sessions`, `/api/v2/sessions/{id}` | Implemented | Checkpoint paging only; deletes are `202`; ordinary deletion preserves offline tokens and invalidates online tokens; explicit revoke ends both (D-0043, D-0070) |
| Management API v2: `/api/v2/users/{id}/refresh-tokens`, `/api/v2/refresh-tokens/{id}` | Implemented | zeroauthy ID formats (no `dcr_` prefix); deleting one revokes its rotation family (D-0043) |
| Management API v2: `/api/v2/grants` (list, delete by user, delete by ID) | Implemented | `clientID` (sic) and a sorted `scope` array, as Auth0 returns them (D-0043) |
| Management API v2: `/api/v2/tickets/password-change`, `/api/v2/tickets/email-verification` | Implemented | Hosted pages `/u/reset-verify` and `/u/email-verification`; the verification email is sent at sign-up and user creation. Success page of a password-change ticket does not redirect to `result_url`, as on Auth0 (D-0043) |
| Management API v2: `/api/v2/emails/provider` | Implemented | Tenant-scoped, write-only encrypted credentials; nine executable adapters. No provider or disabled provider uses the server-wide driver; enabled-provider failures do not fall back. node-auth0 7.4.0 and auth0-deploy-cli 9.1.0 local lanes; live upstream behavior unavailable (D-0047). Guide: [docs/email.md](../email.md) |
| Management API v2: `/api/v2/email-templates` | Implemented | Fourteen names with bounded restricted Liquid rendering. Verification and reset (link and code), welcome, user security notices, MFA (`mfa_oob_code`, `enrollment_email`) and organization invitations are sent; only `async_approval` (CIBA) remains stored-only. Reset aliases are local choices, not observed upstream (D-0047). |
| System email preview and test routes | Implemented (zeroauthy extension) | Target-tenant operator grants; synthetic preview context; test send only to the verified operator address. Fixed-window limits; uncertain started sends are not retried. Not an Auth0 Management API route (D-0047). |
| Management API v2: jobs (user import, user export, verification email) | Implemented | Guide: `docs/user-import.md`; D-0044. Imports accept Auth0 hash formats and upgrade on sign-in to argon2id; masked record errors; gzipped CSV/NDJSON exports with 60-second download URLs; jobs retained 24 hours. E2E clients: auth0-cli 1.37.0, node-auth0 7.4.0 and Chromium (m18) |
| Tenant settings GET/PATCH | Implemented (Plan 19) | [Guide](../tenant-settings.md), T1–T3 and D-0045. Integer hour/minute writes, numeric-hour reads, nested merge and arrays replace. Existing-session rules and sparse/projection defaults are explicit local fallbacks. All flags and future-feature families listed in the inventory are stored-only (disable_impersonation read-only). |
| Attack protection (five GET/PATCH pairs) | Implemented with differences (Plan 19) | [Guide](../attack-protection.md), A1–A6 and D-0045. Shared reservations/counters and reset-mail budget. Local connection-scoped identity rules, deterministic 15-minute bot risk, explicit legacy migration and breach availability/errors differ from unobserved/proprietary behavior. User notification emails (blocked account, stolen credentials) are sent, once per user per day; administrator notices and unblock links are not. Phone-provider protection `exponential` is stored but not enforced (Plan 45); passwordless/custom exchange stages inert. |
| CAPTCHA | Partial (Plan 19) | reCAPTCHA v2/Enterprise, hCaptcha, Friendly v1 verified server-side; automated tests use local mocks, not real provider accounts/assets. Arkose/Auth Challenge/Simple CAPTCHA and fail_open stored-only, required unavailable challenges refuse. Credentials omitted; global replay protection; first-use transaction binding only where provider protocol supports it. Direct APIs return requires_verification without inline proof transport. |
| User blocks and IP anomalies GET/DELETE | Implemented (Plan 19) | Automatic state is tenant scoped, distinct from administrative blocked. Unknown user ID 404; unknown identifier DELETE 204; unblocked IP GET 404/DELETE 204. Exact scopes and recovery in guide; linked-identity rules are local fallbacks. |
| Management API v2: managed signing keys | Implemented (Plan 20; local verification) | RS256 lifecycle, certificate backfill, rotation retains unrevoked previous keys; revoke is explicit. `read:signing_keys`, `create:signing_keys`, `update:signing_keys`. Live Auth0 wire behavior unavailable. See [signing-keys.md](../signing-keys.md). |
| Management API v2: custom signing JWKS | Implemented as stored-only (Plan 20) | Public JWKS is isolated from canonical JWKS and token verification. Publication remains a follow-up; Plan 23 TLS state does not change token-signing key distribution. |
| Deploy CLI migration | Implemented for four supported families (Plan 20; local verification) | Pinned CLI 9.1.0 passes YAML/directory generated/preserved-ID imports, repeat/update checks and runtime credentials. Database/generic connections/attack-protection handlers are explicitly tool-unsupported pending required APIs. Upstream lane unavailable. See [deploy-cli.md](../deploy-cli.md). |
| Admin console (`/admin` on the system host) and system API (`/api/system/tenants`, `/api/system/operators`) | Implemented | zeroauthy extension, not an Auth0 surface. Guide: `docs/console.md`; D-0040. Verified in Chromium (m13-console) |
| SAML 2.0 (IdP add-on `addons.samlp`, SP `samlp` connections) | Implemented (Plan 37a; local verification) | Redirect/POST bindings, signed SLO both ways, encrypted assertions, replay store, metadata. No artifact/SOAP/ECP. Verified with pinned @node-saml/node-saml 5.2.0, samlify 2.15.1 and the Deploy CLI. See [SAML](../saml.md), D-0130. |
| WS-Federation (IdP add-on `addons.wsfed`, RP `adfs` connections) | Implemented (Plan 37b; local verification) | SAML 1.1 RSTR tokens, `client_aliases` realms, federation metadata, `wsignout1.0`/`wsignoutcleanup1.0`; ADFS from `adfs_server` or `fedMetadataXml`, thumbprint trust, SAML 1.1 and 2.0 tokens, replay store, HRD, upstream sign-out. No WS-Trust, no JWT tokens. Verified with xml-crypto 6.4.0 fixtures and the Deploy CLI. See [WS-Federation](../ws-federation.md), D-0140. |
| Inbound SCIM 2.0 and directory groups | Implemented (Plan 37c Phase A; local verification) | SCIM Users and Groups for `samlp`, `oidc`, `okta` and `waad` connections (`eq`/`and`/`or` filters, PATCH with Entra and Okta shapes, deactivation ends sessions and refresh tokens); configuration, mapping and hashed tokens (two active, scoped); groups with tenant and organization group roles in tokens, effective-role sources and Actions `api.groups`. No bulk, sort, ETags. Verified with node-auth0 7.4.0, an RFC 7644 client and the Deploy CLI. See [SCIM](../scim.md), D-0150. |
| Self-service SSO (profiles, custom text, SSO tickets, hosted assistant; connection profiles) | Implemented (Plan 37c Phase B; local verification) | Assistant for `samlp`, `oidc`, `okta`, single-directory `waad` and `adfs`, writing through the Management handlers; domains only from the ticket's `pending_domains`; SCIM token step; test sign-in is an ordinary login. No domain verification, `en` only, no other IdP types; connection profiles stored, not applied. Verified with node-auth0 7.4.0, Chromium and samlify. See [Self-service SSO](../self-service-sso.md), D-0150. |
| Google Workspace connections and directory provisioning | Implemented (Plan 37c Phase C; fixture coverage only, ruling 2026-11-22) | `google-apps` login requires the ID token's `hd` to equal `domain`; `user_id` email or Google ID; the 11 directory provisioning operations; administrator consent through a system API link (Auth0: Dashboard); users created, updated and blocked, all or selected groups mirrored; `ext_*` stored only; `admin_*` options refused. See [Directory provisioning](../directory-provisioning.md), D-0150 LR37c-14…16, Q18–Q19. |
| Active Directory / LDAP (`ad` connections) | Implemented (Plan 38a; local verification) | Auth0's AD/LDAP Connector v8.0.5 unchanged: provisioning ticket, WebSocket hub with certificate-signed connector tokens, password login, Kerberos through the connector's WS-Fed endpoint, groups as profile data, password change through `PATCH /users/{id}`, `GET /connections/{id}/status`, forwarding between replicas. No native LDAP bind, no credential cache. Verified with the real connector and its mock LDAP server, node-auth0 and the Deploy CLI. See [AD/LDAP](../ad-ldap.md), D-0160. |
| Deprecated endpoints (`/oauth/ro`, `/delegation`, `/tokeninfo`, `/oauth/access_token`, impersonation) | Not planned | Deprecated by Auth0 |
| Hosted page languages (`ui_locales`, `Accept-Language`, `enabled_locales`, per-tenant `custom_text`) | Implemented | English and French catalogs ([i18n](../i18n.md)); verified with @auth0/auth0-spa-js 2.28.3 (`ui_locales`) and browser `Accept-Language`; the custom-text Management API is implemented (Plan 22, below) |
| Storage plugins (`plugin://` DSN, gRPC) | Implemented | zeroauthy extension, not an Auth0 surface; Go SDK in `pkg/storeplugin`; see D-0021 |
| OpenID conformance: Basic OP | Certified 2026-10-30 (commit `38b4229`); local: passing (accepted warnings/skips per D-0036) | OIDF suite, plan `oidcc-basic-certification-test-plan`; see `docs/conformance.md` |
| OpenID conformance: Config OP | Certified 2026-10-30 (commit `38b4229`); local: passing (accepted warnings/skips per D-0036) | OIDF suite, plan `oidcc-config-certification-test-plan`; see `docs/conformance.md` |
| OpenID conformance: Form Post OP | Certified 2026-10-30 (commit `38b4229`); local: passing (accepted warnings/skips per D-0036) | OIDF suite, plan `oidcc-formpost-basic-certification-test-plan`; see `docs/conformance.md` |
| OpenID conformance: RP-Initiated OP | local: passing (accepted warnings/skips per D-0036); not certified (OIDF certifies it only with a session, front- or back-channel logout profile; Plan 41) | OIDF suite, plan `oidcc-rp-initiated-logout-certification-test-plan`; see `docs/conformance.md` |

| Plan 22 surface | Status | Boundary |
|---|---|---|
| Branding, page-template and theme Management APIs | Implemented | All 16 branding/prompt operations exercised by pinned Node SDK 7.4.0 and Auth0 CLI 1.37.0 against local tenants. Theme create activates; inactive updates do not; default deletion clears its pointer. Live upstream observation unavailable (D-0048). |
| Prompt settings, localized custom text and partials | Implemented with stored-only fields | Identifier-first affects new transactions; Classic/WebAuthn-first remain stored only. Four slots on login/identifier/password/signup are active. Captured `ulp-` data stays transient. Recognized future groups are preserved without runtime claims. |
| Hosted branding and bounded Liquid/HTML/CSS | Implemented restricted subset | Public escaped context, trusted head/widget insertion, typed CSS, bounded evaluation and built-in fallback. Arbitrary Auth0 templates/JavaScript are not supported. Original protocol-page CSP retained. Guide: [branding](../branding.md). |
| Console branding editors and synthetic preview | Implemented | Labeled active theme controls and JSON for stored fields; no-network preview only in capability-free sandboxed srcdoc. Per-document style nonce handles inherited console CSP; no scripts/forms/navigation. |
| Deploy CLI branding/theme/prompt migration | Supported local families | Nonempty YAML/directory × generated/preserved credentials; strict comparison detects changed content. Plan 23 supersedes the historical template-export block with real domain inventory and strict template-body checks. ACUL discovery remains unavailable. No missing resource is normalized away. |

| Plan 23 surface | Status | Boundary |
|---|---|---|
| Management API v2: custom domains | Implemented (Plan 23; local evidence) | Nine scoped operations, TXT proof, global normalized registry, one-time self-managed proxy key and ready-only default selection. RP ID stored-only; exact upstream tenant behavior unobserved. [Guide](../custom-domains.md), [acceptance record](../superpowers/2026-10-26-plan-23-implementation-record.md). |
| Shared automatic TLS | Implemented (zeroauthy extension) | Fenced encrypted ACME orders/account/certificates/shared HTTP-01 and TLS-ALPN-01; expiry refusal and renewal. Hosted apex/wildcard DigitalOcean DNS-01 is deployment-owned. Local Pebble/DNS/fake provider evidence; no real provider credentials used. |
| Public origin binding | Implemented (Plan 23) | Issuer follows serving public origin, canonical Management audience stays stable; codes/PAR/device/session/refresh/tickets bind origin. Legacy empty origin means canonical; noncanonical reauthentication/reissue required. Queued notification links recheck certificate readiness before sending. |
| Deploy CLI custom domains and templates | Implemented for pinned supported subset (Plan 23) | Strict four-mode domain/default/template-body migration; explicit identity preparation and declaration/proof/default staging. CLI cannot clear a custom default or import x-azure-clientip/empty header; those limits are asserted, not normalized. ACUL excluded. |

## Plan 25 email-account inventory (2026-10-26)

Implemented (Plan 25); guide: `docs/email-account-connections.md`. Microsoft
personal (`windowslive`) and work/school (`waad`) target public-cloud v2 only.
Google Gmail/Workspace/non-Gmail accounts preserve the predecessor adapter.
Local differences: fixed Microsoft openid/profile/email scopes, no Graph or
profile scripts, false/absent Microsoft email verification, organizations-only
multitenancy, tenant-bound `tid:oid` identifiers, immutable identity bindings,
explicit rejected unsupported security options, and capability/data preflight.
No legacy Live/Graph ID parity or live provider observation is established.
See [email-account evidence](observations/email-account-connections.md) and
D-0051. Verified against local mock providers only: Chromium code+PKCE logins
for nine personas (m25), node-auth0 7.4.0, auth0-cli 1.37.0 and the strict
Deploy CLI 9.1.0 four-cell matrix with post-import logins. No live Microsoft,
Google or Auth0 observation.

Plan 26 implemented and locally verified (2026-10-27): tenant roles,
direct permissions, effective direct-role union, RBAC enforcement and four token
profiles. See [public contract review](observations/roles-permissions.md) and
D-0052. All 16 tenant-role operations, current grant enforcement, console,
SDK/CLI/browser and four-cell Deploy CLI migration pass local verification;
group APIs remain deferred; Plan 29 adds organization roles/effective roles. See the
[implementation record](../superpowers/2026-10-27-plan-26-implementation-record.md)
for full SQL/race/conformance results and unavailable live evidence.

Plan 29 Organizations I is implemented locally: CRUD/name lookup, members,
organization assignments of tenant roles, enabled connections, login prompt and
picker, signup/auto-membership, claims and refresh checks, hosted branding and
Actions context, console/seed and per-tenant operators. See the
[guide](../organizations.md), [observation notes](observations/organizations.md),
D-0055 and [verification record](../superpowers/2026-10-28-plan-29-implementation-record.md).
Observed facts remain distinct from unobserved local login/refresh decisions.

The Early Access `/organizations/{id}/connections` compatibility subset manages
the same links as `enabled_connections`, with disabled links, local names and
stored delegation metadata. Organizations II adds invitations, grant writes and
explicit-org M2M policy, discovery domains/email discovery, search and application
entitlement. Domain verification is administrator attestation, not a DNS check.
MFA is unavailable and first-time federated invitation provisioning fails closed.
See the [Plan 30 record](../superpowers/2026-10-29-plan-30-implementation-record.md)
for actual verification outcomes and retained limitations. Directory groups and
organization group roles arrive with Plan 37c ([SCIM](../scim.md)). `require` applications reject
password/password-realm/device grants at configuration time (400).
Organization grants persist their original connection across session expiry
and refresh rotation; current membership, connection and client policy are
re-checked before new tokens. Local operator discovery is
`/api/console/tenants`; system mutation stays under `/api/system/operators`.

## Plan 31 implementation and acceptance (2026-11-01)

Implementation, Task 16 acceptance and final regression are complete. The prior CLI selector blocker was independently observed, fixed and verified by the passing logs E2E. Exact snapshot identities, original failures, successful retries and skips are in the [final validation record](../superpowers/2026-11-01-plan-31-final-validation.md). The [guide](../logs.md) lists operational limits and all codes;
the [emitted-code audit](../superpowers/2026-10-31-plan-31-task-16a2-audit.md)
maps the 60 targets to production decisions and real event assertions.
See [D-0057](decisions.md#d-0057--tenant-logs-streams-and-statistics-contract-2026-10-30),
[the inventory](../../internal/logrules/inventory.json) and the
[implementation record](../superpowers/2026-10-30-plan-31-implementation-record.md).

| Surface | Frozen boundary / local difference |
|---|---|
| Event inventory and privacy | 180 codes including 171 current catalog, eight legacy filter-only codes and spec-required local `fapi`; original summaries, exact emission targets and deferred plan owners. 60 emitted targets / 120 deferred rows are explicitly listed in the guide. Source bodies use deny-by-default resource allowlists; `[REDACTED]`, recursive secret-name scrubbing and request-value masks are local privacy rules. No generic notification-success code is invented. |
| Logs API | Ten explicit logs/streams/stats operations documented with sources, scopes, limits, envelopes and errors. Checkpoint ignores q/projection/totals/page per public prose; take-only is local recent mode. Local 56-digit IDs, 100-item requests, 1,000-result page bound, bounded Lucene subset, two-second settlement plus store commit serialization. Page totals capped at 1,000 locally; exactly one search_engine=v3 accepted locally on global page search following independent acceptance observation; other values/duplicates rejected locally. Existing bounded query semantics remain; full search-v3 parity is not claimed. |
| Storage and recorder | Deployment retention 30 days/minimum one, memory ring 10,000, asynchronous at-most-once enqueue that never fails requests. Daily counters survive retention. Logs v1 plugin capability missing => 501 logs_unavailable. Native memory/SQLite/PostgreSQL/MySQL and gRPC implementations exist; final memory/SQLite/PostgreSQL/MySQL and gRPC race checks passed within their recorded scope. |
| Event shape | location_info omitted; no GeoIP database. Optional security_context only for trusted available signals; no invented environment_name or is_mobile alias. Canonical deletion/unblock are sdu/ublkdu; scpn is phone change and deferred. |
| Stream configuration | Eight strict sink schemas with secret annotations; secrets sealed and read as marker, omitted PATCH preserves. startFrom is a create-only RFC3339 timestamp; internal StartFrom survives storage and filters Date/Seq skew. eventbridge/eventgrid stored permanently suspended without delivery. |
| Delivery | Six vendor adapters implemented; exact mappings explicitly local. HTTPS and dial-time public-address checks; opt-in insecure/private networking, no redirects, TLS verification retained. Batches <=100, ten-second timeout, retries 1s–5m, suspend after 24h, ordered at-least-once with checkpoint retention. PII applies to outgoing copies only. |
| Actions troubleshooting | Console-only scrubbed lines capped at 256 Unicode characters/Action (transient Test output: 64 KiB) and ten-day retention; Optional scrubbed explicit-denial display metadata is operator-only and bounded to 512 characters; runtime errors stay separate. Management execution response unchanged. Single Management audit middleware replaces per-handler emission. |
| Stats | read:stats; daily default seven inclusive UTC days, local max 366 with zero-filled dates; active users within 30 days from existing last_login. Login counters use one matching s/ssa/sepft event per flow. |
| Evidence | Public primary documentation plus the sanitized independent [selector acceptance observation](observations/2026-11-01-logs-search-selector.md); implementer made no tenant contact and used no UI capture, credentials or proprietary source. Unknown upstream marker/error/default/adapter behavior is labeled local. Per-code source/event-test audit is recorded. Production SQLite browser/SDK/stream restart fixture runs with representative secret scanning; prior pinned CLI filtered list/tail failure is recorded; selector fix acceptance and final regression passed within the explicitly recorded skips, conformance outcomes and unavailable upstream lanes. |

### Plan 32 — Event streams (implemented; local verification complete)

The public catalog 0.13.6 is frozen in `internal/eventrules`. Tasks 1–13 implement
transactional capture; stream CRUD with sealed write-only credentials; guarded
webhooks, retries, failure records, redelivery and auto-disable; durable
`event-stream` Actions; SSE resume; console, seed and pinned Deploy CLI round
trips. Memory, SQLite/PostgreSQL/MySQL and Events-v1 gRPC stores are implemented;
older plugins retain normal operation with event routes unavailable. Group types
wait for Plan 38. EventBridge is stored disabled with a deterministic local partner
source placeholder. No upstream signature header is claimed.

[The operator guide](../event-streams.md) describes behavior and limitations.
D-0058 records local retention, update-boundary, timeout/retry interpretation,
test-delivery, quota/cadence, empty geo, outbound guard and disabled-cloud rulings.
Read-only `total_failures` reports extant failed deliveries, a local console
extension. Ordinary webhook query strings are preserved; embedded credentials,
fragments, redirects and unsafe transport headers are refused. Migration 0032 persists tenant-local purge watermarks for cursor expiry, including
fully purged sets. Unknown history removed before that migration cannot be inferred.
Action attempts use isolated bounded Node processes with persistent host cache.
The original relative 10% memory capture-overhead target was not met; the record
retains the measured result and replacement coarse guard.

Task 14 local acceptance, whole-branch review, correctness fixes and fresh final
regression are complete. All twelve commands exited 0 on the fixed source; actual
skips and conformance warning/review outcomes remain distinct from passes. E1–E8
lack separate observer evidence, and no upstream parity pass is claimed. See the
[post-fix validation](../superpowers/2026-11-02-plan-32-postfix-validation.md) and
[implementation record](../superpowers/2026-11-01-plan-32-implementation-record.md).

### Plan 33 — MFA runtime and acceptance

Tasks 1–13 implement OTP, verified-email codes and replacement recovery codes,
Guardian/user management, memory/SQLite/PostgreSQL/MySQL storage and separately
negotiated MFA v1 plugins. Hosted login, password grants, remember-browser,
Actions and console administration are implemented. The new `make e2e-mfa`
acceptance lane uses the production app, SQLite browser journey, pinned
node-auth0 7.4.0, auth0-auth-js 1.16.1 and Auth0 CLI 1.37.0 with an independent
RFC 6238 generator. Its recorded results and remaining checks belong to the
[implementation record](../superpowers/2026-11-02-plan-33-implementation-record.md);
Fresh full SQLite and memory acceptance and isolated PostgreSQL/MySQL client
lanes passed. Final regression has recorded failures, skips and warnings: the
30-minute SQL attempt timed out before a 90-minute run passed, the general E2E
command skipped optional cases, conformance reported review/warning/skip results,
and the pinned Deploy CLI matrix remains failed. The whole-branch review's
Critical and Important findings are fixed; affected-package race, three-dialect
SQL, source checks and `make e2e-mfa` exited 0 on fixed source.

D-0059 retains unobserved M1–M9 gaps. WebAuthn factors are enforced since Plan 33b (D-0062);
SMS and voice MFA are live since Plan 34; push and Duo enforcement are
unavailable. MFA grants are implemented but omitted from discovery until
upstream evidence is available. Deploy CLI 9.x cannot export
`guardianFactorProviders` because of a bug in the tool itself (its exporter
expects a response shape its own node-auth0 7.x does not return); the server's
provider API works and the handler is classified as a tool bug (D-0059,
[MFA guide](../mfa.md#deploy-cli-and-troubleshooting)).

### Plan 34 — Passwordless and phone (merged)

Plan 34 is merged. `internal/phonerules` and the API documents freeze the
wire contract (D-0060). `/passwordless/start`, `/passwordless/verify_redirect`
and the OTP grant are served; the phone Action triggers
`custom-phone-provider` and `send-phone-message` run; SMS and voice MFA and
the code-based email templates are live. Differences frozen as local rulings:
Guardian `auth0` uses the tenant phone provider, `sns` is an extension,
`twilio_token` is never returned, magic links come only from the API (not the
hosted prompt), phone-provider protection `exponential` is stored but not
enforced (Plan 45), and gaps P1–P24 stand until observed. Guides:
[passwordless](../passwordless.md), [phone providers](../phone-providers.md).

## Plan 48 refresh-token completion

The implemented surfaces are rotation conversion/strict overlap, MRRT,
online refresh tokens with public-client DPoP, token/session metadata and
device history, list/bulk revocation, grant cascade, explicit session revoke,
and client-credentials quotas. See [the guide](../refresh-tokens.md).
The dedicated acceptance lane exercises local pinned SDKs and actual Deploy
CLI four-cell round trips. Plan-wide checks and CI are tracked separately in
[the implementation record](../superpowers/2026-11-16-plan-48-implementation-record.md);
this entry is not an OpenID certification claim. Upstream enterprise DPoP
and mTLS remain unsupported.

## Plan 41a OIDC and logout

| Surface | Behavior |
| --- | --- |
| Standard claims | Available profile/phone/address values from the own identity/root attributes; granted scopes remain the boundary. |
| `claims` | Bounded Core request syntax across authorize/PAR/JAR; essential unsupported or unconsented claims may be declined. |
| MFA ACR | Requested multi-factor context requires proof; existing MFA SSO satisfies it. |
| ID tokens | Per-client RS256/PS256/HS256; symmetric signing requires a usable confidential-client secret. |
| Back-channel logout | Durable per-session/client jobs, implemented initiators and optional metadata; verified guarded HTTPS delivery. |
| Global revocation | OIDC/Okta connection-pinned JWTs, atomic replay/session/refresh revocation, unknown subjects return 204. |
| Resource indicator | Default ignores it; compatibility mode aliases one target to audience. |

See [logout](../logout.md) and the [implementation record](../superpowers/2026-11-16-plan-41a-implementation-record.md)
for limitations and verification. No new certification is claimed here.

## Plan 37a SAML 2.0

| Surface | Behavior |
| --- | --- |
| IdP add-on | Documented `addons.samlp` members; exact ACS match; SP `signingCert` requires signed requests; assertion or (with `signResponse`) response signed with RSA-SHA256. |
| Actions | `api.samlResponse.*` setters, `event.transaction.protocol` `samlp`; signing and encryption key overrides. |
| SP connections | `metadataUrl` or explicit endpoints and certificate; connection keys for signing and decryption; IdP-initiated login only when enabled. |
| Validation | Wrapping-resistant signature checks, audience/recipient/destination/`InResponseTo`, 2-minute skew, single-use assertion IDs. |
| Single logout | IdP: participant propagation and signed responses. SP: signed upstream `LogoutRequest` and signed IdP-initiated requests only. |
| Weak algorithms | RSA-SHA1, SHA-1 digests and RSA-1_5 only by explicit configuration. |

See [SAML](../saml.md) and the [implementation record](../superpowers/2026-11-16-plan-37a-implementation-record.md).

## Plan 37b WS-Federation

| Surface | Behavior |
| --- | --- |
| IdP add-on | `addons.wsfed` enables; reply URLs are callbacks (`redirect_uri` rules), realms are `client_aliases` (unique per tenant, `409`); SAML 1.1 token, 8 hours, RSA-SHA256, `Context` = `wctx`. |
| Actions | `api.samlResponse.*` applies to WS-Fed tokens; `event.transaction.protocol` `wsfed`. |
| Sign-out | `wsignout1.0` through `/v2/logout` (allowed logout URLs); `wsignoutcleanup1.0` ends the session. No propagation to other relying parties. |
| ADFS connections | `adfs_server` xor `fedMetadataXml`; read-only endpoint and thumbprints with `prev_thumbprints` on rotation; `entityId` as `wtrealm` and audience; SAML 1.1 and 2.0 tokens; single use; HRD; `wsignout1.0` upstream. |
| Weak algorithms | SHA-1 signatures refused on ADFS tokens; the IdP signs with RSA-SHA256 unless an Action selects otherwise. |

See [WS-Federation](../ws-federation.md) and the [implementation record](../superpowers/2026-11-22-plan-37b-implementation-record.md).

## Plan 38a Active Directory / LDAP

| Surface | Behavior |
| --- | --- |
| Provisioning | `provisioning_ticket_url` on `ad` connections, valid for the connection's life; `GET {ticket}/info`, `POST {ticket}` (certificate, `signInEndpoint`, agent mode and version; returns the signing key); `GET /test` for the connector's latency test. |
| Hub | `wss://{host}/ad-hub`, TLS only; RS256 connector token for the connection and realm, single use; HS256 requests with a random `pid`, replies matched by pid and op; 10 s timeout, 64 in flight. |
| Login | Username/password form (by `connection`, as the only password connection, or by home realm discovery); connector errors mapped to wrong credentials, blocked, password change required, unavailable; `ad\|{connection}\|{id}`. |
| Kerberos | `kerberos` + `ips` on the canonical host: WS-Fed round trip through the connector. |
| Management | Connector-managed options read-only (ignored on writes); `PATCH /users/{id}` password through the connector; status 200/404. |

See [AD/LDAP](../ad-ldap.md) and the [implementation record](../superpowers/2026-11-16-plan-38a-implementation-record.md).

## Plan 42a My Account API

| Surface | Behavior |
| --- | --- |
| Activation | The system API `https://{canonical host}/me/` (`Auth0 My Account API`, user `require_client_grant`, client `deny_all`), from the console, `POST /resource-servers` or the seed shorthand; deleting it deactivates. |
| Tokens | Audience `https://{host}/me/` per host; authorization code, password and native passkey grants; client credentials and token exchange refused; client grants apply, RBAC and multi-resource refresh do not. |
| Methods | List, read, enroll (`passkey`, `webauthn-roaming`, `webauthn-platform`, `totp`, `email` (the verified address), `phone`, `recovery-code`, `password`), verify, rename, phone preference, delete with the last-sign-in-method guard; `push-notification` refused. |
| Factors | `GET /factors` (Early Access at Auth0): password, passkey and the enabled Guardian factors with `usage`. |
| Errors | `ErrorResponse` with `x-correlation-id`; `auth_session` single use, five minutes. |
| Not served | Connected accounts (Plan 43), consents, consent signing keys, profile. |

Verified with `@auth0/auth0-spa-js` 2.28.3 in Chromium with a virtual authenticator. See [My Account API](../my-account-api.md), D-0210 and the [implementation record](../superpowers/2026-11-16-plan-42a-implementation-record.md).

## Plan 42b My Organization API (Phase A)

| Surface | Behavior |
| --- | --- |
| Activation | The system API `https://{canonical host}/my-org/` (`My Organization API`, user `require_client_grant`, client `deny_all`, RBAC on, 600 s tokens), from the console, `POST /resource-servers` or the seed; deleting it deactivates. |
| Tokens | Audience per host; an organization is required (`org_id`); scopes are the user's organization-role permissions on the API within the client grant; ID token claim `urn:auth0:my_org_current_user_permissions`; client credentials refused. |
| Applications | `my_organization_configuration` on clients (Management API, console, seed); without it the API answers 403. |
| Roles | `my_organization_visible` on `PATCH/GET /roles/{id}` (local extension) selects the roles administrators may list and assign; permission ceiling and self-assignment restriction from the application's configuration; last-admin guard (409). |
| Operations | Config, details, members (checkpoint paging, totals capped at 1000, roles gated by scope), member detail, membership removal, member roles, roles, invitations (≤ 10, user store or identity provider, revoke earlier), user stores. |
| Not served | Nothing of the OpenAPI 1.0.0 since Phase B (below). |

Verified with `@auth0/auth0-spa-js` 2.28.3 organization logins in Chromium. See [My Organization API](../my-organization-api.md), D-0220 and the [implementation record](../superpowers/2026-11-16-plan-42b-implementation-record.md).

## Plan 42b My Organization API (Phase B)

| Surface | Behavior |
| --- | --- |
| Domains | The organization's discovery domains (`ord_` IDs); claim, list (checkpoint), get, delete; `verify` looks up the TXT record at `_zeroauthy-org.{domain}` through `server.custom_domains.dns_resolver` (verified, failed, or `503`); unverified claims expire after 7 days; a domain verified by another organization cannot be claimed or verified. |
| Identity providers | Enterprise connections enabled on the organization at an access level other than `none`; create (`oidc`, `okta`, `waad`, `google-apps`, `adfs`, `samlp` within `allowed_strategies`) through the Management API at access `full`; update by access level and connection profile; delete (`allow_if_empty`), detach, `update-attributes` (unchanged); options allowlisted, secrets write-only. |
| Domain links | A verified organization domain on one provider (`domain_aliases`), listed per domain, `identity_provider_association`; unlinked when the domain is deleted; `domain_verification` is always `optional`. |
| Provisioning | SCIM configuration and tokens (profile scopes and lifetimes, two active, value returned once) for providers the profile provisions; `attributes` from the SCIM mapping. |
| Configuration | `GET /config/identity-providers` from the application's connection profile. |
| Logs | `my_organization_api_domain_*`, `my_organization_api_idp_*`, `my_organization_api_config_failed`. |

Verified in `make e2e-my-org` against a fixture DNS server and the
production binary (SCIM user created with an issued token, then revoked).
See D-0221 and the [Phase B record](../superpowers/2026-11-26-plan-42b-phase-b-implementation-record.md).

## Plan 41c Client-Initiated Backchannel Authentication (email channel)

| Surface | Behavior |
| --- | --- |
| `POST /bc-authorize` | First-party confidential clients with the CIBA grant and `email` in `async_approval_notification_channels`; client secret or `private_key_jwt`, optional signed request object; Auth0's `iss_sub` `login_hint`; `openid` required; `binding_message` required (1–64 letters, digits, `+-_.,:#`); `requested_expiry` 301–259200 s; identical answers for unknown and unverified users; 500/min and 5000 pending per tenant, 5/min per user. |
| Approval | `async_approval` email to the verified address; `/bc-verify?consent=` shows the request, then sign-in as the hinted user (MFA, post-login Actions with `oidc-ciba-web-link`) and approve, or deny. No consent grant. |
| Poll | `urn:openid:params:grant-type:ciba`: `authorization_pending`, `slow_down` (+5 s, `interval` in the body), `access_denied` (denied or expired), `invalid_grant` (unknown, redeemed, another client's); tokens once. |
| Clients | `async_approval_notification_channels` (`email`; `guardian-push`, `my-account` stored only). |
| Discovery | `backchannel_authentication_endpoint`, poll mode, no `user_code`, request object algorithms. |
| Logs | `ciba_start_*`, `ciba_exchange_*`. |

Verified in `make e2e-ciba` (email link approved and denied in Chromium,
tokens polled once). See D-0100 and the
[implementation record](../superpowers/2026-11-16-plan-41c-implementation-record.md).
## Plan 41b Dynamic Client Registration and Client ID Metadata Documents

| Surface | Behavior |
| --- | --- |
| `POST /oidc/register` | Open RFC 7591 registration with `flags.enable_dynamic_client_registration` (`404` off): third-party `tpc_` client in the tenant's `dynamic_client_registration_security_mode`, `authorization_code`/`refresh_token` only, `none` or `client_secret_post`, RFC 7591 errors, 5 requests per second per tenant. |
| CIMD at the authorization server | With `client_id_metadata_document_supported`, an HTTPS document URL is a `client_id` at `/authorize`, `/oauth/par`, `/oauth/token` and `/oauth/revoke`; unknown URLs register on first use with `client_id_metadata_document_dynamic_registration_supported`; cached for `max-age` (5 minutes–24 hours), usable 24 hours after the last good fetch. |
| `POST /api/v2/clients/cimd/preview`, `/register` | Fetch, validate, map; register upserts by `external_client_id` (`201` create, `200` update, `409` over a client a user's flow created); `jwks`/`jwks_uri` keys replace the client's `private_key_jwt` credentials. |
| Clients | `external_client_id`, `external_metadata_type`, `external_metadata_created_by`, `external_metadata_status` (read-only). |
| Client grants | `default_for: third_party_clients` (no `client_id`): applies to third-party clients without their own grant; not for system APIs. |
| Discovery | `registration_endpoint`, `client_id_metadata_document_supported`. |

Verified in `make e2e-dcr` (raw registrations, a seeded CIMD client, an
`@auth0/auth0-spa-js` 2.28.3 login with a registered client, a PKCE flow
whose `client_id` is a document URL). See D-0090 and the
[implementation record](../superpowers/2026-11-16-plan-41b-implementation-record.md).
