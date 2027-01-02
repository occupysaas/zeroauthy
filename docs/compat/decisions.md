# Compatibility Decisions

Behaviors not specified by public documentation, and how zeroauthy resolves
them. Each entry: context, sources consulted, decision, rationale.

<!-- Template:
## D-0001: <title>
- **Context:**
- **Sources:**
- **Decision:**
- **Rationale:**
-->

## D-0047: Email provider and template contracts

- **Context:** Public email documentation and the pinned Management SDK define routes, names and some provider credential families, while runtime behavior and some lifecycle details are not observable in this execution.
- **Sources:** Auth0 Management API email/provider and email-template references; Auth0 `auth0` npm SDK 7.4.0; details and evidence classes are in `observations/management-email.md` and `internal/emailrules/inventory.json`.
- **Decision:** Implement the eight documented Management operations and nine executable provider names, while keeping `custom` disabled until Actions exists. Keep credentials write-only and envelope-encrypted. Store all fourteen SDK template names; only `reset_email` drives reset-link delivery, with legacy names separate. Treat absent live evidence as unavailable and use the inventory's explicitly labeled local fallbacks.
- **Rationale:** This follows documented routes and resource shape without claiming that local security and lifecycle choices were observed upstream.

- **Plan 45b amendment (LR45b-3):** The provider read returns configured
  `api_user`, `region`, `smtp_host`, `smtp_port`, and `smtp_user` in
  `credentials`. It supports top-level `fields` and `include_fields`. The
  existing write allowlists still apply. Other credential members remain
  sealed and excluded from the credential projection.

- **D-0047 implementation addendum (2026-10-25):** The nine named providers
  use local protocol adapters; `custom` remains stored-only. The bounded
  renderer is an original restricted evaluator, so no Liquid dependency or
  third-party license notice was added. The enabled tenant provider is read
  for each send and never fails over after an error. Welcome, security and
  operator preview/test sends use durable fixed-window claims; uncertain
  started sends are not retried. Preview/test endpoints are zeroauthy system
  extensions, with test messages addressed only to the verified operator.
  node-auth0 7.4.0, deploy-cli 9.1.0, browser and local conformance lanes were
  exercised as recorded in the Plan 21 acceptance record. The deploy CLI
  inserts `##NAME##` secret placeholders in public exports; same-provider
  imports preserve destination credentials for those placeholders and reject
  them when no private destination credential exists. No live upstream tenant,
  paid provider account or formal OIDF certification was used.

## D-0001: Access tokens carry `jti`

- **Context:** Public Auth0 docs list the standard access token claims but do not say whether a token ID is included.
- **Sources:** RFC 9068 §2.2 (JWT access token profile requires `jti`); RFC 7519 §4.1.7.
- **Decision:** Every access token has a random 24-character `jti`.
- **Rationale:** It follows the JWT access token standard and enables future revocation lists. Clients that ignore unknown claims are unaffected.

## D-0002: client_credentials without an audience

- **Context:** A client_credentials request omits `audience` and the tenant has no default audience.
- **Sources:** RFC 6749 §5.2; Auth0 public docs describe `audience` as the target API and a tenant-level default audience.
- **Decision:** `400 invalid_request` with a description naming the missing audience.
- **Rationale:** The request lacks a required parameter, which is the definition of `invalid_request`.

## D-0003: Requested scopes that are not granted

- **Context:** The `scope` parameter names scopes the client grant does not include.
- **Sources:** RFC 6749 §3.3 (the server may issue a narrower scope and must then return `scope`), §5.2 (`invalid_scope`).
- **Decision:** Ungranted scopes are dropped and the response's `scope` lists what was issued. If none of the requested scopes are granted, respond `400 invalid_scope`.
- **Rationale:** Narrowing is standard; issuing a token with no requested permission is more likely a client bug than intent.

## D-0004: Strict token endpoint client authentication

- **Context:** A client authenticates with a method other than its registered `token_endpoint_auth_method`, or with two methods at once.
- **Sources:** RFC 6749 §2.3 ("MUST NOT use more than one authentication method in each request"); RFC 7591 §2 (`token_endpoint_auth_method`).
- **Decision:** A mismatched method → `401 invalid_client`. Two methods → `400 invalid_request`. The server log records the registered and used methods.
- **Rationale:** It follows the RFCs and avoids ambiguity about which credential was checked.

## D-0005: Session lifetime defaults

- **Context:** The spec requires absolute and idle session timeouts but does not give defaults.
- **Sources:** https://auth0.com/docs/manage-users/sessions/configure-session-lifetime-settings (public docs on tenant session lifetime settings).
- **Decision:** Default absolute lifetime 7 days and idle lifetime 3 days, overridable per tenant (`session_lifetime`, `idle_session_lifetime`, seconds). Every authenticated request slides the idle expiry, never past the absolute expiry.
- **Rationale:** These are conservative defaults for a hosted login session. Making them configurable covers deployments that need other values.

## D-0006: Authorization request validation choices

- **Context:** Several /authorize behaviors are not pinned down by public Auth0 docs.
- **Sources:** RFC 6749 §3.1.2 and §4.1.2.1; RFC 7636; OpenID Connect Core §3.1.2.1; OAuth 2.0 Security BCP (RFC 9700) §4.1 and §2.1.1.
- **Decision:**
  - `redirect_uri` must match a registered callback exactly, except for the single-label wildcard host form `https://*.domain/path` (https only). URIs with a fragment are rejected, as are wildcard URIs with userinfo. Private-use scheme callbacks (RFC 8252, e.g. `com.example.app:/oauth2redirect`) are accepted by exact match only. Seed validation rejects a wildcard whose domain has fewer than two labels (`https://*.com/cb`). A wildcard still matches every site under its domain, so operators must not register wildcards over domains they do not control (for example shared-hosting suffixes).
  - Public clients must use PKCE with `S256`; `plain` is rejected.
  - `prompt=consent` and `prompt=select_account` are accepted and ignored. All clients are first-party until the consent milestone.
  - With no `audience`, the tenant's default audience applies.
  - `organization` and `invitation` are rejected until Organizations are implemented.
- **Rationale:** Exact matching and mandatory S256 PKCE are the security BCP's recommendations. Rejecting organization parameters prevents tokens that silently lack an organization claim.

## D-0007: Hosted login transactions and brute-force protection

- **Context:** The spec requires CSRF-bound login transactions and per-IP/per-user brute-force protection with configurable lockout.
- **Sources:** OWASP Authentication and CSRF Prevention cheat sheets; RFC 6749 §10.12 (CSRF).
- **Decision:**
  - Each login transaction is a server-side record (15 minutes) bound to the browser by an `HttpOnly; Secure; SameSite=Lax` cookie `za_txn_<id>` on path `/u`, and to the form by a CSRF token.
  - After `security.login_max_attempts` (default 10) failures for one (tenant, connection, login) within `security.login_lockout_seconds` (default 900), that login is locked for the same period. Per IP, the limit is 10× higher.
  - Counters are in-process.
  - Failed logins show one message whether the account exists or not.
- **Rationale:** Server-side transactions keep the authorize request out of the browser. The cookie binding defeats login CSRF. The per-account lockout limits guessing without letting one IP lock out every account.

## D-0008: Authorization codes and user-flow tokens

- **Context:** Code lifetime, replay handling, and the audience of user-flow access tokens.
- **Sources:** RFC 6749 §4.1.2 and §10.5; OAuth 2.0 Security BCP (RFC 9700) §4.5; OpenID Connect Core §5.3.1; Auth0 public docs on calling /userinfo with an access token.
- **Decision:**
  - Codes live 60 seconds, are single-use, and are stored hashed. A replayed code is rejected with `invalid_grant` and logged; revoking descendant tokens comes with refresh tokens.
  - User-flow access tokens are JWTs:
    - `aud` holds the API identifier and, when `openid` is granted, `https://{host}/userinfo`.
    - Without an API, `aud` is the userinfo URL only, and clients must treat the token as opaque.
    - Granted scopes are the requested `openid`/`profile`/`email` plus requested scopes the API defines. No `gty` claim is added.
- **Rationale:** A short single-use code limits interception. JWTs for userinfo-only tokens avoid server-side token storage while behaving like opaque tokens to clients.

## D-0009: CORS for browser applications

- **Context:** SPAs call `/oauth/token` and `/userinfo` cross-origin. A preflight does not say which client is calling.
- **Sources:** Fetch Standard (CORS protocol); Auth0 public docs describing "Allowed Web Origins" and "Allowed Origins (CORS)" application settings.
- **Decision:**
  - Discovery and JWKS send `Access-Control-Allow-Origin: *`.
  - `/oauth/token` and `/userinfo` echo the `Origin` back if any client of the tenant lists it in `allowed_origins` or `web_origins`, and preflights reflect the requested headers.
  - Other origins get no CORS headers (403 on preflight).
  - Credentials (cookies) are never allowed cross-origin.
- **Rationale:** Client authentication still happens on the actual request. CORS only decides which browser origins may read responses.

## D-0010: Login pages allow the client's origin as a form-action target

- **Context:** The hosted login form posts to `/u/login`, which redirects (via `/authorize` processing) to the application's `redirect_uri`. Chromium applies the CSP `form-action` directive to the whole redirect chain after a form submission, so `form-action 'self'` blocks the final hop to another origin and the login appears to hang.
- **Sources:** Content Security Policy Level 3 (`form-action` and redirects); observed in Chromium running @auth0/auth0-spa-js against zeroauthy.
- **Decision:** `/u/login` and `/u/signup` pages (including their error re-renders) send `form-action 'self' <origin of the validated redirect_uri>`. For a native app's private-use `redirect_uri` (scheme matching `^[a-z][a-z0-9+.-]*$`, such as `com.example.app:/oauth2redirect`), the page sends `form-action 'self' <scheme>:` so the final hop is not blocked. `http`, `https` and executable or content schemes (`javascript`, `data`, `vbscript`, `file`, `blob`, `about`, `filesystem`) never become a scheme source; any other `redirect_uri` adds nothing.
- **Rationale:** The origin is taken from the already-validated, registered `redirect_uri` of the login transaction, so no attacker-controlled source is added.

## D-0011: Purging expired records

- **Context:** Login transactions, sessions, authorization codes and refresh tokens expire but were never removed. Unauthenticated `/authorize` requests create transactions, so storage grew without bound.
- **Sources:** RFC 6749 §10.5 (codes are short-lived and single-use); OAuth 2.0 Security BCP (RFC 9700) §4.5 (code replay).
- **Decision:** A sweeper runs every 10 minutes in `serve`. It deletes expired transactions, sessions and refresh tokens. Authorization codes are kept for 24 hours after they expire, so a replay within that time is still recognized and revokes the tokens issued from the code.
- **Rationale:** It bounds storage. The code retention keeps replay detection meaningful beyond the 60-second code lifetime.

## D-0012: Refresh token issuance, rotation and lifetimes

- **Context:** Public docs describe refresh token rotation, reuse detection and expiration settings. They do not pin down every condition for issuing a token or every default.
- **Sources:** RFC 6749 §6; OAuth 2.0 Security BCP (RFC 9700) §4.14 (refresh token protection) and §4.5 (code replay); https://auth0.com/docs/secure/tokens/refresh-tokens/refresh-token-rotation; https://auth0.com/docs/secure/tokens/refresh-tokens/configure-refresh-token-expiration.
- **Decision:**
  - **Offline issuance:** an offline refresh token is issued only when all of these hold:
    - `offline_access` is requested;
    - the client's `grant_types` include `refresh_token`;
    - either no API is the audience, or the API allows offline access.
    The response's `scope` then includes `offline_access`.
  - **Online issuance:** D-0070 defines the session-bound token requested by
    `online_access`.
  - **Policy:**
    - `rotation_type` defaults to `rotating` for SPAs and `non-rotating` otherwise.
    - Rotating tokens must expire.
    - SPAs may not use non-expiring tokens.
    - Expiring tokens default to an absolute lifetime of 31557600 s (the documented maximum, since no default is documented) and an idle lifetime of 2592000 s (the documented default).
  - **Rotation:**
    - Each exchange returns a new token in the same family. It inherits the absolute expiry and starts a new idle period.
    - Within the `leeway` (default 0 s), only the parent of the family's
      newest live token may be exchanged again. Reusing an older rotated
      token or reusing one after its leeway revokes the whole family and
      returns `invalid_grant` (D-0070).
  - **Code replay:** a replayed authorization code revokes the family started from it.
- **Rationale:** These follow the documented settings and the security BCP. Rotation and reuse detection are a single atomic store operation, so concurrent requests cannot fork a family.

## D-0013: Token revocation

- **Context:** `/oauth/revoke` revokes refresh tokens. Public docs do not say what happens for a token issued to another client or for access tokens.
- **Sources:** RFC 7009 §2.1–2.2; RFC 6749 §5.2 (`invalid_grant` covers a grant "issued to another client"); https://auth0.com/docs/secure/tokens/refresh-tokens/revoke-refresh-tokens.
- **Decision:**
  - The client authenticates as at the token endpoint.
  - An unknown token returns `200` with an empty body.
  - A token issued to another client returns `400 invalid_grant` and is left untouched.
  - A known token revokes its whole rotation family.
  - `token_type_hint` is ignored. Access tokens are JWTs and are not revocable, so presenting one is the same as presenting an unknown token.
- **Rationale:** It follows RFC 7009. Family-wide revocation matches what reuse detection does, so a revoked login cannot continue through an earlier successor.

## D-0014: Logout

- **Context:** Public docs describe `/v2/logout` and `/oidc/logout` and their allowed logout URLs. Some edge cases are not covered: a request with no client and no return URL, what an invalid request does to the session, and refresh tokens.
- **Sources:**
  - https://auth0.com/docs/authenticate/login/logout/redirect-users-after-logout
  - https://auth0.com/docs/authenticate/login/logout/log-users-out-of-auth0
  - OpenID Connect RP-Initiated Logout 1.0 §2–§3
  - RFC 9700 §4.11 (open redirection)
- **Decision:**
  - Every logout request is validated before the session ends. An invalid request shows an error page (400), keeps the session, and never redirects.
  - **`/v2/logout`:**
    - `returnTo` is checked against the client's allowed logout URLs when `client_id` is present, otherwise the tenant's.
    - It is compared without its query string and fragment, with scheme and host case-insensitive. The single-label wildcard host form is allowed.
    - With `client_id` and no `returnTo`, the browser goes to the client's first non-wildcard allowed logout URL. With neither, a logged-out page is shown.
    - `federated` is ignored.
  - **`/oidc/logout`:** see D-0015.
  - Logout deletes the server-side session and clears the cookie. Refresh tokens are not revoked; applications revoke them at `/oauth/revoke`.
- **Rationale:** Validating first means a malformed or malicious link can neither redirect elsewhere nor log the user out while claiming failure. Keeping refresh tokens matches the public docs, which describe revocation as a separate step.

## D-0015: RP-Initiated Logout (`/oidc/logout`)

- **Context:** Public docs list the `/oidc/logout` parameters, a confirmation prompt when no hint matches the session, exact matching of `post_logout_redirect_uri`, and errors for inconsistent hints. They do not say how the confirmation is protected or how expired hints are treated.
- **Sources:** OpenID Connect RP-Initiated Logout 1.0 §2–§3; https://auth0.com/docs/authenticate/login/logout/log-users-out-of-auth0; OWASP CSRF Prevention Cheat Sheet.
- **Decision:**
  - **Hints:**
    - `id_token_hint` must be signed by the tenant's published keys and carry the tenant issuer. Expiry is ignored.
    - Its single audience names the client, and must equal `client_id` if both are sent.
    - Its `sid` and `logout_hint` must agree when both are present.
  - **Allowed URLs:**
    - `post_logout_redirect_uri` must match exactly (including the query string) an allowed logout URL. The list is the client's when a client is known, otherwise the tenant's.
    - `state` is added to the redirect's query.
  - **Confirmation:**
    - When the browser has a session and no hint matches it, a confirmation page is shown.
    - The page posts back with a CSRF token. The token is bound to an `HttpOnly; Secure; SameSite=Strict` cookie `za_logout` on path `/oidc/logout` that lives 10 minutes.
    - Without a session there is nothing to confirm, and the request proceeds.
  - `ui_locales` selects the page language (D-0016).
- **Rationale:** It follows the documented behavior. The confirmation stops cross-site requests from silently ending sessions, and the CSRF binding stops them from auto-submitting the confirmation.

## D-0016: Hosted page languages and custom text

- **Context:** Auth0's public docs describe language selection (`enabled_locales`, `ui_locales`, `Accept-Language`) and per-prompt custom text with `${variables}`. They do not say how region tags relate to base languages, or how missing text falls back.
- **Sources:** https://auth0.com/docs/customize/internationalization-and-localization/universal-login-internationalization; https://auth0.com/docs/customize/login-pages/universal-login/customize-text-elements; RFC 5646; RFC 9110 §12.5.4.
- **Decision:**
  - **Language selection:** the language is chosen in this order:
    1. the first `ui_locales` entry, if enabled;
    2. otherwise the first enabled `Accept-Language` entry, by weight;
    3. otherwise the tenant default (the first of `enabled_locales`, else `en`).
    A region tag is matched by an enabled base language (`fr-CA` → `fr`).
  - **Text lookup:** text comes from, in order:
    1. tenant custom text for the language;
    2. the built-in catalog for the language;
    3. the built-in catalog for the base language;
    4. English.
  - **Custom text shape:** prompt → language → screen → key, using Auth0's documented identifiers where a screen matches, and the `zeroauthy` prompt otherwise.
  - **`enabled_locales`:** each entry must be a BCP 47 tag in canonical form (`en_US` and `fr-ca` are rejected with a suggestion of `en-US` and `fr-CA`), naming a language: `und`, private-use (`x-…`) and grandfathered (`i-…`) tags are rejected.
  - **Unrendered Auth0 keys:** custom-text keys under any prompt other than `zeroauthy` that zeroauthy does not render are accepted and ignored. They are documented Auth0 keys for screens zeroauthy does not have yet, so configuration written for Auth0 still loads. They still need a valid, enabled language and non-empty text; variables are checked only on keys zeroauthy knows. Keys under the `zeroauthy` prompt must exist in `en.json`, which catches typos in zeroauthy's own namespace.
  - **Empty custom text** is rejected, and an empty value is ignored at lookup, so a page never shows a blank string.
  - **Logo alt text:** the login and signup pages use `login.login.logoAltText` and `signup.signup.logoAltText` (default `${companyName}`); other pages use `zeroauthy.layout.logoAltText`.
  - **Password policy alias:** if the tenant sets Auth0's `signup.signup.password-policy-not-conformant` for the language, that text replaces all three password policy messages (too short, too long, character classes). It has no built-in text and is not in `en.json`; the catalog test exempts it by name.
  - **Custom-text language keys:** matched against `enabled_locales` case-insensitively (`fr-ca` applies to `fr-CA`); two keys under one prompt that differ only by case are rejected.
  - **`Accept-Language` parsing is tolerant:** entries are ordered by q-value (header order breaks ties). Malformed entries and entries whose tag does not parse are skipped, not fatal to the header. `*`, empty entries, `q=0` and an invalid or out-of-range q-value (outside 0 to 1) are ignored. The `q` parameter name is case-insensitive (`Q=0` means `q=0`). Only the first 1024 comma-separated entries are considered.
  - **English wording:** these are the intended visible English changes:
    - the login and signup subtitle is now a sentence ("Sign in to ${companyName} to continue to ${clientName}."). When the application has no name, it reads "Sign in to ${companyName} to continue." (and "Sign up for …" on signup), so a client ID is never shown to end users;
    - the logout confirmation tab title is "Log out";
    - the `/authorize` error page shows a generic localized message, with the technical detail below it.

    Every other existing string is unchanged.
  - **Variables:** `${companyName}` and `${clientName}` may be used in an override on any key, plus the variables the English string for that key uses. Any other variable is rejected. Unset variables render empty.
  - **Error pages after a verified login transaction:** keep that transaction's language.
  - **`/oidc/logout`:** now honours `ui_locales`, which replaces the D-0015 note.
  - **OAuth `error_description`:** stays English.
- **Rationale:** It follows the documented selection order and custom-text shape, so configuration written for Auth0 keeps working. English fallback guarantees that a page never shows a missing string.

## D-0017: Resource owner password grants

- **Context:** Auth0 documents the `password` grant, the `http://auth0.com/oauth/grant-type/password-realm` extension (realm = connection) and the `auth0-forwarded-for` header, but not error codes beyond success.
- **Sources:** RFC 6749 §4.3 and §5.2; https://auth0.com/docs/api/authentication/resource-owner-password-flow/get-token; OAuth 2.0 Security BCP (RFC 9700) §2.4. The `realm` handling on the plain `password` grant comes from @auth0/auth0-auth-js 1.16.1 (MIT): `AuthClient.getTokenByPassword` in `dist/index.js` sends `grant_type=password` with `realm`, and its type documentation says the realm picks the connection instead of the default directory. The m9 E2E test confirms the behavior on the wire.
- **Decision:**
  - `password` honours `realm` when given (as @auth0/auth0-auth-js sends it) and behaves like the password-realm grant for that connection; otherwise it uses the tenant's `default_directory`, and without one it is `invalid_request`.
  - The connection must be a database connection enabled for the client.
  - Wrong credentials and unknown users give the same `invalid_grant`; a blocked user gives `invalid_grant`. (Status and wording since 2026-11-04: `403` "Wrong email or password.", see D-0061.)
  - Attempts share the hosted login's per-user and per-IP throttles and return `429 too_many_requests` when locked.
  - `auth0-forwarded-for` is honoured only for clients that authenticated with a secret, and only when its value parses as an IP address; otherwise the request's own address is used.
  - Access tokens carry `gty: "password"`. ID tokens have `auth_time` = now and no `sid` (no browser session).
  - Refresh tokens follow the `offline_access` rules of D-0012 and start a new family.
- **Rationale:** It follows the documented parameters and RFC 6749 errors. Sharing the throttles prevents the API from being used to bypass hosted-login brute-force protection.

## D-0018: /dbconnections endpoints

- **Context:** Auth0 documents the request and success fields and the status codes of `/dbconnections/signup` (200, 400, 409) and `/dbconnections/change_password` (200 plain text, 400, 404). It does not document error bodies. The two public sources disagree about an unknown user on `change_password`: the Authentication API reference lists a 404 response, while the README of the official `@auth0/auth0-auth-js` SDK says the endpoint never reveals whether the email matches an existing user.
- **Sources:** https://auth0.com/docs/api/authentication/signup/create-a-new-user; https://auth0.com/docs/api/authentication/change-password/change-password (lists 404); the `@auth0/auth0-auth-js` README, `database.changePassword` (never reveals whether a user exists).
- **Decision:**
  - **Error bodies:** they use zeroauthy's JSON error shape `{error, error_description}`:
    - `invalid_request`: missing or malformed parameters, or an unknown client;
    - `invalid_signup`: the connection is not enabled for the client, sign-up is disabled, or the profile is invalid;
    - `invalid_password`: the password policy is not met;
    - `user_exists` (409);
    - `too_many_requests` (429).
  - **`client_id` is required:** zeroauthy has no global client.
  - **Limits of our own choosing:** a request body is capped at 64 KiB; `picture` must be an absolute https URL of at most 2000 characters; `given_name`, `family_name`, `name` and `nickname` are limited to 300 characters; form-encoded bodies cannot carry `user_metadata` (it is an object, so it needs JSON). `user_metadata` follows Auth0's documented limits (10 properties, names up to 100 and string values up to 500 characters).
  - **Signup response:** `_id` is the user ID without the `auth0|` prefix.
  - **`change_password`:** an unknown user gets the same 200 plain-text body as a known one, and no email is sent. The maintainer chose the auth0-auth-js README's behaviour over the API reference's 404 (2026-10-15). `email` matches users' email addresses only, never usernames. The 200 body is a plain-text sentence of our own wording. The remaining 404 is for an unknown tenant. When `client_id` is given, the client must exist and the connection must be enabled for it (as for signup); otherwise 400 `invalid_request`. See D-0019 (password reset).
  - **Shared IP limit:** `/dbconnections/signup` and `/dbconnections/change_password` count against the same per-IP bucket as the hosted login and the password grants. A server-side backend that calls them for many users from one address should expect to be throttled (429); for password grants it should send the end user's IP in `auth0-forwarded-for`.
  - **Background email:** reset emails are sent after the response. An email still being sent when the server shuts down is lost.
- **Rationale:** It follows every documented field and status. Undocumented error bodies use the shape all other zeroauthy endpoints use.

## D-0019: Password reset tickets

- **Context:** Auth0 documents that `change_password` sends a reset email, and documents the hosted `reset-password` screens. It does not document ticket lifetime or what a reset does to existing sign-ins.
- **Sources:** https://auth0.com/docs/api/authentication/change-password/change-password; https://auth0.com/docs/customize/login-pages/universal-login/customize-text-elements (reset-password prompt); https://auth0.com/docs/secure/attack-protection/brute-force-protection (a password change unblocks a blocked user); OWASP Forgot Password Cheat Sheet (outstanding reset tokens are invalidated once one is used).
- **Decision:**
  - **Tickets:** 43 random characters, stored hashed, single use, valid for 24 hours. The link is `https://{tenant host}/u/reset-password?ticket=…`.
  - **Email:** it is sent in the background, so response time does not depend on mail delivery. Sends still in flight at shutdown are lost; a panic in a send is logged and does not stop the server.
  - **Throttling:**
    - **Send limit:** at most 3 emails per user per hour. Extra requests still return 200 without sending.
    - **Request limit:** requests to `change_password` and to the hosted "Forgot password?" form are limited per IP, in the same bucket as the hosted login, the password grants and signup, so a server-side backend calling `change_password` for many users from one address will be throttled (429 once the limit is reached; the hosted form is shown again with a "too many attempts" message).
  - **Blocked users:** they get the 200 response but no email.
  - **Completing a reset:**
    - **Checks first:** the user must still exist and not be blocked; otherwise the generic error screen is shown and the ticket is not spent. The new password is hashed before the ticket is used, so a hashing failure does not spend it either.
    - **Other sign-ins:** deletes all of the user's sessions and revokes all of the user's refresh tokens. The maintainer chose this.
    - **Other reset links:** every other unused ticket of the user is deleted, following OWASP's advice to invalidate outstanding tokens. Used tickets stay until they expire, so a replayed link still shows the "already used" screen.
    - **Order:** the ticket is used first. Then one transaction locks the user (on a legacy connection by bumping its `Version`, since no local password is written), revokes sessions, refresh tokens and other tickets, and changes the password. A grant that checked the old password and has not minted yet is refused, and one minting at the same moment waits for the lock, so its token is revoked (Plan 17 Task 11). A storage failure in that transaction rolls it back, but the link is spent; the user asks for a new one.
    - **Password:** sets a new argon2id hash.
    - **Brute-force lock:** the user's login lock (on their email and, if set, username) is cleared, as Auth0 documents that a password change unblocks a user blocked by brute-force protection.
- **Rationale:** It follows the documented endpoint. Where the docs are silent, the choices follow OWASP guidance, so a reset locks out anyone holding an old session.

## D-0020: SQL storage encoding and isolation

- **Context:** The spec requires SQLite, PostgreSQL and MySQL drivers that pass the same conformance suite as the memory driver, with atomic single-method operations.
- **Sources:** spec §5.1; the database vendors' documentation for unique-violation codes, row locking, savepoints and collations.
- **Decision:**
  - **Supported versions:** PostgreSQL 14+ (tested on 17), MySQL 8.0.17+ (tested on 8.4), SQLite through `modernc.org/sqlite`. MariaDB is not supported.
  - **Times:** stored as BIGINT microseconds since the Unix epoch (UTC). Zero time is 0 and a nil time is NULL, so every dialect compares and sorts times the same way, with no timezone or precision differences. A session or auth transaction with a zero expiry counts as expired, as in the memory driver.
  - **Values without their own table:** lists and maps are stored as JSON text.
  - **Uniqueness:** enforced by unique indexes; a violation maps to `ErrConflict`. This includes:
    - per-connection user logins, through `user_logins`;
    - tenant domains; a domain repeated within one tenant's `Domains` is also `ErrConflict`, on every driver;
    - one current and one next signing key per tenant, through a partial or generated-column unique index.
  - **Atomic operations:** each runs in one transaction. PostgreSQL and MySQL use `SELECT … FOR UPDATE`. SQLite uses a single connection and immediate transactions.
    - `SigningKeys.Rotate` locks the tenant row, so rotations of one tenant are serialized.
    - Revoking a refresh-token family or all of a user's refresh tokens repeats until nothing more is revoked, so a successor rotated concurrently cannot stay live.
  - **Transactions:**
    - A nested `WithTx`, or a repository call inside a transaction, runs in a SAVEPOINT. An inner error rolls back only the inner work; the memory driver behaves the same way.
    - The public `WithTx` never retries; the caller decides.
    - Single repository writes are attempted up to 3 times (with backoff) when the database aborts them as a deadlock or serialization failure (MySQL 1213; PostgreSQL 40P01 and 40001).
    - If `ROLLBACK TO SAVEPOINT` fails, the transaction is marked broken and is rolled back as a whole.
  - **Isolation:** each dialect's default (PostgreSQL READ COMMITTED, MySQL REPEATABLE READ, SQLite serializable), except that on MySQL the expiry sweepers and set-based deletes run at READ COMMITTED, to avoid gap locks that deadlock with concurrent inserts.
  - **MySQL:**
    - **Collation:** `utf8mb4_0900_bin`, so comparisons are case-sensitive and, being NO PAD, trailing spaces are significant in keys, as on PostgreSQL and SQLite. This collation is why MySQL 8.0.17 is the minimum.
    - **Session settings:** strict SQL mode, a UTC session time zone, and `clientFoundRows`.
  - **Migrations:** embedded and ordered. `serve` refuses to start against an older or newer schema unless `storage.auto_migrate` is true; `zeroauthy migrate` applies pending migrations, and `zeroauthy seed` refuses an unmigrated database.
    - **MySQL recovery:** MySQL commits each DDL statement implicitly, so a migration that fails part-way leaves the statements before the failure applied, with no `schema_migrations` row. Drop or finish those objects by hand before running `zeroauthy migrate` again. PostgreSQL and SQLite run each migration in one transaction.
  - **Email length:** email addresses are capped at 254 bytes (RFC 5321's path limit) at signup, in the seed, and when matching a login or a `change_password` address; a longer one is an invalid email (signup: 400 `invalid_signup`), and a login or reset request naming one matches no user. Auth0 documents no limit. The cap exists because MySQL stores logins in `VARCHAR(255)`, which would otherwise fail where the other drivers succeed.
  - **Seeding races:** `seed.Apply` retries once when its transaction fails with `ErrConflict`, so replicas seeding a fresh shared database at the same time converge instead of failing.
- **Rationale:** One encoding for all dialects keeps the shared SQL simple and the conformance results identical.

## D-0021: Storage plugins: protocol and remote transactions

- **Context:** Milestone 8 lets operators supply a storage driver as a separate process. This is a zeroauthy extension with no Auth0 counterpart.
- **Sources:** spec §5.2; the `hashicorp/go-plugin` and gRPC documentation. User decision, 2026-10-16: transactions cross the plugin boundary. This replaces the earlier rule in spec §5.2 that no transactions are offered across it.
- **Decision:**
  - **Protocol:** `proto/store/v1` has one RPC per store method. Domain errors (not found, conflict and the like) travel in the response message, so they map back to the store sentinels.
  - **Encoding:**
    - Wrapper messages keep nil and empty apart for slices and maps.
    - A plain `time.Time` is always sent as a Timestamp. A `*time.Time` is nil on the wire when absent.
    - User metadata and custom text are JSON bytes; numbers inside them decode as `float64`, as in the SQL drivers.
  - **Remote transactions:**
    - `BeginTx` returns a transaction id; `Commit` and `Rollback` end it. Calls made inside a transaction carry its id.
    - Nesting uses `parent_tx_id` and has savepoint semantics: an inner rollback undoes only the inner work.
    - A transaction tree is a stack. It has at most one open child, and only the innermost transaction accepts calls or `Commit`. Rolling back an ancestor ends the chain below it, innermost first.
    - Each tree has one 60 second idle timer; when it fires, the root is rolled back and the tree released.
    - There is no retry across the boundary; the caller decides, as in D-0020.
    - A failed `Commit` is followed by a best-effort `Rollback`.
    - When the plugin exits, open transactions are abandoned and the database rolls them back as the connection drops.
  - **Errors:** transport errors never match store sentinels. gRPC `Canceled` and `DeadlineExceeded` map to `context.Canceled` and `context.DeadlineExceeded`.
  - **Handshake:** protocol version 1, magic cookie key `ZEROAUTHY_STORE_PLUGIN`, value `5b0f7c1e-store-v1`, plugin name `store`. Only the gRPC protocol is allowed, with AutoMTLS. Starting the plugin is bounded by a 10 second timeout and by the caller's context.
  - **Robustness:** the Go SDK's `Serve` installs a panic-recovery interceptor, so a panic fails one request and the server keeps serving. Plugins written in other languages must handle panics themselves.
  - **Host death:** go-plugin does not notice a dead host, so `Serve` polls its parent pid about once a second and exits when it changes. A SIGKILLed host with a transaction open therefore does not leave a plugin running; the transaction is abandoned and the database rolls it back as the connection drops.
  - **Environment:** the plugin does not inherit zeroauthy's configuration. The host passes the rest of its environment (`PATH`, `HOME`, `PG*` and so on) but removes every `ZEROAUTHY_*` variable, so the master key and the storage DSN never reach the plugin; go-plugin adds only its own handshake variables. A plugin takes its configuration from the `arg` values of its DSN.
  - **Cancellation:** `Commit` and `Rollback` through a plugin are not cancelled by the caller's context, whereas in-process `database/sql` fails a `Commit` whose context is done.
  - **Process handling:** the plugin must `exec` and not fork. `Kill` waits for anything that still holds the plugin's stdio, so a forked child would make shutdown hang.
  - **DSN:** `plugin:///absolute/path/to/binary?arg=…&arg=…`. The host must be empty and the path absolute. Each `arg` value is one argv entry, in order. Any other query key is an error that names the key and never a value. No error quotes the DSN, because arguments may carry secrets. Plugin storage is persistent, so `security.master_key` is required; plugin stores have no schema, so the server does not migrate them.
- **Rationale:** One RPC per method keeps the contract the same as the Go interface, so `storetest` is the single arbiter for in-process, SQL and plugin drivers. Explicit transactions let plugins back the same multi-step operations that SQL drivers do; the stack rule and the idle timer keep a misbehaving or dead host from holding a lock indefinitely.
- **Addendum (Plan 9):** the plugin protocol gained `UserGrants` (find, upsert, list by user, delete) and consent fields on clients, tenants, resource servers, client grants and connections. A plugin must be rebuilt against this version to serve `UserGrants`; an older plugin fails a consent decision with a server error.
- **Addendum (Plan 20):** the protocol adds result-returning signing-key lifecycle calls, certificate compare-and-set, custom public-key storage and nullable signing timestamps. `storetest` covers the new repositories. Plugins must be rebuilt; missing lifecycle RPCs return the actionable plugin-too-old error and never fall back to legacy rotation. Custom sets are not merged into managed verification keys.

## D-0022: Custom database connections: Auth0's shape, scripts run in Node.js

- **Context:** Milestone 9 brings Auth0's custom database connections. Spec §5.3 first designed this as zeroauthy-specific HMAC webhooks under a separate `custom-db` strategy. Auth0's public docs describe a database connection (strategy `auth0`) whose options turn on customization, select import mode, and carry the action scripts written in Node.js and their configuration settings.
- **Sources:** https://auth0.com/docs/authenticate/database-connections/custom-db and its templates, error-handling and best-practice pages; https://auth0.com/docs/manage-users/user-migration/configure-automatic-migration-from-your-database. User decisions, 2026-10-16: follow Auth0's connection shape, and choose any execution model that keeps scripts from reading the system's environment variables.
- **Decision:**
  - **Shape:**
    - The strategy stays `auth0`.
    - The options use Auth0's names: `enabledDatabaseCustomization`, `import_mode`, `customScripts` (keys `login`, `get_user`, `create`, `verify`, `change_password`, `delete`, `change_email`), `configuration` and `set_user_root_attributes`.
    - The user ID is `auth0|<user_id returned by the script>`.
  - **Runtime:**
    - Scripts run unchanged in a real Node.js process (≥ 22.13), so existing Auth0 scripts, including `require()` of pure-JS npm packages, work as written.
    - Each tenant gets its own process, started lazily and stopped when idle. The protocol is newline-delimited JSON over stdin and stdout.
    - Each connection has its own `vm` context with Auth0's globals (`configuration`, `global`, the `WrongUsernameOrPasswordError`, `ValidationError` and `UnauthorizedError` classes, `require`, `fetch`, `console`).
    - One execution may take 20 s, after which the tenant's process is killed. A script may be at most 100 kB.
  - **Isolation:**
    - The process starts with an empty environment.
    - Configuration reaches it only inside requests on stdin.
    - Node's permission model (`--permission`) allows file reads only in the runner and operator-modules directories, and grants no child processes, workers, addons or WASI. Neither the host's environment (including `/proc/<ppid>/environ`) nor its files can be read, even by a script that escapes `vm`.
    - Network access is allowed, because scripts must reach their stores. This is documented as an operator egress concern.
    - Configuration values are encrypted at rest with the master-key envelope, bound to the tenant and connection.
- **Rationale:** Parity is the product. Operators migrating from Auth0 can paste their scripts as they are. A process per tenant contains runaway scripts and keeps one tenant's configuration out of another's memory. The empty environment plus the permission model enforce the user's requirement at the OS-process boundary rather than relying on `vm`, which is not a security boundary. The Actions runtime (sub-project 2) can reuse the runner.
- **Addendum (Plan 8 Task 3):**
  - Node's permission model does not stop a runner from signalling other processes with the same uid. Before any script runs, the runner replaces five methods with locked functions that throw: `process.kill`, `process._kill`, `process._debugProcess` (which sends SIGUSR1 to any pid), `process._debugEnd` and `os.setPriority`. The tests show that scripts cannot call these, reassign them or redefine them, even after escaping `vm`. They also show that `process.binding`, `process.execve`, `inspector`, workers and child processes are denied under `--permission`. That covers every method we found in Node 22 and 26 that acts on another pid. A method added in a later Node release would need to be added to the list.
  - The runner's `require` denylist (child_process, worker_threads, vm and so on) only gives scripts clearer errors. It is not a control, because a script can bypass it with `process.getBuiltinModule`. `--permission` is what enforces the limits.
  - Apart from that, every runner shares the server's uid and kernel. Operators who host untrusted tenants should run zeroauthy under a dedicated uid or in a container, so a runner cannot reach other software on the machine.
  - `--max-old-space-size` limits the JavaScript heap only. Buffers and ArrayBuffers sit outside it, so a script can use more memory than `max_memory_mb`. Use cgroup or container memory limits for a hard cap.
  - Scripts cannot read the environment or files, but they can read basic host facts through `os`, such as the hostname, network interfaces, CPU count and uptime.
  - Network egress is open, including to internal and link-local addresses (for example, cloud metadata endpoints). Operators who need to restrict it should use firewall or egress-proxy rules.

## D-0023: Custom database script errors on the wire

- **Context:** Auth0's custom database docs name the error classes a script may pass to its callback (`WrongUsernameOrPasswordError`, `ValidationError`, `UnauthorizedError`, any other `Error`) and the log events they produce. They do not say which HTTP response each surface returns.
- **Sources:** https://auth0.com/docs/authenticate/database-connections/custom-db/error-handling; RFC 6749 §5.2.
- **Decision:**
  - A login script's `WrongUsernameOrPasswordError` is the same wrong-credentials answer as for a local user.
  - Only `UnauthorizedError` shows the script's message, because Auth0 documents it as the way to send a message to the front end. Every other failure (another error class, a thrown exception, a timeout, an unavailable Node.js, a missing script, an invalid profile) is logged in `identity` with the tenant, connection, script, kind and the script's message, and the user sees a generic error. zeroauthy itself never logs passwords or configuration, and it replaces any configuration value in a script's console output and error messages with `■■■■■■■■` before logging, as Auth0 does. Other secrets your scripts print are logged as they are.
  - Per surface:

    | Surface | `UnauthorizedError` | Other script failure | `change_password` returns false |
    |---|---|---|---|
    | Hosted login `/u/login` | 401; the login form again with the message (HTML-escaped); the attempt counts against the throttles | error page (500); see the throttle rule below | n/a |
    | Password grants | 401 `{"error":"unauthorized","error_description":<message>}`; the attempt counts | 500 `server_error`; see the throttle rule below | n/a |
    | `/dbconnections/signup`, `/u/signup` | 401 `unauthorized` with the message / the form again with the message | 500 `server_error` / error page | n/a |
    | `/dbconnections/change_password`, hosted forgot-password page | the usual answer, no email | the usual answer, no email, logged | n/a |
    | Hosted reset completion | the form again with the message; the link is spent | error page; the link is spent | the form again with `zeroauthy.reset.not-changed`; the link is spent |

  - **Throttles.** Many legacy login scripts report a wrong password with a plain `Error` rather than `WrongUsernameOrPasswordError`. A failure the script raised therefore counts as a failed attempt, as wrong credentials do; otherwise such a script would allow unlimited guessing. Raised failures are an `Error` or `ValidationError` from the script, a thrown exception, an invalid profile, and a profile collision (D-0024). Only failures that kept the script from answering are refunded: a timeout, an unavailable Node.js, a missing script, a configuration that does not open, a cancelled request, and storage errors. `identity` tells the two apart with `ErrScriptUnavailable`; the refund list is an explicit allowlist, and any unrecognised error is counted.
  - **Legacy reset order.** On legacy connections the ticket is spent before `change_password` runs, so two submits of one link run the script at most once; the second gets the "already used" screen. A script that then refuses or fails has spent the link, and the user asks for a new one (changed in Plan 17 Task 11; the link used to stay usable, which let two submits both run the script). Sessions are revoked after the script succeeds. If revocation then fails, the new password is live while old sessions survive; the user should reset again.
  - On sign-up, a `create` script's `UnauthorizedError` is a 401 with its message. So is an `UnauthorizedError` from the login that confirms the new account; any other failure of that login is a script failure.
  - On sign-up, a `create` script's `ValidationError` with code `user_exists` is `user_exists`; any other `ValidationError` is shown like a rejected sign-up field (`invalid_signup` with the script's message).
  - The token endpoint's `unauthorized` is not one of RFC 6749 §5.2's codes. It is used because the client must be able to tell a script's refusal from wrong credentials, and the status (401) matches the meaning.
  - **Addendum (import mode).** In import mode `get_user` is optional, and the local store is authoritative. A connection without a `get_user` script finds nobody: sign-up goes ahead locally, and a reset request for an address with no local user sends no email. A `get_user` failure (other than a missing script) is reported as on a legacy connection. Errors from the `login` script on a user's first login are classified as above, so they count against the throttles in the same way. Once a user is migrated, a wrong password is checked against the local hash and is the usual wrong-credentials answer.
- **Rationale:** The surfaces never reveal more than they do for local users, and the one message Auth0 intends for users reaches them. A reset link no longer survives a legacy store that is down or refuses: it is spent before `change_password` runs, so that two submits of one link cannot both run the script (Plan 17 Task 11); the user asks for a new link.

## D-0024: Custom database profiles: identity, collisions, sync

- **Context:** Auth0 documents the profile a login or `get_user` script returns, prefixes its `user_id` with the connection strategy, and offers `set_user_root_attributes` (`on_each_login`, `on_first_login`). It does not say what happens when a profile clashes with a user that already exists, or which fields follow the legacy store on each login.
- **Sources:** https://auth0.com/docs/authenticate/database-connections/custom-db/templates/login; https://auth0.com/docs/manage-users/user-accounts/user-profiles/configure-connection-sync-with-auth0.
- **Decision:**
  - The user is `auth0|<profile.user_id>`, with the identity `{connection, "auth0", <profile.user_id>}` and no password hash in legacy mode. `user_id` is a non-empty string or an integer, at most 200 bytes, with no control characters and no `|`.
  - A profile is checked before anything is stored: a valid email (lowercased) or username or both, name fields of at most 300 characters, an https picture, and metadata objects. A bad profile is a script failure (D-0023). The error names the field, never its value.
  - Collisions fail closed and are logged. Two cases are collisions: the user ID exists without an identity on this connection, or another user of the connection holds the profile's email or username.
  - Email, username and email_verified always follow the legacy store. The scripts are the source of truth, and a stale local email would send reset links to the wrong address.
  - `set_user_root_attributes` governs name, nickname, given and family name, and picture: they are set on every login by default, or only when the user is created with `on_first_login`. A missing name or nickname takes the same defaults as a sign-up.
  - `user_metadata` and `app_metadata` are set once, when the local user is created, and never overwritten from a profile.
  - A locally blocked user is refused after the script has accepted the password, as for local users.
- **Rationale:** Failing closed on collisions means a legacy store can never take over an account it does not own. Keeping metadata local after creation preserves changes made in zeroauthy.

## D-0025: Third-party applications and API access policies

- **Context:** Auth0 has two third-party modes (`third_party_security_mode`: `strict`, `permissive`) and per-API access policies for user and client flows (`subject_type_authorization`). Client grants carry a `subject_type`. The docs do not give the error codes for refused flows, and they disagree on whether permissive applications need a grant under `allow_all`.
- **Sources:** https://auth0.com/docs/get-started/applications/third-party-applications/security-controls; https://auth0.com/docs/get-started/applications/third-party-applications/permissive-mode; https://auth0.com/docs/get-started/apis/api-access-policies-for-applications; https://auth0.com/docs/get-started/applications/application-access-to-apis-client-grants; observations/consent.md.
- **Decision:**
  - **Defaults:**
    - New third-party clients are `strict`. A stored third-party client with an empty or unknown mode is treated as `strict`.
    - `is_first_party` and `third_party_security_mode` cannot change after creation.
    - Grants created without a `subject_type` are `client`.
    - APIs default to `{user: allow_all, client: require_client_grant}`.
  - **Strict clients:**
    - may use only the `authorization_code`, `refresh_token` and `client_credentials` grants;
    - must use PKCE;
    - get `invalid_request` for `claims`, `id_token_hint`, `login_ticket`, `request`, `request_uri` or `screen_hint`;
    - lose OIDC scopes, so no ID token is issued;
    - always need a `user` client grant;
    - get `invalid_request` at `/authorize` when they send no audience (observed).
  - **Third-party clients in general:** no password grants (the seed refuses them, as Auth0's Management API does). They may not be listed in a connection's `enabled_clients` (observed 400) and log in only through domain connections.
  - **Access policies:** `deny_all` refuses. `require_client_grant` needs a grant of the flow's subject type. `allow_all` admits first-party clients; for permissive clients, see below. Scopes outside the grant are dropped silently (observed).
  - **Refusal codes (observed):**
    - a user flow at `/authorize`: `invalid_request`;
    - a user flow at `/oauth/token` (password, refresh): HTTP 400 `invalid_request`;
    - client credentials: HTTP 403 `access_denied`, as zeroauthy already answers.
  - **Permissive clients follow the API's policy** (no grant needed under `allow_all`), as the permissive-mode page says. This could not be observed, because the maintainer's account cannot create permissive clients.
  - **The refresh grant re-checks the policy and the client grant,** so withdrawing a grant takes effect at the next refresh. This is a zeroauthy choice; Auth0's docs are silent.
- **Rationale:** Observed codes are matched exactly. Unknown stored values fail closed.
- **Amended by D-0100 (Plan 41c):** the CIBA grant is for first-party, confidential, OIDC-conformant clients only.
- **Amended by D-0090 (Plan 41b):** a `default_for: third_party_clients` client grant counts as the grant of every third-party client that has none of its own for that API and subject type (LR41b-4). Clients created through `/oidc/register` or from a Client ID Metadata Document are third party under every rule above (LR41b-8).

## D-0026: Consent and user grants

- **Context:** Auth0 shows consent to third-party clients always, and to first-party clients unless the API skips it. Approvals are remembered as user grants. The docs do not say how later scope changes are handled or what the API default is.
- **Sources:** https://auth0.com/docs/get-started/applications/third-party-applications/user-consent-and-third-party-applications; observations/consent.md.
- **Decision:**
  - **Skipping consent:**
    - `skip_consent_for_verifiable_first_party_clients` defaults to `false` for resource servers that do not set it, as on Auth0 (observed; maintainer's choice of parity, 2026-10-16).
    - Databases migrated to schema 3 keep `true` on existing rows, but a seed apply sets `false` unless the seed names the field. Upgrade notes say so.
  - **What a grant holds:**
    - A grant is keyed by (client, user, audience). The audience is the API identifier, or `https://{domain}/userinfo` when there is none.
    - A request whose scopes are all in the grant skips consent (observed).
    - Accepting consent merges the accepted scopes into the grant (observed). `prompt=consent` forces the screen, except for a first-party client whose API skips consent: there it does not force it. That exception is a zeroauthy assumption, unobserved on Auth0. Declining leaves the grant unchanged (observed).
  - **The consent screen** lists every scope the request will receive, not only the new ones, matching check 7.
  - **Grants with no screen:** Auth0 stored a grant for a first-party client after a login that showed no consent screen (check 1). zeroauthy stores grants only when the user accepts a consent screen. This is a recorded difference until the Management API exposes grants (sub-project 3) and the case is understood.
- **Rationale:** Observed behavior is matched. The one unexplained case is visible only through the grants API, which zeroauthy does not have yet.

## D-0027: Confirmation prompt, prompt=none and redirection policy

- **Context:** Since 2026-04-28, Auth0 asks users to confirm logins that go to non-verifiable callbacks, and `prompt=none` is refused for them. `redirection_policy: open_redirect_protection` keeps errors from being redirected. The docs give neither the error codes nor which errors are kept.
- **Sources:** https://auth0.com/docs/troubleshoot/product-lifecycle/deprecations-and-migrations/migrate-to-non-verifiable-callback-uri-end-user-confirmation; https://auth0.com/docs/secure/security-guidance/measures-against-app-impersonation; observations/consent.md.
- **Decision:**
  - **Non-verifiable** means any scheme other than `http`/`https`, or a host of `localhost`, `127.0.0.1` or `::1`.
  - **When the confirmation appears:** the client's `skip_non_verifiable_callback_uri_confirmation_prompt` overrides the tenant's (default `false`, prompt on). The confirmation appears only when no other screen (login, signup or consent) was shown in the same transaction. That is why a fresh login goes straight back (check 1), while reusing a session shows the prompt (check 5).
  - **`prompt=none`** fails with `consent_required` when consent or confirmation is needed (observed for both), and with `login_required` without a session.
  - **`open_redirect_protection`** shows **every** `/authorize` error on an error page with HTTP 400 once the client and redirect URI are validated. Observed for `consent_required`, `login_required`, `invalid_request` and a declined consent. The decline page's status was not recorded and is 400 as well. With `allow_always`, or when unset on a first-party client, errors redirect.
- **Rationale:** Observed. Showing every error as a page means silent authentication (`prompt=none` in an iframe) cannot work for protected third-party clients, on Auth0 and on zeroauthy alike. Operators who need it set `allow_always`.

## D-0028: The pushed authorization request endpoint

- **Context:** Auth0 documents `POST /oauth/par` (RFC 9126): confidential clients only, a form body of at most 10 KB, up to 10 `ext-` parameters, `201` with a `request_uri` that lives 30 seconds. The docs give no error codes or statuses.
- **Sources:** https://auth0.com/docs/get-started/authentication-and-authorization-flow/authorization-code-flow/authorization-code-flow-with-par; https://auth0.com/docs/get-started/applications/configure-par; RFC 9126; observations/par.md.
- **Decision:**
  - **Who may push:** first-party confidential clients authenticating with `client_secret_basic` or `client_secret_post` (scope A; `private_key_jwt` and mTLS are follow-ups). Public clients get `400 invalid_request` and every third-party client, strict or permissive, gets `400 invalid_request` (observed for strict; the refusal concerns third-party clients in general). A wrong secret is `401 invalid_client`.
  - **Body:** form-encoded only (JSON is `400 invalid_request`), at most 10 KB (`413 payload_too_large`), no repeated parameters, no `request_uri` (`400 invalid_request`), at most 10 `ext-` parameters (an 11th is `400 invalid_request`). Other unknown parameters are dropped.
  - **Validation:** the request goes through the same checks as `/authorize`. Errors keep the `/authorize` code with Auth0's observed status for that code: `invalid_request` 400, `unauthorized_client` 403, `access_denied` 403, `unsupported_response_type` 501. Nothing is redirected.
  - **Differences:**
    - `response_type=token` is `unsupported_response_type` (501). Auth0 answers `403 unauthorized_client` for a client without the implicit grant; zeroauthy has no implicit grant for any client.
    - zeroauthy checks `response_mode` and `prompt` at this endpoint. Auth0 accepts unknown values here and checks them at `/authorize`. RFC 9126 §2.1 asks the server to validate the pushed request as it would at the authorization endpoint, and Auth0's docs list early validation as a benefit of PAR.
  - **Tenant setting off:** `400 invalid_request` (observed).
  - **Success:** `201` with `request_uri` = `urn:ietf:params:oauth:request_uri:` + 64 random characters and `expires_in: 30`, `Cache-Control: no-store`. The 64 characters are stored only as a SHA-256 hash.
- **Rationale:** Observed codes and statuses are matched; the two differences either follow from a grant zeroauthy does not have or follow the RFC and Auth0's own documentation.

## D-0029: request_uri at /authorize and required PAR

- **Context:** Auth0 documents that a `request_uri` works once and expires, and that a client can require PAR. It does not say how other query parameters combine with `request_uri` or how failures are reported.
- **Sources:** the D-0028 docs; RFC 9126 §4; observations/par.md.
- **Decision:**
  - **Only pushed parameters count.** Query parameters other than `client_id` and `request_uri` are ignored, never an error (observed for `state`, `redirect_uri`, `response_type`, `scope` and an unknown parameter).
  - **Failures are error pages** (HTTP 400, no redirect): an unknown, used, expired or wrong-client `request_uri`, or one presented while the tenant setting is off. The request is used up by an attempt from an existing, non-strict client that finds it, including one with the wrong `client_id` (observed); an unknown `client_id` or a strict third-party client never touches it.
  - **Required PAR:** a plain `/authorize` from a client with `require_pushed_authorization_requests` redirects with `error=invalid_request` and the request's `state`, subject to `redirection_policy`. This holds even when the tenant setting is off (observed).
  - **The pushed mark survives the hosted pages:** the login transaction remembers that its request was pushed, so a client that requires PAR is not refused after the login or consent page.
  - Strict third-party clients keep refusing `request_uri` at `/authorize` (D-0025).
- **Rationale:** Observed.

## D-0030: PAR settings and discovery

- **Context:** Auth0 has a tenant toggle and a client field for PAR; the docs name only the client field and say the tenant toggle must be on first.
- **Sources:** https://auth0.com/docs/get-started/applications/configure-par; observations/par.md.
- **Decision:**
  - **Tenant:** `pushed_authorization_requests_supported` (observed name, top level of tenant settings), default `false`.
  - **Client:** `require_pushed_authorization_requests`, default `false`. The seed refuses it when the tenant setting is off (the docs' ordering), on public clients, and on third-party clients (which cannot push, D-0028). Auth0 lets the tenant setting be turned off afterwards; zeroauthy's seed cannot express that state, but stored data from plugins or migrations can, and `/authorize` then refuses every request from that client, as on Auth0.
  - **Discovery:** `pushed_authorization_request_endpoint` only while the tenant setting is on; `request_uri_parameter_supported: false` always (observed in both states). Without it, OpenID Connect clients would assume `request_uri` is accepted outside PAR.
- **Rationale:** Observed names and discovery values are matched.

## D-0031: The device authorization endpoint and the device_code grant

- **Context:** Auth0 documents `POST /oauth/device/code` (RFC 8628), its response, the polling errors `authorization_pending`, `slow_down`, `expired_token` and `access_denied`, and the client prerequisites. Statuses, client identification errors and polling limits are not documented.
- **Sources:** https://auth0.com/docs/get-started/authentication-and-authorization-flow/device-authorization-flow; https://auth0.com/docs/get-started/authentication-and-authorization-flow/device-authorization-flow/call-your-api-using-the-device-authorization-flow; RFC 8628; observations/device-flow.md.
- **Decision:**
  - **Request:** form or JSON body (observed: JSON accepted). An unknown, repeated or unsuitable `client_id` (no grant, not `none`) is `403 unauthorized_client`. `audience=` empty means no audience. An unknown audience, or an API whose access policy refuses the client, is `400 invalid_request` when the code is issued. Access policies are checked again after login.
  - **Response:** `200` with `device_code` (24 random characters, stored as a SHA-256 hash), `user_code`, `verification_uri` = `https://{host}/activate`, `verification_uri_complete` = `…/activate?user_code={formatted code}`, `expires_in: 900`, `interval: 5`, `Cache-Control: no-store`.
  - **Polling:** `403 authorization_pending`; `429 slow_down` only for a poll less than 1 second after the last accepted poll (a slow_down answer does not move that mark, and no `interval` is returned); `403 access_denied` once for a denied code, then `403 invalid_grant`; `200` tokens once for an approved code, then `403 invalid_grant`; an unknown code or another client's code is `403 invalid_grant`. Expiry: the first poll after expiry is `403 expired_token`, later polls `403 invalid_grant` (observed). Auth0 stops answering `expired_token` somewhere between a few seconds and 11 minutes after expiry; zeroauthy answers it on the first poll after expiry at any time while the record is kept (24 hours), which is harmless for clients and simpler than guessing the window.
  - **Tokens:** the access token's audience is the API (plus `/userinfo` with `openid`) and carries no `gty`. The ID token has no `sid` and no `auth_time`: device tokens are not bound to the browser session, so logging out in the browser does not sign the device out. Refresh tokens rotate and revoke like any other; revoking one forces the device to start again.
- **Rationale:** Observed values are matched. The 1-second gap is the narrowest rule consistent with the observation (no `slow_down` at 1 s, alternating `slow_down` in a burst); Auth0's exact algorithm is not observable without load.

## D-0032: The device browser path

- **Context:** Auth0 documents the browser path (enter the code, confirm it, log in, consent if needed) and the custom-text screens `device-code-activation`, `device-code-confirmation`, `device-code-activation-allowed` and `device-code-activation-denied`. Paths and messages are not documented.
- **Sources:** the D-0031 docs; https://auth0.com/docs/customize/login-pages/universal-login/customize-text-elements; observations/device-flow.md.
- **Decision:**
  - **Paths (observed):** `GET /activate` serves the entry form, which posts `state` and `code` to `/activate`; `?user_code=` skips entry. A valid code redirects to `/device/confirmation?state=…`, which posts `state` and `action` (`confirm` or `cancel`). The result pages are `/device/success` and `/device/denied`. Login and consent are the normal `/u/login` and `/u/consent`.
  - **Entry errors:** an unknown, expired or used code all show the `invalid-expired-code` text with status 400; an empty submit shows `no-code`. Codes are matched without case or separators.
  - **Confirmation always shows,** including through `verification_uri_complete` and with a live session.
  - **Session reuse:** a live browser session is reused without a login page (observed).
  - **Consent:** decided as for `/authorize`: an API that skips consent for first-party applications shows none; otherwise consent shows and a remembered user grant skips it later. Declining at confirmation or consent denies the code.
- **Rationale:** Observed. Path parity costs nothing and keeps tenant-hosted links and documentation interchangeable.

## D-0033: Device flow settings, client rules and discovery

- **Context:** Auth0 configures the user code with a tenant character set and mask; the Management API schema names them `device_flow.charset` (`base20` or `digits`) and `device_flow.mask`.
- **Sources:** https://auth0.com/docs/get-started/tenant-settings/configure-device-user-code-settings; the Management API tenant settings schema in the open-source SDKs; observations/device-flow.md.
- **Decision:**
  - **Tenant:** `device_flow: {charset, mask}`, absent by default (observed), meaning `base20` and `****-****`. base20 is `BCDFGHJKLMNPQRSTVWXZ` (observed: exactly these 20 letters). A mask has `*` placeholders and `-` or space separators, at least 8 (base20) or 9 (digits) placeholders, at most 20 characters (documented).
  - **Clients:** the device grant requires `app_type: native`, `token_endpoint_auth_method: none` and a first-party client. The Management API refuses each of the other combinations (observed), so the seed refuses them too.
  - **Discovery:** `device_authorization_endpoint` and the grant in `grant_types_supported` (observed).
- **Rationale:** Observed and documented values are matched.

## D-0034: Device activation limits (deliberate)

- **Context:** Auth0 says it rate-limits the device flow but publishes no numbers, and CLEAN_ROOM.md forbids load testing a tenant to find them.
- **Sources:** the D-0031 docs; RFC 8628 §5.1 (user code brute forcing); design spec §5.
- **Decision:** zeroauthy's own limits on wrong codes at `/activate`, each in-process: 5 per transaction (the transaction is then discarded), 10 per IP per 15 minutes, and 1,000 per tenant per 10 minutes with a 1-minute lockout. The IP limit buckets IPv6 clients by /64 (IPv4 and IPv4-mapped addresses by address). The IP and tenant limits can be turned off (0). Only misses count. Config keys are `security.device_activation_*`.
- **Rationale:** a deliberate deviation in numbers, not in behaviour: Auth0 also throttles, and RFC 8628 requires protection against guessing. The defaults keep a slow or typo-prone user unaffected.

## D-0035: Request objects are refused (deliberate, for now)

- **Context:** OpenID Connect Core §6 lets an OP either process the `request` parameter (a request object) or refuse it with `request_not_supported` (§3.1.2.6). zeroauthy ignored it silently, so the parameters inside it were lost (OIDF `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported`). Auth0 supports signed request objects (JAR) and its discovery lists `request_parameter_supported: true` (observations/par.md).
- **Sources:** OpenID Connect Core §3.1.2.6, §6; OpenID Connect Discovery §3; observations/par.md; the Plan 12 conformance triage rulings (tests/conformance/triage-2026-10.md, row 2).
- **Decision:**
  - `/authorize` answers a `request` parameter with `request_not_supported`, delivered like other authorization errors (to a registered `redirect_uri`, with `state`; on the error page when the client or `redirect_uri` cannot be trusted). When the object is a readable JWS, its `state` and `response_mode` are used for this delivery (they take precedence over the query, §6.1). Its signature is not checked and nothing else in it is read; the `redirect_uri` is always the query's registered one.
  - Strict third-party clients keep D-0025's `invalid_request`.
  - `/oauth/par` refuses a pushed `request` the same way (`400 request_not_supported`).
  - Discovery lists `request_parameter_supported: false`.
  - An empty `request=` is also refused. An unsupported `response_mode` inside the request object yields `invalid_request` (unsupported response_mode) rather than `request_not_supported`.
- **Rationale:** a deliberate, temporary deviation from Auth0's discovery value until request objects (JAR) are implemented, together with `private_key_jwt` (follow-up). Refusing is what the spec requires of an OP that does not process request objects; ignoring them broke clients that put `state`, `nonce` or `response_mode` only in the object.
- **Amended by Plan 35 (D-0063):** lifted for signed objects. A signed request object (JAR) is processed, discovery lists `request_parameter_supported: true`, and `/oauth/par` accepts a signed `request`. An unsigned object (`alg` none) is still refused with `request_not_supported` (LR35-4). The unsigned request-object conformance module therefore still ends SKIPPED.

## D-0036: OpenID conformance accepted warnings and skips

- **Context:** In the OIDF suite (release-v5.3.1) the Basic and Form Post plans finish with no failures, but some modules end with a warning or a skip. OIDF certification accepts warnings and skips; modules must finish without failures (https://openid.net/certification/op_submission/). Each is listed in `tests/conformance/expected-failures.json` or `expected-skips.json`, and the runner fails on any other warning or skip and on a stale entry.
- **Sources:** tests/conformance/triage-2026-10.md (Rulings); https://auth0.com/docs/get-started/apis/scopes/openid-connect-scopes; https://openid.net/certification/op_submission/; D-0013; D-0035.
- **Decision:** accepted, per plan (Basic and Form Post alike):
  - **Warning `oidcc-scope-email`, `oidcc-alternate-happy-flow` (rows 3, 4):** keep Auth0's behaviour of putting the scope's claims (such as `email`) in the ID token, per Auth0's scope documentation (https://auth0.com/docs/get-started/apis/scopes/openid-connect-scopes).
  - **Warning `oidcc-codereuse-30seconds` (row 9):** access tokens issued before a code reuse are not revoked, because JWT access tokens are not revocable (D-0013's reasoning: a JWT access token is self-contained and verified without a server lookup; no Auth0 public doc was found that states this either way).
  - **Warning `oidcc-ensure-request-with-acr-values-succeeds` (row 8):** no `acr` claim, as `acr` is unsupported. `acr` support is a follow-up.
  - **Warning `oidcc-claims-essential` (row 7):** the `claims` request parameter is not supported. Follow-up.
  - **Warning `oidcc-scope-profile` (row 5):** the extra `profile` attributes (`website`, `zoneinfo`, `birthdate`, and so on) are not emitted. Follow-up.
  - **Skipped `oidcc-scope-address`, `oidcc-scope-phone`, `oidcc-scope-all` (rows 11 to 13):** the address and phone scopes and claims are not implemented. Follow-up.
  - **Skipped `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` (row 2):** refusing request objects with `request_not_supported` is permitted behaviour (D-0035).
  - Expected-skip entries cannot pin a reason: the suite's skip format has no condition field, so an entry matches the module whatever caused the skip.
- **Rationale:** each item is either Auth0 parity (rows 3, 4), a choice following D-0013 (row 9), or a feature that does not block certification, so it becomes a follow-up rather than a compatibility switch.

- **Plan 41a contract amendment (D-0080):** claims, MFA step-up, phone/address and present profile attributes are implementation targets. Expected-warning/skip entries remain in place until Task 13 demonstrates the changed module results. Profile attributes absent on a database user remain omitted. Implicit/Hybrid eligibility is checked separately; no profile is claimed from source inspection alone.

## D-0037: Additive spec behaviours: POST /authorize and form-encoded access token at /userinfo

- **Context:** The spec allows two request shapes that zeroauthy did not accept. The maintainer's rule: support both where Auth0 clients are unaffected.
- **Sources:** OpenID Connect Core §3.1.2.1 (the Authorization Endpoint MUST support GET and MAY support POST with form serialization); RFC 6750 §2.2 (access token in a form-encoded body); OIDF `oidcc-ensure-post-request-succeeds` and `oidcc-userinfo-post-body`.
- **Decision:**
  - **`POST /authorize`:** parameters come from a form-encoded body only (a form content type, at most 64 KB), and then behave as the same parameters in a GET query. GET is unchanged.
  - **`/userinfo`:** the access token may also be sent as `access_token` in a form-encoded POST body. The `Authorization` header is unchanged. Sending both is `400 invalid_request`.
- **Rationale:** purely additive; requests that Auth0 clients already send behave as before.

## D-0038: Client secrets are encrypted, not hashed

- **Context:**
  - Auth0 returns a client's secret to Management API callers holding `read:client_keys` and shows it in its dashboard.
  - Core spec §8 stored secrets only as argon2id hashes.
- **Sources:** observations/management-clients.md (M2); design `docs/superpowers/specs/2026-10-18-zeroauthy-management-design.md` §8; maintainer's decision, 2026-10-18.
- **Decision:**
  - Secrets are sealed with AES-256-GCM under the master key, through the same envelope as signing keys. The AAD binds tenant and client.
  - Secrets are returned only to callers with `read:client_keys`.
  - Existing hash-only secrets keep authenticating. Their plaintext is unknown, so no secret is returned until the client is rotated or its secret is set again.
- **Rationale:** drop-in parity with Auth0. The master key already protects the more sensitive signing keys.

## D-0039: Management API for clients

- **Context:** Auth0 documents `/api/v2/clients`, but not all defaults, statuses and limits.
- **Sources:** the Management API docs for clients; observations/management-clients.md; `auth0-deploy-cli` 9.1.0 source.
- **Decision** (observed values):
  - **Error shape:** `{statusCode, error, message, errorCode}`.
    - Unknown ID: `404 inexistent_client`.
    - Validation failures: `400 invalid_body`. Unknown properties are refused.
    - Missing scope: `403 insufficient_scope`.
    - No token or a bad token: `401`.
  - **Pagination:**
    - a bare array without `include_totals`, or `{clients, start, limit, total}` with it;
    - `per_page` at most 100, otherwise `400 invalid_query_string`;
    - creation order.
  - **Projection:** `fields` plus `include_fields`, with `tenant` always included.
  - **Secrets:**
    - returned only with `read:client_keys`;
    - can be set on `POST`, or on `PATCH` with `update:client_keys`;
    - at least 48 characters; generated secrets are 64;
    - rotation replaces the secret immediately.
  - **Immutable fields:** `is_first_party` and `third_party_security_mode` cannot be changed after creation.
  - **Delete:** `204`, and also `204` for an ID that does not exist.
  - **Create defaults:** the API applies the same defaults to every `app_type`; per-type defaults are the caller's job.
  - **Differences from Auth0:**
    - zeroauthy is always OIDC-conformant. `oidc_conformant` is reported as `true` and cannot be set to `false`.
    - The implicit grant is not offered, so it is not in the defaults.
    - The console applies per-type defaults on create, as Auth0's dashboard does, through the same API.
    - **API create defaults** (Plan 13 Task 5): `app_type` `regular_web` when absent (zeroauthy stores a type for every client); `token_endpoint_auth_method` `none` for `spa` and `native`, `client_secret_post` otherwise; `grant_types` `authorization_code` and `refresh_token`, plus `client_credentials` for confidential clients; refresh tokens rotating and expiring for `spa`, non-rotating and non-expiring otherwise (an SPA must have expiring tokens).
    - **Public clients have no secret:** `client_secret` is refused for `token_endpoint_auth_method` `none`, and `rotate-secret` on a public client is `400 invalid_body`. Switching a client to a confidential method generates a secret.
    - **Grant types:** Auth0's names are accepted and stored, including `implicit` and the MFA grants that `auth0-cli` sends by default; the token endpoint serves only the grants zeroauthy implements. Unknown names are `400 invalid_body`.
    - **Origins:** `web_origins` and `allowed_origins` must be origins (scheme and host, no path).
    - **`update:client_keys`:** needed to set `client_secret` on `PATCH`; a body with only `client_secret` needs no `update:clients`.
    - **Accepted and ignored** (sent by `auth0-cli` or exported by `auth0-deploy-cli`): `description`, `logo_uri`, `client_metadata`, `sso`, `sso_disabled`, `cross_origin_authentication`, `cross_origin_auth`, `cross_origin_loc`, `custom_login_page_on`, `custom_login_page`, `initiate_login_uri`, `native_social_login`, `is_token_endpoint_ip_header_trusted`, `allowed_clients` (`organization_usage` and `organization_require_behavior` were here until Plan 29 made them live, D-0055); also `jwt_configuration.secret_encoded` and `refresh_token.infinite_idle_token_lifetime`. `refresh_token.infinite_token_lifetime` sets the expiration type when `expiration_type` is absent.
    - **Mobile/native social amendment (Plan 39a):** `mobile.ios.team_id` and `mobile.ios.app_bundle_identifier` persist and round-trip through Plan 33b's `ClientMobile` contract. The typed `native_social_login` switches (`apple`, `facebook`, `google`, each `{enabled}`, default false) now persist and round-trip. Apple is enforced; Facebook and Google are stored-only until Plan 39b. See D-0170.
    - **Read-only fields** in a body (`tenant`, `global`, `callback_url_template`, `signing_keys`, `created_at`) are unknown properties. `client_id` is `403 operation_not_supported` on `POST` (M10) and allowed on `PATCH` only unchanged.
    - **The console's own client** (`zeroauthy-console` in the system tenant) cannot be changed, rotated or deleted through the API (`403 operation_not_supported`).
    - **Deleting** a client deletes its client grants, user grants and refresh tokens and removes it from every connection's enabled clients; login sessions stay.
- **Rationale:** observed values are matched. The differences follow from features zeroauthy does not have.
- **Open for slice 5:**
  - `auth0-deploy-cli` does not carry `client_secret`, and Auth0 refuses a caller-supplied `client_id`. A migration that keeps client IDs and secrets needs a dedicated step, for example zeroauthy accepting `client_id` on create as an extension.
  - That is a maintainer decision when slice 5 is designed.

## D-0040: The system API for tenants and operators

- **Context:** Auth0 has no API to create, list or delete tenants or dashboard administrators; the console needs one (design §4.3).
- **Sources:** design `docs/superpowers/specs/2026-10-18-zeroauthy-management-design.md` §4.1, §4.3; Auth0's public docs on creating and deleting tenants and on dashboard administrators, for the vocabulary only.
- **Decision:**
  - `/api/system/tenants` (`GET`, `POST`, `PATCH /{name}`, `DELETE /{name}?confirm=<name>`) and `/api/system/operators` (`GET`, `POST`, `DELETE /{id}`), on the system host only, for operator tokens only. It uses the Management API's error shape.
  - **Tenant names** are DNS labels (at most 63 characters); `system` is reserved. **Domains** are hosts with an optional port; the system host is refused. Without a base domain a tenant needs at least one domain, since it would otherwise have no host.
  - **A new tenant** gets signing keys, a database connection `Username-Password-Authentication` (its default directory, enabled for no application yet) and its Management API. `PATCH` changes only the friendly name and domains.
  - **Errors:** `404 inexistent_tenant` and `inexistent_operator`; `409 conflict` for a used name or domain; `409 last_operator`; `403 operation_not_supported` for changing or deleting the system tenant; `400 invalid_query_string` when `confirm` does not repeat the name.
  - **Inviting** an operator returns a one-hour setup link (the password-reset ticket flow); inviting an existing operator issues a new link. **Removing** one deletes the operator record and ends their sessions and refresh tokens at once; their user stays. The last operator cannot be removed.
  - **Seed coexistence:** tenants and clients created through the APIs carry `origin: api`; the seed never touches them, even when it names the same tenant or client ID.
- **Rationale:** the smallest API the console needs, in the shape of the rest of the Management API.

## D-0041: Management API for resource servers and client grants

- **Context:** Auth0 documents `/api/v2/resource-servers` and `/api/v2/client-grants`, but not all defaults, limits, statuses and cascades.
- **Sources:** the Management API docs for both; observations/management-apis.md; `auth0-deploy-cli` 9.1.0, `auth0-cli` v1.37.0 and `go-auth0` v3.6.0 source.
- **Decision** (observed values, matched):
  - **Errors:** the D-0039 shape.
    - Resource servers: `404 inexistent_resource_server`; `409 resource_server_conflict` for a duplicate identifier; `400 reserved_identifier` for the tenant's Management API identifier; `400 delete_system_resource_server`.
    - Client grants: `404 inexistent_client` and `404 inexistent_resource_server` on create; `409 client_grant_conflict`; `404 inexistent_client_grant` on `PATCH`; `400 invalid_uri` for a malformed grant ID.
    - Validation failures: `400 invalid_body`; unknown properties are refused.
  - **Resource server create defaults:** `token_lifetime` 86400, `token_lifetime_for_web` 7200, `signing_alg` `RS256`, `allow_offline_access` and `skip_consent_for_verifiable_first_party_clients` false, `subject_type_authorization` client `require_client_grant` and user `allow_all`. `name` is optional and absent when not given.
  - **Limits:** identifier 1–600 characters, any string, compared case-sensitively; name 1–200 characters without `<` or `>`; scope value 1–280, description at most 500, values unique; `token_lifetime` 1–2592000; `token_lifetime_for_web`, when sent, at most `token_lifetime`.
  - **Immutable:** `identifier` (and `id`, `is_system`) are unknown properties on `PATCH`. A grant's `client_id`, `audience` and `subject_type` likewise.
  - **System APIs:** listed first; `name` cannot be patched; other settings can; `DELETE` is `400 delete_system_resource_server`.
  - **Scopes:** `PATCH` replaces the list. Removing a scope removes it from every client grant that carries it.
  - **Delete:** `204`, also for an unknown ID; an API's client grants are deleted with it. A grant `DELETE` is `204`, also for an unknown ID in the right format.
  - **Reading by identifier:** `GET /resource-servers/{id}` also accepts the URL-encoded identifier (auth0-cli relies on it).
  - **Listing:** resource servers in creation order, client grants in ID order. Offset paging as D-0039 (keys `resource_servers`, `client_grants`). `identifiers` is a repeated parameter. Client grants also support checkpoint paging (`from`/`take`, at most 100, default 50, `{client_grants, next}`, `next` absent on the last page); it wins over `page` and `include_totals`. Filters `client_id`, `audience`, `subject_type`; `subject_type` alone is `400`.
  - **Client grants:** `subject_type` defaults to `client`; one grant per client, audience and subject type; `scope` or `allow_all_scopes` required; scopes the API does not define are refused on `PATCH`.
- **Differences from Auth0:**
  - **Scopes on create:** Auth0 accepts a grant scope the API does not define on `POST` but refuses it on `PATCH`. zeroauthy refuses it on both (`400 invalid_body`), as its seed does, so no grant names a scope its API does not define (Plan 14 review focus 3).
  - **Signing:** zeroauthy signs access tokens with RS256 only. `HS256` and `PS256` are `400 invalid_body`; `signing_secret` is refused.
  - **Grants to a Management API:** only that tenant's own identifier, `subject_type` client, Management API scopes only (Plan 14 review focus 1).
  - **System APIs** (Plan 14 Task 3): `name` is refused as on Auth0, and `scopes` must stay as they are. The settings zeroauthy depends on cannot change either, and naming one with its current value is accepted (`auth0-deploy-cli` sends back what it read). A tenant's Management API keeps its user policy `deny_all` (a tenant user must never get a token for it); its token lifetimes, offline access, skipped consent and client policy can change. The system tenant's `urn:zeroauthy:management` also keeps offline access (the console refreshes with it), skipped consent and both policies (machine clients must never get operator tokens); only its token lifetimes can change. A refused change is `400 invalid_body`. This replaces the plan's "system APIs are read-only".
  - **Resource server fields settled in Plan 14 Task 3:**
    - `token_lifetime_for_web`: accepted, validated, stored and reported (7200 by default); nothing uses it, since zeroauthy has no implicit or hybrid flow. When sent it must not exceed `token_lifetime` (86400 when that is not sent too).
    - `enforce_policies`: only `false` is accepted and reported. zeroauthy has no roles or permissions to enforce, so `true` would promise what it cannot do.
    - `token_dialect`: only `access_token` is accepted and reported; the other dialects change the token format.
    - `consent_policy`, `proof_of_possession` and `token_encryption`: only `null` is accepted, and the fields are not reported; `authorization_details`: `null` or an empty list. Transactional authorization, mTLS and DPoP, token encryption and rich authorization requests are not supported.
    - `signing_secret` is refused with `signing_alg` (above).
    - The ID of an API created through the API is 24 lowercase hexadecimal characters (A1); the seed's keep the `rs_` form. `scopes` is left out of a response when the API has none.
  - **Client grant fields settled in Plan 14 Task 4:**
    - **Organization and rich authorization fields:** zeroauthy has no organizations or rich authorization requests, so `organization_usage` accepts `deny` or null, `allow_any_organization` false or null, `authorization_details_types` an empty list or null, and `default_for` null only; anything else is `400 invalid_body`. Nothing is stored and none of them is reported. A `PATCH` naming only inert values is accepted and changes nothing.
    - **Scopes:** each grant scope is 1 to 280 characters; repeated scopes are dropped. `scope` and `allow_all_scopes: true` do not go together (`invalid_body`). `allow_all_scopes: false` alone on `POST` counts as no scope. On `PATCH`, `scope` replaces the list and turns `allow_all_scopes` off unless the body says otherwise; `allow_all_scopes: true` clears the list.
    - **`allow_all_scopes`:** stored as a flag. The token endpoint (client credentials) and the interactive flows resolve it to every scope the API defines when the token is issued, so scopes added later are covered and scopes removed are not. On the tenant's Management API it means every Management API scope. A response carries `allow_all_scopes: true` and no `scope`.
    - **Management API grants** (Plan 14 review focus 1): the audience must be the caller's own Management API identifier. `urn:zeroauthy:management` is `400 invalid_body` always. A URL of the Management API form (`https://…/api/v2/`) other than the caller's own is `400 invalid_body` too, unless the tenant defines an ordinary API with that identifier (Task 3 allows one), which is granted like any API; the seed makes the same distinction. The check follows the application and API lookups, so the unknown-audience case is the 400, not a 404. A grant to the tenant's own Management API creates it first when no token has yet (the API is made on first use), so an operator can grant it at once.
    - **Order of checks on `POST`:** body shape and the operator audience (`invalid_body`), the application (`404 inexistent_client`), the API (`404 inexistent_resource_server`, or `400 invalid_body` for another tenant's Management API), the scopes against the API (`invalid_body`), then the duplicate (`409`).
    - **`client_id` filter:** an ID is malformed (`400 invalid_query_string`) when it is empty, longer than 255 characters, or holds whitespace or control characters. zeroauthy client IDs are whatever the seed names (32 letters and digits through the API), so nothing stricter is safe.
    - **Grant IDs:** `cgr_` and 16 letters and digits (the seed's too since Plan 14); `GET`, `PATCH` and `DELETE` accept `cgr_` and 1 to 64 letters and digits, since older seeded grants have 24. Anything else is `400 invalid_uri`, checked before the body. `GET /client-grants/{id}` for an unknown ID is `404 inexistent_client_grant`.
    - **Checkpoint cursor:** `next` is the URL-safe base64 of a version tag and the ID of the last grant returned, and `from` lists the grants whose ID sorts after it (store filter `AfterID`), so grants added or deleted between pages neither repeat nor skip another. The cursor names no tenant: a listing is always of the caller's tenant, so a cursor cannot reach another tenant's data. A `from` that does not decode to the tag and a grant ID is `400` without an `errorCode`. `take` outside 1 to 100 is `400 invalid_query_string`. With `take` or `from`, `page`, `per_page` and `include_totals` are not read.
    - **Not supported:** the `allow_any_organization` and `default_for` list filters.
- **Addendum (follow-ups to Plans 13 and 14):**
  - **Deleting the tenant's default audience:** deleting the API whose identifier is the tenant's `default_audience` clears `default_audience` in the same operation (the store's delete cascade, so every store does it) and the delete is still `204`. Requests that leave the audience out then behave as for a tenant with no default: client credentials are `400 invalid_request`, and `/authorize` carries on without an audience. Observed on Auth0 (observations/management-apis.md): the field is absent from the tenant settings afterwards and the delete is `204`.
  - **Stale scopes in consents:** removing a scope from an API with `PATCH` also removes it from every user grant (stored consent) for that audience, as it does from client grants. The grants stay, even with no scope left. Auth0's behaviour here was not observed.
  - **Create-only seed mode:** `seed_mode: create_only` (config key `seed_mode`, not a nested `seed.mode`, because `seed` is already the file path) makes the seed create what is missing and change nothing that exists. In that mode a tenant is not marked `seeded` (an existing seeded tenant loses the marker), so the console shows no banner. The default is `apply`.
- **Open for the maintainer:** Auth0 names the system API "Auth0 Management API", and `auth0-deploy-cli` leaves it out of exports by that name. zeroauthy's is "zeroauthy Management API", so deploy-cli exports it as an ordinary API (its `is_system` flag still limits what deploy-cli updates). Matching the name would use Auth0's trademark beyond a nominative statement (CLEAN_ROOM.md).
- **Amended by Plan 35 (D-0063), signing:** `signing_alg` is no longer RS256-only. `RS256`, `HS256` (with `signing_secret`, generated when absent, returned on read) and `PS256` are accepted on create and patch (LR35-8, C15 to C19). Every other statement of this decision stands.

## D-0042: Management API for database connections

- **Context:** Auth0 documents `/api/v2/connections`, but not every default, limit, cascade or the current password model in full.
- **Sources:** the Management API docs for connections and their clients; observations/management-connections.md; `auth0-cli` v1.37.0, `auth0-deploy-cli` 9.1.0 and `go-auth0` v3 source.
- **Decision** (observed values, matched):
  - **Errors:** the D-0039 shape. `409 connection_conflict` for a used name; `404 inexistent_connection` for a well-formed unknown ID; `400 invalid_uri` for a malformed ID (zeroauthy also accepts its existing seeded IDs: `con_` followed by 1–64 letters and digits); `400 inexistent_client` on the clients endpoint; validation failures `400 invalid_body`.
  - **Names:** `^[a-zA-Z0-9](-[a-zA-Z0-9]|[a-zA-Z0-9])*$`, at most 128 characters. New IDs: `con_` and 16 letters and digits.
  - **Create defaults** (API-created connections; seeded ones keep the seed's values): `password_options` as observed (`min_length` 15, no character types, rule `all`, identical and sequential characters allowed, overlong passwords refused, history off with size 3, dictionary off with `en_100k`, personal data off with the observed blocked fields), `brute_force_protection: true`, `realms: [name]`, `is_domain_connection: false`, password authentication enabled and passkeys disabled.
  - **`options` is replaced whole on `PATCH`;** keys inside `password_options` that are not sent take their defaults. Unknown keys in `options` are stored and returned as sent (`Extra`).
  - **Password models:** `password_options` is the model zeroauthy stores. The legacy fields (`passwordPolicy`, `password_complexity_options`, `password_history`, `password_dictionary`, `password_no_personal_info`) are accepted and mapped onto it; both together are `400 invalid_body`. Responses carry `password_options`.
  - **Configuration:** values are strings or `null`, sealed at rest, and returned as opaque blobs (zeroauthy's sealed envelope, base64), never plaintext. A blob sent back unchanged keeps the stored value; anything else is new plaintext.
  - **Enabled clients:** `GET/PATCH /connections/{id}/clients` (`{clients:[{client_id}]}` with checkpoint paging; `PATCH` a non-empty `[{client_id, status}]` → `204`). `enabled_clients` accepted on `POST`, refused on `PATCH`, absent from `GET /connections/{id}`.
  - **Listing:** case-insensitive name order; D-0039 paging (`per_page` default 100) and checkpoint paging (`take`/`from`, `{connections, next}`); filters `name` and `strategy`; `fields` always adds `id` and `is_domain_connection`.
  - **Delete:** `202 {deleted_at}`, then `204` for an ID already deleted; the connection's users (with their sessions, refresh tokens, grants and password history) go with it; the tenant's `default_directory` is cleared when it names the connection.
  - **Other options:** `validation.username` 1–128 with `min` < `max`; `precedence` at least 3 of `email`, `username`, `phone_number`; `import_mode` needs `enabledDatabaseCustomization`; `set_user_root_attributes` only on a custom database using the external store; `customScripts` keys limited to the seven script names.
- **Enforced by zeroauthy:** complexity (`min_length`, `character_types` with rule `all` or `three_of_four`, `identical_characters`, `sequential_characters`, `max_length_exceeded`), history, dictionary (`en_10k`, `en_100k` and custom words), personal data (`profile_data.blocked_fields`, the fields zeroauthy holds), `validation.username`, `disable_signup`, `requires_username`, `is_domain_connection`, the custom database options, `brute_force_protection` (switches zeroauthy's existing login throttle for the connection; the thresholds stay zeroauthy's until tenant attack protection, slice 5).
- **Stored, not enforced** (accepted, returned, shown as such in the console; Plan 15 follow-ups): `authentication_methods` and `passkey_options`, `attributes` and `precedence`, `mfa`, `disable_self_service_change_password`, `non_persistent_attrs`, `display_name`, `show_as_button`, `metadata`, `realms` beyond the default, `connected_accounts`, `authentication`, and any unknown option key.
- **Differences from Auth0:**
  - **Script size:** Auth0 accepted scripts of 1.1 MB; zeroauthy keeps its limit (D-0022).
  - **Strategies:** only `auth0` (database); others are `400 invalid_body` until their slice.
  - **Not observed** (entitlement missing on the dev tenant): the runtime behaviour of history, dictionary and personal data. zeroauthy's: history compares the candidate with the newest `size` stored hashes; the dictionary compares case-insensitively with the list and the custom words; personal data refuses a password containing any blocked field's value (case-insensitive, values shorter than 3 characters ignored).
- **Extension:** `POST /api/system/tenants/{tenant}/connections/{id}/scripts/{name}/try` (operators only) runs a custom-database script with test arguments (design §5.4). Auth0 has no such API.
- **Rationale:** observed values are matched; the differences follow from features zeroauthy does not have yet.
- **Addendum (Plan 15 review findings and behaviour that is zeroauthy's own):**
  - **Seed mode and API mode differ.** The name pattern, the 72-character cap on `min_length` and the rule that `set_user_root_attributes` needs a custom database with the external store apply to the API only. Seeded connections keep zeroauthy's defaults (minimum length 8) and the seed's own checks; tightening the seed to match is a follow-up.
  - **Legacy `min_length` 73 to 128 is refused.** Auth0 accepts up to 128 in `password_complexity_options.min_length`; zeroauthy passwords are at most 72 characters, so a longer minimum could never be met (`400 invalid_body`).
  - **`passwordPolicy` levels** map onto complexity as: `none` at least 1 character; `low` at least 6; `fair` at least 8 with lower case, upper case and numbers; `good` at least 8 with three of the four character types; `excellent` at least 10, three or more identical characters in a row refused, all four character types. This table comes from Auth0's public description of the levels and is **not verified against Auth0's runtime**. An explicit `password_complexity_options.min_length` overrides the level's length.
  - **`set_user_root_attributes`:** `never_on_login` is stored and returned but behaves as `on_each_login` (stored, not enforced): only `on_first_login` changes behaviour.
  - **`max_length_exceeded`:** with `truncate`, the stored hash is of the password cut to 72 characters. Switching a connection to `error` locks out users who still type an over-long password, since the full text no longer matches. They need a reset.
  - **Deleting an unknown ID:** `DELETE` of a well-formed ID that never existed is `204`, as for APIs and client grants. This is inferred, not observed for connections.
  - **Reserved prefix:** a configuration value that starts with `zcv1.` is refused (`400 invalid_body`), because that prefix marks the opaque blobs zeroauthy returns; accepting it could be mistaken for a blob sent back.
  - **Configuration masking** (applies to custom-database scripts; the `try` endpoint and the server log):
    - *What is masked:* in a `try` response, the result, the console lines and the error message; in the server log, script console lines and script error messages. The mask is `■■■■■■■■`, whatever the value's length. That Auth0 masks secrets a script logs this way was reported by the maintainer (2026-10-18); it was not observed through the Management API. Keys are not masked. Real logins and signups return script output to the user **unmasked**; masking exists so an operator trying a script does not see secrets, not as a defence against a script that returns them.
    - *Matching* is exact, case-sensitive substring matching, longest value first. A script that encodes, splits, transforms or reformats a secret (base64, one character per line, reversed) defeats it.
    - *Rotation:* a process masks every value it has seen for the connection since it started, so a value that was replaced is still masked until a restart.
    - *Truncation:* the runner keeps 2048 characters of a console line and 1024 of an error message. A value cut at those limits is still masked; a long line ending in the first characters of a value may be masked more than strictly needed.
  - **Console output is lost on a timeout:** when a script times out (or the runner dies) the try response has `logs: []`, because the runner returns console lines only with a finished run.
  - **`en_100k` source:** the large list is SecLists' `xato-net-10-million-passwords-100000.txt` (the 100,000 most common passwords of Mark Burnett's 10-million release; MIT through SecLists), not the NCSC list. SecLists states only its repository-wide MIT licence and nothing on the NCSC file's origin, so that file is not clearly permissive. `en_10k` is SecLists' `10k-most-common.txt`. Both are in `NOTICE`; this differs from Auth0's list contents, which are not public.

## D-0043: Management API for users

- **Context:** Auth0 documents the user endpoints, the v3 search syntax, tickets, sessions, refresh tokens, grants and jobs, but not every default, error code, merge rule or search edge case.
- **Sources:** the Management API docs for users, users-by-email, sessions, refresh tokens, grants, tickets and jobs; the user search query syntax docs; observations/management-users.md.
- **Decision** (observed values, matched):
  - **User shape:** as U1. `name` defaults to the email, `nickname` to its local part; `blocked`, names and metadata are absent until set; login fields appear after the first login. New user IDs are `auth0|` and 24 lowercase hex characters. A supplied `user_id` (`^\S*$`, at most 255) is always prefixed with `auth0|`.
  - **Errors:** duplicate user `409 auth0_idp_error`; weak password `400` without `errorCode` (`PasswordStrengthError: …`); username or phone on a connection without them, and email with password in one `PATCH`, `400 operation_not_supported`; malformed user ID (not `provider|id`) `400 invalid_uri`; unknown user `404 inexistent_user`; unknown session or refresh token `404` without `errorCode`.
  - **Update:** top-level metadata merge, `null` deletes a key, nested objects replaced, `{}` empties; an email change clears `email_verified` unless the body sets it. Neither a password change nor `blocked: true` revokes sessions or refresh tokens; a blocked user's refresh and password grants answer `invalid_grant` "user is blocked".
  - **Nullable updates (Plan 45b, D-0270 B2/B3):** `null` clears `email`, `phone_number`, `username`, `given_name`, `family_name`, `name`, `nickname` or `picture` on the root profile. Clearing email or phone also clears its verification flag. Required identifiers and the last active login identifier return `400 invalid_body`. `verify_phone_number: true` sends a Plan 34 verification code after the profile commit. `false` does not send. Delivery leaves `phone_verified` unchanged, and a delivery error leaves the committed update in place.
  - **Delete:** `204`, also for an unknown well-formed ID; the cascade of users design §4.
  - **Search:** the U4 semantics, including: case-insensitive exact match on root fields, case-sensitive on metadata; bare terms over `name`, `given_name`, `family_name`, `nickname` and the email's local part and domain; juxtaposition is `OR`; `NOT` on a root string field excludes users without the field, elsewhere absent counts as not matching; leading, trailing and bare wildcards on root fields, none on metadata; ranges on `logins_count` and the dates only; `search_engine` absent, `v2` or `v3` all mean v3, `v1` is `400 operation_not_supported`; search errors `400` without `errorCode` and with Auth0's `invalid query: …` messages; sort pattern `field:1|-1`, unknown sort fields ignored; default order `last_login` descending, never-logged-in last; the 1000-record paging limit (`400 invalid_paging`).
  - **users-by-email:** case-sensitive match on the stored (lowercase) email.
  - **Connection search (Plan 45b, D-0270):** Auth0's `connection` parameter applies only to v1, which zeroauthy rejects. The default engine, `v2` and `v3` ignore `connection` after validating its text. Use `q=identities.connection:"connection_name"` to match any identity on the named connection.
  - **Linking:** the secondary record is removed and its identity moves to the primary with `profileData` `{email, email_verified}`; logins through it resolve to the primary. **Unlink recreates the secondary from `profileData` only**, with a new `created_at` and no names, picture or metadata, as Auth0 does. Unlinking an identity that is not linked is `200`. `link_with` needs `aud` = the calling client's ID.
  - **Sessions and refresh tokens:** the U8 objects. The user routes list newest
    first using checkpoint paging (`take` 1–100, default 50, with `next` on every
    non-empty page). Deletes return `202 {}`. Session deletion preserves offline
    refresh tokens and invalidates online refresh tokens bound to the session.
    Explicit session revocation invalidates both kinds issued in the session.
    Refresh-token Management routes expose offline tokens and administrators
    manage online tokens through their sessions (D-0070).
  - **Grants:** objects with `clientID` (sic) and a sorted `scope` array.
  - **Tickets:** `/u/reset-verify?ticket=…#` and `/u/email-verification?ticket=…#`; `result_url` with `client_id` is `400 invalid_body`; default TTL 432000 s. Verification consumes on open and redirects with the U6 parameters (`success`, `code`, `message`, `email` only with `includeEmailInRedirect`, `supportSignUp`, `supportForgotPassword`). The password-change success page does not redirect to `result_url` (as observed on Auth0's current hosted pages); the value is stored.
  - **Ticket choices not observed:** an expired verification ticket shows the error page (no redirect); `result_url` with `client_id` is refused on both ticket kinds; an unknown `client_id` is `404 inexistent_client` and an unknown `connection_id` `400 inexistent_connection`; `ttl_sec` above 2^31−1 is clamped; `organization_id` is an unknown property (zeroauthy has no organizations). On a custom database connection not in import mode a missing or failing `verify` script leaves `email_verified` false. A verification ticket is bound to the email it was issued for: once the user's email changes (Management API, custom database profile sync), opening it shows the error page and verifies nothing. Changing a user's email through the Management API also deletes their open verification and unused password reset tickets. Signup sends the verification email whenever the new user has an unverified email (zeroauthy has no email template switches yet).
  - **Search choices not observed:** `identities.*` matching is case-insensitive; a `YYYY-MM-DD` date term means the whole UTC day; metadata paths do not step through arrays. `_exists_` on a root boolean, number or date field (`blocked`, `email_verified`, `logins_count`, `created_at`, …) is always true. A bare term containing an unescaped `*` is a wildcard in all six bare-term alternatives. A dangling `AND` anywhere gives "'AND' requires at least one operand on each side", other dangling operators "undefined"; a range on a root field that has none gives "operator 'greater or equal' is not supported". Guide: `docs/user-search.md`.
  - **Create and update choices not observed:** `POST /users` with an unknown connection is `400 inexistent_connection`; `create:users_app_metadata` is accepted on create. Custom database script failures are `400 auth0_idp_error`, `409 user_exists` and `503 script_runtime_unavailable`. A legacy (custom database) create ignores a caller-supplied `user_id`. Password reset by a linked secondary's email finds no user.
  - **Linking choices not observed:** `profileData` also keeps `username` (restored on unlink). The wordings for a missing `provider`, `link_with` mixed with `provider`/`user_id`/`connection_id`, and linking a user that already has linked accounts were not observed; a bad signature, `iss` or `exp` on `link_with` reuses "Invalid token (link_with).". Deleting a connection that holds only a linked identity of a user removes that identity (the user's `Version` is bumped) and keeps the user.
  - **Refresh tokens:** zeroauthy uses its own identifiers and revokes the
    entire rotation family when one token is deleted. A token with only the
    userinfo audience lists `resource_servers` `[{audience: https://{host}/userinfo}]`.
    D-0070 records device details from issuance and exchange. The messages for
    `take` below 1 or outside the numeric format use local wording.
  - **Races:** the user version closes the window between loading the user and minting. Authorization-code and device-code grants sample the version during redemption, so earlier browser authorization and device approval can still be redeemed after a prior version change (Plan 48). Hosted login retains its existing behavior (plan-1-followups). A password grant that loses that race to a block answers `invalid_grant` "user is blocked"; one that loses it to a reset, a session revocation or a deletion answers `invalid_grant` "the user is not allowed to sign in", as the refresh grant does. A legacy (custom database) reset link is spent when `change_password` fails (the D-0023 reversal, recorded there).
  - **Last operator (zeroauthy only):** on the reserved `system` tenant the Users API reaches operators too, so `DELETE /users/{id}`, `PATCH` with `blocked: true` and linking the user as a secondary account are `409 last_operator` when the user is the last operator, as the system API's operator removal is.
  - **Unstorable input:** a query parameter that is not valid UTF-8 or contains NUL (`connection`, `email`, the grants filters) is `400 invalid_query_string`; such a session, refresh token or grant ID is unknown (`404` without `errorCode` on read, the endpoint's success on delete). A password-change ticket never targets a linked identity: a user whose only database identity is linked is `400 operation_not_supported`, as a user without one. Sessions' IPs and a user's `last_ip` are stored only when the client IP is an IP address (canonical form, no zone), and are empty otherwise.
  - **Hosted pages:** the password-change success page does not redirect; the generic reset error screen (forged CSRF token, blocked or deleted user) shows "Link Expired". Link scanners in email clients consume verification tickets on `GET`, as on Auth0.
- **Differences from Auth0:**
  - **Immediate consistency:** zeroauthy's search reads the store directly; Auth0's index lags writes. zeroauthy only returns newer results.
  - **Default picture:** the same Gravatar URL shape (`s=480&r=pg`), but `d=mp` (Gravatar's built-in placeholder) instead of an initials image on Auth0's CDN, so no zeroauthy page depends on Auth0's hosts.
  - **`blocked: false`:** never returned, because the store cannot tell "set to false" from "never set"; Auth0 shows `blocked: false` once it was set.
  - **PostgreSQL locale:** Unicode case folding in user search needs a UTF-8 `LC_CTYPE`; with another one zeroauthy folds ASCII letters only and logs a warning at startup.
  - **Session ASNs:** session device objects contain IPs and user agents. Refresh token device objects use empty ASN strings (D-0070).
  - **`app_metadata` scope split:** not observed (the observer could not narrow its token); zeroauthy follows the reference: writing `app_metadata` needs `update:users_app_metadata` and reading it needs `read:users` or `read:users_app_metadata`.
    *Correction 2026-11-04:* the user reads require `read:users` and always include `app_metadata`; `read:users_app_metadata` is not used (the OAS lists it on no user read).
- **Rationale:** observed values are matched; the differences avoid depending on Auth0's infrastructure or data zeroauthy does not have.

## D-0044: Management API jobs (user import, export, verification email)

- **Context:** Auth0 documents the jobs endpoints, the import schema, the custom hash formats and the export options, but its sources disagree in places and leave error codes, upsert rules and file details unstated.
- **Sources:** the Management API reference for the jobs endpoints; the bulk import, import schema and bulk export docs; observations/management-users.md (U10, U11) and observations/management-jobs.md (J1–J10).
- **Decision** (observed values, matched):
  - **Create checks:** the J1 errors; the 512000-byte limit applies to the whole request body (`413` without `errorCode`); a third active import in a tenant is `429` without `errorCode` (J3); a non-boolean `upsert` and unknown form fields are accepted.
  - **Files:** malformed files are accepted at create and the job fails with J2's `status_details`; non-object entries are `INVALID_TYPE` record errors.
  - **Jobs:** a running job reads `pending`, without `percentage_done` or `time_left_seconds`; `send_completion_email` defaults to `true`; `external_id` is echoed; job data is deleted 24 hours after creation, then `404 inexistent_job`.
  - **Errors endpoint:** `200 []` for a completed import without errors, `204` for an export, and the job object (`200`) for a failed job.
  - **Upsert:** matches by email; replaces names, `email_verified` and whole metadata objects; ignores `blocked`, `user_id` and `password_hash` on an existing user; replaces `custom_password_hash` only while the user has never signed in (else `CONFLICT`). `upsert: false` reports `DUPLICATED_USER` (U10), where the docs say existing users are skipped: observation wins.
  - **Records:** J5's codes, messages and paths, with hash values masked; a duplicate within one file fails only the later record.
  - **Unusable hashes:** an imported argon2 or PBKDF2 value that cannot be parsed is accepted, and signing in answers `invalid_grant` "Password change required." (J6).
  - **Export:** no `limit` exports every user; an empty body is CSV over every connection; unknown field names give empty columns (CSV) or no key (JSON); `password_hash` as a field exports nothing; CSV object and array subfields are empty; strings are quoted with a leading `'`; no `connection_id` exports every connection (U11), where the reference names a default connection: observation wins.
  - **Verification email:** `201` with a `pending` job; J10's errors.
- **Differences from Auth0:**
  - **Rehash:** the first sign-in with an imported hash stores zeroauthy's argon2id hash (Auth0 rehashes to bcrypt).
  - **No cleartext:** an ldap `{CLEARTEXT}` value is refused with `ONE_OF_MISSING` (path `custom_password_hash`), so no password is ever stored in clear. Auth0 stores it and asks for a password change at sign-in.
  - **Masked PATTERN message:** the `PATTERN` message for `password_hash` ends in `*****`, not the hash. Auth0 repeats the hash there.
  - **Hash cost limits:** a scrypt or argon2 cost whose memory exceeds 1 GiB is refused at import with `MAXIMUM` (path `custom_password_hash`). The implementation raised the planned 256 MiB cap to admit libsodium sensitive settings; scrypt also accounts for its parallelization buffers. Work budgets additionally cap PBKDF2 rounds × output blocks at 50,000,000, argon2 time × memory in KiB at 2^32, and scrypt N × r × p at 2^30. These are zeroauthy limits, not observed Auth0 limits.
  - **`mfa_factors`:** accepted and ignored (zeroauthy has no MFA yet); Auth0 stores the enrollments.
  - **Completion email recipients:** the operators whose tenant list covers the tenant (zeroauthy has no tenant owners).
  - **Download URL:** `https://<tenant host>/export/<job id>/<tenant>.<json|csv>.gz?expires=…&sig=…`, signed with a key derived from the master key, valid 60 seconds, a new one on every job read; Auth0's points at its object storage. An expired or wrong link is `403`.
  - **Export order:** rows are written in `user_id` order; Auth0's order is unspecified.
  - **Verification email without a mailer:** zeroauthy always has one (the log mailer at least), so the job completes; Auth0's fails on a tenant without an email provider.
  - **Hash algorithms Go lacks:** argon2d comes from a vendored copy of `golang.org/x/crypto/argon2` (BSD-3, NOTICE); Whirlpool and MDC-2 are written from their published specifications.
- **Rationale:** observed values are matched; the differences keep passwords and hashes from being stored or shown in clear, bound the work a file can cause, and avoid depending on Auth0's infrastructure.


## D-0045: Tenant settings and protection evidence boundaries (Plan 19)

- **Context:** Public schemas specify fields/scopes but leave reset/merge details and several runtime behaviors unstated. The authorized firewalled observer obtained tenant/attack reads, paced same-value patches and safe unknown-ID block checks; threshold, linked-account, breach and provider runtime behavior was not observed. GET omits provider credentials, preventing exact credential restoration, so no credential writes were attempted.
- **Sources:** observations/management-tenant-settings.md (T1–T3), observations/management-attack-protection.md (A1–A6), their dated operation/behavior/vendor URLs, pinned node-auth0 7.4.0 and auth0-cli v1.37.0 public APIs. No hosted-page/dashboard assets or proprietary implementation were used.
- **Decision:** Match documented nested schemas and observed statuses; distinguish explicit local fallbacks from observations. PATCH session hours/minutes are integers >=1 with mutually exclusive aliases; GET hours may be fractional. Cookie mode lives at session_cookie.mode. Reject unknown/root-empty/invalid-null fields atomically; recursively merge unobserved object cases, replace arrays and reset only documented nullable fields. Store every inventoried inert field with its named future owner. Do not add the seed-only consent-description property to the public contract.
- **Protection policy:** Suspicious-IP rate is milliseconds per replenished attempt; separate token buckets use reference defaults rather than this tenant's overrides. Brute blocks expire 30 days after last failed attempt. Connection-scoped alias resolution, success refunds/reset and generation handling are local choices described in A2–A4. User-ID unknown read/delete is 404; identifier unknown delete is 204. Administrative User.Blocked remains separate from automatic state.
- **Legacy configuration:** Explicitly supplied legacy login_max_attempts/login_lockout_seconds initialize only absent tenant policy once in a transaction, with internal compatibility marker and warning. Unsupplied config uses documented new defaults. Subsequent seed/API settings win and restart never overwrites them; a relevant policy edit exits legacy semantics. Never expose compatibility markers as invented API fields.
- **Breach availability:** Default server checker is off and default local tenant breach policy disabled. Imported enabled policy remains enabled. Unavailable is not clean: blocking stages fail temporarily before mutation; monitoring-only may continue with a redacted event. Range lookup needs explicit server opt-in and only a SHA-1 prefix; local corpus and error fixtures do not claim Credential Guard/upstream corpus parity. Plaintext Management create/change checks use their corresponding local stage; exact upstream behavior is unobserved. Task 8 local error fixtures select `401 password_leaked` for password grants, `400 password_leaked` for direct signup, `400 invalid_body` for Management writes, and `503 temporarily_unavailable` when an enforcing checker is unavailable. Hosted forms use localized messages with the corresponding status. Reset refusal preserves the ticket, password, history and sessions. Legacy custom-login profile synchronization and first-time custom imports wait until the verified-password breach check succeeds. An existing imported hash still upgrades after successful verification before the check, preserving Plan 18/19 upgrade semantics; refusal nevertheless issues no session or token. `/dbconnections/change_password` only requests email; the password check occurs on hosted completion.
- **Bot risk:** Local shared 15-minute tenant/IP failure history, low/medium/high thresholds 10/5/1, is an explicit substitute for proprietary intelligence; no ML parity claim. Monitoring/allowlist handling is independent from other protections.
- **CAPTCHA:** Keep all documented provider settings, encrypt credentials and omit them from reads. Provider omission preserves; a supplied object needs all documented required children, including replacement credential. Explicit empty credential clears locally; an active external provider without usable required credentials is rejected. Required challenges with unavailable Arkose/Auth Challenge/Simple CAPTCHA verifiers fail closed; do not build a pretend solver or add Turnstile. Their fail_open flag is stored-only. This deliberately differs from vendor recommendations/failure behavior.
- **Direct API:** ROPG has no inline CAPTCHA completion protocol. Return requires_verification and require interactive web login. Signup/reset also refuse required challenges where no documented proof transport was established; no invented public required parameter. Local hosted forms bind proof acceptance to existing transaction/reset context and globally consume proof hashes at most once.
- **Provider versions:** Enterprise uses an API key for projects.assessments.create, not bearer API-key auth or legacy siteverify. Friendly v1 widget + solution/secret/sitekey verification is the frozen local choice; Auth0's public configuration page does not explicitly guarantee its version. v2 response/X-API-Key verification is incompatible and is not silently substituted.
- **Differences and limits:** Sparse/forced tenant projection fields, reset/merge defaults, existing-session lifetime changes, automatic connection/identity rules, local breach errors, local risk and verifier availability must be recorded in the compatibility matrix when implemented. Tests of these choices are local fixtures, not fabricated observations. No unresolved source ambiguity is permission to claim upstream parity.


### D-0045 implementation addendum (2026-10-24)

The runtime and console now implement Plan 19. Operator guides are
[tenant settings](../tenant-settings.md) and [attack protection](../attack-protection.md).
Seed top-level durations retain seconds and old validators; nested settings use
API units and reject duplicates. Empty device masks retain runtime fallback;
unusable nonempty masks refuse issuance. Huge session lifetimes saturate at
year 9999. Required provider service/credential failures are unavailable and
do not count as user risk. Plan 21 adds user blocked-account and breach
notifications; administrator notices and email unblock links remain deferred.
Device/general/Try limits remain open. No new module or adapted licensed code
was introduced, so NOTICE is unchanged.

## D-0046: Plan 20 signing-key and deploy-cli local contract

- **Context:** Public documentation and the pinned deploy-cli package leave runtime history, exact errors, registry support and several migration edge cases unresolved. The implementation session had no separate observer report or disposable-tenant authorization, so it made no live Management API calls.
- **Sources:** `observations/management-signing-keys.md`, `observations/management-deploy-cli.md`; Auth0 public Management API signing-key docs; Auth0 `auth0-deploy-cli` v9.1.0, MIT, tag `v9.1.0`, commit `b8178b4bf48f31d05e61f55918bba75d4c846c37`; RFC 7517 and RFC 5652.
- **Decision:** Until sanitized observer evidence supersedes it, follow documented scopes and success statuses; retain every unrevoked previous key; allow revoke only for previous keys; retain the first revocation timestamp on repeated calls. Backfill stable self-signed RSA/SHA-256 certificates without changing key identity and do not invent historical lifecycle timestamps. Custom public JWKS is limited to 1–10 validated public RSA/EC keys, stored separately, never published or trusted internally, and cannot reuse a managed key ID. The exact local field, validation and error contracts are tested, but are not represented as observed Auth0 behavior.
- **Migration contract:** Pin deploy-cli 9.1.0 and inventory all handler keys in `tests/e2e/deploy-cli/manifest.json`. Include nonempty clients, resource servers, client grants and tenant settings in the real CLI lane. Keep inert database/connection fixtures; mark the pinned databases/connections/attackProtection handlers tool-unsupported with exact dependency reasons and roadmap owners. Secret preservation requires the protected create-only bootstrap. The observer-only upstream export lane is unavailable until separately supplied.
- **Retired resources:** Only the finite collection GET paths for `/api/v2/rules`, `/api/v2/rules-configs` and `/api/v2/hooks` are in scope; writes are rejected and no wildcard success shim is allowed.
- **Management API local choices:** Rotation returns the key promoted from next to current in that operation's committed snapshot. All seven signing-key operations return `operation_not_supported` for the reserved system tenant, while internal Ensure/backfill still runs. These choices preserve the operation result identity and the existing boundary that tenant APIs do not mutate operator-tenant settings.
- **Retired-resource local fallback:** Collection reads return empty arrays (`rules`/`hooks` optionally use the standard totals wrapper); `rules-configs` returns an empty array. `read:rules` protects rules and rules-configs, and `read:hooks` protects hooks. The rules-config scope and exact error response are local choices pending observer evidence. No write or per-resource route is implemented.
- **Rationale:** These defaults preserve token verification and migration data unless an operation explicitly and irreversibly revokes a key. Local tests can establish zeroauthy's behavior; public docs and package source do not justify claiming unobserved server parity.

- **D-0046 execution addendum (2026-10-25):** Installed SDK evidence corrects the
  revoke path to `/api/v2/keys/signing/{kid}/revoke`. The strict migration
  comparator now rejects dangling references on each side independently and
  permits only approved field/rule normalizations. Local CLI 9.1.0 passes four
  isolated format/credential-mode combinations. `databases` requires the
  unimplemented Actions API; generic `connections` excludes `auth0`;
  `attackProtection` requires phone-provider protection. These are explicit
  versioned tool limitations, not successful migrations or new empty shims.
  D-0039's credential-preservation recipe and D-0041's built-in API name are
  resolved for supported local migrations; upstream parity remains unobserved.

## D-0048: Branding and Universal Login local contract (Plan 22)

- **Evidence:** Public API documentation and the pinned MIT Node SDK 7.4.0,
  Auth0 CLI 1.37.0 and Deploy CLI 9.1.0. The frozen operation/field inventory is
  `internal/brandingrules/inventory.json`; `observations/branding-prompts.md`
  records unavailable live upstream evidence. Local tests establish zeroauthy's
  behavior, not unobserved server parity.
- **Storage and ownership:** A tenant aggregate with CAS owns branding,
  templates, themes/default pointer, prompt settings, text and partials. Legacy
  branding/text projects once. Omitted seed sections preserve API configuration.
  Older plugins fail visibly rather than returning empty records. Theme creation
  activates it; updating an inactive theme does not; deleting the default clears
  the pointer without selecting another theme.
- **Rendering:** Share the bounded email Liquid evaluator while preserving email
  behavior and limits. Hosted HTML/CSS is a restricted subset, public context
  is projected and escaped, and branch-sensitive trusted markers preserve the
  head/widget. Invalid presentation falls back without altering authentication
  fields/status/CSRF/CAPTCHA. Protocol pages and reserved-system login retain
  their existing CSP. Full Liquid/Auth0-template parity is not promised.
- **Preview:** Synthetic server fixtures, no state/config writes, strict no-network
  CSP and a sandbox granting no capabilities. Because `srcdoc` inherits the
  console CSP, validated styles rebind to a per-document console style nonce;
  scripts remain disabled. External image placeholders are intentional.
- **State:** Identifier-first is captured at transaction creation. CAS precedes
  password authentication; uncertain infrastructure failures require a fresh
  transaction. Accessible `ulp-` fields bind exact rendered declarations,
  configuration revision, state revision, screen and locale. They live only in
  the expiring transaction, never metadata/claims/logs/mail/custom-DB arguments.
  Future Actions validation and custom-DB prompt context need separate designs.
- **Compatibility limits:** Classic/WebAuthn-first settings, unsupported theme
  controls, recognized future text/partials are stored only. ACUL, tenant
  JavaScript, custom domains, social controls and organizations remain deferred.
  Public template APIs supersede the old filesystem-template-directory follow-up.
- **Tool boundary:** Deploy CLI exports branding settings, the default theme,
  prompts, custom text and partials. Template export requires custom-domain
  discovery and is explicitly unavailable; no empty success shim or fabricated
  domain is added. Missing templates are not normalized away. ACUL discovery
  remains unavailable and is reported by the pinned tool.

## Plan 23 — frozen custom-domain contracts (2026-10-26)

Public API schemas and the local design govern the nine-operation inventory in
`internal/customdomain/inventory.json`; the pending creation description wins over
ready sample values, string-only metadata wins over SDK nullable values, and the
diagnostic operation requires update scope locally. Upstream errorCode details
remain unobserved. See observations/custom-domains.md for licensed client provenance,
strict query limits, stored-only RP IDs and Deploy CLI header/default constraints.
Universal Login template GET adds documented `body` while preserving the
existing `template` alias; PUT retains `template`. No ACUL claim is implied.


### Plan 23 implementation choices

- One global normalized hostname owner; pinned canonical API audience; existing
  privileged aliases preserve upgrade identity. Roll out a stopped/drained fleet,
  not mixed old/new resolver nodes. Legacy empty-origin grants mean canonical.
- Background ownership checks run independently of ACME. Managed notification
  origins recheck certificate validity at selection/execution even if workers
  are stopped; implicit fallback retains the configured default pointer.
- DNS cleanup requires the current resource lease before the bounded provider
  call; stale workers leave shared challenge records to their successor.
- Certificate/account material uses shared wrapper keys and versioned AAD.
  Hosted wildcard retry backoff remains per-worker memory, a documented limit.
- Template GET supplies body+template. Strict Deploy CLI migration uses explicit
  destination preparation, staged proof/default import and API-only-header
  rejection; target-specific identity/proof/origin fields are not portable.
- Custom public signing JWKS publication, WebAuthn RP enforcement, ACUL, prompt
  partial domain context and additional DNS providers remain follow-ups. No
  unavailable observer/provider lane is labeled as live passing evidence.


## Plan 24 — frozen federation contract (2026-10-26)

Connection-list checkpoint mode preserves the existing take/from presence
selection ahead of page/per_page, default take=50 (1–100),
`{connections:[...],next?}` envelope, previous-next-to-from continuation and
next omission at the terminal/empty page. include_totals does not add summary
fields in checkpoint mode, even when true.

The [source inventory](observations/social-connections.md) and
`internal/federation/inventory.json` govern subsequent implementation tasks.
Only google-oauth2, oauth2 and back-channel oidc are active. Public PKCE examples
confirm OIDC `scopes` string; node-auth0 7.4.0 types use `scope`, which remains an
unconfirmed alias and is rejected. Google supports email/profile flags, default
openid profile email. Purpose uses the source-confirmed `authentication.active`
object, already persisted by connrules, rather than a scalar false or enabled key.

Supplied options replaces nonsecret settings; omitted sealed client_secret alone
preserves credentials. All ordinary reads/exports omit provider secrets; explicit
reinjection is required. Existing local connection scopes/public-options behavior
is retained, a difference from the documented options-specific scope gate.
Individual GetUser with read:users AND read:user_idp_tokens projects string
identities[].access_token/refresh_token and no-store; all other projections omit
these fields, even though upstream unlink schemas also declare scoped tokens.

Google IDs retain provider|subject. OAuth/OIDC use provider|connection-name|subject
as an explicit local format, with fixed-prefix parsing so subject separators are
preserved. Connection names reject the separator. Immutable connection ID plus
raw subject is authoritative; public-ID collision or ambiguous import fails closed
without email matching or silent remapping. Generic upstream ID serialization,
script context details and provider-specific error identifiers remain unobserved.

Mandatory S256, immutable issuer/client binding, bounded script/network behavior,
first provisioning under never_on_login, and the explicit context/metadata
allowlists are local policies. Unsupported configured Google domain restrictions
fail validation; hd is only a hint. Parameter maps may round-trip inertly with
diagnostics, but protocol/domain/authentication overrides are rejected. In particular,
acr_values, max_age, claims and prompt are rejected for every value and for
aliases naming those keys, before any inert-map storage.

Pinned MIT sources inspected: node-auth0 v7.4.0 management connections/types/users;
auth0-cli v1.37.0 commit a6239f907a81238e081a4abb1882c028558b2655
internal/cli/connections.go; auth0-deploy-cli v9.1.0 commit
b8178b4bf48f31d05e61f55918bba75d4c846c37 connection/YAML/directory/default handlers.
No source was copied. Social script files need explicit source materialization
(directory JSON) or a YAML scalar include; no implicit .js path expansion exists.
The tool also needs directory-provisioning discovery and skips empty desired
client lists in one helper; Tasks 11–12 must resolve/report these actual dependencies.
All real tool-runtime/provider/tenant comparisons remain deferred or unavailable.

## D-0049: Social and OIDC federation runtime (Plan 24)

Local runtime decisions on top of the frozen contract above; none is an
observed upstream behaviour.

- **Identity ownership:** the store maintains a `(tenant, connection ID,
  subject)` index inside every user create/update/delete and connection
  delete; an identity naming an unknown connection, or one of another
  strategy, is refused. Federated identities never enter the email/username
  login index. Upstream tokens are keyed by identity, not user, so linking
  moves ownership without decrypting them.
- **Identity epoch:** every user deletion and identity removal/transfer
  increments a tenant epoch in the same transaction; attempts started before it
  cannot complete. No tombstones or clock comparisons.
- **Attempts:** single-use, superseded per login transaction, bound to a
  per-attempt `za_fed_*` cookie, the transaction origin and the connection
  revision; claim is one conditional write. The final transaction rechecks
  attempt, epoch, revision, enablement and the callback host binding, resolves
  the identity, writes tokens and creates the session; the login transaction is
  ended by the existing resume path right after commit.
- **Buttons:** a connection whose `show_as_button` was never named shows a
  button; only an explicit `false` hides it (explicit `connection=` still
  works). A posted social choice is handed to the provider by an auto-submitted
  GET page whose CSP `form-action` admits only the provider origin, because
  browsers apply the login page's `form-action` to redirects after a POST.
- **Protection:** `social-login` spends the suspicious-IP pre-login budget at
  the provider redirect; `social-signup` applies the registration budget to a
  first provisioning; the callback checks current IP blocks without charging.
- **Scope:** `read:user_idp_tokens` is excluded from `allow_all_scopes` and never
  shown to operators.
- **Profile scripts:** one short-lived Node 25+ process per execution with a
  startup probe proving socket and fetch denial; OAuth2 is refused before the
  provider redirect when the runtime is unavailable.
- **MySQL:** every user-ID column becomes `VARBINARY(1280)` (subjects
  `VARBINARY(1024)`) so 1024-byte subjects never truncate.

## D-0051 — Plan 25 email-account contract (2026-10-26)

Freeze Microsoft personal `windowslive` and enterprise `waad` as a documented
local v2 sign-in subset; preserve Google. See
[public evidence and limitations](observations/email-account-connections.md)
and `internal/federation/email_accounts_inventory.json`. Fixed sign-in scopes,
ID-token-only profiles, conservative Microsoft email verification and
organizations-only multitenancy are deliberate choices. Multitenant `tid:oid`
identities differ from the pinned SDK's common-endpoint `sub` hint. Public
userid option confirmation is unavailable; neither SDK types nor our chosen
IDs establish Auth0 defaults or legacy-ID migration parity. No live observation
or provider login result is claimed. Unknown harmless metadata stays inert;
unsupported security requirements fail validation. Capability and existing-data
preflight must precede Microsoft activation; migration 0021 remains unchanged.

Implemented 2026-10-27 as frozen, with no contract change. Deploy CLI
migration requires explicit per-connection provider-secret reinjection; see
`docs/email-account-connections.md` and the Plan 25 implementation record.

## D-0052 — Plan 26 tenant roles and permissions contract (2026-10-27)

Freeze the [public review and limits](observations/roles-permissions.md) and
`internal/rbacrules/inventory.json`. Membership operation scopes are all-of;
creation/mutation success statuses follow each public operation rather than a
uniform REST convention. Group/organization-role/effective-role APIs remain
deferred. Runtime/profile behavior follows public RBAC/profile docs and RFC 9068.

Explicit local decisions where public material leaves the contract open:

- Role names: 1–128 Unicode code points, no controls or whitespace-only names;
  exact tenant-local case-sensitive uniqueness. Descriptions: 0–255 code points,
  no controls; omitted patch preserves, empty clears, null rejects.
- Assignment batches: 1–100 items before deduplication; atomic validation,
  idempotent valid additions/removals. Unknown references fail rather than
  partially changing assignments. Invalid input 400, missing parent 404,
  conflicting role name 409.
- Permission source projection: DIRECT omits source ID/name; ROLE carries
  source_id/source_name. Current public schema says any; this is no observation.
- Stable ID ordering and tenant/role-bound exclusive checkpoint cursors;
  offset/checkpoint mixtures are rejected. Cursor expiry is not promised.
- Scope deletion atomically removes both direct and role edges; recreation
  restores no rights. API/user/role/tenant deletion removes only owned edges.
  Account linking keeps primary privileges and never unions secondary rights.
- Reserved system APIs and protocol scopes cannot receive user assignments.
  RBAC-off `_authz` omits user permissions. M2M authorization remains client-
  grant-based, while its requested access-token profile still applies.
- Refresh scope ceiling is the original client/consent-authorized set before
  RBAC; later assignments may activate a requested scope but cannot introduce
  an unrequested scope. Current assignments are read at each issuance snapshot.
  Revocation affects the next snapshot; already-started issuance/issued JWTs
  are not retroactively cancelled.
- Old plugins fail capability admission before serving new code; operators
  upgrade all writers before enabling RBAC. No downgrade to permissive tokens.

These are implementation contracts, not proof of completion or live parity.

**Addendum 2026-11-04 — membership scopes are alternatives (pre-1.0 review,
mgmt-resources F1).** The all-of reading above is withdrawn. It refused tokens
configured the way Auth0's own RBAC guides say:
[view user roles](https://auth0.com/docs/manage-users/access-control/configure-core-rbac/rbac-users/view-user-roles)
uses "the scopes `read:users` and `read:roles`";
[assign roles to users](https://auth0.com/docs/manage-users/access-control/configure-core-rbac/rbac-users/assign-roles-to-users)
uses "`read:roles` and `update:users`";
[remove roles from users](https://auth0.com/docs/manage-users/access-control/configure-core-rbac/rbac-users/remove-roles-from-users)
uses "the scope `update:users`". None of them grants `*:role_members`. The
[Management API OAS](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(fetched 2026-11-04) lists, in one `oAuth2ClientCredentials` array per route:
`GET /roles/{id}/users` and `GET /users/{id}/roles` `read:users, read:roles,
read:role_members`; `POST /roles/{id}/users` `update:roles,
create:role_members`; `POST /users/{id}/roles` `update:users,
create:role_members`; `DELETE /users/{id}/roles` `update:users,
delete:role_members`. The same file uses one array for alternatives elsewhere
(`GET /clients`: `read:clients, read:client_keys, read:client_credentials,
read:client_summary`; `PATCH /users/{id}`: `update:users,
update:users_app_metadata, ...`), and zeroauthy reads every other route's list
as any-of. The routes now accept (`internal/server/mgmtapi.go` `scopedAnyOf`,
`internal/rbacrules/inventory.json` `scope_match: any_set`):

- both reads: `read:users` **and** `read:roles`, or `read:role_members`;
- `POST /roles/{id}/users`: `update:roles`, or `create:role_members`;
- `POST /users/{id}/roles`: `update:users`, or `create:role_members`;
- `DELETE /users/{id}/roles`: `update:users`, or `delete:role_members`.

Local choice: the reads keep the classic pair together rather than accepting
`read:users` or `read:roles` alone, because the guide names both and a single
classic scope would expose the other resource (`read:roles` alone would list
users and their emails). Auth0's runtime rule was not observed; if it accepts
a single classic scope on the reads, such a client gets 403 here.

## D-0200 — Plan 38b Forms and Flows, Phase 1 (2026-11-28)

**Status:** implemented on `plan-38b-forms-flows`; see the [record](../superpowers/2026-11-16-plan-38b-implementation-record.md).

**Authority:** [Plan 38b design](../superpowers/specs/2026-11-16-zeroauthy-forms-flows-design.md),
Auth0's [Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(read 2026-11-28; its SHA-256 is recorded in the catalog), the Forms and
Flows documentation and the post-login `api.prompt.render` reference. No
live Auth0 call was made. `internal/ffschema/catalog.json` freezes the 18
operations and the 522 schemas they reach (every node, component, flow
action and vault connection shape); `scripts/freeze-forms-flows-catalog.py`
regenerates it. `api/management.yaml` lists the operations with free-form
bodies and points at the catalog, which validates every request body.

**Maintainer rulings (2026-11-28):** the console edits forms and flows as
structured JSON with schema validation, a form preview and an execution
list (no visual builder in this plan); vendor integrations are deferred to
a later plan, with no vendor chosen yet. LR38b-4 (`MAKE_CALL` fails), LR38b-8 (`CUSTOM`,
`FILE` and `SOCIAL` unavailable) and LR38b-9 (the ending always resumes the
Action) were confirmed by the maintainer the same day.

| Ruling | Contract |
|---|---|
| LR38b-1 | Phase 1 vault apps: `HTTP`, `JWT`, `AUTH0`. Every other app's connection is accepted, stored (setup sealed) and exported, with `ready: false`. |
| LR38b-2 | Vendor flow actions are accepted, stored and exported; at run time they fail the execution with "integration not available". |
| LR38b-3 | `PAYMENT`, `GMAPS_ADDRESS` and `AUTH0_VERIFIABLE_CREDENTIALS` components are accepted and stored, and render as unavailable. |
| LR38b-4 | Core actions: `FLOW` (7), `JSON` (3), `XML` (`PARSE_XML`, `SERIALIZE_XML`, present in the current OpenAPI though not in the design, needing no vendor), `JWT` (3), `OTP` (2), `EMAIL` `VERIFY_EMAIL`, `HTTP` `SEND_REQUEST`, `AUTH0` (`CREATE_USER`, `GET_USER`, `UPDATE_USER`, `SEND_REQUEST`, `SEND_EMAIL`, `SEND_SMS`). `AUTH0` `MAKE_CALL` (voice) is stored and fails like a vendor action. |
| LR38b-5 | Request bodies are validated against the frozen schemas; a failure is a 400 naming the failing location, never echoing values. |
| LR38b-6 | Per execution: 50 actions, 30 s wall time, 1 MiB of variables; retained 7 days. |
| LR38b-7 | Conditions (`BOOLEAN_CONDITION.if`, router rules) are a boolean, an expression, or `{operator, operands}` trees with `AND`, `OR` and the router comparison operators; any other shape fails the execution. Auth0 does not publish the stored shape. |
| LR38b-8 | `CUSTOM` (tenant JavaScript in the browser), `FILE` (upload storage) and `SOCIAL` (a nested connection login) components are accepted and stored and render as unavailable, like LR38b-3; a required one blocks its step. The design listed them as supported; they need a later plan. |
| LR38b-9 | A form shown by `api.prompt.render` resumes the Action when it ends; the ending's `redirection` and `resume_flow: false` are stored and exported without effect. The final submission ends on a same-origin page that navigates to `/continue`, because the form page's `form-action 'self'` would block the cross-origin callback redirect. |

Observation points FF-1…FF-8 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0110 — Plan 43 Token Vault and connected accounts (2026-11-28)

**Status:** implemented on `plan-43-token-vault` (2026-11-28); [record](../superpowers/2026-11-16-plan-43-implementation-record.md), [guide](../token-vault.md).

**Authority:** [Plan 43 design](../superpowers/specs/2026-11-16-zeroauthy-token-vault-design.md),
Auth0's [My Account OpenAPI](https://auth0.com/docs/oas/myaccount/myaccount-api-oas.json)
(read 2026-11-28, SHA-256 `c833819aa452b061f332b25cd78bc9abfe4138aa986180c6a944d7e79b95555a`),
the [Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(`GET /users/{id}/connected-accounts`, `ConnectionConnectedAccountsPurpose`,
the client grant type enum), and the Token Vault pages. No live Auth0 call
was made. This decision amends D-0039's "stored, not enforced" list:
`connected_accounts` is enforced on the strategies below.

**Maintainer rulings (2026-11-28):** only first-party applications may
exchange (§9.1); disconnecting revokes the provider token best effort
(§9.2); connected-account tokens are a separate vault from the tokens kept
for login identities (§9.3).

| Ruling | Contract |
|---|---|
| LR43-1 | The Early Access `scope` parameter of the exchange is built: it must be a subset of the account's scopes (`400 invalid_scope` otherwise) and the provider token is returned with the account's scopes. |
| LR43-2 | The exchange is for first-party applications that list `urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token` in `grant_types` (T7); third-party applications cannot add it. |
| LR43-3 | A rotating refresh token is refused as the subject token (`400 invalid_request`, T2) and is not consumed. |
| LR43-4 | Connecting an upstream account already connected to another user is `409`. |
| LR43-5 | `connected_accounts.active` is accepted on `google-oauth2`, `windowslive`, `waad`, `oauth2`, `oidc`, `okta`, `github` and the OAuth 2.0 descriptor social strategies; elsewhere (`apple`, SAML, WS-Fed, AD, OAuth 1.0a, database, passwordless) it is `400`. |
| LR43-6 | The connect URI is `https://{host}/connect`, opened with `?ticket=`; connect sessions last 300 s (T4). |
| LR43-7 | The access-token subject must be a tenant access token for an API other than the Management and My Account APIs, issued to the exchanging client (T3). |

Observation points T1–T11 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0190 — Plan 40 Actions III (2026-11-28)

**Status:** merged 2026-11-28 (PR #109); see the [record](../superpowers/2026-11-16-plan-40-implementation-record.md).

**Authority:** [Plan 40 design](../superpowers/specs/2026-11-16-zeroauthy-actions-iii-design.md),
Auth0's post-login event and API object references, the custom user ID page
and the Management API trigger enum. No live Auth0 call was made.
`internal/actionsrules/inventory.json` records every member's status. This
decision amends D-0053 for the members that become supported.

**Recheck (2026-11-28):** `password-hash-migration`, `login-post-identifier`,
`signup-post-identifier` and `post-credential-validation` still have no
documented event or `api` (the IDs appear only in the Management API enum):
deferred (LR40-2). `api.user.setUserId` in pre-user-registration is now
documented as Early Access
(<https://auth0.com/docs/authenticate/database-connections/custom-user-id>):
built (LR40-8).

| Ruling | Contract |
|---|---|
| LR40-1 | The Early Access session members `setCookieMode` and `*Metadata` are built, on Plan 48's session metadata. |
| LR40-2 | The four newer trigger IDs stay deferred until documented. |
| LR40-3 | `session.setExpiresAt`/`setIdleExpiresAt` and the refresh-token setters only shorten: never later than the current expiry or the tenant maximum. |
| LR40-4 | Plan 48 is merged: metadata and refresh-token members are built (no fallback). |
| LR40-5 | Risk assessment uses local signals only: `NewDevice` (known-device record), `UntrustedIP` (attack-protection state); `ImpossibleTravel` and `AgentDetection` are `neutral`. Overall `confidence` is the lowest non-neutral, else `neutral`. |
| LR40-6 | `/userinfo` returns the latest flow's Action ID-token claims, stored per (session, client). |
| LR40-7 | Current docs confirm `enable_script_context`: frozen organization data before callback, empty for delete; old signatures remain valid. No request IP/client/language fields. |
| LR40-8 | `api.user.setUserId(id)` (Early Access): database connections only; the ID is used as the new user's `user_id` after the connection prefix (`auth0|<id>`), must be unique within the connection and is refused for passwordless and federated signups. |

Observation points X1–X10 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0053 — Plan 27 Actions contract (2026-10-27)

Freeze the [public review](observations/actions.md) and
`internal/actionsrules/inventory.json` (14 operations, `post-login` and
`credentials-exchange`). Success statuses follow the public reference (create
201, delete 204, deploy and version deploy 202, test 200). No live tenant was
observed; unavailable items are listed in the review and never invented.

Local choices where public material is silent or open:

- Names 1–128 code points, unique per tenant, case-sensitive; runtime `node22`
  only; <= 64 secrets; <= 50 dependencies; <= 20 bindings per trigger;
  continue state 15 minutes, single-use; <= 5 redirects per login; artifact
  <= 50 MB. Code, secret and cache limits are Auth0's published values.
- `modules` and `registry_url` and binding `secrets` are refused with 400;
  only the two triggers are advertised and creating an Action for any other
  trigger is 400 until Plan 28. Build status emits pending, building, built,
  failed only. Unknown properties 400. Binding an undeployed Action 400.
- Secrets are snapshotted into a version at deploy; a secret change takes
  effect at the next deploy (public docs silent).
- Errors: `actions.ErrDraftNotBuilt` maps to 400 and a missing Action or
  version to 404 at the test endpoint. Test runs record rather than apply
  metadata, redirects and denials, uses a throwaway cache and writes no
  execution record.
- Delivery: `access.deny(reason)` on authorize redirects with
  `error=access_denied`; at the token endpoint it is 403 `access_denied`;
  uncaught error or timeout redirects `server_error` with a generic
  description and shows a hosted error page with the execution reference
  when the client shows error pages; the reference never appears in OAuth
  `error_description`. Credentials-exchange deny codes are `invalid_scope`,
  `invalid_request`, `server_error` (documented); other codes fail closed.
  Their HTTP statuses are 400, 400 and 500 respectively (local).
- Metadata commits once at flow end on success, deny or validation.error and
  is discarded on error, timeout or unsupported call; across a redirect it is
  held in continue state. Post-login runs before the consent screen (public
  scope docs show consent lists Action-edited target scopes); effects of a flow
  whose consent is later declined are not rolled back beyond the metadata
  rule above. `event` reflects earlier Actions for `transaction.target_scopes`
  and `transaction.metadata` (documented) and `user.app_metadata`/`user_metadata`
  after a commit-free in-memory overlay (local).
- `/userinfo` does not return Action ID-token custom claims in Plan 27; this
  was deferred in Plan 27 and is implemented by Plan 40 (D-0190).
  Non-namespaced access-token claims are dropped for the tenant's Management
  API audience. `request.geoip`, `asn`, organization, MFA, prompt, agent and
  Enterprise members are omitted; `groups.*` return empty; `rules.wasExecuted`
  is false; session, refresh_token, authentication, multifactor, prompt and
  samlResponse members throw "not supported by zeroauthy" and fail closed.
- Execution IDs appear in the operator log line for every failed or denied
  flow (tenant, trigger, Action name, secrets masked), in test-endpoint
  responses, and as a "reference" on the hosted error page; they are never put
  in OAuth `error_description`. Record retention 10 days (documented).
- Lists (actions, versions, bindings): `page` from 0, `per_page` default 20
  (documented) and local maximum 100; larger is 400.
- Secret names match `[A-Za-z0-9_]{1,128}`. Dependency `version` is an exact
  semver or empty/`latest` (resolved at build); ranges, git/file/URL/tarball
  specs and `registry_url` are refused with 400.
- At most 20 bindings per trigger, 400 above that. DELETE of an Action still
  bound to a trigger without `force=true` is 400 (local; the public page states
  only that it must be unbound).
- Byte units: Auth0's "kB" limits are taken as decimal (code and custom claims
  100,000 bytes; cache values 4,096 and total 8,192 as binary-exact values the
  public page writes as 4 kB/8 kB; secret value 4096 bytes); the artifact
  limit is 50,000,000 bytes. The inventory stores these exact integers.
- `event.transaction.id` is a random 24-character ID generated per post-login
  flow and kept across redirects (local format; credentials-exchange has
  none). Action code cannot connect to unix-domain socket paths (local
  hardening; Node's permission model does not cover them); TCP is open.
- Unsupported `api` members throw at call time and fail the flow; none is
  silently omitted. "Metadata commits at flow end" means user and app
  metadata; transaction metadata lives only for the transaction.
- Consent order source:
  https://auth0.com/docs/customize/actions/handling-scopes-in-actions.

- Token-endpoint post-login `validation.error` is 403 with its supplied code.
  Codes are 1–128 bytes in the RFC 6749 error charset; reasons/messages replace
  disallowed bytes with `?` and truncate at 512 bytes. Device approval cannot
  redirect. Password/realm protocols are `oauth2-password` /
  `oauth2-resource-owner`; `device_code` joins stripped request credentials.
- User scope order is request → target edits → API/application policy/RBAC →
  consent → final access-token edits. `addScope` bypasses the former checks;
  add/removeScope do not change ID-token issuance, and adding offline_access
  cannot create a refresh token. Refresh ceilings are issued/consented scopes
  intersected with pre-Action authorized scopes; Action additions never enter
  them. Refresh reruns Actions; consent-requiring clients' target additions
  also need stored audience grants. Target edits can restore family scopes
  omitted by a downscoped refresh request. Removing final offline_access
  suppresses rotation, while target-only removal can still rotate a family.
- Bound post-login flows on RBAC-enabled APIs snapshot assignments before
  execution. They survive consent/code/device/continue; role assignment via
  Management API affects the next issuance. Current API definitions/settings
  and application policy still apply at mint; captured permissions intersect
  current declared non-protocol API permissions. Without a captured flow,
  ordinary issuance-time RBAC reads apply. RBAC-disabled APIs omit permissions.
- Redirect/resume phases each have their own execution record; an execution
  ID does not span the browser gap. Test IDs are ephemeral with no lookup row.
  Execution purge runs hourly and expired continue-state purge every minute.
- Synchronous latest resolution is limited to 15 seconds per resolver process,
  with a separate bounded semaphore; slot wait follows caller context.
  Interrupted pending/building drafts recover on Queue/GET/deploy/test,
  rather than a startup scan. Artifacts are store-backed and hash-verified on
  extraction; existing extracted roots are trusted. npm runs with private HOME,
  empty user/global configs and ignored scripts; its built-in npmrc remains
  readable. Registry authentication via operator .npmrc is unsupported.
- Action seed application uses ApplyWithActions: ordinary seed transaction,
  then external builds, then atomic ready Action create/deploy. Existing names
  and initialized trigger sets are create-only in both modes. Durable atomic
  tenant/trigger initialization preserves management [] across restarts and
  remains retryable after rollback. This supersedes the empty-trigger heuristic.
  Actions plugin capability is 2; older plugins refuse startup.
- Runtime console capture currently keeps 100 messages of up to 2048
  characters each (plus level prefix). Inventory's 256-character per-Action
  declaration is not enforced; this is a deferred minor contract drift.

Local implementation and verification are recorded in the
[Plan 27 record](../superpowers/2026-10-27-plan-27-implementation-record.md).
The final whole-branch review and its fixes are in the implementation record; no live upstream parity is claimed.

These are implementation contracts, not proof of completion or live parity.

Unix-socket guard (pre-1.0 review, actions-extensibility F1/F2, 2026-11-04):
both Node runners (Actions and custom databases) import one shared
`internal/noderunner/guard.mjs` before any tenant code. It replaces
`net.Socket.prototype.connect` with a wrapper that reads the caller's
arguments once into a fresh null-prototype snapshot (each enumerable property
once, `path` exactly once), refuses any snapshot with a `path` or a string
argument Node would treat as a pipe name (including abstract `\0` names), and
passes only the snapshot to Node, so accessors and Proxies cannot answer the
check differently from Node's own read. This covers `net.connect`,
`net.createConnection`, `Socket#connect`, `tls.connect`, `http(s).request`/`get`
with `socketPath`, `http.Agent({socketPath})`, and fetch/undici, which all
connect through that method. It also locks the native `Pipe.prototype.connect`
(reachable through `process.stdin._handle`), and the runner refuses to start if
stdio is not a pipe. TCP stays open. `guardtest` holds one attack list that
both runners' tests must refuse. This is in-process hardening, not a sandbox
boundary: an OS-level control (dedicated uid, network namespace or Landlock)
remains Plan 45 work.

## D-0054 — Plan 28 Actions II contracts (2026-10-28)

Sources: the [Actions II source review](observations/actions.md#actions-ii-contract-review-2026-10-28)
links every public reference and the pinned open-source client files. These
are implementation contracts; Task 1 does not claim runtime completion.
Plan 27 isolation, sandbox, build, fail-closed and dry-run rules still apply.

Scope and catalogue (author's call): add only triggers whose calling flow
already exists: pre-/post-user-registration, post-change-password,
password-reset-post-challenge and custom-email-provider. With Plan 27's two,
the catalogue has seven `trigger-bound` triggers; all others remain 400 on
Action creation. Phone triggers belong to Plan 34, custom-token-exchange to
35, event-stream to 32. Password-hash-migration, login-post-identifier,
signup-post-identifier and post-credential-validation have no assigned plan
(`DeferredTrigger.Plan = "deferred"`). Custom user ID assignment, Akamai risk
signals and JA3/JA4/security_context remain deferred. The inventory lists
fields zeroauthy will supply; it does not imply every upstream optional
field is implemented. GeoIP, security_context and authentication risk data
are omitted. Reset authentication challenge methods (Plan 33) and prompt
render (Plan 38) throw "not supported by zeroauthy" and fail closed.
Reset handler exports are `onExecutePostChallenge` and
`onContinuePostChallenge`, confirmed in the public reset overview. The reset
API reference lists three redirect methods, without `canRedirect`; exposing
`redirect.canRedirect` there is a local reuse of the Plan 27 helper, not a
claim that the reset reference documents it.

The separate observer's documented trigger catalogue read found `v2` current
and `v1` deprecated for pre-/post-user-registration and post-change-password,
with `node22` available. Inventory `Version` records `v2` for those three;
this metadata does not prove trigger execution or alter runtime behavior in
Task 1. Versions not confirmed in this review remain unspecified.

The six evidence gaps in spec §2 are frozen as follows; unavailable live
checks leave these defaults in force (see the observation availability
record for the actual extent of upstream evidence):

1. Management API user creation and bulk import do not fire registration
   triggers. Database-connection signups do, including hosted and custom-DB
   signup; passwordless is deferred until its caller exists.
2. Post-change-password fires after hosted reset/change-password-ticket
   submission and Management API PATCH of a database user's `password`.
   Bulk import, password-hash migration and custom-DB-only changes do not
   fire it; a custom-DB script reporting no change does not fire it.
3. Pre-registration deny at `/dbconnections/signup` returns HTTP 400 with
   `name: ExtensibilityError`, `code: extensibility_error`, `description`
   equal to the supplied user message and `statusCode: 400`.
   `validation.error` uses the Action's code instead. Hosted signup shows
   the user message on its signup page. An uncaught error, timeout or
   unsupported call returns a generic 400 extensibility error; the hosted
   generic view includes the execution reference. No user, custom-DB create
   call or post-registration job is allowed after a failed blocking flow.
4. Custom-email-provider uncaught errors and timeouts are treated as retry.
5. At most 100 versions per module, 100 modules per tenant and 10 module
   references per Action. Module code is at most 65,536 characters and name
   at most 255; secret values retain the 4096 limit. The code/name bounds
   are public schema constraints; the counts are local defaults.
6. Rollback replaces the module draft's code, dependencies and secrets; it
   does not publish or change existing Action versions. This agrees with
   the public rollback reference.

Registration metadata is validated and merged into the insert. For a legacy
custom-DB connection (author's call), merged `user_metadata` is passed to the
existing create-script contract and `app_metadata` is applied only to the
local record after that script succeeds. A later duplicate-user/insert
failure uses the ordinary signup error and discards metadata. Pre-registration
has no user ID or password. Every request body removes password-like fields.
Hosted-only transaction fields and custom-domain fields are conditional.

Reset challenge outcome is stored on the bearer reset ticket (author's
call), with pass time and optional result URL. A passed ticket skips the
challenge on later opens; deny/error records no pass and does not spend the
ticket. POST checks current bindings and refuses an unpassed ticket without
spending it, including bindings added after GET. With no bindings the existing
POST behavior applies. Redirect/continue binds state to the ticket hash and
`za_reset` cookie; a resumed success records the pass. `setResultUrl` uses the
ticket URL rules: absolute HTTPS, or HTTP for localhost, with optional query.
Invalid URLs fail the flow. Reset deny displays the supplied reason.

Non-blocking work uses a durable, shared per-tenant job queue (author's call).
Enqueue pins bindings, Action versions and module versions and seals the event
snapshot with the master-key envelope. Enqueue occurs in the same store
transaction as the user/password/email write; without a surrounding
transaction it follows the local write. A worker holds a 60-second lease,
longer than the 20-second flow budget. A run is delivered again only after
lease expiry or an explicit email retry; lease expiry gives at-least-once
delivery. Registration/password jobs run once, even on failure. Every run
leaves an execution record and failure logs include its ID. Per-tenant
process limits and timeout effects are shared with blocking Actions.

Custom-email retries use the local schedule 30 s, 1 m, 2 m, 4 m and 8 m
(five retries after the initial attempt). The final retry/drop call wins;
reasons truncate to 1024 characters. Drop is terminal; exhaustion is failed.
The pending cap is 10,000 per tenant. At that cap signup/password changes
still succeed and log the dropped job; email enqueue reports provider failure.
Jobs and execution records are purged after 10 days. Custom email with no
binding is a provider configuration error; no fallback transport. Send returns
on enqueue; console test send waits for the first attempt up to 20 s and
reports its outcome. The test message type is
`try_provider_configuration_email`; other types are emitted only for existing
email flows. Database users start tracking `last_password_reset`.

Module create with `publish:true` waits for a ready build and publishes in
the request; failure/timeout leaves no module. Publishing an unbuilt draft is
400, an unchanged draft 409, version exhaustion 412. Module delete in use is
412; "in use" means any Action draft or currently deployed Action version
(author's call). Older versions and queued jobs instead retain hidden module
version tombstones until no Action version or job pins them. List/usage counts
use this same local definition. Module names are immutable, PATCH secrets
replace the whole list, values remain write-only and sealed per tenant/module.
Public create schema permits names without NUL up to 255 characters; the
pinned CLI's stricter lowercase name validation is a client rule, not adopted
as an undocumented server requirement. Module pagination follows the public
page/per_page schema (page 0, default 20 where paging applies) and Plan 27's
local maximum 100; module list with both paging parameters absent is unpaged.

Action drafts accept module IDs/version IDs or name/version-number pairs;
responses include all four fields. Missing modules/versions are 400. Deploy
pins exact versions, never auto-upgrades. Each module is evaluated once per
Action-version/module-version pair in a private context with its own npm tree
and `actions.secrets`, with log masking. It cannot import `actions:*` or read
another Action/module/tenant's secrets or build tree. Plan 27's `registry_url`
and binding-secret refusals continue; its Action `modules` refusal is
superseded. Test execution records effects without applying them, sending
email or enqueueing jobs. Seed ownership remains create-only.

Pinned open-source support is available: Deploy CLI 9.1.0 imports/exports
`actionModules` in YAML and directory formats and resolves Action module
name/number references; auth0-cli 1.37.0 exposes native module and version
commands and `--module` on Action create/update; node-auth0 7.4.0 exposes all
ten module operations. The public tutorial's claim that auth0-cli lacks a
module flag is stale relative to that pinned source. This is source support,
not a completed local round-trip; Task 13 must exercise all four Deploy CLI
format/credential cells with modules. Implementation is original; no upstream
code was copied or adapted.

Final-review addendum (2026-10-28). Auth0 documents "You can have at most one
Action bound to the `custom-email-provider` trigger"
(https://auth0.com/docs/customize/email/configure-a-custom-email-provider/configure-a-custom-email-provider-with-terraform).
zeroauthy enforces that limit in `PATCH /actions/triggers/custom-email-provider/bindings`,
the seed, the console and every store's `ReplaceBindings`. Auth0 documents no error body for a second binding;
the refusal uses the existing local binding-validation 400 (`invalid_body`),
a local choice. Independently of the limit (jobs queued earlier, or bindings
written outside the API), a recorded `drop` is terminal even when a later
Action fails, and an attempt in which any Action completed without asking to
retry is failed instead of retried, so a completed Action never runs again; a
job envelope that cannot open fails at once. Without an Actions engine, a
signup whose tenant has pre-user-registration bound fails closed, as the reset
page does. Restoring an old Action version into the draft (`update_draft`)
keeps that version's pins to deleted-module tombstones; only the Action whose
versions pin a tombstone may keep it in its draft.

Isolation addendum (2026-10-28). Review Focus 5 asked that module code be unable
to read the importing Action's secrets or another module's secrets. The final
review showed this does not hold. Per-version and per-module VM contexts share
host-realm objects (`console`, `process`, `Buffer`, `require`, Node built-ins),
and npm dependencies load through Node's own loader in the host realm. So code
in a tenant's Actions process can read every Action and module secret of that
tenant. The maintainer ruled on 2026-10-28 that the tenant is the trust domain.
Separating secrets inside a tenant is documented as a convention, not a
guarantee, and no follow-up plan is scheduled. The boundaries that still hold
are enforced outside the VM. Each tenant has its own Node process with an empty
environment (no server environment variables), Node `--permission` limits reads
to the runner and the tenant's build root with no writes, child processes,
workers, addons or WASI, signalling is locked, and unix-socket path connections
are refused (D-0053). Whether Auth0 separates secrets between Actions and
modules of one tenant was not observed.

## D-0055 — Plan 29 Organizations I contracts (2026-10-28)

Sources: the public Management API reference (each operation page under
`https://auth0.com/docs/api/management/v2/organizations/`, the public
OpenAPI document `https://auth0.com/docs/oas/management/v2/management-api-oas.json`
and `users/get-user-organizations`), the Organizations guides listed in spec
§2, the pinned clients below, and the separate observer's
[notes](observations/organizations.md) (2026-10-28, maintainer's tenant,
documented endpoints only). The frozen inventory is
`internal/orgrules/inventory.json` (`orgrules.Inventory`, `Deferred`,
`InventoryMetadata`). These are implementation contracts; Task 1 claims no
runtime behavior. Where an observation contradicts a spec default or the
public schema, the observation wins (strict parity) and the spec was
corrected.

**Operations (20; 26 with the Task 5 addition at the end of this section).** Organizations CRUD and lookup by name; members; member
roles; effective roles; role members; enabled connections;
`GET /users/{id}/organizations`. Scopes follow the public reference:

- the member list requires `read:organization_members`. Including roles via
  `fields` additionally requires `read:organization_member_roles`;
- effective roles need `read:organization_member_effective_roles`, not
  `read:organization_member_roles`;
- role members need both `read:organization_members` and `read:roles`
  (all-of; the public reference lists both and gives no 403 text. D-0052's
  membership listings, once the precedent here, accept the classic pair or the
  fine-grained scope since the 2026-11-04 addendum; this all-of rule stands on
  its own because no Auth0 guide names an alternative pair). This operation is Early Access upstream and is
  kept in Plan 29 as the spec chose;
- user organizations require `read:organizations`;
- `POST /organizations` also needs `create:organization_connections` when it
  carries `enabled_connections`.

Plan 45b Task 9 aligned the member-list and user-organization scopes with the
public Management API OpenAPI document (D-0270 LR45b-2).

**Spec §2 items.** Status is from the observer notes. Unavailable or
unobserved parts keep the spec default as a local decision.

1. `/authorize` errors: **partly observed.** Before authentication, these
   redirect to the callback with `invalid_request`: an unknown or malformed
   ID; a name while names are off; `organization` sent to a `deny` client;
   `require` + `no_prompt` without an organization; and any `invitation`
   (Plan 30). `organization=` with an empty value counts as absent. **A
   `connection=` that is unknown, or not enabled for the organization, gives
   no pre-authentication error** (correction). The hosted login offers only
   the client/organization intersection and refuses authentication through
   any other connection (local). Local decisions for the parts after
   authentication: a non-member without auto-membership gets
   `access_denied`; a third-party client facing `block` gets `access_denied`;
   a picker with no eligible organization gives `access_denied`. Errors that
   cannot be redirected use the D-0026 error page. Error descriptions are our
   own wording, one per cause.
2. `prompt=none`: **partly observed.** Without a session the result is
   `login_required` for a valid organization. `require` + `no_prompt` without
   an organization is `invalid_request`, because the organization check runs
   before the login check. The session-user cases keep the spec default
   (local): silent for a member or an auto-membership user, otherwise
   `login_required`; `require` + `post_login_prompt` is silent with exactly
   one eligible organization, otherwise `interaction_required`.
3. Tenant roles and direct permissions in an organization login:
   **unavailable.** Local: the union of tenant roles, direct permissions and
   the active organization's member roles, filtered by API.
4. Refresh: **unavailable.** Local: the refresh token keeps its organization.
   Every refresh re-checks that the organization exists and that the user is
   a member, with `invalid_grant` on failure and no revocation. Permissions
   are recomputed.
5. `allow` + `post_login_prompt` without an organization: **unavailable.**
   Local: no picker; the user logs in as an individual.
6. `is_signup_enabled` without `assign_membership_on_login`: **observed.**
   400 on create, and on enabled-connection PATCH in both directions.
7. Password and device grants for a `require` client: **observed
   (correction).** Auth0 refuses this at configuration time, not at the token
   endpoint. `POST`/`PATCH /clients` setting `organization_usage: require`
   while `grant_types` contains `password`,
   `http://auth0.com/oauth/grant-type/password-realm` or
   `urn:ietf:params:oauth:grant-type:device_code` is 400. Adding those grants
   to a `require` client is also 400. For `deny`/`allow` clients the grants
   work, ignore `organization` and never carry `org_id`/`org_name`. A
   token-time `unauthorized_client` remains only as defense in depth for
   stored legacy data.
8. Name format: **observed.** `^[a-z0-9][a-z0-9_-]{0,49}$`, the same on create
   and PATCH. Invalid names are 400 `invalid_body`. Rename is allowed;
   duplicates are 409.
9. Limits: **partly observed.** Observed: metadata at most 25 keys, keys 1–50
   characters matching `^[a-zA-Z0-9]\w*$`, values 1–255 characters;
   `display_name` 1–255; `per_page`/`take` 1–100; page window 1000 (400
   `invalid_paging` beyond it). Documented: at most 10 enabled connections on
   create. Local: 10,000 organizations per tenant; 50 enabled connections per
   organization; 50 roles per member; unlimited members; 1–10 IDs per
   member/role POST or DELETE.
10. Membership removal versus sessions: **unavailable.** Local: removal
    affects only the next authorization or refresh. Observed separately:
    **member role assignments survive membership removal** and reappear when
    the user is re-added (correction to spec §3). Tokens still require current
    membership. Deleting the organization, user or role removes the
    assignments.

**Frozen schema details** (observed unless marked otherwise):

- ID `org_` plus 16 ASCII alphanumerics. A malformed path ID is 400
  `invalid_uri`; a well-formed unknown ID is 404. The by-name route validates
  the name format before lookup.
- `display_name` defaults to `name`.
- `third_party_client_access` is always present and defaults to `block`.
- `is_app_entitlement_active` is always present and `false`. Writes of `true`
  are refused until Plan 30 (local).
- `branding`/`metadata` are omitted when unset.
- GET, by-name and list responses never carry `enabled_connections`; only the
  create response echoes them.
- **Metadata values are strings only**: null, empty and non-string values are
  400 on create and PATCH. The public schema allows null; the observation
  wins.
- `logo_url` must be https. A `colors` object needs both colors as HTML hex.
- **PATCH replaces `branding` and `metadata` whole, and `{}` or null clears
  them.** Omitted properties are untouched. An empty PATCH body is 400.
- DELETE of an unknown organization is 404, so it is not idempotent.
- Lists: a bare array; with `include_totals`,
  `{organizations,start,limit,total}`; checkpoint mode returns
  `{organizations,next?}` (no totals), and `from` wins over `page`. An invalid
  cursor is 400. Without `sort`, offset mode orders by ascending name and
  checkpoint mode by creation order.
- Members:
  - Items are `{user_id,email,picture,name}`.
  - `fields` takes `user_id,email,picture,name,roles`. With
    `include_fields` true or absent, only the named fields come back;
    `include_fields=false` excludes them; another name is 400. Roles appear
    only when requested, as `[{id,name}]` and `[]` when there are none.
  - POST with any nonexistent user is 404 `inexistent_user` and adds
    nothing. Adds and deletes are idempotent.
- Member roles:
  - offset pagination only (`take` is 400);
  - 404 for a non-member and for an unknown role;
  - DELETE for a nonexistent user is 404 `inexistent_user`;
  - otherwise idempotent.
- Effective roles return `{roles:[{id,name,description,sources:["direct"]}],next?}`,
  with checkpoint pagination and direct roles only until groups.
- Role members return `{members:[...],next?}`, checkpoint only.
  `include_totals`, `page` and `per_page` are ignored.
- Enabled connections:
  - Defaults are `assign_membership_on_login` false, `is_signup_enabled`
    false and `show_as_button` true.
  - `show_as_button:false` on a database connection is 400.
  - An unknown connection is 404 `inexistent_connection`; a duplicate is 409.
  - Unknown or camelCase properties are 400.
  - PATCH `{}` returns the entry unchanged.
  - DELETE of an existing connection that is not enabled is 204; DELETE of
    an unknown connection is 404.
  - The list with totals is `{enabled_connections,start,limit,total}`.
- Client fields:
  - `organization_usage` and `organization_require_behavior` accept null,
    which unsets them.
  - `post_login_prompt` requires `oidc_conformant` (documented and observed).
  - **`pre_login_prompt` is accepted with `deny`, `allow` and `require`**
    (correction: the spec refused it without `require`). With `allow` and no
    organization, `/authorize` shows the organization prompt.
  - `organization_discovery_methods` (EA upstream) needs at least one entry
    and is **allowed only while the behavior is `pre_login_prompt`**. Plan 29
    stores it and always asks for the name.
- Tenant flag: `allow_organization_name_in_authentication_api`, default
  false (documented). It was not toggled during observation, so name
  acceptance is a documented default.
- Client credentials with `organization` stay `invalid_request` (400) until
  Plan 30, **for every audience** (local), after the client-grant check, so
  a missing grant is still 403 `access_denied`. This matches the observed
  result for the reserved Management API audience. Client
  `organization_usage` does not affect client credentials.
- `/authorize` and PAR bind the resolved organization in the request under
  the internal `za_org_id`/`za_org_mode` keys, which no request parameter
  can set. With `request_uri`, an `organization` in the query is ignored
  like every other extra parameter (Plan 10 rule P1), so it can neither add
  nor override the pushed one (local).

**`/organizations/{id}/connections` ruling.** It is not a documented GA alias.
The public OpenAPI document marks all five operations
`x-release-lifecycle: EA`. The organization-connections guide says that
managing organization connections through the new endpoints and attributes
is Early Access. The reference page does not call it an alias. The observer
found it shares state with `enabled_connections` and adds `is_enabled`,
`organization_access_level` and `organization_member_access_level`. It is
deferred to Plan 30 (`organization_connections_ea`). Superseded by the Task 5
addition at the end of this section.

**Deferred** (with target plan in the inventory):

- Plan 30: invitations and the `invitation` parameter; organization client
  grants and grant organization fields; discovery domains and email
  discovery; client credentials `organization`; `/organizations/{id}/clients`;
  `/organizations/search`; `is_app_entitlement_active`; `/connections`;
  organization-scoped roles; `include_client_association_for`; the
  `read:organizations_summary` scope; client `default_organization`;
  change-password `organization`.
- Plan 35: `token_quota`.
- Plan 37: SAML/WS-Fed organization login.
- Plan 38: groups and group-sourced effective roles.
- Plan 42: My Organization API, client `my_organization_configuration`, and
  Universal Portals.

**Pinned clients** (source read, not run):

- auth0-cli 1.37.0, `internal/cli/organizations.go`, through go-auth0 1.50.0:
  `orgs list/show/create/update/delete/open`, `members list`, `roles list`,
  `roles members list` and invitations. It pages with
  `include_totals=true`, uses `enabled_connections`, and its update re-sends
  the whole branding and metadata it builds on the client, which is
  consistent with PATCH replace.
- node-auth0 7.4.0 organizations resources: every Plan 29 operation, plus
  EA/Plan 30/38 resources.
- Deploy CLI 9.1.0, `src/tools/auth0/handlers/organizations.ts` and the YAML
  and directory handlers: `name`, `display_name`, `branding`, `metadata`,
  `connections`, `client_grants`, `token_quota`, `discovery_domains` and
  `clients`. It **reads and writes connections through the EA
  `/organizations/{id}/connections`**. Its export lists organization client
  grants unconditionally, and a 404 or 501 empties the whole organizations
  export. It has no members or member roles. With `/connections` and client
  grants deferred, Task 13's organization Deploy matrix is unavailable unless
  the maintainer moves those reads into Plan 29.

**Author's calls carried from spec §5–§12** remain as written there:

- PAR binds `organization`;
- codes record the organization;
- the picker shows at most 20 organizations, sorted by display name;
- member listings are ordered by `user_id`;
- the plugin capability is v1 with 501 fallbacks;
- operators can never leave the system tenant unmanageable (409).

**Addition (Task 5, maintainer ruling): `/connections` and organization
client grants for the Deploy CLI.** The pinned Deploy CLI 9.1.0 organization
handler exports nothing without these two reads, so Plan 29 serves them.
This supersedes the `/connections` deferral above; the POST and DELETE of
organization client grants stay deferred to Plan 30.

- `/organizations/{id}/connections` (list, POST, get, PATCH, DELETE) is
  Early Access upstream and is marked so in the inventory and the OpenAPI
  document. It uses the `*:organization_connections` scopes and is served
  from the same links as `enabled_connections`, so a link made through one
  resource is visible, and conflicts (409), through the other (observed).
  - Entries are the enabled-connection entry plus `is_enabled` (`true`),
    `organization_access_level` (`none`) and
    `organization_member_access_level` (`limited`). These are the values the
    observer saw. The observation does not pin the other values or what they
    mean, so they are **not stored** (local).
  - Writes may send `is_enabled: true`, the two default access levels (or
    null), and `organization_connection_name: null`. Any other value is 400
    `invalid_body`, citing D-0055 (local). Unknown properties are 400.
  - Lists accept `page`, `per_page`, `include_totals` and `is_enabled`
    (`false` gives an empty list). With totals the shape is
    `{connections,start,limit,total}`.
  - Flag rules, 404s and DELETE behave as on `enabled_connections`
    (local where unobserved).
- `GET /organizations/{id}/client-grants` needs
  `read:organization_client_grants` (public reference). It accepts `page`,
  `per_page`, `include_totals`, `audience`, `client_id` and up to 10
  `grant_ids`. It always returns an empty list (`[]`, or
  `{client_grants:[],start,limit:0,total:0}`), because organization client
  grants cannot exist until Plan 30 (local). Unknown and malformed
  organizations are 404 and 400 `invalid_uri`.
- Connection lists with totals report `limit` as the number of entries
  returned. This matches the observed `limit: 0` for an empty list; other
  pages were not observed (local).
- A storage plugin without the capability makes every organization route
  `501 organizations_unavailable` (local error code).

**Addition (Task 11, local operator grants).**

- `PATCH /api/system/operators/{id}` replaces `tenants` with existing tenant
  names, an empty array, or exactly `["*"]`; missing/null/non-array values,
  unknown names and mixed wildcard/name lists are 400. The response is the
  operator object. This follows the existing local system API prefix (D-0040).
- Both signed token grants and the current stored grants constrain every
  Management request. Shrinks take effect on the next request without reissuing
  a token; expanding storage does not expand an old token's narrower grant.
- Only system-capable operators can manage the system API. A separate local
  `GET /api/console/tenants`, on the system host, allows operator tenant discovery
  without a system grant. It returns the existing tenant DTO filtered by the
  intersection of signed and stored grants. It grants no system API access;
  M2M callers cannot use it. This dedicated discovery route is the maintainer's
  Task 11 ruling to preserve the no-system-access requirement for tenant-only
  operators while allowing their console to load.
- Operator PATCH/delete and system user delete/block/link-as-secondary serialize
  on the system tenant row before locking users. Removing the last usable
  system-capable operator is 409 `last_operator`. Tenant-only grants, orphaned
  operator rows and blocked users cannot serve as fallback administrators.
- The console refreshes discovery after a Management API 403, clears stale
  tenants if discovery fails, and offers tenant creation only with system
  tenant access.

These are local zeroauthy behaviors, without Auth0 API counterparts. The public
[dashboard operator guide](https://auth0.com/docs/get-started/manage-dashboard-access/add-dashboard-users)
provides context only, not these wire contracts.

### D-0056 — Organizations II wire contract and supported policy subset

Date: 2026-10-29. Status: accepted local implementation contract for Plan 30;
not a statement that these endpoints are operational. D-0055 remains authoritative
for its observed surface. No live Auth0 request or hosted-page capture informed
this decision. The per-operation public sources, scopes, request/response shapes,
null/omission policy, paging and errors are frozen separately in
`internal/orgrules/inventory.json` (`organizations_ii_operations`); Plan 29's
inventory and historical deferral entries are retained unchanged.

Evidence audit: the public documentation's `.md` representation embeds the
operation's OpenAPI contract, including OAuth security scopes (unlike the
rendered bearer-only authorization display). Each operation was checked
individually. Client associations use organization_clients scopes; domains use
organization_discovery_domains scopes; reverse grant organizations uses
read:organization_client_grants, not read:client_grants. Search's OAuth scope
array contains both read:organizations and read:organizations_summary. We require
both as listed; choosing an any-scope summary projection would need separate
proof and is outside this supported contract. This conservative interpretation
may reject a summary-only caller upstream accepts; it grants no extra access.

Documented corrections to the initial draft: invitation creation is 200; TTL
omitted/zero=604800 and max=2592000. Invitation list supports fields/include_fields
and sort (default created_at:-1); include_totals has start/limit/invitations,
**no total**. Client association POST is 201 with an array and requires explicit
use_for_member_access for every item. Domain list is `{domains,next?}`. Organization list annotation is `client:{use_for_member_access}`, omitted without an association; it is not a client summary or filter. Correct
public source paths are post-organization-connection,
delete-client-grants-by-grant-id, get-name-by-discovery-domain and
get-client-grant-organizations. Public domain POST permits status; this subset
accepts pending, defaults pending, and requires PATCH to attest verified (local).
Public source links are attached to every operation in the API YAML and inventory.

Omission/null rules: new org entitlement defaults false; grant organization_usage
and allow_any_organization default deny/false. PATCH omission preserves values;
explicit null is rejected for these policy fields. Client-subject grants alone
may activate organization policy; user-subject grants retain deny/false. Omitted
EA connection values preserve observed D-0055 defaults: enabled true, organization
access none, member access limited. This also governs migration, preserving the
observed member default rather than spec draft's proposed none. Explicit null
resets enabled to true, local connection name to the underlying name and either
access level to none (local). PATCH omission preserves. Access levels are stored
metadata only; delegated execution belongs to Plan 42 and never grants scopes
or login rights. Disabling retains the association; legacy enabled_connections
lists enabled associations only; legacy add can re-enable, delete removes it.

Internal Task 2 representation ruling (not an observed wire behavior): retain
`OrganizationConnection.IsEnabled bool` and add `IsEnabledSet bool`. A bare old
Go literal omits both; creation defaults enabled, while replacement omission
preserves the stored value. Explicit disable requires the marker true; persisted
reads and future SQL/plugin decoders restore it true. This marker never appears
in public DTOs. Empty access strings default none/limited on creation and preserve
stored values on replacement. API null clears are explicit none/underlying-name/
enabled-true values before storage. The alternative of interpreting every bare
false as disable would silently break existing Go callers.

Local validation/error rulings: reject unknown body keys, explicit null except
the EA clears above, and unsupported query combinations. IDs/references are
scoped to tenant; missing/cross-tenant parent or item returns 404 not_found for
Management. Malformed URI/body/paging returns 400 invalid_uri/invalid_body/
invalid_paging; token absence/invalidity is 401 invalid_token; insufficient route
scope or live operator grant is 403 insufficient_scope. Duplicate associations
or domains and failed write preconditions are 409 conflict; store ErrInvalid,
ErrNotFound, ErrConflict and ErrPrecondition map to 400/404/409/409 respectively.
These mappings are local where the public operation omits them (for example
some connection operations omit a 404). They do not claim observed upstream
messages. Invitation DELETE is 204 for missing/expired/consumed invite inside an
existing org; missing org is 404. Expired/consumed invitation GET is 404. Empty
roles are omitted in invitation output; optional absent metadata/connection is
omitted. Metadata objects use existing user metadata limits. Invitation roles
are deduplicated under the existing per-member cap. Duplicate invites remain
independent; wrong-account attempts retain their ticket. Acceptance is durable
before Actions; same transaction receipt replay is idempotent, other replay fails.

Local policy rulings: M2M malformed parameters yield OAuth invalid_request;
valid but forbidden organization yields access_denied (including absent required
org, missing org, or revoked association). Revoked code/refresh eligibility uses
normal invalid_grant. No live observation claims these exact error choices.
Explicit M2M org issuance moves from Plan 35 to Plan 30; quota controls/headers
stay in Plan 35, no default-M2M-org inference. Third-party clients cannot use
allow-any and require explicit grant association plus the existing org opt-in.
Member app entitlement never grants M2M permissions. Invitations bind original
tenant/org/client/primary connection across PAR/resume and cannot be accepted
at token exchange/refresh. prompt=none returns interaction_required.

Search documents q<=1000, max five predicates, take default50/max100 and
checkpoint-only paging. Local depth<=16, created_at then ID default ordering,
case-sensitive name/display/metadata comparison, >=3-character contains/suffix
literals and authenticated tenant/query/parser/sort cursor binding bound the
supported parser. Empty q matches all; next is omitted at end. Reads are locally
immediately consistent rather than upstream's eventual consistency. Unsupported
changelog-only boolean filters remain excluded.

Password change uses Authentication `organization`, Management ticket
`organization_id`, both IDs only. Omission adds no org context; null is invalid.
Tickets reject result_url together with organization_id as documented. Invalid
context is invalid_request in Authentication, 404 not_found for a missing
Management reference, 400 invalid_body for malformed input (local). Resolve
context before email lookup, preserve unknown-email anti-enumeration, carry the
bound ID through reset/email/branding, recheck org/connection at completion;
never add membership or silently fall back. Existing redirect restrictions apply.

Old plugins keep Organizations v1 and Plan 29 defaults/read behavior. Independently
negotiate OrganizationsII v1; new II Management reads/writes without it return
501 organizations_ii_unavailable (ErrOrganizationsIIUnavailable). Active II
authentication policy fails closed, never silently drops fields; transient
negotiation failures must be retried, not cached permanently. Public docs do
not define our plugin protocol, invitation URL validation, receipt semantics,
DNS attestation, metadata merge or failure ordering: the spec explicitly owns
these local choices. Domain verified status is administrative attestation, not
an assertion that DNS was queried. Quotas, groups, SAML, My Organization API and
self-service connection execution remain excluded.


D-0056 Task 5 prerequisite clarification (2026-10-29): application login URI is
required for application-first invitation URL construction. `initiate_login_uri`
now persists on Client through memory, SQL migration 0027 and additive protobuf
field 24; Management create/PATCH accept a validated HTTPS URI (local 2048-byte
bound), PATCH omission preserves and null rejects. This narrowly supersedes the
historical D-0039 ignored-field entry. The tenant `default_redirection_uri` is
used only when the application setting is absent. URI query values are preserved
except invitation/organization/organization_name, which are replaced. No live
Auth0 observation informed this prerequisite.


D-0056 Task 7 acceptance rulings (2026-10-29): the existing AuthTransaction.Params
is the sole invitation binding authority (invitation/org/client/forced connection),
with no additional InvitationID model field. External authorize/PAR parameters
cannot supply the reserved binding keys. Raw invitation bearers are replaced by
internal invitation IDs before transaction/PAR persistence and are absent from
Actions request query snapshots.

Acceptance checks the server-bound, persisted authenticated session, normalized
invited email and stored verified ownership. The current platform has no enforced
MFA subsystem (connection MFA remains stored-only under D-0041); Task 7 uses the
strongest established authentication completion point and introduces no client
MFA/verification assertion. Future enforced MFA must complete before this point.
Existing verification tickets/scripts remain authoritative; verification failure
retains the invitation and pending transaction for a verified retry.

Same-transaction receipt idempotence applies only to a live, pending transaction,
with its authenticated user/session binding. The normal completed hosted
transaction is claimed/deleted before Actions, preventing repeated Actions or
code issuance from completed POST replay. Actions denial or later issuance
failure leaves membership/receipt durable, but a denied completed flow needs a
new authorization request. A new transaction cannot reuse the consumed ticket.
Actions role snapshots now union tenant roles and the active organization's
member roles, deduplicated by role ID; other organizations and removed membership
contribute no roles. This is additive to the existing tenant role event/API
contract and does not assign organization roles at tenant scope. API permission
snapshot semantics remain the Plan 29 union.


D-0056 Task 7 review correction (2026-10-29): `is_signup_enabled` retains its
existing database-only applicability and auto-assignment validation; this task
does not broaden that contract. A first-time federated identity cannot provision
an account as part of invitation login (local conservative restriction), even
without a signup screen hint. Provision it separately through normal federation,
then accept the invitation as an existing account. Identity resolution reports
trusted creation provenance inside its transaction and executes invitation signup
policy before provisioning; a refusal creates neither user, membership nor receipt.
Any future supported created-account acceptance must persist that provenance in
the same transaction and recheck current signup flags at acceptance.

Invitation Params mutations preserve the CAS-generated `expectedRevision + 1`
when replacing a transaction. Session and signup provenance writes share this
monotonic implementation; stale readers cannot overwrite newer authentication
bindings under READ COMMITTED. SQLite stale-reader regressions cover the same
compare-and-swap contract; PostgreSQL/MySQL need configured service validation.

D-0056 Task 9 activation clarification (2026-10-29): the OrganizationsII grant
operations frozen by Task 1 supersede Plan 29's empty grant-list placeholder.
Organization grant GET accepts only page/per_page/include_totals, uses configured
per_page for totals.limit (including an empty list), and missing parents/references
return not_found. Historical Plan 29 inventory remains unchanged. POST requires
exactly grant_id; DELETE and reads accept no body. Reverse grant organizations
retains its independently documented offset/checkpoint variants and
read:organization_client_grants scope. Grant listing filters allow_any_organization
before pagination; both organization policy fields are always returned with their
deny/false defaults, including allow_all_scopes responses.

M2M's final eligibility transaction is the issuance authorization boundary.
Current client/API/grant and organization association/third-party policy are read
under the policy writer boundary; current API and grant scopes cap the approved
scope snapshot. Signing uses the existing key manager after commit, because that
manager uses the outer store and would deadlock inside an exclusive memory or
SQLite transaction. A revocation committed before the eligibility read prevents
issuance. Later revocations do not cancel an already approved issuance or revoke
an existing JWT. Organization claims and the credentials-exchange event retain
the trusted context frozen before external Actions; no organization roles,
member application entitlements, inferred organization or membership writes
participate. JSON organization/invitation values must be strings, including
rejecting explicit null; an empty organization string follows absent semantics.


D-0056 Task 16 provisioning ruling (2026-10-30): organization seed configuration
is create-only in both seed modes, including entitlement, application/grant links,
EA connection policy and discovery domains. Domains default pending and seed
rejects verified attestation. Tenant-level grant organization policy applies only
on creation; API-owned grants retain their ownership protection. Reference errors
roll back the entire seed transaction, including earlier tenant/grant writes.

Pinned-tool audit: auth0/auth0-deploy-cli v9.1.0,
`src/tools/auth0/handlers/organizations.ts`,
`src/tools/auth0/handlers/clientGrants.ts`, and the YAML/directory organization
handlers inform only the test client's resource mapping. API semantics remain
those already documented in the operation inventory and D-0056. The organization
schema declares entitlement, third-party access, clients, grant associations,
discovery domains, enabled state and organization access metadata. It omits
organization_member_access_level from its schema/update mapping; the client-grant
schema omits organization_usage/allow_any_organization. Offline preflight rejects
nondefault member access and active grant policy rather than promising preservation.
Default limited and deny/false remain compatible. Verified domain import requires
explicit destination attestation and is rejected. Invitations, receipts, ticket
material and member/member-role export are not promised. No upstream tenant was
observed and no new API behavior was inferred from tool code.

## D-0057 — Tenant logs, streams and statistics contract (2026-10-30)

Plan 31 freezes its documentation evidence in
[`internal/logrules/inventory.json`](../../internal/logrules/inventory.json).
The inventory is the contract for the later emitter, API, stream and console
tasks. Publishing it and the OpenAPI paths does not activate those routes.
`Emitted` means an emission target in Plan 31, with an exact existing source
file/function and outcome condition; it does not claim Task 1 records events.
Deferred rows name a roadmap owner for reassessment, including retired or
Auth0-operated capabilities that zeroauthy may never implement.

The evidence is public documentation reviewed on 2026-10-30. No live Auth0
tenant, hosted UI, credentials or proprietary code was used. Event summaries
are original paraphrases. The former event-code URL now redirects to the
[tenant catalog](https://auth0.com/docs/tenant-logs); its public catalog lists
171 codes. Eight additional codes remain in the older
[filter table](https://auth0.com/docs/customize/log-streams/event-filters).
One legacy code, `fapi`, is retained by the explicit local middleware requirement,
although neither current public table lists that code. Its `management.fail`
category is documented. The frozen union therefore contains 180 codes and 20
valid category names. Catalog categories win over old filter membership: `fco`
is `other`, even though the old filter table groups it with failed logins.

The ten spec §8 rulings are local, not observations of Auth0 internals:

1. Retention is deployment configuration, defaults to 30 days, and cannot be
   shorter than one day. Daily counters survive event retention. The development
   memory store keeps at most 10,000 events per tenant.
2. Recording uses a bounded asynchronous queue and is at-most-once. Failures and
   queue overflow drop events and increment diagnostics; they never fail or
   block the triggering request. Shutdown flushes with a deadline.
3. Checkpoint reads expose only events committed at least two seconds ago.
   This delay alone cannot prevent out-of-order commits from skipping events;
   the store must also serialize sequence assignment and commit visibility.
   Page reads have no settlement delay. Log IDs are opaque 56-digit decimal
   strings, locally derived from the store sequence. Shared ID primitives belong
   to `internal/store` to avoid a store-to-recorder import cycle;
   `internal/logs` forwards them.
4. `location_info` is omitted because no GeoIP database is supplied.
5. `eventbridge` and `eventgrid` configurations round-trip, but are always
   suspended and never delivered. A transition away from suspended is refused.
6. A stream suspends after 24 hours of continuous delivery failure. It keeps
   its checkpoint when paused or suspended; resuming retries from that position.
   Batches contain at most 100 events, requests time out after ten seconds,
   and exponential retry delay ranges from one second to five minutes.
7. Stream delivery requires HTTPS and refuses private, loopback and link-local
   destinations at dial time after DNS resolution. Deployment settings may
   explicitly relax these for local use. Redirects are not followed locally.
   TLS verification stays enabled, including when `splunkSecure=false` is stored;
   the vendor flag is not permission to disable certificate verification.
8. Action console capture is at most 64 KiB per result, kept for the existing
   ten-day execution retention, and exposed only by the console system API.
   Management execution responses retain their existing public shape.
9. One Management middleware observes successful writes (`sapi`), failed writes
   (local legacy `fapi`) and successful credential-bearing reads
   (`mgmt_api_read`). It replaces per-handler audit emission while retaining a
   safe server-log summary. Ordinary reads and logs retrieval produce no read
   event, preventing recursive log traffic. The inventory names the `Auth`
   downstream boundary; Task 8 adds the shared wrapper there.
10. Every sink applies secret-key scrubbing, in addition to source body
    allowlisting and request-scoped free-text masking. Matching removes `_`,
    `-`, `.` and ignores case, then searches for password/passwd/pwd/secret/token/
    authorization/apikey/privatekey/credential/otp/recoverycode. Values of any
    type become `[REDACTED]`, including JSON encoded in strings, at any depth.
    This marker is a local choice: reviewed public sources establish no single
    universal Auth0 marker. Over-hiding is accepted. Unknown body properties
    become the marker; allowing a parent never implicitly allows its children.
    Unknown resource families deny all body fields. Arbitrary metadata, scripts,
    templates, provider options and headers are not body-allowlisted.

Further frozen contracts and evidence gaps:

- Global log page search accepts exactly one `search_engine=v3` as a local
  supported selector, retaining the existing bounded query semantics. Other
  values and duplicates return `400 invalid_query_string`; checkpoint mode
  still ignores it along with all parameters except `from`/`take`. The
  [independent 2026-11-01 observation](observations/2026-11-01-logs-search-selector.md)
  confirms acceptance on the documented endpoint with bounded pagination and
  with `q`/totals. It establishes neither engine selection semantics nor broader
  v3 parity. Rejection of other values is the local strict policy, not an
  observed upstream rule. This extension is limited to `/api/v2/logs`; user-log
  routes retain their own parameter allowlist.
- [Search logs](https://auth0.com/docs/api/management/v2/logs/get-logs)
  explicitly says `from` overrides `q` and that checkpoint mode ignores every
  parameter except `from`/`take`. This governs the implementation, superseding
  any interpretation of Plan 31 Task 7 that filters checkpoint requests.
  Presence of `take` alone selects recent settled events in local ascending
  sequence order. Date ordering is not guaranteed. `per_page` and `take` have
  maximum 100 and local minimum 1/default 50. Page mode rejects
  `(page+1)*per_page > 1000`. Lookup of a malformed or cross-tenant log ID is
  404; a malformed checkpoint cursor is 400. A well-formed cursor need not
  reference a retained row.
- The same public page's prose names `q`, while its embedded OpenAPI labels
  the search parameter `search`; the frozen wire parameter is `q`, as used by
  the existing pinned clients. No `search` alias is promised. Public scope
  lists contain `read:logs` and `read:logs_users` without resolving whether
  these are alternatives. The spec policy stands: global log reads require
  `read:logs`; user log reads require both. A missing/deleted user's specific
  log route gives 404 locally; its retained events remain globally searchable.
- [Search syntax](https://auth0.com/docs/deploy-monitor/logs/log-search-query-syntax)
  lists 16 searchable fields and seven bare-term fields. All are frozen in
  `Fields()`, with physical columns or explicit JSON extraction paths. The
  bounded local subset permits AND/OR/NOT, grouping, exact phrases, trailing
  wildcards and date ranges; leading/infix wildcards, fuzzy matching, regex,
  unknown fields and `.raw` are rejected. Public syntax allows broader
  wildcards. Local bounds reuse organization search: 4,000 bytes, 1,000 runes,
  16 levels, five terms. Page totals use matching count capped at 1,000 locally;
  the upstream search-v3 total semantics are not fully established here.
- [Create stream](https://auth0.com/docs/api/management/v2/log-streams/post-log-streams)
  returns 200 and accepts `startFrom` as an ISO 8601 datetime, not a log ID.
  It is create-only and omitted on reads. Store `StartFrom time.Time`
  internally in the memory/SQL/protobuf models. Choose the initial checkpoint
  immediately before the lowest retained sequence whose Date is at or after
  that instant, or the latest committed sequence if no event matches. The
  worker additionally skips events older than StartFrom while advancing the
  checkpoint. This preserves the timestamp boundary when Date and Seq differ.
  Omission begins after the latest committed sequence. The exact Go zero
  instant (`0001-01-01T00:00:00Z`, including equivalent offsets) is rejected
  with 400 because storage reserves it for omission; other representable
  RFC3339 instants, including year 0000, remain supported (local boundary).
- Create requires type/sink and does not accept status. PATCH permits name,
  status, sink, filters, isPriority and pii_config; type/startFrom are immutable.
  Unknown fields, null for nonnullable values and sink fields for another type
  are rejected. Filters use `type:category` with the documented category enum;
  empty means all. Local PII defaults are mask/xxhash. Secret fields are sealed
  at rest and returned as the marker; omitted PATCH secrets remain. A marker
  on PATCH preserves an existing secret for editor/import round trips; creates
  reject the marker as a credential. Sumo source URLs and all custom-header
  arrays are entirely secret, even when their names do not look sensitive.
- The exact field schemas and region enums for all eight sink types come from
  the public create reference. Vendor delivery mappings are local adapters
  informed by the vendors' public request contracts, not claims about Auth0's
  private adapters. The inventory cites
  [Datadog](https://docs.datadoghq.com/api/latest/logs/#send-logs),
  [Splunk](https://help.splunk.com/en/splunk-enterprise/get-data-in/get-started-with-getting-data-in/9.3/get-data-with-http-event-collector/format-events-for-http-event-collector),
  [Sumo Logic](https://help.sumologic.com/docs/send-data/hosted-collectors/http-source/logs-metrics/upload-logs/),
  [Segment](https://www.twilio.com/docs/segment/connections/sources/catalog/libraries/server/http-api)
  and [Mixpanel](https://developer.mixpanel.com/reference/import-events).
  Read sink schemas restrict secret values to the marker, including a marker
  string in place of the entire custom-header array. Input retains its typed
  header array. HTTP endpoint schemas admit HTTP only to express the deployment
  opt-in; runtime defaults still enforce HTTPS. HTTP item format is `{log_id,data}`, with JSONARRAY, JSONLINES (local default)
  or one-request-per-item JSONOBJECT. Vendor credentials and response bodies
  never appear in delivery diagnostics. No live vendor account was contacted.
- [Daily stats](https://auth0.com/docs/api/management/v2/stats/get-daily)
  documents inclusive YYYYMMDD bounds but no range maximum/default in the
  reviewed material. Locally the default is seven UTC calendar days including
  today, maximum 366 inclusive days, missing bounds default independently,
  reversed/invalid dates are 400, and missing days return zero counters. The
  `date` is RFC3339 midnight UTC; synthetic rows use that same midnight for
  `created_at` and `updated_at` (local deterministic timestamps). Local
  stats mapping is `s`/`sepft` to logins, `ssa`/`sertft` to distinct refreshed
  users per UTC day, `ss` to signups, and each
  password-breach code to leaked_passwords. A flow chooses its matching login
  success code once; subsequent code/refresh exchanges do not double-count.
  [Active users](https://auth0.com/docs/api/management/v2/stats/get-active-users)
  returns an integer and uses existing users' successful last_login within
  30 days. Its scope and daily stats scope are `read:stats`.
- Exact undocumented error codes are not claimed. The inventory freezes local
  `invalid_query_string`, `invalid_body`, `invalid_operation`, `not_found`,
  `invalid_token`, `insufficient_scope`, `too_many_requests`, `conflict`, and
  capability error `logs_unavailable`. Existing ManagementError envelopes and
  tenant/operator authorization conventions apply.
- The Management log object uses `isMobile`; newer catalog examples also show
  `is_mobile` and `environment_name`, which are not synthesized. Optional
  `security_context` requires trustworthy signals. No GeoIP or invented values
  are added; the recorder omits fields with no value.
- The provisional spec examples `du` and `ubr` are corrected to documented
  `sdu` and `ublkdu`. `scpn` means phone change; current user validation rejects
  phone-number changes, so it and `fcpn` remain deferred to Plan 34. No published
  generic notification-success `sn` or password-notification code is established;
  those outcomes remain safe server-log records. The generic `fc` means an
  enterprise connector failure and must not label the implemented OAuth/OIDC
  social-provider errors. Pending device polling is not a failed exchange.
- Legacy Hook failures `fpurh`/`fcph` remain deferred for retired-surface
  reassessment. Actions job failures use `actions_execution_failed`, not Hook
  codes, even when their trigger names resemble the old Hooks.
- Explicit remaining emitter gaps are machine-readable: `w` and `fco` have no
  frozen safe source classification yet and are deferred within Plan 31;
  deprecation notices and general Authentication API rate limiting remain
  Plan 45. Existing tenant Management 429 outcomes can emit `api_limit` from
  the shared middleware. No per-code emission integration tests or runtime
  endpoint, store, delivery, console or E2E claims are made by Task 1.

The console's local `GET /api/system/tenants/{tenant}/log-streams/status`
extension exposes only stream ID, status, failure count, safe error class,
last-success and next-attempt timestamps (unset timestamps omitted). It requires
an operator with a current grant for the path tenant and `read:log_streams`;
missing Logs v1 returns `501 logs_unavailable`. It never exposes sink settings,
sealed credentials or lease ownership. This keeps delivery diagnostics out of
the Auth0-compatible public log-stream shape.

## D-0058 — Tenant events and event streams

2026-11-01. Sources: [catalog](https://auth0.com/docs/oas/events/events-schema.json),
[Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json),
[delivery](https://auth0.com/docs/customize/events/events-best-practices),
[recovery](https://auth0.com/docs/customize/events/event-testing-observability-and-failure-recovery),
[SSE](https://auth0.com/docs/customize/events/consume-events-with-events-api),
[authorization](https://registry.terraform.io/providers/auth0/auth0/latest/docs/resources/event_stream).

Plan 32 freezes catalog 0.13.6 and the documented routes in `internal/eventrules`.
The following are explicit local rulings, subject to later firewalled evidence:

1. Capture events through a store decorator in the business transaction.
2. Retain events seven days by default, with a one-day minimum.
3. Emit user updates for stored profile, credential and identity changes; exclude login counters and imported-hash upgrades; collapse updates within one transaction.
4. Webhooks time out after ten seconds; no undocumented signature header.
5. Test delivery is synchronous and does not persist an event or failure record; disabled streams reject tests.
6. Four attempts per event (first plus retries after 1/2/4 seconds); the ambiguous three-attempt bullet is not a separate stream-disable threshold. Disable at 500 consecutive failed events or 5,000 extant failed deliveries.
7. Default limits: ten streams, four SSE connections per tenant; heartbeat 15 seconds, offset-only 30 seconds, connection cycle five minutes.
8. EventBridge configuration is stored permanently disabled; no AWS delivery.
9. Request geo is an empty object.
10. Private-network delivery targets are refused unless explicitly configured.

E1–E8 remain unanswered: webhook headers/timeout, user-update boundaries and previous-object shape, delivery identifiers/lifecycle, test behavior, disable ambiguity, stream quotas/PATCH boundaries, SSE cadence/retention/limits and EventBridge partner-source value. No observer notes were supplied and the implementer did not observe the tenant. The defaults above follow the approved spec; they are not verified Auth0 behavior. Group events remain deferred to Plan 38. Write-only webhook password/token/header values are never returned.

Task 1 contract normalization (local, 2026-11-01): stream/event ID regexes
are anchored to the spec's exact 26-character shape. Frozen event object and
previous-object roots reject fields outside the catalog allowlist; nested
customer metadata remains open. The catalog organization-name lookahead is
expressed as equivalent `pattern` and `not` constraints for Go regex support.
The documented test-only `a0purpose: "test"` extension is accepted even though
catalog 0.13.6 omits it. API payloads reference raw CloudEvent objects and SSE
frames; full event validation stays in the frozen catalog rather than a second
generated 25-type model tree. Create and PATCH authorization schemas are distinct
from responses: secrets are required on create and optional on PATCH, with
method-change requirements enforced later by the handler. Delivery-list scopes
are alternatives. Route provenance uses the fetched canonical OpenAPI URL.
The published deferred group examples contain IDs rejected by the catalog's own
`grp_` pattern; examples are preserved and schema constraints remain intact.
They are an evidence gap, not accepted fixtures or passing validation claims.

Task 1 review ruling (2026-11-01): the privacy validator closes every user
identity `profileData` branch in both `object` and `previous_object` to its
recursive catalog allowlist. This deliberately tightens the published schema's
open profileData boundary: undocumented profile fields (including provider
tokens and hashes) are rejected, so future runtime/E2E checks cannot silently
accept leaks. The compatibility cost is rejecting arbitrary profileData fields
that the published schema permits. Customer `app_metadata` and `user_metadata`
remain open and unchanged. Subscription items require a catalog `event_type`;
unknown or omitted types are invalid for create and PATCH.

Task 6 Management API rulings (local, 2026-11-01):

- EventBridge's read-only `aws_partner_event_source` is
  `aws.partner/zeroauthy/<stream-id>`, a deterministic local identifier, not an
  AWS partner source registration. E8 remains unobserved; all such streams are
  forced disabled and PATCH cannot replace their configuration.
- A transactional stream-count check locks the tenant before counting, including
  an empty stream table. Stream creation and re-enabling read their starting
  event sequence while holding the same tenant lock as event appends. This adds
  brief per-tenant contention, preventing quota overflow and replay of events
  committed while a stream was disabled. Optimistic versions still fence stale
  updates; failed validation/conflicts roll back the whole candidate.
- Webhook endpoint URLs permit ordinary query strings, including an empty query,
  and preserve them in public configuration. Embedded credentials and fragments
  are rejected. Authorization credentials remain separate write-only fields.
  HTTPS is required unless `events.allow_insecure_http` is explicitly set. Header names
  must be valid HTTP tokens and values cannot inject new headers. Custom headers
  cannot override transport/framing headers (Host, Content-Length, Content-Type,
  Connection, Transfer-Encoding, Trailer, TE, Upgrade, Proxy-Authorization or
  Proxy-Connection). This deliberately narrows the documented URL/header shape
  for privacy and transport integrity; a later observer-backed ruling may refine it.
  Unknown/repeated Management API query parameters, malformed JSON and duplicate
  object keys at any depth are rejected rather than silently ignored.
- Stream summaries include read-only, nonnegative `total_failures`: the count of
  extant failed deliveries maintained by the worker. This is an explicit local
  console extension needed for the Plan 32 failure-count display, not cumulative
  attempts or observed Auth0 parity. Clients cannot write it. No checkpoint,
  lease, optimistic version or encrypted credentials are returned.
- Plan 31's default-deny logging body projection remains in force for the new
  resource family. Both server operation logs and `sapi` records retain redaction
  markers while suppressing the entire credential-bearing destination subtree.
  No public-body logging allowlist expansion is needed for CRUD.

Task 8 activates `event-stream` Actions through durable jobs. The public
[event reference](https://auth0.com/docs/actions/reference/event-stream/event-stream-event-object)
and [API reference](https://auth0.com/docs/actions/reference/event-stream/event-stream-api-object)
confirm `message`, `secrets`, and cache get/set/delete. No `api.message.fail` or
other API member is enabled. Task 1 did not freeze a trigger version and the
consulted references provide no version declaration: `v1` is an explicit local
compatibility default, not an observed or documented upstream version. Cost if
wrong: the advertised trigger version may need adjustment after independent
observer evidence.

The durable queue gains tenant-scoped job read/cancel operations and additive
plugin RPCs without changing the existing Actions capability version. Plugins
missing either operation refuse new event-stream attempts before enqueue, while
prior Actions features remain usable. Cancellation fails pending jobs and fences
leased completions; workers verify ownership before dispatch and check cancellation
while running. Each sealed job also carries its deadline, preventing late Node
execution after a delivery worker disappears. A normal ten-second attempt reserves
100ms inside its deadline for cancellation I/O (shorter caller budgets reserve one
tenth, capped at 100ms); storage cancellation failure still leaves the sealed
deadline as the execution fence. Cost if wrong: additional queue polling and a
small reduction in available Action execution time; external plugins must add the
two RPCs to support this destination.

Task8 review fix: cancelling a Go waiter alone did not terminate its already
running JavaScript. Event-stream calls now opt into a private one-call Node
process in the existing runner Pool. The process is killed and reaped before
returning after success, error, cancellation or timeout, so detached timers do not
outlive a completed job. Its watchdog is capped by the remaining sealed deadline,
including admission/startup time. Shared calls retain their existing semantics
and processes; cancelling an isolated call cannot kill concurrent login Actions.
Admission permits one isolated call per tenant and at most64 isolated processes
per Pool. Every isolated child is tracked by the Pool's normal shutdown/drain.
The host cache persists across event-stream jobs; JS module globals do not.

This is an explicit local runtime policy, not claimed Auth0 process parity. Cost:
Node startup for each attempt, bounded serialization of simultaneous same-tenant
event-stream runs, and no reuse of JS globals. Process kill/reaping relies on OS
scheduling and can take a small additional interval after the execution deadline;
waiting for exit is necessary to guarantee no JS remains after return. A network
request sent before termination cannot be recalled. The10s delivery budget still
bounds the execution/watchdog and the adapter's wait; shutdown/reaping is not a
real-time OS guarantee. Minor review M1 setup-timeout classification and M2
expected fixture diagnostics remain deferred.

Task 9 test delivery clarification (local, 2026-11-01): all 25 catalog types
can be sent as synchronous tests, including deferred group types. The default
test fixture alone substitutes `grp_123456789abcdefg` for the published invalid
`grp_01949dad80fc7d56` wherever referenced; the frozen catalog and validator are
unchanged, and supplying the invalid original data still returns 400. This is a
synthetic fixture repair, not evidence about upstream test generation. E4 remains
unobserved. Caller data is validated before trusted tenant context is generated.

The Task 1 API schema incorrectly reused the stored-failure-only status enum for
attempts and immediate test responses. Those two fields now permit `failed` or
`success`, matching the documented delivery outcome; stored failure records and
filter enums remain `failed` only. An actual successful 202 response is validated
against the API response schema. Delivery date validation retains the published
OpenAPI's explicit `maxLength: 20`, as well as its prohibition of sub-second
precision: `YYYY-MM-DDTHH:MM:SSZ` is accepted, and longer numeric-offset RFC3339
values are rejected. Calendar/time validation still uses the RFC3339 parser.

## D-0059 — MFA contracts and local rulings

**2026-11-02; Plan 33 Task 1.** Public documentation and the Management API
OpenAPI are the evidence for the contract frozen in `internal/mfarules` and
`api/*.yaml`. No tenant observation was performed. The maintainer ruled M1–M9
are not 1.0 blockers; these gaps remain open for a separate observer, as listed
in [follow-ups](../superpowers/plan-1-followups.md).

The ten local rulings are: (1) push and Duo flags are stored and never offered;
SMS/phone configuration is stored for Plan 34, whose native providers are an
extension, while MFA and reset email use the tenant's Plan 21 provider; (2)
confidence-score uses a 30-day device signal pending Plan 40; (3) MFA tokens
last 10 minutes, email codes 5 minutes with 5 attempts, tickets 7 days, and
remember-browser 30 days; (4) 10 wrong codes per user and factor per 15 minutes
and 5 emails per 15 minutes; (5) one active 24-character uppercase alphanumeric
recovery code, replaced on use; (6) WebAuthn is stored only; (7) required MFA
without an enabled enforced factor fails closed with `access_denied`; (8)
unsatisfied `prompt=none` returns `interaction_required`; (9) method IDs use
`<type>|dev_<20 alphanumerics>`, enrollment IDs use `dev_<20 alphanumerics>`,
and confirmed non-recovery methods derive `multifactor: ["guardian"]`; (10)
WebAuthn MFA and passkeys belong to Plan 33b after 1.0.

Unobserved points and local answers: **M1** ID and derived multifactor rules
above; public documentation examples use `dev_` followed by 16 characters,
which differ from the approved local 20-character IDs. **M2** accept and store
unsupported factor flags and confidence-score. **M3** tickets last seven days,
are single use, and follow the design's enrollment flow. **M4** use the
lifetimes above and six-digit email and 24-character recovery codes. **M5** use
the 10-per-15-minute rule above; [public ROPG MFA documentation](https://auth0.com/docs/secure/multi-factor-authentication/authenticate-using-ropg-flow-with-mfa)
describes 10 attempts replenished at one per six minutes, which differs from
this approved local rule. **M6** return `interaction_required`. **M7** offer
email when verified email is available; verified email is not implicit
confirmed enrollment. **M8** use the associate, challenge and replacement
recovery-code response shapes frozen in the inventory and API documents.
**M9** emit `user.updated` when derived multifactor changes, not on last-use
updates. None is an observed upstream answer.

The route lookup is `Route(op string) RouteSchema`: Go cannot declare a type
and function both named `Route` in one package. This is an interface naming
ruling, with no wire effect. The published enrollment schema contains an
incompatible default and pattern for the device name; the local API schema omits
those invalid constraints rather than exporting an unsatisfiable schema.

Discovery remains unresolved: no public OIDC discovery document has been
checked for the MFA grants. As a local rule, do not advertise those grants in
`grant_types_supported` until verified. This is not a claim about Auth0's
discovery response; verification remains a follow-up for the controller.


**Task 13 provisioning evidence (2026-11-02).** The pinned
`auth0-deploy-cli` 9.1.0 provider exporter
(`lib/tools/auth0/handlers/guardianFactorProviders.js`) reads `provider.data`,
while its pinned `node-auth0` 7.4.0 SDK returns the documented provider body
directly. A real local CLI export returned `guardianFactorProviders: []`
after successful documented configuration writes; a network-free SDK/client
fixture reproduced the dropped fields. This is a tool limitation, not upstream
server observation. All nine handlers retain their frozen included coverage
classification; the required nine-handler round trip is failing, not waived.
The controller ruled: preserve documented JSON and dependency pins, do not
wrap server responses or adapt the SDK to manufacture a pass, retain the
failed complete matrix, and distinguish any eight-handler diagnostic results.
CLI policy assets use `{policies: [...]}`; the wire API and seed policy field
remain arrays. Provider/template handler registries cover only a subset of
the stored provider routes and are not a complete backup of them.

**Addendum (2026-11-03, maintainer).** Deploy CLI 9.2.0 ships the identical
handler, so no upgrade fixes it, and the empty export also happens against
Auth0: the server already matches upstream. `guardianFactorProviders` is now
`tool-unsupported` in the manifest and `internal/mfarules` inventory. The
E2E lane still PUTs and GETs providers on the documented wire, and asserts the
pinned handler still spreads `provider.data`; once that assertion fails, the
handler is re-included. All four Deploy CLI cells pass with the remaining
eight Guardian handlers. Server responses and dependency pins are unchanged.

## D-0060 — Passwordless and phone contracts and local rulings

**2026-11-03; Plan 34 Task 1.** Evidence for the contract frozen in
`internal/phonerules/inventory.json` and `api/*.yaml`: the [Management API
OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json),
Auth0's public documentation (fetched as the published docs corpus on
2026-11-03; every route, rule and limit carries its page URL in the
inventory), the MIT [auth0.js](https://github.com/auth0/auth0.js) passwordless
module (the `/passwordless/verify_redirect` parameters) and the pinned
`@auth0/auth0-auth-js` 1.16.1 (request shapes of `/passwordless/start` and the
OTP grant). No tenant was observed. Following the Plan 32/33 ruling,
observation is optional: each open point has a local answer below and is
listed as gap P1–P24 here and in the
[follow-ups](../superpowers/plan-1-followups.md).

**Documented values frozen.** Passwordless codes: only the latest code or link
per identifier is valid, three wrong attempts invalidate it, default lifetime
three minutes (`totp.time_step` 180, minimum 60), length 6 by default
(`totp.length` 4–40 per the OpenAPI), no sends to blocked users;
`/passwordless/start` is limited to 50 requests per hour per IP, `send`
defaults to `link`, links are email only and never yield refresh tokens, and
`auth0-forwarded-for` is honoured only for authenticated confidential clients.
`enforce_client_authentication_on_passwordless_start` binds confidential
clients only. SMS gateway body, JWT claims, 30-second timeout and
`sms_provider_error` descriptions follow the gateway guide. Phone providers:
one per tenant; `twilio` and `custom`; `delivery_methods` `text`/`voice`;
MFA message types must be a subset of the provider's methods (409); `custom`
without a deployed Action answers errorCode
`custom_email_provider_deployed_action_not_found`. Templates: the five types
`otp_verify`, `otp_enroll`, `change_password`, `blocked_account`,
`password_breach`, Liquid, the documented variable list (`code` absent on
`blocked_account`), body up to 20,000 characters, `from` up to 16. Default
bodies are written in our own words. MFA SMS: 10 sends per user per hour
refilling one per hour, at most one new voice request per hour, Guardian code
length 4–10 (default 6) and lifetime 30–3600 s (default 300); voice codes are
read digit by digit. Signup verification codes live 900 s; `limit_signup_otp`
is scoped to tenant, identifier and connection. Plan 45b Task 3 enforces this
lifetime and separates identifier send budgets by connection and purpose
(signup/reset); the tenant-wide per-IP send limit is still shared. Actions:
`custom-phone-provider` (`onExecuteCustomPhoneProvider`, v1, notification
event, `api.notification.drop|retry`, up to five retries, one bound Action)
and `send-phone-message` (`onExecuteSendPhoneMessage`, blocking,
`message_options` event, cache API) are supported, no longer deferred. Phone
masking follows the documented authenticator examples (`XXXXXXXX6220`: every
character but the last four replaced with `X`). `disable_management_api_sms_obfuscation`
keeps its documented default `true`. Under the consolidated (Unified Phone)
experience the branding provider and templates serve MFA, passwordless SMS,
phone reset and verification; phone identifiers always use the branding
provider. The full routing table is `phonerules.Routing()`.

**Local rulings (LR).** (1) Guardian `selected-provider: auth0` means Auth0's
own SMS service; zeroauthy has none, so it sends through the tenant branding
phone provider; with none configured delivery fails closed with
`gd_send_sms_failure` and the factor is not offered to new enrollments. (2)
`sns` (Amazon SNS, `text` only, `voice` reports unsupported delivery) and
`lox24` (LOX24, `text` and `voice`) are marked zeroauthy extension provider
names; `twilio`, `custom`, `auth0` and
`phone-message-hook` keep Auth0's meaning everywhere. (3) A provider *works*
when native (`twilio`, `sns`, `lox24`) and configured and not disabled, or Action-backed
(`custom`, `phone-message-hook`) with a deployed, bound Action. Only a working
provider makes a factor or SMS connection offerable; a send-time failure
(provider error, Node runner unavailable, Action error) is a delivery failure
that logs the documented failure code, returns Auth0's error and does not
change what is offered. (4) Provider endpoints are fixed; tenants cannot set a
Twilio or SNS base URL. Only the process setting `ZA_TEST_PHONE_ENDPOINTS`,
honoured only with an explicit `ZA_TEST_MODE=1` and logged as a startup
warning, redirects adapters to local fakes. (5) Existing user phone data is
never rewritten by migration 0034. Enabling
`attributes.phone_number.identifier.active` (PATCH, seed or Deploy CLI)
pre-checks every number of the connection in memory (E.164, duplicates) and
refuses with a conflict list of user IDs and masked numbers; nothing is
enabled. (6) Numbers where the documents are silent: passwordless identifier
and signup-verification budgets 10 per hour; magic-link lifetime equals
`totp.time_step`; `/passwordless/start` `_id` is 24 lowercase hex; exponential
backoff gives 3 immediate sends, then waits doubling from 60 s to 1920 s with
±10% jitter, reset after 24 h idle; gateway JWT HS256 with a 300 s lifetime;
E.164 numbers have 8–15 digits; short values (four characters or fewer) are
fully masked.

**Task 7 local rulings (phone Management routes).** (7) Phone templates not
yet configured are listed under the ids `tem_default_<type>`; GET, reset and
`try` work on them, PATCH and DELETE answer 404 until the type is created.
(8) `try` failures map invalid number or unsupported delivery to 400,
provider rate limiting and an exhausted send budget to 429 (the budget also
logs `limit_phone`), a disabled or Action-backed provider to 409, and every
other provider failure to 502 `phone_delivery_failed`. (9) `country_codes` is
enforced on `try` as on every SMS and voice destination (P20). (10) PATCH of
a provider `configuration` replaces it whole, as Auth0's schema requires its
required fields on every write; credentials merge per key. (11) The tenant
settings read always returns `phone_consolidated_experience` and
`flags.disable_management_api_sms_obfuscation` with their effective values
(absent on an existing tenant: false and true), and tenants created after
Plan 34 start with `phone_consolidated_experience` true (P9). The eight
`phone_providers` and `phone_templates` scopes join the Management API scope
list; the phone routes check the persisted client grant on every request.

**Task 8 local rulings (passwordless connections).** (12) An `sms`
connection with `provider: sms_gateway` requires `gateway_url`; the URL must
be `https`, carry no credentials and not name a local, loopback or private
host (the resolved address is checked again at dial time). (13)
`options.authParams` is accepted as a query string or as an object of
strings. (14) `{"options":{"twilio_token":null}}` clears the sealed token;
as Auth0 documents, a PATCH of `options` replaces the whole object.

**Task 9 local rulings (dispatcher and phone Actions).** (15) The first
`custom-phone-provider` attempt runs synchronously inside the request so the
caller learns the delivery outcome. `api.notification.retry` accepts the
message and queues the documented five retries as durable jobs (30 s, then
doubling to 8 min, sealed envelope, code masked); a drop, a thrown error, a
timeout or an unavailable runner is a delivery failure with no retry (LR3);
a retry job is re-queued only when its Action calls `retry` again.
`send-phone-message` is blocking and never retried. (16) Guardian phone
settings are read from the `phone` factor records, falling back to the
legacy `sms` records; an unset selected provider means `auth0`. (17) A
disabled branding template sends nothing (`ErrTemplateDisabled`); the
caller logs its failure code. (18) A template `from` is the Twilio sender;
for `sns` it is used as the alphanumeric sender ID only when it is one
(1–11 letters and digits), otherwise the provider's `sender_id` applies.
Guardian Twilio and SMS-connection Twilio sends use their stored `from` or
messaging service. (19) An SMS connection with `provider: twilio` but no
`twilio_sid`/`twilio_token` does not work and its send fails with
`provider_auth`. (20) The SMS gateway client refuses non-public addresses at
dial time (CGNAT, loopback, numeric host forms included); only test
endpoints under `ZA_TEST_MODE=1` relax this, as for the native adapters.
Gateway failures carry the documented `sms_provider_error` descriptions.
(21) Template `code` and SMS-connection `password` are passed to the Liquid
renderer as trusted values (it drops code-like variables otherwise); voice
bodies read the code digit by digit for branding, Guardian and Action
`as_voice` alike; the code and its digit-separated spellings are all masked
in Action logs, errors, records and slog output.
(22) `/passwordless/start` accepts and ignores unknown body members (auth0.js
forwards extra options), relaxing the frozen `additionalProperties: false`.
(23) The passwordless OTP grant, like the password grants, is first-party
only, is refused to `organization_usage: require` clients and ignores
`organization`; Auth0 documents neither point. Its post-login
`event.transaction.protocol` is `oauth2-resource-owner` and its access token
`gty` is `password` (undocumented for this grant). (24) A grant refused for a
blocked user or disabled signup answers 403 `access_denied` (frozen route
errors), not the password grant's `invalid_grant`; wrong codes answer
`invalid_grant` "Wrong email or verification code." / "Wrong phone number or
verification code.". (25) A code is bound to the client it was sent for; a
code submitted by another client is spent and refused. A wrong code is counted in the same atomic store step as the check, so parallel guesses never exceed the three-attempt limit; `email_verified`/`phone_verified` are only asserted for the user's own primary identifier, never through a linked identity. Starting a code
expires an outstanding link for the identifier and vice versa (only the
latest code or link is valid). (26) Start spends the per-IP (50/hour) and
identifier (10/hour) budgets before the user lookup and even when delivery
fails; blocked users and disabled-signup unknowns get 403 `access_denied` and
no message. An email delivery failure answers 500 `server_error`; an SMS
failure 400 `sms_provider_error` and logs `fn`. (27) The password and
password-realm grants refuse `realm=email|sms` with their usual
`invalid_request` (not a database connection). (28) `POST /api/v2/users` on
`email`/`sms` creates a user without a password (`email|`/`sms|` + 24 hex,
E.164 phone number, 409 on a duplicate email or number in the connection); a
password or username is refused with 400. Auth0 documents creating
passwordless users through the Management API but not these validation
messages. (29) The magic-link confirmation form carries a sealed state token
(tenant, link hash, authParams, 10-minute expiry); the POST consumes the link
and resumes the authorization through a fresh session and transaction, so
MFA, consent, organizations and post-login Actions apply as on the hosted
login. Magic links drop `offline_access`.

**Task 11 local rulings (hosted passwordless).** (30) Login CSRF on
`/passwordless/verify_redirect`: a GET never consumes anything, a typed code
included. Both a typed code and a magic link get the confirmation page, and its
sealed state carries the hash of an `HttpOnly`, `SameSite=Strict` browser
cookie (`za_pwl_confirm`, path `/passwordless/verify_redirect`, 10 minutes). The
POST is refused (400, nothing consumed) unless it comes from the browser that
rendered the form. The page shows the identifier being signed in. auth0.js's
typed-code redirect therefore needs one extra click; Auth0 documents neither
the confirmation step nor any binding. (31) The hosted prompt chooses
passwordless per Auth0's documented table: `connection=email|sms` selects it,
and without `connection` it is used only when the application has no database
connection (the one created first; social buttons are shown alongside).
Identifier-first sends the code from the identifier step instead of moving to
the password step. Screens: identifier entry on `/u/login` (`login-id` text),
then `/u/login-passwordless-email-code` or `/u/login-passwordless-sms-otp`.
These paths and the `zeroauthy.login-passwordless.*` messages are local. The
hosted send needs no passwordless OTP grant on the client and always sends a
code (P24). The P3 same-browser rule has no hosted case, because hosted
transactions never send links. (32) `challenge_passwordless_policy` governs the
hosted identifier submit (CAPTCHA action `passwordless`) independently of
`challenge_password_policy`. Resend obeys the same identifier and IP budgets
as `/passwordless/start` and shows 429 with `limit_phone`/`api_limit` logged.
(33) With `connection=email|sms` an existing session is not reused
(documented); `prompt=none` answers `login_required`. Organization membership
follows the password login (assign on login, otherwise the authorization
refuses with `access_denied`). As with social connections, the database-only
`is_signup_enabled` does not apply.

**Interface ruling.** As in D-0059, the route lookup is `Route(op string)
RouteSchema` because Go cannot declare a type and a function both named
`Route`. Operation IDs carry a `#variant` suffix where one method and path
serves several contracts (`POST /api/v2/connections#sms`). The
phone-provider-protection routes use Auth0's own path,
`/api/v2/attack-protection/phone-provider-protection`. Until Task 10 the three
passwordless Authentication API routes answer 501 `passwordless_unavailable`;
both phone triggers run on the Actions runner since Task 9.

**Gaps (local answers; none is an observed upstream fact).**
**P1** `/passwordless/start` success bodies (`{_id, email, email_verified}` or
`{_id, phone_number, phone_verified}`) and per-strategy errors.
**P2** each wrong code also counts toward the Plan 19 brute-force rule
(`limit_wc`) when `brute_force_protection` is on.
**P3** magic links: the documented same-browser rule is enforced when start
came from a browser transaction (cookie binding); `GET
/passwordless/verify_redirect` renders a confirmation page for link tokens and
only the POST consumes them; typed codes are consumed on GET as auth0.js
expects.
**P4** send budgets beyond the documented MFA rate; email exhaustion logs
`api_limit`.
**P5** masking applies to authenticator names, to Management enrollments when
obfuscation is on, and always to logs; the user profile `phone_number` is not
masked.
**P6** passwordless user IDs `email|<24 hex>` and `sms|<24 hex>`.
**P7** under the consolidated experience passwordless SMS uses the `otp_verify`
template and ignores the SMS connection's provider, Twilio, gateway, `from`,
`template` and `syntax` fields.
**P8** Guardian `auth0` routing (LR 1).
**P9** tenants created after Plan 34 start with
`phone_consolidated_experience: true` (Auth0 enrolls new tenants); existing
tenants keep absent as false.
**P10** bot detection applies to the hosted prompt only; `/passwordless/start`
is not challenged (no auth0.js captcha or `/passwordless/challenge`).
**P11** the OTP grant's documented required `redirect_uri` is optional (the
pinned auth0-auth-js omits it) and validated when sent; the grant is not
advertised in discovery.
**P12** `send-phone-message` reports trigger version `v2` (no public statement).
**P13** the docs prose spells `/passwordless/verify-redirect`; only auth0.js's
`/passwordless/verify_redirect` is served.
**P14** phone-provider-protection is always available (Auth0 gates it by plan
with 403) and reads `{"type":"default"}` when unset (Auth0 documents 404).
**P15** the `sns` and `lox24` configuration and credential fields.
**P16** published provider responses require `credentials` without defining it;
responses omit credentials.
**P17** Auth0's guide shows `twilio_token` in connection responses; zeroauthy
seals it and never returns it (spec secret rule) — a deliberate deviation.
**P18** passwordless connection names equal their strategy, one per tenant.
**P19** `auth_email_by_code` serves passwordless email codes when present and
enabled, otherwise the connection's email settings.
**P20** `country_codes` (documented for identifier input) applies to every
SMS/voice destination and refuses with `invalid_request`.
**P21** phone numbers are unique per connection, not across connection types
as the docs state.
**P22** start for an unknown user on a `disable_signup` connection fails with
403 `access_denied`.
**P23** passwordless on database connections (`/otp/challenge`), legacy
`/passwordless/verify` and `/oauth/ro` are out of scope.
**P24** the docs say magic links are not supported in Universal Login; the
hosted prompt sends codes only and links come from `/passwordless/start`. The
`login-passwordless-email-link` text serves the link confirmation page. This
narrows spec §3's hosted description.

**Plan 34 Task 13 local rulings (LR34–36).** Phone identifier normalization is
shared through the internal `phonenumber` primitive package; the existing
`phone` helpers retain their signatures. Phone signup uses a verification
code before creating a user; an enabled `verify_email_by_code` template
selects email code verification at hosted signup, and an enabled
`reset_email_by_code` template selects hosted email reset codes. Codes expire
after five minutes, permit three guesses, and are replaced on resend; reset
codes carry a sealed reset ticket and only a successful code POST opens the
normal password-reset form (policy, breach, Actions and MFA still apply).
Phone verification is required when a phone identifier is supplied at signup
unless its `signup.verification.active` is explicitly false.
Phone codes for signup and reset share identifier and IP send budgets of
10 and 50 per hour respectively. (LR) Tenant events mask phone values in
both current and previous objects, including linked profile data, regardless
of Management API obfuscation settings. The frozen upstream event catalog
stays intact; the runtime event schema accepts the documented masked form
alongside E.164 so emitted events remain valid. Consumers must treat event
phone numbers as display values; use authorized Management API reads for
full numbers. These choices can require an extra code step or a full-number
lookup compared with clients expecting the unmasked upstream event schema.

## D-0061 — `/oauth/token` `invalid_grant` status and wording (2026-11-04)

**Context.** `/oauth/token` answered `invalid_grant` with status 400 and
its own descriptions ("wrong email/username or password", "invalid refresh
token"), while Auth0 was observed answering 403 with fixed texts. The code
already used 403 for "Password change required." and for every device-flow
`invalid_grant` (D-0031). Pre-1.0 review auth-api-oidc F1.

**Evidence.**
- [organizations.md §6](observations/organizations.md): password-realm with
  a wrong password, with or without an organization, is `403 invalid_grant`.
- [management-jobs.md J6](observations/management-jobs.md): an imported user
  without a hash gets "Wrong email or password."; unusable hashes get
  `403 invalid_grant` "Password change required.".
- [management-users.md U8](observations/management-users.md): a deleted
  refresh token gives `invalid_grant` "Unknown or invalid refresh token.".
- Auth0 support article
  [Troubleshoot Refresh Token Unknown or Invalid Before Expiry](https://support.auth0.com/center/s/article/troubleshoot-refresh-token-unknown-or-invalid-before-expiry-403-unknown-or-invalid-refresh-token):
  that error is returned "with an HTTP 403 status code", and it covers
  expiry, revocation and rotation reuse.

**Decision.**
- Password and password-realm grants: a wrong password or an unknown user
  (including a custom-database login that reports wrong credentials) is
  `403 invalid_grant` "Wrong email or password.".
- Refresh grant: an unknown, revoked, expired (absolute or idle) or reused
  token, and a token presented by another client or on another origin, is
  `403 invalid_grant` "Unknown or invalid refresh token.". The other-client
  and other-origin cases share the answer so they reveal nothing about the
  token.
- Unchanged, because no observation or Auth0 document gives their status or
  text: authorization-code `invalid_grant` (still 400, own wording), MFA grant
  errors ("invalid MFA token", "invalid MFA verification"), passwordless OTP
  (wording from D-0060, still 400), "user is blocked" (Auth0's text, status
  not observed, still 400), "the user is not allowed to sign in", organization
  eligibility and deleted audience/user answers. `/oauth/revoke` keeps its
  400 (D-0013).

**Cost if wrong.** Clients that branch on status 400 for these two cases see
403; Auth0 SDKs, which match Auth0's 403, now classify them as Auth0 does.

**Addendum (2026-11-04, maintainer): spec default for refresh tokens.** The
full regression showed OpenID conformance failing `oidcc-refresh-token`
(`CheckTokenEndpointHttpStatus400`, OIDCC-3.1.3.4) in the Basic and Form Post
plans once refresh errors returned 403; the certified commit `38b4229`
returned 400. Following the parity-vs-spec rule (spec-compliant default,
opt-in Auth0 behaviour), an unusable refresh token is again `400`
`invalid_grant` by default, with Auth0's description. The new setting
`compatibility.auth0_refresh_error_status: true`
(`ZEROAUTHY_COMPATIBILITY__AUTH0_REFRESH_ERROR_STATUS`) answers `403` as
Auth0 does. Wrong-password answers keep Auth0's `403`: conformance does not
exercise the password grant. Cost if wrong: an Auth0 SDK that branches on 403
for refresh failures needs the setting.

## D-0062 — Passkeys and WebAuthn MFA contracts and local rulings

**2026-11-05; Plan 33b Task 1.** Evidence: the sources in the Plan 33b spec
§2 (`docs/superpowers/specs/2026-11-05-zeroauthy-passkeys-webauthn-design.md`),
fetched as published Markdown on 2026-11-04: Auth0's passkey, Passkey API,
multiple-custom-domain, WebAuthn MFA, Actions and customize-text pages, the
[Management API OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json),
the [logs schema](https://auth0.com/docs/oas/tenant-logs/logs-schema.json),
the MIT `@auth0/auth0-auth-js` 1.16.1 passkey client (request shapes) and
W3C WebAuthn Levels 2 and 3. The contract is frozen in
`internal/webauthnrules/inventory.json` (every rule with its URL, the
`passkeys` and `mfa-webauthn` screens, text keys, log detail fields and the
limits). No tenant was observed; the maintainer asked that the documentation
decide (2026-11-05).

**Local rulings.** LR33b-1…37 with their cost if wrong are the table in spec
§13; LR33b-4, -25, -27 and -30 as amended by spec §14a (R1–R3).

**Documentation conflicts (controller calls, spec §14a).** K1 and K10: per-
domain enrollment. K2 ignored. K3 snake case. K4: explicit
`webauthn-platform` requests honoured after another factor (LR33b-20). K5 no
tenant default RP ID. K6 security-key user verification behind an extension
route; MFA RP ID from the custom-domain field. K7 `amr` unchanged. K8
`password.api_behavior` stored only. K9 the native Passkey APIs are built as
generally available with no tenant flag. K11 `event.authentication.methods`
also lists `pwd`, `federated`, `email` and `sms` (pulled forward from Plan
40). K12 `webauthn_platform_first_factor` stays Plan 44. K13 no `webauthn`
method name. K14 a sign-count regression is rejected.

**R1** `security.webauthn.restrict_shared_rp_ids` (default false) restores the
strict "never cover the deployment's hosts" rule for shared hosting; invalid
stored RP IDs fail closed. **R2** operator alias hosts are treated as
verified custom domains with an optional seed `relying_party_identifier`.
**R3** brute-force blocks refuse passkey logins, passkey success resets the
counter, and passkey signup/login spend the suspicious-IP budgets through
`internal/protection`.

**Observe later (W1–W12):** spec §13; copied to the follow-ups file.

**Execution rulings (Task 1).** Sources were not re-fetched: the spec's
research is one day old (cost if wrong: a doc change in that day is missed
until the next changelog review). New Management and Authentication API
routes are added to `api/*.yaml` by the tasks that implement them (Tasks 14
and 15), not here, because generated server interfaces would break the build
until then.

**Addenda (recorded as each task lands):** D-0042 (passkey options enforced
when effective), D-0039 (client `mobile` stored), D-0059 (WebAuthn factors
enforced; `passkey` method type; `DELETE`/`PUT` exclusions; MFA success log
codes), D-0061 (passkey grant errors at 400).

**Spike result (2026-11-05).** Chromium's CDP virtual authenticator
(`ctap2`, `internal`, resident key, user verification) completed `create`,
a button `get` and a conditional (`mediation: "conditional"`) `get` on a
self-signed `https://spike.e2e.test` origin with `ignoreHTTPSErrors` alone;
`--ignore-certificate-errors-spki-list` was not needed
(`tests/e2e/m33b-spike.spec.mjs`). Autofill is therefore covered by browser
tests in Tasks 9 and 19.

**Task 10 execution rulings (hosted signup, 2026-11-06).** LR33b-15/32/36
and R3 use existing no-user `MFAChallenge` metadata for a bounded immutable
signup draft, with a random namespaced ID, stable prospective user ID,
transaction/browser/connection binding and the authorization's original
expiry. Draft profile state supplies the password fallback as well as passkey
registration; posted profiles and authorization parameters cannot replace it.
Cost: draft rows remain until expiry/purge, including drafts abandoned by
back navigation. Registration still consumes the Task 8 service's trusted
`Taken` and offered handle; metadata is never accepted as browser authority.

The registration admission is paid before the first existence lookup. A
separate bound row gives the first actual credential attempt a single-use
credit for that paid admission. CAPTCHA rejection leaves the credit intact;
it is never recreated after deletion. Concurrent consumers have one winner;
a loser reserves normally before credential checks. A changed IP discards
the old credit and uses its own current budget. The in-process protection
admission flag applies only to signup's registration reservation and comes
only from trusted server metadata; it is not a request or seed field. Cost:
one additional expiring metadata row, with explicit conditional consumption
and normal charging for later actual failures. This prevents a capacity-one
budget from blocking the plain password fallback after identifier entry.

Producer dependencies pulled forward with controller approval: activate
`gd_webauthn_enrollment_failed` only at the hosted first-factor signup
failure boundary; intercept atomic `CreateUserWithPasskey` in the events
store decorator so `user.created` commits or rolls back with the user and
credential. Preserve WebAuthn capability forwarding through that decorator.
No other passkey mutation emits `user.updated`. Cost: these small Task 16
and producer integrations land with their first consumer. Storage conflicts
are classified after rollback: only canonical identifier collisions receive
the budget-protected existence answer; credential-only collisions retain a
bounded, generic ceremony failure.

**Task 11 execution rulings (post-login enrollment, 2026-11-06).**
Progressive enrollment applies to a successful password signup, including an
invitation signup's first password continuation, once every required ownership
verification and MFA step is complete. Passkey signup does not trigger the
progressive prompt. This controller ruling treats the password continuation
consistently with a password login; the standalone Task 10 fixture explicitly
disables progressive enrollment to keep its assertions scoped. Cost if wrong:
password signup users see one additional skippable prompt.

The post-login order is Actions and access policy, required MFA, optional
passkey enrollment, consent or callback confirmation, then authorization.
`approve` retains its defensive MFA check for direct internal callers. The
completed MFA marker survives the enrollment and consent transitions so an
Action-forced challenge is satisfied once while its restrictions and sealed
effects remain in force. Cost: both the early decision and final defensive
approval check evaluate MFA policy.

The stored `za_pk_prompt` decision carries the session, user, RP ID, decision
time, MFA timestamp and Guardian configuration version. A separate expiring
no-user `webauthn` challenge is an atomic answer gate; enrollment or snooze,
gate consumption and transaction deletion commit together. Final completion
rechecks the active browser session, current authorization and organization
policy, blocking, connection, RP ID and MFA policy through transaction-bound
copies of the handlers and session/passkey services. Cost: one extra expiring
row per offered prompt, and a Guardian configuration change invalidates an
outstanding prompt even if the change would not affect its factor.

Progressive and local registration use separate server-owned challenge
purposes, `passkey-progressive-register` and `passkey-local-register`, so a
challenge cannot cross signup or enrollment kinds. Both retain the existing
exact origin, browser, transaction, client, connection and authenticated-user
bindings. Local registration requests a platform authenticator and refuses a
non-platform result. Cost: a browser omitting registration attachment cannot
complete the optional local enrollment and can skip it instead.

The local snooze scope is a hash of a random, secure, HTTP-only browser cookie;
the stored scope contains no raw device cookie. Both snoozes last 30 days,
with progressive scoped to the user and RP ID and local scoped to the user
and browser. Missing WebAuthn or platform-check APIs auto-submit a skip without
snoozing through the existing bound form. A supported platform check returning
false skips only local enrollment; progressive enrollment can still register
a roaming authenticator. Cost: deleting the device cookie
allows the local prompt to appear again. No CSP or permissions policy change
is needed, and the capability report and assertion attachment stay outside
Actions and event payloads.

**Task 11 review correction (2026-11-06).** The answer operation uses
`orglogin.WithMembershipEvents` as its outer transaction, propagating the
returned context into the request and nested policy, membership and enrollment
calls. An automatic membership recreated during enrollment emits its success
event only after the entire answer commits; invalid credentials roll back both
membership and its pending event. Cost: membership success logging waits for
the enclosing enrollment transaction instead of its nested savepoint.

**Task 12 integration rulings (2026-11-06).** WebAuthn MFA uses a
request-local service view with the real authorization transaction, browser
cookie hash, client, connection, organization, user and exact resolved RP
origin. Missing or inconsistent binding is refused. The existing ceremony
row retains `Kind=webauthn`; independent `webauthn-register` and
`webauthn-assert` purposes stay inside its binding. Namespaced companion rows
persist the offered options and, after verification, only the verified
credential for nickname entry. They expire at the original ceremony deadline.
Nickname confirmation conditionally consumes that verified proof in the same
transaction as authenticator insertion, initial recovery and enrollment-ticket
consumption. Raw registration responses never become nickname state. Cost:
three short-lived rows for registration, and a new ceremony after expiry.

The authorization decision may provisionally determine that a WebAuthn factor
could be used, but it never renders that factor before the capability page.
The hosted page recomputes the requirement from the persisted browser result;
missing JavaScript reports no capability and offers alternate factors or
recovery. A browser with no usable factor gets a stable unavailable page,
without another detection redirect. RP IDs filter usable keys before deciding
challenge versus enrollment, including the first-only enrollment guard. Cost:
one extra hosted form submission when WebAuthn could be offered.

Security-key UV uses the existing parameter table and is checked for both
registration and assertion. Tightening the setting during the ceremony cannot
accept a previously UV-less proof. The system settings route checks both the
signed and current operator tenant grants through the existing target resolver;
API schema generation remains assigned to Tasks 14/15. Existing imported MFA
keys may lack a saved user handle, so an assertion that omits it can still
verify using its owned credential; a supplied handle must match the saved
value. Cost: imported keys that supply an unknown handle need corrected
metadata, while FIDO-1-style assertions remain usable when UV is not required.

Controller-approved producer integration: the shared `multifactor` predicate
excludes passkeys now, so adding the first WebAuthn MFA factor or deleting the
last one while keeping a passkey emits `user.updated` through the existing
transactional decorator. Task 14 retains the broader API projections. Cost:
this small Task 14 predicate correction lands with Task 12. The roaming
password-reset capability hook and reset screen were also tested here; Task 13
retains platform/device progression. No organization event producer changes
were needed; completion uses the existing outer-commit flow.

**Task 12 final guard correction (2026-11-06).** A known current-RP key
still represents an enrolled factor when the browser cannot use WebAuthn;
ordinary MFA policy must then require an existing alternate/recovery proof,
not authorize enrollment of a fresh factor. An explicit trusted Action that
requests enrollment keeps its existing behavior. Conversely, a foreign-RP key
must not block first-only OTP/email enrollment offered for this RP. Hosted
ordinary enrollment now supplies a request-local RP scope to that shared guard;
it conveys no WebAuthn ceremony authority. Unscoped non-hosted service callers
retain the prior conservative guard. Cost: a user with an unavailable key and
no usable alternate/recovery method receives the unavailable answer instead
of enrolling around that key. Three red regressions reproduced both decision
and confirmation errors, including the hosted redirect loop.


**Task 12 review round 1 (2026-11-06).** Registration exclusions follow
spec §4.5: only the user's credentials of the requested MFA factor at the
current RP are excluded. Passkeys and platform methods do not block roaming
MFA enrollment on the same authenticator. The current RP is also retained in
authorization's provisional MFA decision when an older plugin lacks
`webauthn.v1`: the legacy MFA list still identifies an enrolled roaming key.
Capability continues to gate offering the key and browser detection. Confidence
policy for an unknown browser therefore requires an existing alternate or
recovery proof, or fails closed when none is usable. Cost: legacy-plugin users
with only a security key cannot authorize until an existing proof is available
or the plugin supports the ceremony; fresh-factor enrollment is not a fallback.
No new storage calls, capability, or ceremony authority are introduced.

### D-0062 Task 13 implementation amendment — platform proof and warning data

Platform MFA enrollment follows another successful MFA proof in the same bound
hosted flow, including explicit Action and enrollment-ticket requests. The
server carries the successful proof in sealed page state and bound ceremony
metadata; another confirmed enabled primary factor must still exist at commit.
Recovery and passkeys do not qualify. Class uniqueness is checked after locking
the user in the insertion transaction. Device recognition uses the saved user
agent classification; RP ownership remains independent of browser/plugin support.
The cost of the conservative proof rule is an additional challenge for explicit
platform enrollment, preserving the required MFA boundary.

Guardian's factor-list rows keep Auth0's exact shape (`name`, `enabled`,
`trial_expired`). The console derives the platform-only warning required by
LR33b-20 from the enabled flags: device biometrics enabled with no other enabled
enforced primary factor (recovery excluded). An earlier Task13 design added a
`requires_other_factor` row property for this; Task 19's Deploy CLI round trip
showed that the CLI exports factor rows verbatim and sends every field back on
import, so exported zeroauthy configuration would carry a field Auth0 does not
define. The property was removed (2026-11-07). The runtime API still accepts
enabling platform alone.

Task13 controller clarification: a successful recovery proof may trigger optional
platform enrollment while another confirmed enabled primary method remains.
Recovery itself never supplies eligibility. This can add one optional prompt
after recovery. The hosted preflight checks eligibility before showing it, and
the service repeats the authoritative check in the insertion transaction.


Task13 review1 clarification: a mixed Action enrollment request retains only its
requested eligible alternatives. The other-factor prerequisite sequence begins
when platform is the selected target; completing another requested alternative
satisfies the enrollment Action without an optional platform offer. Explicit
platform-only Actions and tickets remain mandatory after their prerequisite
proof. This adds a store-backed decision/revision transition at platform choice,
while retaining the existing sealed proof and final insertion boundaries.
Optional deferrals are presented only for optional post-proof offers, including
retry screens; mandatory enrollment does not display controls the server refuses.


Completed Action enrollment is validated against the exact final server-proven
factor, rather than requiring another new enrollment candidate. A separate
trusted enrollment marker must name one of the Action's original requested
factors; ordinary MFA completion or another factor's proof does not qualify.
Live factor enablement, capability and RP/device eligibility still apply. The
hosted final handler supplies that marker only after proof; the original Action
effects remain unchanged. Consent retains it in server state tied to the same
session MFA timestamp. Cost: an internal completion argument and consent-state
field, with no public API or schema change.

### D-0062 Task 14 — Management imports and native client schema

The public Management OpenAPI fetched for Task14 on 2026-11-06
(`https://auth0.com/docs/oas/management/v2/management-api-oas.json`, retained
SHA-256 `bda18e1169f3b8aec18a0d9385e6f8d5c34dd69a24cb3509fefc0a336f6e7aac`)
defines `ClientMobile`, `ClientMobileiOS` and `ClientMobileAndroid` as objects
with `additionalProperties: true`. Team, bundle and package IDs are strings
with empty-string defaults. A supplied fingerprint array has at least one
entry, and each entry is a string of at least one character. None of these
fields has a format or pattern constraint. The controller therefore resolved
the task brief's request for fingerprint/team/bundle format validation in favor
of those actual schema constraints. Empty or unusual string IDs and short
nonempty fingerprints may be stored; unknown properties are accepted and
ignored. Supplied known platform children must be objects. `mobile: null` is
refused; an empty object replaces the native settings with no platforms.
Omission preserves them on PATCH. Without `webauthn.v1`, mobile is ignored
before validation, preserving old-plugin behavior. Negotiation errors propagate.
Cost: accepted settings can be unusable for native passkeys. `NativeOrigins`
already skips fingerprints that cannot represent a SHA-256 certificate; Task15
must similarly omit unusable association identities rather than trust them.
No identifier or fingerprint regex was added to the Management boundary.

Passkey imports require a bounded credential ID and a COSE public key accepted
by the verifier. An explicit user handle must decode to 32 bytes; omission
reuses the oldest credential's handle (ID breaks timestamp ties), or creates a
random handle. Existing linked handles are preserved. Explicit empty handles
or identity IDs are invalid. The identity is a raw database identity `user_id`,
matching the existing passkey service; it must belong to this user's database
identities. Omission prefers the own database identity, then the first linked
database identity in stored order. Cost: a user with multiple database identities
should supply the intended identity explicitly. Imported user-agent text is
capped at 4096 characters; the remaining public metadata uses the documented
schema and request-size bounds. Cost: unusually large user-agent imports are
refused. An omitted RP ID uses the default custom domain's effective RP ID or
the canonical host. An invalid configured default fails closed. An explicit
foreign RP ID is retained for credential portability and listing; ceremonies
still enforce their actual RP ID and exact origins.

Create uses the store's atomic 20-passkey limit and tenant credential uniqueness.
The limit maps to `400 invalid_body`, duplicates to 409, and unavailable
WebAuthn storage to `501 webauthn_unavailable`. Linking moves credentials inside
the existing identity transaction before secondary deletion; unlinking moves
only credentials for that raw identity ID. Neither operation changes saved
handles or credential metadata. Passkey create, rename and deletion emit no
Guardian domain or `user.updated` resource event. Ordinary Management `sapi`
audit logging remains in force and scrubs credential fields. MFA-only bulk
operations, enrollments, multifactor projection and recovery eligibility exclude
passkeys. Session methods expose the saved names, optional factor types and
timestamps; legacy sessions retain the password projection.

Task1's deferred schemas now cover passkey Management types, native mobile
settings and the two existing operator-only system extensions. The client grant
list already uses open strings, so the accepted passkey grant is documented
without narrowing that schema. Generated adapters apply the extensions' existing
scope intent, replacing their temporary direct registrations. These extensions
have no invented `/api/v2` counterparts. Native endpoints and association files
remain Task15, Actions projections Task16, and console/seed work later tasks.

Task14 review1 clarification: a raw identity user ID is unique only within its
provider namespace. Passkeys name database identities, so unlink invokes
MovePasskeys only for `moved.Provider == store.StrategyDatabase`. A linked social
identity with the same raw ID must not inherit a database credential. The
provider check also keeps non-database unlink independent of WebAuthn capability
negotiation. This adds no wire field or store argument and changes no valid
passkey ownership rule; database unlink retains the existing atomic move.
Regression coverage uses real assertions before, concurrently with, and after
social unlink, then verifies database unlink still resolves to the recreated
secondary user. The duplicate passkey enum value in the shared Management
method schema is removed without removing passkey from the GET schema.

### D-0062 Task 15 — Native passkey continuations and association serving

Native APIs use the existing no-user WebAuthn challenge contract. Each native
ceremony has its hashed session row plus a separately addressed sealed metadata
row containing the trusted binding and signup draft, with the same expiry.
The metadata is conditionally consumed before parsing proof or accepting submitted
context; the ceremony is consumed even when context does not match. Cost: two
short-lived rows per native ceremony. The signup admission applies only after
that single-use server record is taken and only at its original IP; a changed
IP pays a normal registration reservation. This preserves R3 before the native
existence answer and introduces no public admission field.

Task15 consumes Task14's permissive mobile storage by omitting unusable IDs and
fingerprints from association documents and Android origins. Team IDs are
bounded uppercase ASCII letters/digits; bundle IDs and packages use bounded
segmented ASCII identities; Android package segments begin with letters.
SHA256 fingerprints have exactly 32 colon-separated hex bytes. Serving guards
confer no claim that an app is registered or owned. Cost: a stored mobile value
may remain visible in Management while providing no native trust.

The minimum Task16 producer dependency is pulled forward: native post-login
Actions receive `oauth2-webauthn` and the recorded passkey method; the same
producer exposes other already-recorded first factors under K11. It preserves
legacy MFA-only sessions and strips native proof fields from Action request
body and query projections. Passkey-only ID-token `amr` remains unchanged.
Native refresh and sealed MFA requests preserve their canonical organization
ID and connection. All six password/passkey OTP, OOB and recovery success codes
are emitted under LR33b-28, alongside the required native/WebAuthn inventory
emitters. Task16 still owns its remaining event members and coverage.

Controller clarification, 2026-11-07: organization-required clients may use only
the three MFA continuation grants when a trusted pending MFA token proves a
passkey first factor bound to an organization. The authenticated token endpoint
peeks and unseals it once, verifies client, origin, active user/version and enabled
connection, then requires the stored organization and matching connection.
A private request-only context carries that validated pending request to the
grant. The proof transaction remains the sole consumer and rechecks live client
organization usage, organization existence, membership, connection and application
entitlement. Public organization parameters cannot authorize the exception;
password, organization-less, expired/reused and other-client tokens retain the
organization guard's refusal. Cost: a small private request-context handoff;
there is no new public parameter, capability or persisted field. Reviewers should
check this exception together with the final mint transaction, rather than infer
organization authority from the MFA grant name.

The affected SQL revocation fixture reproduced migration commits blocked inside
SQLite `_unixSync`/`Xfsync` before grant execution. Under the existing controller
fixture ruling, only its disposable SQLite DSN uses `synchronous(OFF)`. The real
file/WAL, 20-second context, transaction barrier and all revocation assertions
remain intact. Production settings are unchanged. Cost: this fixture does not
exercise crash durability, which its policy-serialization assertions do not claim.

Task15 review1 clarification: native MFA does not offer WebAuthn challenge types,
but the current valid RP ID still scopes ownership of enrolled WebAuthn MFA keys.
The passkey grant carries its already-resolved effective RP in its internal
first-factor call to the shared MFA decision; availability remains false. Under
confidence policy, an owned current-RP key therefore requires an existing native
alternate or recovery proof, or fails closed. A foreign-RP key does not establish
current-RP enrollment. Native capability absence still refuses the native API
before first-factor verification. Cost: one internal request value, no persisted,
wire, Actions or token claim field, and no expansion of native MFA methods.

Native signup preserves and validates a normalized active flexible username even
when the independent legacy RequiresUsername flag is false. Required/forbidden
signup checks still use the submitted profile, and the normalized username now
reaches existence lookup and atomic credential signup. Inactive usernames remain
refused. The legacy shared signup helper is unchanged; this is scoped native
integration. Native metadata values are checked as actual JSON strings, so null
cannot become an empty string through map[string]string decoding. Both JSON and
form encodings follow the same check; ordinary empty strings remain permitted.
Cost: a local normalization/validation step and strict value type check, with no
schema, store or generated adapter change.

### D-0062 Task 16 — Actions session and enrollment regression boundary

Task15 already supplied the K11 first-factor projection, and the Actions factor
inventory and producer already support both WebAuthn MFA types. Task16 retains
those implementations and adds consumer regressions rather than replacing code
to manufacture a failing test. The named plan tests initially pass against the
Task15 implementation; this is existing-behavior evidence, not a RED/GREEN fix.
Cost: no production change, with additional real Node-runner tests to maintain.

Actions list recorded pwd/passkey/federated/email/sms methods with their exact
timestamps, followed by one MFA entry only when MFAAt records completed proof.
Legacy sessions gain no inferred first factor; recorded MFA entries cannot
replace MFAAt, and neither an unknown name nor webauthn is emitted (K13).
Confirmed roaming and platform enrollments expose only their public type;
pending enrollments and passkeys are omitted. Continuations reload the live
session and enrolled factors while retaining earlier Action challenge effects.

The scoped hosted regression supplements the planned Actions-package check:
with the same enrolled account and mandatory OTP policy, a real Action skips MFA
after a proven passkey login and leaves password login challenged. Enrollment
or a submitted passkey flag cannot select the skip. Neither branch marks the
first-factor session as MFA. Cost: one narrow hosted integration test beyond the
plan's file list; there is no new wire, store, schema or runner contract.

### D-0062 Task 17 — Console-safe authenticator metadata and RP status

The documented Management method list and rename responses include public keys
and user handles and offer no documented field-selection parameter. The console
must not receive those responses and discard fields afterward. Controller
approved a minimal system operator extension: GET the target user's
`authentication-methods` and PATCH `authentication-methods/{method}` beneath
`/api/system/tenants/{tenant}/users/{id}`. The server constructs a display
allowlist before serialization, including rename results, excluding credential
IDs, public keys, handles and raw proof data. PATCH accepts only a 1–20 character
name. DELETE keeps using the documented204 response. Existing v2 shapes stay
unchanged. Cost: two local operations outside v2 and an allowlist to maintain.

GET `/api/system/tenants/{tenant}/relying-party-ids` is a third marked local
extension. Every canonical/custom/operator host uses the live ceremony resolver
and deployment policy; origin ports remain present and invalid or pending
custom-domain overrides remain visible for repair. A nil custom-domain service
means no optional origin suffix; it does not disable the base/system/shared-host
policy or store checks. Cost: a local inspection route, avoiding a browser-side
policy approximation. All three routes share exact target-tenant signed/live
operator grant checks, existing system-only exposure and read/update scopes.
The safe method route binds the target tenant before applying existing phone
masking, rather than inheriting system-tenant presentation settings.

The console replaces the old unrestricted stored-only authentication_methods and
passkey_options JSON fields with dedicated password/passkey controls. Unknown
nested wire fields remain preserved; enabling is blocked by computed server
prerequisites and links open the actual settings tabs. Cost: those two raw JSON
fields are no longer edited in their old location. RP IDs are linked from Tenant
Settings as a settings subpage, retaining established navigation (one extra click).
App saves use route-aware tenant/client scope and omit unchanged mobile platform
objects; no mobile identifier/fingerprint format restriction is invented.

Task17 remains REVIEW PENDING. Full browser/backend/hardware acceptance remains
Task19. The Browser runtime connected but failed documented navigation and CUA
commands before a page could be inspected; no visual pass is claimed.

### D-0062 Task 18 — Seed, Deploy CLI and the operator guide

The seed gains `guardian.webauthn_roaming.user_verification` (LR33b-22). It
writes the same Guardian stored record as the operator extension route; the
object requires one of `discouraged`, `preferred` or `required`, and omitting
it keeps the stored value. Cost if wrong: none known; seed Guardian writes
emit no `gd_tenant_update`, as before.

Client `mobile` in the seed is decoded strictly: unknown platform or member
keys are refused, as every unknown seed key is, and the result is then checked
with the Management API's `clientrules.ParseMobile`. The API itself ignores
unknown members. Cost if wrong: a seed copied from an API body with extra
`mobile` members needs those members removed. In apply mode an omitted
`mobile` clears the stored value, like any other seed-owned client field.

A seed that names client `mobile` or an alias `relying_party_identifier` fails
with `ErrWebAuthnUnavailable` before its transaction when the store plugin did
not negotiate `webauthn.v1`, because such a plugin drops both on write. The
passkey grant, connection passkey options and security-key user verification
are kept by older plugins and stay accepted (stored only, as §10 says). Cost if
wrong: a create-only reseed with `mobile` on an old plugin fails even when it
would change nothing; upgrade the plugin or remove the field.

Deploy CLI 9.1.0 exports database connections, and so passkey options, only
through its `databases` handler; its `connections` handler filters out
strategy `auth0`. A focused pinned test (`TestPinnedPasskeyHandlers`) runs the
unmodified `clients`, `databases`, `customDomains` and `guardianFactors`
handlers against the local Management handlers. `databases` stays excluded
from the four-cell matrix with its reason updated. Security-key user
verification is recorded in the manifest's new `noHandler` list, which may not
name a registered handler. The harness re-imports a custom domain from its
declared fields rather than the raw export, because the export carries the
server-generated `origin_domain_name`, which PATCH refuses (the Plan 23
read-only normalization). Cost if wrong: database-connection migration is
still not accepted end to end; Task 19's four-cell lane remains the
acceptance.

`docs/passkeys.md` is the operator guide. `TestPasskeysGuideCitesKnownRulings`
accepts an LR33b number that D-0062 names or adopts through its
"LR33b-1…37" range, and checks that range against the spec §13 rows.

### D-0062 Task 19 — Acceptance rulings

Maintainer rulings (2026-11-07), both observed in the acceptance journeys and
both where Auth0's documentation is silent; the maintainer's experience with
Auth0 is that such features work only in particular places, so neither is
treated as a deviation and no code changed:

- Cancelling a passkey prompt that found no matching credential re-renders the
  sign-in page without an error message.
- In the `password-reset-post-challenge` trigger, `api.authentication.challengeWith`
  requires tenant flag `customize_mfa_in_postlogin_action`, as in post-login.

Cost if wrong: an operator who expects an error after a cancelled prompt, or a
reset-flow challenge without the flag, sees the quieter behavior; either is a
local change once Auth0 behavior is observed.

Maintainer ruling (2026-11-08), LR33b-5 cross-domain enrollment: when a user's
only factors are WebAuthn keys bound to another custom domain's RP ID, a login
on this domain offers enrollment of a new security key only. OTP, email and
phone are not offered, and the first-enrollment check in the service refuses
them, so a password alone cannot add a different factor kind on a second
domain. This matches Auth0's statement that a key used on another domain
"leads to a new enrollment screen". If this browser has no WebAuthn, the login
fails with no factor rather than falling back. An Action `enroll` request keeps
its explicit factor list.

## D-0063: Client credentials, private_key_jwt, JAR and custom token exchange contracts and local rulings

**2026-11-14; Plan 35 Task 1.** Evidence: the sources in the Plan 35 spec §2
(`docs/superpowers/specs/2026-11-08-zeroauthy-client-credentials-jar-token-exchange-design.md`),
read 2026-11-08: Auth0's private_key_jwt, configure-private-key-jwt, JAR,
configure-JAR, custom token exchange, attack protection for custom token
exchange and API settings pages, the Management API client credentials and
token exchange profile operations, RFC 7523, RFC 9101, RFC 8693 and RFC 7638.
No tenant was observed; the documentation decides. The contracts are frozen in
`api/management.yaml`, `api/authentication.yaml`,
`internal/actionsrules/inventory.json` (trigger `custom-token-exchange`,
handler `onExecuteCustomTokenExchange`, blocking, version `v1`;
`api.transaction.setMetadata` unsupported) and the Management API scope list
in `internal/tenantsetup/management.go`.

**Scope.** Client credentials resource; the client settings
`client_authentication_methods`, `signed_request_object` and `token_exchange`;
`private_key_jwt` at the token, revoke, PAR, MFA challenge and passwordless
start endpoints; JAR at `/authorize` and `/oauth/par`; token exchange profiles
and the RFC 8693 grant with the `custom-token-exchange` trigger; `HS256` and
`PS256` access tokens. Out of scope: mTLS (`cert_subject_dn`, `tls_client_auth`,
`self_signed_tls_client_auth`), RAR, `token_quota` (Plan 48), JWE and DPoP.

**Local rulings.**

| Id | Ruling | Cost if wrong |
| --- | --- | --- |
| LR35-1 | `/oauth/par` accepts `private_key_jwt` (not on Auth0's supported-endpoints page; RFC 9126 authenticates PAR like the token endpoint) | An application that Auth0 would refuse at PAR succeeds here |
| LR35-2 | No `expires_at` and no `parse_expiry_from_cert`: the credential never expires (docs text over the OpenAPI sample default) | A credential expires or not where Auth0 differs |
| LR35-3 | A client assertion's `aud` is the issuer URL with its trailing slash or the exact URL of the endpoint that received it | A stricter Auth0 rejects an assertion zeroauthy accepts |
| LR35-4 | Unsigned (`alg` none) request objects stay refused with `request_not_supported` | A client that sends unsigned objects keeps failing |
| LR35-5 | JAR `typ` may be absent (also `JWT`, `jwt`, `oauth-authz-req+jwt`) | A header Auth0 refuses is accepted |
| LR35-6 | `token_exchange` is refused at write time for third-party or non-OIDC-conformant applications | The failure moves from write to exchange time |
| LR35-7 | A JAR `jti`, when present, is single-use (same replay table as client assertions) | A client that reuses one request object fails |
| LR35-8 | `signing_alg` may be changed by Management API patch | Tokens signed with the current value after a change |
| LR35-9 | An HS256 API's tokens omit the `/userinfo` audience; RS256 and PS256 keep it | An HS256 token cannot call `/userinfo` |
| LR35-10 | A request object's `aud` is the issuer URL only; the endpoint-URL form of LR35-3 is for client assertions | A client that sends the endpoint URL in a request object fails |
| LR35-11 | A `request` value over 16384 bytes is refused before it is parsed | A larger object that Auth0 accepts fails |
| LR35-12 | A client with `signed_request_object.required` cannot use `/passwordless/verify_redirect` magic links (they carry no signed mark), so the request fails closed | A required client's magic links fail where Auth0 may allow them |
| LR35-13 | HS256 secrets from 16 characters are accepted, and the HS256 JWS is built in-tree because the JOSE library refuses keys under 32 bytes | A strict verifier may reject a short secret; generated secrets are 43 characters |
| LR35-14 | `setUserByConnection` accepts `verify_email` but sends no email yet | A caller that relies on the verification email gets none |
| LR35-15 | A custom token exchange response always carries `issued_token_type: urn:ietf:params:oauth:token-type:access_token` (RFC 8693 section 2.2.1 makes it required); `requested_token_type` is passed to the Action but does not change what is issued | A client that asks for another type still gets an access token; Auth0's value is unobserved (observe what Auth0 returns for `issued_token_type` and for a `requested_token_type` it does not issue) |
| LR35-16 | A client assertion whose header `typ` is `oauth-authz-req+jwt` is refused, so a request object cannot be replayed as an assertion when one key serves both settings; absent `typ`, `JWT` and `jwt` stay accepted | A client that signs assertions with that `typ` fails |

**Observe later (C1 to C19)**; each has a local answer now, and the points are
copied to `docs/superpowers/plan-1-followups.md`:

- C1: whether the credential PEM is returned (local: never).
- C2: the error for a third credential (local: 400).
- C3: deleting an attached credential (local: allowed, detaches it).
- C4: `private_key_jwt` alongside a non-null `token_endpoint_auth_method` (local: 400).
- C5: the `token_exchange` write rule (LR35-6).
- C6: the client-authentication log type.
- C7: the JAR lifetime cap (local: 60 minutes).
- C8: the profile limit (local: 100 per tenant, `403`).
- C9: the Action delete wording when a profile binds it.
- C10: public clients using custom token exchange (local: allowed).
- C11: the consent-skip error (local: `403 access_denied`).
- C12: neither `setUserById` nor `setUserByConnection` called (local: `server_error` class).
- C13: login counters and `last_login` after an exchange (local: updated).
- C14: the `setUserByConnection` defaults (local: `create_if_not_exists` / `none`).
- C15: the minimum HS256 secret length (local: 16 characters).
- C16: whether the secret is returned on read (local: yes).
- C17: tokens after a `signing_alg` change (local: the current value signs).
- C18: the `/userinfo` audience on HS256 tokens (LR35-9).
- C19: the JWK `alg` for PS256 signing. **Resolved 2026-11-15 by test:** jose 4.15.9 (inside `express-oauth2-jwt-bearer` 1.11.0) and jose 6.2.12 refuse a PS256 token against a JWK marked `alg: RS256` (`ERR_JWKS_NO_MATCHING_KEY`) and accept it when the JWK has no `alg`. RFC 7517 makes `alg` optional, so the tenant's signing JWKs are now published without `alg` (keys stored with it are rendered without it); `kty`, `use`, `kid`, `n` and `e` are unchanged, and operator-supplied custom JWKS (Plan 20) are not touched. This is a deliberate deviation if Auth0 publishes `alg: RS256` (not verified; Auth0's tenant flag `remove_alg_from_jwks`, inert here, suggests it does by default). Still to observe: what Auth0's JWKS carries for a tenant with a PS256 API. Not chosen: a second JWK entry with `alg: PS256` for the same key.
- C20: whether the tenant's MFA policy applies to an exchange (local: it does not; a post-login `challengeWith`/`enrollWith` or `multifactor.enable` with a provider other than `none` is `403 access_denied`).
- C21: connections `setUserByConnection` may target (local: database connections only).
- C22: the description of a rejected subject token (local: a fixed description; the Action's reason goes to the log only).

**Execution rulings (Task 1).**

- Management routes are served by 501 stubs (`client_credentials_unavailable`)
  until their tasks land. That code stays the answer of a storage plugin
  without `client_credentials.v1`. The new scopes are required by the
  adapter now.
- `PATCH /clients/{id}/credentials/{credential_id}` accepts `update:credentials`
  or `update:client_credentials` (Auth0's page and OpenAPI name different
  scopes).
- `token_endpoint_auth_method` is nullable in the client schemas; the Go
  model became a pointer and the response still always sets it until Task 6.
  `private_key_jwt` is never stored there (`client_authentication_methods`
  carries it).
- The trigger inventory lists `custom-token-exchange` as creatable and
  bindable (version `v1`, assumed to match Auth0). The runner's handler and
  the dry-run test case arrive with the trigger task; until then the dry-run
  case skips.
- The discovery fields and the JAR parameter text describe the behaviour of
  the finished plan; the server answers as before until Tasks 7 and 8.
- Task 1 did not re-fetch the sources (spec research is six days old; cost if
  wrong: a change in those days is missed until the next changelog review).

**Execution rulings (Task 12, the grant).**

- The grant is gated by the client's `token_exchange` setting, not by
  `grant_types` (which cannot name it). Without `client_credentials.v1` it
  answers `unsupported_grant_type`.
- A user the Action selects that does not exist, a `creationBehavior: none`
  miss, a changed `email`, `email_verified`, `phone_number`, `phone_verified`
  or `username`, and a request `organization` that differs from
  `setOrganization` are `400 invalid_request`; a blocked user is
  `invalid_grant`.
- `setUserByConnection` accepts database connections only (not import-mode
  custom databases); users are created through the passwordless user-create
  path, with registration Actions and an `ss` log. `verify_email` is not acted
  on yet (follow-up).
- A post-login `challengeWith`/`enrollWith` or `multifactor.enable` with a
  provider other than `none` is `403 access_denied`; the tenant's own MFA
  policy is not applied to the exchange.
- Access tokens carry no `gty`; `event.transaction.protocol` is
  `oauth2-token-exchange`.
- `actor_token_user` is set only for an unexpired ID token this tenant signed
  for one of its applications (no `azp`, `gty`, `client_id` or `scope`).
- The `pre-custom-token-exchange` default is corrected to 10 attempts and a
  600000 ms rate (Auth0's custom token exchange attack-protection page, read
  2026-11-15), replacing Plan 19's 8640000; tenants keep a stored value, with
  no migration.

**Execution rulings (Tasks 6 to 14).**

- Client authentication: an assertion combined with another method, or a
  `client_id` that differs from the assertion's subject, is `400
  invalid_request`. Every other failure is `401 invalid_client` with one
  shared description, including an assertion whose `iss` alone differs from
  its `sub`. Discovery lists `private_key_jwt`, its signing algorithms,
  `request_parameter_supported` and the request-object algorithms only when
  the store supports client credentials.
- JAR: the object's `client_id` claim is required and equals the query's; an
  undecodable or empty `request` is `invalid_request_object`; claims whose
  value is an object or an array are dropped; a `jti` is consumed even when a
  later check fails; a `signed_request_object` PATCH without `credentials`
  keeps the stored list.
- API signing: patching to HS256 generates a secret when none is given;
  patching away clears it; HS256 needs the store capability (`501` without
  it); the system APIs keep RS256. The seed carries `signing_alg` and
  `signing_secret`, and an HS256 API seeded without a secret keeps its
  stored one on re-apply.
- Token exchange: the deny code may be any custom code, except one that
  contains a secret value (refused); `setActor` needs `sub` at every level,
  up to 5 further properties per level and 5 actors in total; the
  `setUserByConnection` attributes are `email`, `email_verified`,
  `family_name`, `given_name`, `name`, `nickname`, `phone_number`,
  `phone_verified`, `picture`, `user_id`, `username` and `verify_email`; the
  organization is resolved before any user is created. The
  `pre-custom-token-exchange` default is 10 attempts and a 600000 ms rate
  (Auth0's attack-protection page and the maintainer-tenant observation; the
  schema annotation's 8640000 was not used).
- Seed (Task 14): `credentials`, the three client settings (credentials named
  by `name`) and `token_exchange_profiles` (Actions named by `name`, applied
  after the Actions). A seed-owned client in apply mode keeps a stored credential only when
  its `kid`, algorithm, name and public key all match the seed (any other is
  deleted and, if seeded, recreated) and never touched in create-only mode or for an
  API-created client; a profile is identified by its `subject_token_type`
  and is renamed or re-pointed in apply mode only. A store without
  `client_credentials.v1` refuses seeded credentials, profiles and HS256 APIs
  at startup, before anything is written.
- Conformance: `oidcc-ensure-request-object-with-redirect-uri` sends an
  unsigned object and is now skipped by the suite in Basic and Form Post; it
  is listed in expected-skips.


- **Amended by D-0090 (Plan 41b):** a CIMD client's `private_key_jwt` credentials come from its document's `jwks` or `jwks_uri` (at most 10) and are replaced to match the document at each register or refetch (LR41b-6).

## D-0170 — Plan 39a Sign in with Apple (2026-11-16)

**Status:** implemented on `plan-39a-apple`; local acceptance, final review and CI are tracked separately.
The Apple connection strategy and web/native login flows are implemented.
Plan-wide verification and CI status are tracked separately in the record.
See the [implementation record](../superpowers/2026-11-16-plan-39a-implementation-record.md).

**Authority:** [Plan 39a design](../superpowers/specs/2026-11-16-zeroauthy-apple-design.md),
Auth0's [Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json),
[native Apple guide](https://auth0.com/docs/authenticate/identity-providers/social-identity-providers/apple-native),
[native token exchange reference](https://auth0.com/docs/api/authentication/token-exchange-for-native-social/token-exchange-native-social),
Apple's [client-secret contract](https://developer.apple.com/documentation/accountorganizationaldatasharing/creating-a-client-secret),
and [Sign in with Apple response errors](https://developer.apple.com/documentation/technotes/tn3107-resolving-sign-in-with-apple-response-errors).
Only public documentation was consulted; no live tenant or Apple account was observed.

The implementation follows these local rulings:

| ID | Contract | Status |
|---|---|---|
| LR39a-1 | Operator supplies Apple credentials; no borrowed developer keys. | Implemented. |
| LR39a-2 | No server-to-server Apple notification endpoint. | Out of scope. |
| LR39a-3 | No automatic upstream token revocation; applications may read sealed upstream tokens with the proper scope. | Implemented; automatic revocation remains out of scope. |
| LR39a-4 | Connection `client_id` is immutable. | Implemented. |
| LR39a-5 | `team_id` and `kid` are 10 uppercase alphanumerics. | Implemented. |
| LR39a-6 | Only `name` and `email` scopes. | Implemented. |
| LR39a-7 | ES256 client secret lives five minutes; cache at most four minutes. | Implemented in Task 3. |
| LR39a-8 | Share `POST /login/callback` with Plan 36. | Implemented. |
| LR39a-9 | Native exchange uses the first usable Apple connection in LOWER(name), id store order. | Implemented. |
| LR39a-10 | Preserve Apple's first-login name on later logins. | Implemented. |

Task 3 caches signed JWTs in bounded process memory, isolated by tenant,
connection, configuration revision, Team ID, Key ID and subject. It retains no
private key in the cache. The subject is the web Services ID or native bundle
ID; the JWT audience is Apple's fixed issuer. Concurrent requests share a
signature for the same configuration. Credential rotation increments the revision and invalidates pending attempts;
new signatures use the new revision.

Task 1 freezes `ConnectionOptionsApple`, the `apple` strategy name, native
social client switches and `user_profile` in the OpenAPI contracts and the
federation inventory. The provider and token handler implement these contracts. Apple `scope` is a space-separated
string (Management OpenAPI), unlike the existing Google array contract.
The local credential formats and scope restrictions are stricter than the
upstream schema and follow LR39a-1 and LR39a-4–6. Create requires all four
credentials; PATCH may omit the signing key to preserve it; responses never
return it. `upstream_params` and `non_persistent_attrs` remain stored-only.

`native_social_login` now persists (migration 0037); Apple is enforced,
while Google and Facebook remain stored-only until Plan 39b.
`mobile` already persists via Plan 33b and is preserved, including Android
settings. Apple native exchange binds token-request `client_id`,
client-secret `sub` and verified Apple ID-token `aud` to the stored iOS
bundle ID. It allows public native authentication method `none`, requires
the Apple switch and an enabled Apple connection, and bypasses custom
exchange profiles for the reserved Apple subject-token type. Optional
`user_profile` is a JSON object (JSON-encoded in a form field), at most
1024 UTF-8 bytes, with bounded `name.firstName` / `name.lastName` only;
it supplies a first-login name only after ID-token validation. Standard
Actions, MFA and organization issuance policy still applies. Missing
prerequisites use `invalid_request`, bad Apple codes `invalid_grant`.

Optional observation points A1–A7 remain open: server notifications, automatic
upstream revocation, native subject-token-type value, provider PKCE support,
native errors, Actions protocol, and native log types. Their local answers
are recorded in the design; none is claimed observed.

## D-0270 — Plan 45b flow and API correctness fixes (2026-11-16)

**Status:** implementation started; see the [implementation record](../superpowers/2026-11-16-plan-45b-implementation-record.md) for completed tasks. This entry freezes intended behavior; it does not mark pending fixes as implemented.

**Authority:** [Plan 45b design](../superpowers/specs/2026-11-16-zeroauthy-flow-api-fixes-design.md), the cited pre-1.0 review findings, and their public documentation/OpenAPI evidence. No live Auth0 tenant observation was performed.

- **LR45b-1 (implemented):** The admin CSP derives `connect-src` from `'self'`, the configured HTTPS base-domain wildcard when present, and the canonical system host. It is independent of tenant data. Console Management calls for custom hosts use the internal `/api/console/tenants/{name}/api/v2/*` route on the canonical system host. The route dispatches to the existing Management handlers after checking the operator token and current grant for the named tenant. Direct tenant Management API URLs and M2M token audiences are unchanged.
- **LR45b-2 (implemented):** Organization reads require `read:organizations` for a user's organizations and `read:organization_members` for organization members. Including roles in the member list also requires `read:organization_member_roles` (Task 9, amends D-0055).
- **LR45b-3:** Email provider `api_user`, `region`, `smtp_host`, `smtp_port` and `smtp_user` are public configuration. Secret credentials remain sealed. Field projection applies to reads (amends D-0047).
- **LR45b-4:** Keep post-login Actions in their current position relative to MFA (maintainer ruling, 2026-11-08). Move non-Action invitation, membership, session, login-counter and consent side effects after MFA (Task 2 pending).

**Amendments tracked here:** D-0043 verification organization context is tracked in Task 8. D-0043 records the v1-only connection filter implemented in Task 10. D-0047 records the public provider credentials and field projection implemented in Task 11. D-0060 signup-code enforcement is Task 3: use the frozen 900-second lifetime for signup and scope send admission by tenant, normalized identifier, connection and purpose. Other identifier-code lifetimes and the shared per-IP budget retain their existing behavior.

**B1 local implementation (Task 4):** Once settled failures reach the brute-force threshold, the store atomically claims the first denied admission for `limit_wc`. Password brute-force uses `limit_wc` exclusively. The SQL migration initializes the claim as unset, so an existing block can report one denial after upgrade. An older store plugin without this claim continues to enforce its admission decision and omits `limit_wc`.

**B2 and B3 local implementation (Task 7):** D-0043 records the supported
nullable fields. The selected database connection's required identifiers and
the last active login cannot be cleared. For the delivery trigger, the shared
Plan 34 service uses the tenant's country policy, send budgets and phone
provider. The six-digit code is stored as a hash for five minutes in a
verification-only scope distinct from signup, password reset and passwordless
login. Task 7 adds delivery through the existing Management PATCH and leaves
user confirmation outside its scope. Auth0's behavior for required-identifier
clears and phone delivery remains unobserved.

Task 5 implements the console's passwordless test send at
`POST /api/system/tenants/{tenant}/connections/{id}/passwordless/try` on
the system host. Signed and current operator grants must cover the
non-reserved target tenant. The operator selects an email address or
phone number and an application enabled on that connection with the
passwordless OTP grant. Operator authority covers this extension for
public and confidential applications. The Authentication API keeps its
client authentication policy. The server uses the saved provider,
connection options and normal passwordless send budgets. An accepted
send returns `204` with an empty body. It replaces the outstanding
credential as in a regular start.

**Observation gaps (optional, not implementation blockers):** B1 whether upstream emits `limit_wc` once per block or for every denial; B2 upstream clearing of a required identifier with `null` (local: reject); B3 what `verify_phone_number` triggers (local: Plan 34 verification code); B4 the login count seen by post-login Actions (local: preserve their existing position and increment semantics). These remain unobserved; see the follow-ups.

## D-0100: Client-Initiated Backchannel Authentication, email channel (Plan 41c)

**Contract frozen 2026-11-26.** The
[spec](../superpowers/specs/2026-11-16-zeroauthy-ciba-design.md) and
[plan](../superpowers/plans/2026-11-16-zeroauthy-plan-41c-ciba.md) reserve
D-0100–0109. No live Auth0 tenant was observed by the implementer.

Sources read 2026-11-26:
[CIBA flow](https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow),
[configure CIBA](https://auth0.com/docs/get-started/applications/configure-client-initiated-backchannel-authentication),
[email notifications with CIBA](https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow/email-notifications-with-ciba),
the [Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(`async_approval_notification_channels`: `guardian-push`, `email`,
`my-account`), the tenant log schemas `ciba_start_succeeded`,
`ciba_start_failed`, `ciba_exchange_succeeded`, `ciba_exchange_failed`, and
[OpenID CIBA Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html).

| Local ruling | Contract |
|---|---|
| LR41c-1 | No OIDF CIBA certification profile is run (FAPI-CIBA needs mTLS and PAR combinations). |
| LR41c-2 | `guardian-push` and `my-account` are stored only. A client whose channels do not include `email` is refused when it is configured with the CIBA grant, and `/bc-authorize` answers `invalid_request` if its channels change later. |
| LR41c-3 | `authorization_details` (RAR) is `invalid_request`. |
| LR41c-4 | `binding_message` is required: 1 to 64 characters of letters, digits and `+-_.,:#`, as Auth0 documents; shown escaped. |
| LR41c-5 | Only the JSON `login_hint` (`format: iss_sub`, `iss` = the request host's issuer); `id_token_hint` and `login_hint_token` are `invalid_request`. |
| LR41c-6 | Email is used for `requested_expiry` 301–259200 s, as Auth0 documents; without Guardian push a shorter expiry (including the default 300 s) is `invalid_request`. Supersedes the spec's "any expiry". |
| LR41c-7 | An unknown user, or one without a verified email, gets the same `200` answer; the request is never delivered and ends as `access_denied` at expiry. Auth0 documents that it "rejects" such a request without the error (C41-1); zeroauthy keeps the client from learning which user IDs exist. |
| LR41c-8 | An expired request is `access_denied`, as Auth0 documents ("denied ... or it has been expired"), not CIBA Core's `expired_token`. |
| LR41c-9 | The approval link is `https://<request host>/bc-verify?consent=<single-use value>`, Auth0's path. Post-login Actions see `event.transaction.protocol` `oidc-ciba-web-link`. |

Limits: 500 requests per minute and 5000 pending per tenant (an expired
request counts for 24 hours after it expires), 5 requests per minute per
user, all per process; `interval` 5 s, +5 s on each `slow_down`.

`auth_req_id` (256-bit) and approval values are stored only as hashes and
never logged. Only the client that created a request can poll it; another
client's poll is `invalid_grant` and changes nothing. An approved request
is redeemed once. No consent grant is stored (Auth0). The approval page
requires the hinted user: a session of another user must sign in again as
the hinted user.

Observation points C41-1…8 are in
[plan 1 follow-ups](../superpowers/plan-1-followups.md#plan-41c-observation-points).

## D-0120 — Enterprise OIDC and connection keys (Plan 36)

Date: 2026-11-18. Contract frozen; runtime implementation in progress.
Sources: Plan 36 spec §2; public Auth0 Management OAS and OIDC/PKCE/claim mapping pages, checked 2026-11-18.


| ID | Ruling |
|---|---|
| LR36-1 | Omitted `type` on `oidc` means `front_channel` (OpenAPI default). Existing Plan 24 connections were all stored with `back_channel`, so no stored connection changes meaning; the migration writes `type: back_channel` explicitly into any stored `oidc` options that lack it. |
| LR36-2 | `client_secret` on a front-channel connection is refused with `400`, so an unused secret is never stored. |
| LR36-3 | `oidc_metadata` and discovery documents are capped at 128 KiB (documented discovery limit). |
| LR36-4 | PKCE `auto` without `code_challenge_methods_supported` sends no PKCE. |
| LR36-5 | Upstream PAR is back channel only. |
| LR36-6 | `dpop_signing_alg` non-null → `400` (DPoP not planned, roadmap §5). |
| LR36-7 | `tenant_domain` (oidc/okta), `useOauthSpecScope`, `non_persistent_attrs` are stored, not enforced, marked in the console. |
| LR36-8 | Missing claims in `use_map`: whole-value reference omits the attribute; inside a concatenation it becomes empty. |
| LR36-9 | `GET /connections/{id}/status` for a non-AD connection answers `404` with the "connection not found or offline" shape of the OpenAPI 404, until F5. |
| LR36-10 | HRD forwards the email as `login_hint`. |
| LR36-11 | Several HRD matches: the client's enabled-connection order wins. |
| LR36-12 | Key types per algorithm as in §6.1; RSA 2048. |
| LR36-13 | No JWKS URL is published for connection keys; operators register the `cert`. |
| LR36-14 | With encryption configured, an unencrypted ID token is refused. |
| LR36-15 | Front-channel attempt cookies use `SameSite=None; Secure`. |
| LR36-16 | Userinfo references are refused on front-channel connections. |
| LR36-17 | Connection keys are never seeded or exported. |

Observe later (copied into `docs/superpowers/plan-1-followups.md`):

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


## D-0070 — Refresh tokens II and client-credentials quotas (Plan 48)

The [Plan 48 design](../superpowers/specs/2026-11-16-zeroauthy-refresh-tokens-ii-design.md)
records the scope and evidence, including the DPoP extension authorized on
2026-11-18.

- Rotation converts the token on its next eligible exchange after an application
  changes its configuration. Inside the overlap period only the immediately
  previous token can be reused. Reuse beyond that point revokes the family.
  [Configure Refresh Token Rotation](https://auth0.com/docs/secure/tokens/refresh-tokens/configure-refresh-token-rotation).
- Grant deletion revokes the refresh tokens the grant authorized. Setting
  `flags.revoke_refresh_token_grant` extends `/oauth/revoke` to the
  associated grant and its tokens. The flag defaults to false. Unlinking an
  individual device keeps the grant. [Revoke Refresh Tokens](https://auth0.com/docs/secure/tokens/refresh-tokens/revoke-refresh-tokens).
- First-party clients can configure up to 10 MRRT policies. Each policy names
  one API and its scopes. The Management API is excluded and target APIs must
  allow skipping consent for eligible first-party clients. Exchanges keep the
  original family audience and scope ceiling and filter the issued scopes
  against the target API and applicable authorization rules. The original
  audience is used if omitted. [Configure MRRT](https://auth0.com/docs/secure/tokens/refresh-tokens/multi-resource-refresh-token/configure-and-implement-multi-resource-refresh-token).
- The `online_access` scope requests a refresh token tied to the
  authorization-code flow's login session for an API with online access
  enabled. Public clients must prove possession of the same DPoP key when
  redeeming the code and on every exchange. A successful exchange reuses
  the token and resets session idleness within the absolute lifetime.
  Revoking the token through `/oauth/revoke` or `api.refreshToken.revoke()`
  ends the session. Post-login Actions receive `event.refresh_token.access`
  and can read `event.session` during online exchanges.
  [Online Refresh Tokens](https://auth0.com/docs/secure/tokens/refresh-tokens/online-refresh-tokens/online-refresh-tokens)
  [Configure and use online refresh tokens](https://auth0.com/docs/secure/tokens/refresh-tokens/online-refresh-tokens/configure-online-refresh-tokens).
- The Management API lists `refresh_tokens` in ID order on
  `GET /refresh-tokens`. The existing user route retains its `tokens`
  field and newest-first order. Metadata patches replace the map, with
  `null` and `{}` clearing it. Post-login Actions can read session and
  refresh token metadata. Refresh-token routes expose offline tokens.
  Online tokens are managed through their sessions. Refresh token objects
  contain IDs and public attributes. Raw tokens and hashes stay private.
  [Management API OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json).
- Client and organization quotas override the corresponding tenant defaults.
  Applying quotas count issued client-credentials tokens in UTC hour and day
  windows. Quota headers describe only an authenticated client's applicable
  limits. With enforcement enabled (the default), a refusal returns
  `429 too_many_requests` and reset headers. Threshold warnings appear at
  60%, 80%, and 100% once per bucket window.
  [Fine-Grained M2M Token Quotas](https://auth0.com/docs/fine-grained-m2m-token-quotas).

| ID | Ruling |
|---|---|
| LR48-1 | Session revoke is in Plan 48. Device credentials and user-wide revoke access remain in Plan 38d. |
| LR48-2 | The absolute lifetime of a new rotating family starts when the token is converted. |
| LR48-3 | Conversion to a non-rotating token revokes all rotating families matching its tenant, client, user and audience. |
| LR48-4 | An offline refresh against an API that no longer allows offline access returns `invalid_grant` with local wording. |
| LR48-5 | The documented cap is 10 MRRT policies per client. The Auth0 configuration guide checked on 2026-11-18 provides this limit. |
| LR48-6 | An audience unavailable under the client's refresh token policies returns `invalid_request`. |
| LR48-7 | Authorization rejects combined `online_access` and `offline_access` as `invalid_request` before creating a login transaction. |
| LR48-8 | Online refresh tokens come from the authorization-code flow. Public clients must use DPoP. Management of these tokens goes through the session. |
| LR48-9 | Bulk revocation completes synchronously and returns `202`. |
| LR48-10 | `last_exchanged_at` records the last successful exchange. |
| LR48-11 | A refused request consumes no quota. |
| LR48-12 | Storage plugins without `refresh_tokens_ii.v1` retain Plan 17 rotation semantics and refuse writes for unsupported Plan 48 features. |
| LR48-13 | Plan 48 design §5.1 defines the DPoP algorithm, proof, nonce and replay policy. See [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449). |

| Observation | Local policy or open point |
|---|---|
| R1 | The former family head stays valid as a sibling after a successful overlap exchange until it is rotated or revoked. |
| R2 | A user grant without a recorded audience revokes the user's tokens for the client across audiences. |
| R3 | If an ephemeral session is used and the API's ephemeral-session flag is disabled, the response omits the online token and the `online_access` scope. |
| R4 | Resolved on 2026-11-18 from the public documentation. Requesting both offline and online access returns `invalid_request`. |
| R5 | Refresh token ASN fields are empty because zeroauthy has no ASN database. |
| R6 | Plan 48 exposes metadata for reading in Actions. Metadata writes use the Management API. |
| R7 | The local organization quota refusal description is `Organization quota exceeded`. |
| R8 | Quota warning descriptions use local wording. |

## D-0182 — Plan 39d Tier 2 social providers (2026-11-28)

**Status:** merged 2026-11-28 (PR #107).

**Authority:** [Plan 39d design](../superpowers/specs/2026-11-28-zeroauthy-social-tier2-design.md),
Auth0's Management OpenAPI (`ConnectionOptions*` for the Tier 2 strategies),
Auth0's social connection pages and each provider's public documentation,
cited per strategy in `internal/federation/inventory.json`
(`social_descriptors.strategies`, rows with `tier: 2`). No live provider or
Auth0 call was made.

**Maintainer rulings (2026-11-27/28):** fixture providers only; a strategy
whose provider retired its sign-in API is stored and refused at sign-in, as
LinkedIn versions 1 and 2 are; GitHub stays on its Plan 39c adapter; build
with general descriptor features plus one OAuth 1.0a descriptor mode.

| Ruling | Contract |
|---|---|
| LR39d-1 Free scope | Strategies whose only Auth0 option is `scope` request the operator's `scope` (at most 20 tokens of 1–128 printable characters without spaces or commas); absent, the base scopes. Returned on read as stored. |
| LR39d-2 Exact | `baseUrl` must be one of Exact's regional hosts (`start.exactonline.nl`, `.be`, `.co.uk`, `.com`, `.de`, `.fr`, `.es`). |
| LR39d-3 Retired | `fitbit` (legacy Web API off 2026-11-02) and `instagram` (Basic Display off 2024-12-04): created, stored, returned and exported normally; `/authorize` refuses with no upstream call. |
| LR39d-4 Evernote | OAuth 1.0a with HMAC-SHA1; the user ID is the access-token response's `edam_userId`; the empty `oauth_token_secret` Evernote returns is accepted for these descriptors only; no email. |
| LR39d-5 Token-response values | Profile maps may read the token response (`token:` paths); a profile URL may substitute a token-response value only when it matches `^[A-Za-z0-9._-]{1,128}$`, URL-escaped, into a fixed template. |
| LR39d-6 Email | Unchanged from LR39b-4; Tier 2 verifies emails only for Bitly (`is_verified`) and WordPress (`email_verified`). |

Observation points SD-1…7 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0180 — Plan 39b remaining social providers (2026-11-27)

**Status:** merged 2026-11-27 (PR #105). After review the maintainer kept
the local Google URN (SP-3) and connection-`client_id`-only Google audiences,
and on 2026-11-28 kept GitHub on its Plan 39c adapter (no descriptor port); Tier 2 is Plan 39d (D-0182). Record: [implementation record](../superpowers/2026-11-16-plan-39b-implementation-record.md).

**Authority:** [Plan 39b design](../superpowers/specs/2026-11-16-zeroauthy-social-providers-design.md),
Auth0's Management OpenAPI (`ConnectionOptions*` schemas), Auth0's social
connection pages and each provider's public developer documentation, cited
per strategy in `internal/federation/inventory.json` (`social_descriptors`)
and in each descriptor's `source`. Only public documentation was read; no
live Auth0 or provider call was made.

**Maintainer rulings (2026-11-27):** Tier 1 is built in the listed order
(facebook, linkedin, twitter, amazon, paypal, salesforce, yahoo, line,
dropbox, box, bitbucket, shopify); Tier 2 ships in a later plan; verification
uses local fixture providers only, with no live checks.

| Ruling | Contract |
|---|---|
| LR39b-1 | Providers Auth0 offers only through the Marketplace (Discord, Slack, Twitch, …) use the generic `oauth2` strategy; the docs give `fetchUserProfile` examples. |
| LR39b-2 Descriptors | Each Tier 1 strategy is a JSON descriptor (endpoints, client authentication, PKCE, scope table, profile map, email rule) run by one generic provider. Provider quirks are named Go hooks (Facebook `appsecret_proof`, Salesforce identity URL, Shopify shop, LINE ID-token email, LinkedIn versions). Google, Microsoft, Apple and GitHub keep their adapters. |
| LR39b-3 Scope | Effective scope = base scopes, then each true flag's scopes, then `freeform_scopes` where Auth0's OpenAPI lists that field for the strategy. An input `scope` must equal it as a set. Unknown flags are stored only. |
| LR39b-4 Email | `email_verified` is true only where the provider documents verified emails (Facebook) or returns a verification field (LinkedIn, PayPal, Salesforce, Yahoo, Dropbox, Bitbucket); false otherwise (Amazon, Box, LINE, Shopify, Twitter). Never linked by email. |
| LR39b-5 Identity | `identities[].user_id` is the raw provider ID; the public ID is `<strategy>|<id>`. A store plugin must declare the `social.v1` capability before these strategies are written. |
| LR39b-6 LinkedIn | `strategy_version` 3 (OpenID Connect, the default) is active through the userinfo endpoint. Versions 1 and 2 are stored but refused at login. |
| LR39b-7 Salesforce | The profile is read from the token response's identity URL only when it is https on the token endpoint's host. |
| LR39b-8 Shopify | The shop comes from `login_hint` (`<name>` or `<name>.myshopify.com`); a login without a valid shop is refused. The shop's endpoints are sealed in the attempt. The identity is the shop. |
| LR39b-9 OAuth 1.0a | HMAC-SHA1 by default, RSA-SHA1 when `signatureMethod` says so; PLAINTEXT refused. The request-token secret is sealed in the attempt; the callback's `oauth_token` must equal it and `oauth_verifier` is required. |
| LR39b-10 Twitter | `protocol` `oauth2` (default, S256 PKCE) or `oauth1`. OAuth 2.0 users have no email; OAuth 1.0a reads `include_email` (needs elevated access). |
| LR39b-11 Native | Google ID tokens are verified with Google's JWKS and `aud` must be the connection's `client_id` or one of the client's allowed native audiences. Facebook tokens are checked with `debug_token` for the connection's app. |

Observation points SP-1…9 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0181 — Plan 39c GitHub social connection (2026-11-18)

**Status:** implemented on `plan-39-github-social`; final review done, plan-branch CI pending.
The GitHub connection strategy and web login flow are implemented.
Plan-wide verification and CI status are tracked separately in the
[implementation record](../superpowers/2026-11-18-plan-39c-implementation-record.md).

**Authority:** [Plan 39c design](../superpowers/specs/2026-11-16-zeroauthy-github-connection-design.md),
Auth0's [GitHub connection page](https://auth0.com/docs/authenticate/identity-providers/social-identity-providers/github),
and GitHub's public documentation listed in the
[observation note](observations/github-connection.md). Only public documentation
was read; no live Auth0 or GitHub call was made. Auth0 documents none of the
email handling, `email_verified`, `scope` semantics or user ID format for GitHub
(read 2026-11-18); these are recorded as unavailable, not as confirmed.

| Ruling | Contract |
|---|---|
| Email required | Auth0 documents nothing, so when the connection's `email` option is on, a login is accepted only with a verified primary email from `/user/emails`, on first and on every later login. The public `/user` email is never used. With `email` off, no `/user/emails` call is made and users are created without an email. If Auth0 is later found to accept such users, this becomes a recorded deviation. |
| Imported `scope` | The flags are the only source of the requested scope. `scope` is returned on read as the effective scope, and an input `scope` is accepted only when it equals it as a set; anything else is a 400. Same rule as Google. |
| `profile: false` | Stored and round-tripped only. It adds no scope and does not stop profile attributes from syncing, because `GET /user` needs none and the subject comes from it. A local difference, listed in `docs/compatibility.md`. |
| No refresh | zeroauthy never requests `offline_access`. Expiring tokens are stored with `ExpiresAt` and are not refreshed (Plan 43). A token response without `refresh_token` clears the stored one. |
| OAuth app vs GitHub App | OAuth apps are the supported setup, and the scope flags apply to them. A GitHub App works for sign-in only (its `scope` carries no permissions, and `/user/emails` needs the app's Email addresses read permission). No new option. |
| GitHub Enterprise | Unsupported; endpoint and host overrides are rejected. Left for later. |
| Adapter, not descriptor | Plan 39c ships a dedicated Go adapter. Plan 39b decides on a port to its descriptor framework once that exists. |

The frozen contract is in `internal/federation/inventory.json`
(`strategies.github`, `provider_protocol.github`, `github_profile`): the
flag-to-scope table, the pinned `X-GitHub-Api-Version` (`2026-03-10`), the
rate-limit signals and the extra profile fields.

## D-0080: OIDC extras, back-channel logout and global revocation (Plan 41a)

**Contract frozen 2026-11-20; implementation in progress.** This entry records
intended behavior, not a passing certification or completed runtime. The
[spec](../superpowers/specs/2026-11-16-zeroauthy-oidc-extras-logout-design.md)
and [plan](../superpowers/plans/2026-11-16-zeroauthy-plan-41a-oidc-extras-logout.md)
reserve D-0080–0089. No live Auth0 tenant was observed by the implementer.

Sources rechecked: [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html),
[back-channel logout](https://auth0.com/docs/authenticate/login/logout/back-channel-logout),
[Universal Logout](https://auth0.com/docs/authenticate/login/logout/universal-logout),
[Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json),
[back-channel success schema](https://auth0.com/docs/tenant-logs/auth-logout-success/oidc-backchannel-logout-succeeded),
[Universal Logout success schema](https://auth0.com/docs/tenant-logs/auth-logout-success/universal-logout-succeeded).
The remaining protocol sources and observation gaps are enumerated in the spec.

| Local ruling | Contract |
|---|---|
| LR41a-1 | Front-channel logout is outside scope; confirmed by the maintainer. |
| LR41a-2 | Track Session Transfer Tokens separately; do not implement them here. |
| LR41a-3 | Emit profile claims only when the user or federated identity has the attribute. |
| LR41a-4 | Bound claims request JSON to 4096 UTF-8 bytes before decoding. |
| LR41a-5 | Process claims by default without widening consent. An explicit compatibility switch ignores it. |
| LR41a-6 | Support the multi-factor PAPE policy value; requesting it forces MFA, including inside SSO. |
| LR41a-7 | HS256 uses the client secret's UTF-8 bytes; secret_encoded remains ignored. Public and private-key-only clients cannot select it. |
| LR41a-8 | Compatibility resource profile aliases audience; conflicting values fail invalid_request, multiple resources fail invalid_target. |
| LR41a-9 | Guard logout delivery with the public HTTPS outbound policy, reject tenant hosts, never follow redirects. |
| LR41a-10 | Require redirect_uri by default. Opt-in fallback requires exactly one registered non-wildcard callback. |
| LR41a-11 | Accept undocumented initiators in configuration without emitting them. |
| LR41a-12 | Logout tokens carry sub and sid, with RS256 and logout+jwt by default. |
| LR41a-13 | Retry transient delivery failures for at most ten minutes, minting a fresh 120-second token for each attempt; no retries for 4xx or redirects. |
| LR41a-14 | Global revocation returns 204 for unknown subjects; resolve through the named connection identity index only. |
| LR41a-15 | Gate new client fields and non-RS256 ID token settings on oidc_logout.v1 for plugins. |
| LR41a-16 | Use the already pinned express-openid-connect test client; add no dependency. |

The three new server-wide switches default off and warn individually when on:
`ZEROAUTHY_COMPAT__NONCOMPLIANT_IGNORE_CLAIMS_PARAMETER`,
`ZEROAUTHY_COMPAT__NONCOMPLIANT_OPTIONAL_REDIRECT_URI`, and
`ZEROAUTHY_COMPAT__NONCOMPLIANT_LOGOUT_TOKEN_TYP_JWT`.
Invalid nonempty boolean values cause a startup configuration error.

**D-0063 amendment (maintainer ruling, 2026-11-19):** ID-token discovery will
list HS256, RS256 and PS256. Tenant JWKS still omit alg, so RS256 and PS256
use the same key. Supplied API signing secrets need at least 32 characters
on Management API and seed writes; existing shorter secrets keep signing.
These checks belong to Task 5; this contract does not claim they already run.

**Builder rulings:**

- The installed base has merged Plan 48, so logout metadata uses the actual
  session metadata rather than the spec's temporary empty-object fallback.
- The public log catalog uses `oidc_backchannel_logout_succeeded` and
  `oidc_backchannel_logout_failed`, plus `universal_logout_succeeded` and
  `universal_logout_failed`. Use those catalog names rather than inventing
  `sslo`/`fslo` aliases from the older plan. This preserves public Auth0
  schema parity; consumers expecting the plan's short names must use the
  catalog names. Enable their inventory entries when real emitters exist.
- Existing tenant setting schemas already accept oidc_logout,
  acr_values_supported and resource_parameter_profile. Keep stored-only
  descriptions until their runtime tasks land, then update them alongside
  the implementation. Marking them active at contract freeze would claim
  behavior before it exists.
- Preserve the repository's Go 1.26.11 minimum rather than downgrading to
  the plan's historical 1.26.10. Local verification toolchain is recorded
  in the implementation record.

L1–L14 are tracked in [the follow-ups](../superpowers/plan-1-followups.md).
The [conformance inventory](../superpowers/2026-11-16-plan-41a-conformance-check.md)
records the actual Implicit/Hybrid check. No new warning or skip is approved
by this contract.


Plan 41a implementation evidence for D-0080 / L13 (2026-11-20):
[Auth0 Universal Logout](https://auth0.com/docs/authenticate/login/logout/universal-logout)
links the [Okta endpoint authentication profile](https://developer.okta.com/docs/guides/oin-universal-logout-overview/).
That profile and [draft revision 06 §3.5](https://www.ietf.org/archive/id/draft-parecki-oauth-global-token-revocation-06.html#section-3.5)
require the exact revocation endpoint URL as the JWT audience, without query
or fragment. This corrects the design's tenant-issuer audience assumption.
The implementation accepts the connection endpoint only, checks the caller
subject against the configured upstream client ID, and keeps the specified
explicit token type and five-minute bound. It does not accept ordinary ID
tokens. The draft remains work in progress. Tenant-issuer audiences are
rejected; callers following the earlier design must update.

Discovery follow-up (2026-11-22, maintainer): discovery no longer lists
`global_token_revocation_endpoint` or its auth methods. The endpoint is per
connection, so its address is the template
`https://{tenant}/oauth/global-token-revocation/connection/{connectionName}`,
not a URL, and the OIDF suite (release-v5.3.3,
`CheckDiscEndpointAllEndpointsAreHttps`) refuses a discovery document with
one. Production began advertising it once the events decorator forwarded
the global revocation store (PR #83). The endpoint itself is unchanged;
callers configure it per connection, as Auth0's Universal Logout setup does.

Review follow-up (2026-11-21, maintainer): an upstream clock up to 60 seconds
ahead is tolerated for `iat`, `nbf` and the lifetime ceiling, so a fresh token
is not refused for minor skew; `exp` stays strict because the replay table
keeps each `jti` only until `exp`. `aud` may also be a one-element array
(RFC 7519 §4.1.3 allows arrays); arrays naming any other audience are refused
because such a token is also valid at another recipient. The Management API
refuses changing email and password in one update (as Auth0 does), so each
credential change notifies with exactly one initiator.

## D-0090: Dynamic Client Registration and Client ID Metadata Documents (Plan 41b)

**Contract frozen 2026-11-26.** The
[spec](../superpowers/specs/2026-11-16-zeroauthy-dynamic-client-registration-design.md)
and [plan](../superpowers/plans/2026-11-16-zeroauthy-plan-41b-dynamic-client-registration.md)
reserve D-0090–0099. No live Auth0 tenant was observed by the implementer.

Sources read 2026-11-26:
[Dynamic Client Registration](https://auth0.com/docs/get-started/applications/dynamic-client-registration),
[client grants, default permissions for third-party applications](https://auth0.com/docs/get-started/applications/application-access-to-apis-client-grants),
[configure third-party applications](https://auth0.com/docs/get-started/applications/third-party-applications/configure-third-party-applications),
[permissive mode](https://auth0.com/docs/get-started/applications/third-party-applications/permissive-mode),
[Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(SHA-256 `59b333c466a71ab769a67791d946a3618bb07e8be7dbdf51f4b26ba566f0bffe`:
`post_clients_cimd_preview`, `post_clients_cimd_register`, the client
`external_*` fields, `default_for` on client grants, the tenant settings),
[RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) and
[draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/).

| Local ruling | Contract |
|---|---|
| LR41b-1 | `external_metadata_status` (Early Access) is returned read-only: `available` after a good fetch, `unavailable` after a failed refresh; always `available` for clients an administrator registered, as the OpenAPI says. |
| LR41b-2 | Open registration only: no initial access tokens, software statements or RFC 7592 configuration endpoints. |
| LR41b-3 | CIMD fetches use the federation outbound policy: HTTPS only, public addresses checked at every dial, no proxy, 10 s, at most 64 KiB, and no redirects at all (stricter than the spec's same-origin redirects: the federation transport refuses every redirect, and the draft lets a server refuse them). |
| LR41b-4 | Default third-party permissions are Auth0's client grants with `default_for: third_party_clients` (R41-8, documented since the spec was written), not the spec's proposed tenant setting. Such a grant has no `client_id`, applies to every third-party client without its own grant for the same API and subject type, and is refused for system APIs. Per-client grants take precedence. |
| LR41b-5 | `external_client_id` is at most 200 characters, as the OpenAPI now says (the spec read 120). |
| LR41b-6 | A CIMD client also has an internal `client_id` (`tpc_` and 22 letters and digits, as DCR clients). Flows accept the URL wherever a `client_id` is read (`/authorize`, `/oauth/par`, `/oauth/token`, `/oauth/revoke`); the ID token's `aud` is the URL the client presented. Access tokens, refresh tokens, grants and logs name the internal ID. |
| LR41b-7 | `client_id_metadata_document_dynamic_registration_supported` is stored as given but has effect only with `client_id_metadata_document_supported`, as the OpenAPI describes it ("requires"). |
| LR41b-8 | DCR and CIMD clients are third party with every D-0025 rule. DCR clients take the tenant's `dynamic_client_registration_security_mode` (`strict` when unset); CIMD clients are always `strict`. |
| LR41b-9 | A registration writes a server log line with the new client ID (never the secret); no tenant log event is emitted, because Auth0 documents none (R41-6). |
| LR41b-10 | The origins of a DCR or CIMD client's `http`/`https` redirect URIs become its `allowed_origins`, so a browser application can call `/oauth/token`: Auth0 allows an application's callback URLs for CORS by default. Other clients are unchanged. |
| LR41b-11 | The OIDF Dynamic OP profile is not run: it registers clients with `private_key_jwt` and needs `request_uri` and sector identifiers, which Auth0's open registration does not offer. |

`/oidc/register`:

- Off: `404` (R41-2). Rate limit: 5 requests per second per tenant, `429`.
- `client_name` 1–255, default `My App` (R41-3). `redirect_uris` 1–20,
  absolute; HTTPS, or `http` on a loopback host, or a private-use scheme;
  otherwise `400 invalid_redirect_uri`. `response_types` other than `code`,
  `token_endpoint_auth_method` other than `none` and `client_secret_post`, and
  malformed members are `400 invalid_client_metadata`. Requested grant types
  outside `authorization_code` and `refresh_token` are dropped from the
  answer; none requested means both.
- `logo_uri`, `client_uri`, `policy_uri`, `tos_uri`, `contacts` and other
  metadata are accepted and ignored (R41-4), as `logo_uri` already is on
  `POST /api/v2/clients`. Requested grant types with none allowed left give
  `authorization_code`. Redirect URIs never contain a wildcard.
- `app_type` is `spa` for `none` and `regular_web` for `client_secret_post`
  (R41-5). `external_metadata_type: dcr`, `external_metadata_created_by: client`.
  The answer has `client_secret_expires_at: 0` and `Cache-Control: no-store`.

CIMD:

- A document is valid when its `client_id` equals its URL exactly, it is a
  JSON object, `redirect_uris` is a non-empty list of valid callbacks,
  `token_endpoint_auth_method` is absent, `none` or `private_key_jwt`, it has
  no `client_secret` or `client_secret_expires_at`, and `jwks` and `jwks_uri`
  are not both present. `private_key_jwt` needs keys from `jwks` or
  `jwks_uri`; `jwks_uri` follows the same outbound policy.
- Mapping: `client_name` → `name` (default: the URL's host), `redirect_uris`
  → `callbacks`, `logo_uri` (reported in `mapped_fields`, not stored, with a
  warning), `grant_types` ∩ {`authorization_code`,
  `refresh_token`}, `token_endpoint_auth_method` (default `none`), `app_type`
  `spa` for `none` and `regular_web` for `private_key_jwt`; keys (RSA, 2048
  to 4096 bits, at most 10, no private members) become `public_key`
  credentials (kid from the key or its RFC 7638 thumbprint).
- The URL is `https`, at most 200 characters, with a path other than `/`,
  and without a fragment, credentials or dot segments. The answer must be
  `200` with `application/json`.
- Dynamic registration from an unknown URL at the authorization server is
  limited like `/oidc/register`: 5 per second per tenant, beyond which the
  request is `invalid_client`.
- Cache: `Cache-Control: max-age` bounded to 5 minutes–24 hours (5 minutes
  without one). A failed refresh keeps the cached document until 24 hours
  after its last good fetch, then the client is `invalid_client` (R41-7).
- `/clients/cimd/register` on a URL whose client a user's flow created
  (`external_metadata_created_by: client`, a "dynamically registered client"
  in Auth0's words) is `409`. Two concurrent registrations of one URL make
  one client: the losing create updates it. An unreachable or invalid
  document is `400` with the cause or the violations, and changes nothing.
- A CIMD client holds at most 10 credentials (the JWKS limit), not the
  Management API's 2; a register or refetch replaces them, so edits through
  the credential routes last only until then.

Observation points R41-1…8 are listed in
[plan 1 follow-ups](../superpowers/plan-1-followups.md#plan-41b-observation-points).

## D-0130: SAML 2.0 identity provider and service provider (Plan 37a)

**Contract frozen 2026-11-21; implemented 2026-11-22 (local verification;
plan-branch CI and maintainer approval pending).** Operator guide:
[SAML](../saml.md). The
[spec](../superpowers/specs/2026-11-16-zeroauthy-saml-design.md) and
[plan](../superpowers/plans/2026-11-16-zeroauthy-plan-37a-saml.md) reserve
D-0130–0139. No live Auth0 tenant was observed by the implementer.

**Maintainer rulings (2026-11-21, spec §9):**

1. XML signatures: `russellhaering/goxmldsig` v1.6.1 (Apache-2.0) and
   `beevik/etree` v1.8.1 (BSD-2-Clause) are vendored into
   `internal/third_party` with their licences and `NOTICE` entries. No Go
   module is added. goxmldsig's `clockwork` dependency is replaced by a
   plain clock function; upstream tests (testify) are not vendored, and
   the test-only `RandomKeyStoreForTest` helper (a 1024-bit key) is removed.
2. E2E: `@node-saml/node-saml` as the third-party service provider and
   `samlify` as the third-party identity provider, pinned exactly in
   `tests/e2e`.
3. RSA-SHA1 signatures, SHA-1 digests and RSA-1_5 key transport are used
   only when a connection or add-on selects them explicitly; defaults are
   RSA-SHA256, SHA-256 and RSA-OAEP.

Sources: [Auth0 as SAML IdP](https://auth0.com/docs/authenticate/single-sign-on/outbound-single-sign-on/configure-auth0-saml-identity-provider),
[customize SAML assertions](https://auth0.com/docs/authenticate/protocols/saml/saml-configuration/customize-saml-assertions),
[SAML connections](https://auth0.com/docs/authenticate/identity-providers/enterprise-identity-providers/saml),
[Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json),
OASIS SAML 2.0 Core, Bindings, Profiles and Metadata, XML Signature 1.1,
Exclusive XML Canonicalization 1.0, XML Encryption 1.1.

**`node-samlp` defaults** (MIT, `auth0/node-samlp` at
`fb81faf3a3df959cd464172589510db173472322`, read 2026-11-21; studied, not
copied):

| Default | Value | Source |
|---|---|---|
| Assertion lifetime | 3600 s | `lib/samlp.js` (`lifetimeInSeconds \|\| 3600`) |
| Signature algorithm | `rsa-sha256` | `lib/samlp.js` (`signatureAlgorithm \|\| 'rsa-sha256'`) |
| Digest algorithm | `sha256` | `lib/samlp.js` (`digestAlgorithm \|\| 'sha256'`) |
| Audience when unset | the AuthnRequest `Issuer` | `lib/samlp.js` (issuer XPath into `audience`) |
| RelayState | echoed from the request (query or body) | `lib/samlp.js` |
| Claim namespaces | `…/ws/2005/05/identity/claims/{nameidentifier,emailaddress,name,givenname,surname,upn}`, `http://schemas.xmlsoap.org/claims/Group` | `lib/claims/PassportProfileMapper.js` |
| NameID fallback order | nameidentifier, name, email claim | `lib/claims/PassportProfileMapper.js` |

The Auth0 documentation's own defaults take precedence where they differ:
NameID probes are nameidentifier, emailaddress, name (customize SAML
assertions); profile fields map `user_id`→nameidentifier, `email`→emailaddress,
`name`→name, `given_name`→givenname, `family_name`→surname, `upn`→upn,
`groups`→Group.

| Local ruling | Contract |
|---|---|
| LR37a-1 | No artifact binding, SOAP back channel or ECP. |
| LR37a-2 | `api.samlResponse.*` setters are built in this plan. |
| LR37a-3 | 2 minutes of clock skew; each assertion ID is single use for its validity window, shared by replicas. |
| LR37a-4 | The add-on's `signingCert` is the service provider's certificate (Auth0's OpenAPI meaning): when set, AuthnRequests must be signed with its key. The IdP always signs with the tenant signing key unless an Action selects another key. |
| LR37a-5 | Add-on keys other than `samlp` are refused (`400`) until a plan implements them. |
| LR37a-6 | `global_token_revocation_jwt_iss`/`_sub` on `samlp` connections are validated and stored only; global token revocation for SAML connections is a follow-up. |

Implementation rulings (recorded in the
[implementation record](../superpowers/2026-11-16-plan-37a-implementation-record.md)):

| Local ruling | Contract |
|---|---|
| LR37a-7 | The IdP ACS must equal a client callback or the add-on `recipient` exactly; no wildcards. |
| LR37a-8 | The SP issuer is not checked against a registry; the audience is the add-on `audience` or the request `Issuer` (node-samlp). A request `Destination`, when present, must equal the endpoint. |
| LR37a-9 | `signResponse: true` signs the Response instead of the Assertion. |
| LR37a-10 | Errors after ACS validation return a signed SAML error Response (`AuthnFailed` or `Responder`). |
| LR37a-11 | Metadata reaches assertions only through explicit dotted `app_metadata.`/`user_metadata.` mappings. |
| LR37a-12 | IdP single logout propagates to participants with `logout.callback` and `slo_enabled` not false; a request not matching the browser session ends nothing (`Requester`). Chain state is a sealed browser cookie. |
| LR37a-13 | Default IdP issuer `urn:{tenant host}` (S37-6). |
| LR37a-14 | Pinned IdP certificates are trusted regardless of validity dates; thumbprint trust accepts the KeyInfo certificate whose SHA-1/SHA-384 thumbprint is pinned. |
| LR37a-15 | `options.signing_key.key` and `options.decryptionKey.key` are refused; SP keys are Plan 36 connection keys. |
| LR37a-16 | SP `LogoutRequest`s/`LogoutResponse`s are always signed; IdP-initiated `LogoutRequest`s must be signed. SP-side logout ends the session through the session manager (back-channel initiator `rp-logout`). |
| LR37a-17 | HTTP-Redirect `AuthnRequest`s are always deflated; `deflate: false` is stored only. Inbound non-deflated Redirect payloads are accepted when plainly XML. |
| LR37a-18 | `email_verified` is false unless `fieldsMap` maps it to a true attribute. |
| LR37a-19 | `metadataUrl` is fetched outside the store transaction on create and when `options` are written; an options write without `signingCert` takes the metadata's current certificate (S37-11). `options.debug` is stored only. |
| LR37a-20 | AES-CBC data encryption is accepted with one uniform decryption error, and the assertion signature is checked after decryption. |
| LR37a-21 | A signed assertion without an `AuthnStatement` is accepted as a service provider (S37-15). Auth0 documents no behaviour and OIDC does not apply, so the shipped behaviour stands (maintainer, 2026-11-22). SAML Profiles §4.1.4.2 requires one; refusing it is a one-line check in `samlcore` if anyone asks. |

Observation points S37-1…S37-16 are listed in
[plan-1-followups.md](../superpowers/plan-1-followups.md#plan-37a-observation-points).

## D-0140: WS-Federation identity provider and ADFS connections (Plan 37b)

**Contract frozen and implemented 2026-11-22 (local verification;
plan-branch CI and maintainer approval pending).** Operator guide:
[WS-Federation](../ws-federation.md). The
[spec](../superpowers/specs/2026-11-16-zeroauthy-ws-federation-design.md) and
[plan](../superpowers/plans/2026-11-16-zeroauthy-plan-37b-ws-federation.md)
reserve D-0140–0149. No live Auth0 tenant was observed by the implementer.
The XML core, signature policy (RSA-SHA1 and SHA-1 only when selected
explicitly) and replay store are Plan 37a's (D-0130).

Sources: [WS-Fed protocol](https://auth0.com/docs/authenticate/protocols/ws-fed-protocol),
[Configure WS-Fed applications](https://auth0.com/docs/get-started/applications/configure-ws-fed-applications),
[ADFS connections](https://auth0.com/docs/authenticate/identity-providers/enterprise-identity-providers/adfs),
[Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(`ClientAddonWSFed`, `client_aliases`, `form_template`,
`ConnectionOptionsADFS`, read 2026-11-22), OASIS WS-Federation 1.2 (passive
requestor profile), SAML 1.1.

What the Auth0 documentation fixes: the endpoint `/wsfed/{client_id}`, the
metadata URL `/wsfed/FederationMetadata/2007-06/FederationMetadata.xml`, the
parameters `wa` (`wsignin1.0`, `wsignout1.0`), `wreply`, `wctx`, `whr`
(connection) and `wfresh=0` (re-authenticate), the add-on's "Application
Callback URL" (a callback) and "Realm" (`client_aliases`), claim
customisation only through `api.samlResponse` in a post-login Action with
the `…/ws/2005/05/identity/claims/*` claim types, and for ADFS the
callback `https://{domain}/login/callback`, the relying party identifier
`urn:auth0:…`, metadata from a URL (checked daily) or a file (at most
128 KB), and claim types email, name, name ID (UPN), given name and surname.
Entra ID's `use_wsfed` is not documented for new connections (W1): it stays
refused.

**`node-wsfed` defaults** (MIT, `auth0/node-wsfed` at
`3bd751a1749d8746b981ce0e8daabe9eaec654b0`, archived November 2026; and
its SAML 1.1 template in `auth0/node-saml`; read 2026-11-22, studied, not
copied):

| Default | Value | Source |
|---|---|---|
| Token | SAML 1.1 assertion (`MajorVersion="1" MinorVersion="1"`), bearer confirmation, `AuthenticationMethod` `urn:oasis:names:tc:SAML:1.0:am:password`, NameIdentifier format `urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified` | `node-saml` `lib/saml11.template`, `lib/saml11.js` |
| Lifetime | 8 hours (28800 s) | `lib/wsfed.js` |
| Signature, digest | `rsa-sha256`, `sha256`; enveloped signature over the Assertion (`AssertionID`), exclusive c14n | `lib/wsfed.js`, `node-saml` `lib/saml11.js` |
| Audience | `wtrealm`, else `wreply`; values without `http:`, `https:` or `urn:` get `urn:` prepended | `lib/wsfed.js` |
| Response | `<t:RequestSecurityTokenResponse Context="{wctx}" xmlns:t="http://schemas.xmlsoap.org/ws/2005/02/trust"><t:RequestedSecurityToken>{assertion}</t:RequestedSecurityToken></t:RequestSecurityTokenResponse>` posted by an auto-submitting form with `wa=wsignin1.0`, `wresult`, `wctx` | `lib/wsfed.js`, `templates/form.ejs` |
| Attributes | the claim type split at its last `/` into `AttributeNamespace` and `AttributeName` | `node-saml` `lib/saml11.js` |
| Metadata | `EntityDescriptor` with a `RoleDescriptor` of type `fed:SecurityTokenServiceType` (`protocolSupportEnumeration` `http://docs.oasis-open.org/wsfed/federation/200706`), signing `KeyDescriptor`, `fed:TokenTypesOffered` (SAML 2.0 and 1.0), `fed:ClaimTypesOffered` (emailaddress, givenname, name, surname, nameidentifier, all optional), `fed:PassiveRequestorEndpoint` | `templates/metadata.ejs`, `lib/metadata.js` |
| Sign-out | not implemented by the library | `lib/index.js` |

| Local ruling | Contract |
|---|---|
| LR37b-1 | No WS-Trust active endpoints (`/trust/13/usernamemixed`). |
| LR37b-2 | No JWT tokens in WS-Fed (`node-wsfed` `jwt` mode is undocumented by Auth0). |
| LR37b-3 | `client_aliases` are unique per tenant; a write that reuses another application's alias is refused with `409`. `wtrealm` resolves to exactly one application (its client ID or alias). |
| LR37b-4 | `addons.wsfed` enables the add-on; its own properties are stored and returned unchanged (at most 4 KiB) and have no effect, as Auth0 keeps the configuration in `callbacks` and `client_aliases`. Both `samlp` and `wsfed` may be enabled; each endpoint uses its own add-on (Auth0 calls the combination unsupported). |
| LR37b-5 | `form_template` is stored and returned only; zeroauthy always posts with its own form. |
| LR37b-6 | ADFS `upstream_params` is stored only. |

Implementation rulings (recorded in the
[implementation record](../superpowers/2026-11-22-plan-37b-implementation-record.md)):

| Local ruling | Contract |
|---|---|
| LR37b-7 | ADFS user ID: the `user_id_attribute` claim, else the subject NameIdentifier, else the `nameidentifier`, `upn` or `emailaddress` claim (W3). |
| LR37b-8 | A WS-Fed sign-in that cannot complete ends at an error page; nothing is posted to the relying party (WS-Fed has no error token). |
| LR37b-9 | `wsignout1.0` is `/v2/logout` for the application (`wreply` must be an allowed logout URL); `wsignoutcleanup1.0` ends the session and shows the signed-out page. No front-channel sign-out of other relying parties and no WS-Fed session participants. |
| LR37b-10 | Logout of a session from an `adfs` connection redirects to the IdP's `wa=wsignout1.0` with `wreply` = `returnTo`. |
| LR37b-11 | `wreply` follows the `redirect_uri` callback rules (wildcard subdomains), http or https only; absent, the first callback. On `/wsfed/{client_id}`, a `wtrealm` must be the client ID or an alias. The audience is `wtrealm`, else `wreply`, `urn:`-prefixed as node-wsfed does. |
| LR37b-12 | WS-Fed tokens use the SAML profile mapper with the add-on defaults and `api.samlResponse` effects; `setRelayState` has no effect. |
| LR37b-13 | ADFS trust is by thumbprint (`thumbprints` ∪ `prev_thumbprints`, `thumbprints_sha384`); SHA-1 signatures are refused. `adfs_server` is fetched on create and on options writes (no daily refresh). The sign-in endpoint may be an intranet host (a browser redirect); `adfs_server` must be public HTTPS (a server-side fetch). |
| LR37b-14 | No unsolicited (IdP-initiated) WS-Fed login: `wctx` must name the browser's login attempt. |

Observation points W1–W5 (spec §4) and later W-n are listed in
[plan-1-followups.md](../superpowers/plan-1-followups.md#plan-37b-observation-points).

## D-0150: Inbound SCIM, directory groups, self-service SSO and directory provisioning (Plan 37c)

**Phase A contract frozen 2026-11-22; Phase B and Phase C contracts frozen 2026-11-23**
(self-service profiles, custom text, SSO tickets and connection profiles,
imported from the Management OpenAPI with Auth0's schemas; the one
lookahead pattern, `ConnectionNamePrefixTemplate`, is restated for RE2;
Phase C's directory provisioning operations likewise). The
[spec](../superpowers/specs/2026-11-16-zeroauthy-scim-self-service-design.md) and
[plan](../superpowers/plans/2026-11-16-zeroauthy-plan-37c-scim-self-service.md)
reserve D-0150–0159. No live Auth0 tenant was observed by the implementer.

**Maintainer rulings (2026-11-22, spec §10):** phases ship in the order
A (SCIM and groups) → B (self-service SSO) → C (directory provisioning);
Phase C ships with fixture coverage of the Google Directory API only, and a
live check is an observation point.

Sources: [Configure inbound SCIM](https://auth0.com/docs/authenticate/protocols/scim/configure-inbound-scim),
[Inbound SCIM for SAML and OpenID](https://auth0.com/docs/authenticate/protocols/scim/configure-inbound-scim-for-identity-providers-using-saml-or-openid),
[Manage inbound SCIM with the Management API](https://auth0.com/docs/authenticate/protocols/scim/manage-an-inbound-scim-deployment-with-the-management-api),
[Assign roles to groups](https://auth0.com/docs/manage-users/access-control/configure-core-rbac/rbac-users/assign-roles-to-groups),
[Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(read 2026-11-22), RFC 7643 and RFC 7644.

What the Auth0 documentation fixes: SCIM for `samlp`, `oidc`, `okta` and
`waad` connections (Google Workspace uses directory sync); Users POST, GET,
PUT, PATCH, search (`eq`, `and`, `or`) and DELETE, Groups POST, GET, PUT,
PATCH, search (`eq`) and DELETE; token scopes
`get|post|put|patch|delete:users|groups`; at most two active tokens; a
minimum lifetime of 900 seconds or no expiry; SCIM `id` is the `user_id`,
`id` and `meta` cannot be mapped and `password` is unusable; only root
profile attributes are searchable; `active` is the inverse of `blocked`, and
deactivation ends sessions, revokes refresh tokens and triggers back-channel
logout; group `displayName` is unique per connection and only `user`
members are supported; group roles are inherited by members at login, and
organization members inherit organization roles of their groups. The OpenAPI
fixes the Management operations, scopes, group IDs (`grp_` + 14–22 base58),
names (1–128 printable ASCII) and response shapes.

| Local ruling | Contract |
|---|---|
| LR37c-1 | `user_attribute_profile_id` is stored only (user attribute profiles are Early Access). |
| LR37c-2 | The SCIM routes (`api/scim.yaml`) are routed by hand in `internal/scim`, not generated: SCIM uses `application/scim+json`, RFC 7644 errors and filters; a route test keeps them in step with the contract. |
| LR37c-3 | The SCIM base is `https://{tenant host}/scim/v2/connections/{connection_id}` (Q3; Auth0 shows the URL only in its Dashboard). |
| LR37c-4 | `POST .../scim-configuration` with an empty body takes the default mapping and `user_id_attribute` `externalId` (the Okta and OpenID instructions rely on `externalId`). |
| LR37c-5 | `/organizations/{id}/roles/{role_id}/groups` (Early Access) is not implemented; `organization groups` are the groups of the organization's enabled connections. |
| LR37c-6 | SCIM discovery (`ServiceProviderConfig`, `ResourceTypes`, `Schemas`) needs a valid token of the connection, so SCIM-enabled connections cannot be enumerated. |
| LR37c-7 | Group roles enter tokens through the one authorization snapshot every token path uses: tenant group roles always, organization group roles only in that organization and only for groups of connections enabled on it (400 otherwise). Organization effective roles list only organization roles, with the `group` source (Q14). |
| LR37c-8 | A second SCIM configuration answers 400 with "already exists" (the Deploy CLI 9.1.0 `scimHandler` matches that message); group-list cursors are offsets (Q15); `hasGroupMembership` matches any listed group by name or ID (Q13). |
| LR37c-10 | Self-service storage is scim.v1 capability version 2 over the same plugin RPC; request bodies are validated against Auth0's schemas in the embedded contract at runtime (kin-openapi). |
| LR37c-11 | `allowed_strategies`: `samlp`, `oidc`, `okta`, `waad`, `adfs` (Q7); ticket lifetime default and maximum 432000 s (Q8, from the OpenAPI); ticket link `https://{host}/self-service/connections-flow?ticket=` (Q2); revocation takes the token; built-in connection profile templates `cpt_sso` and `cpt_scim` (Q10). |
| LR37c-12 | The assistant writes through the Management handlers as `self-service-assistant` with six scopes; the ticket binds the one connection it creates and later steps change only that one; domain aliases only from `pending_domains` (domain verification otherwise: Q9); Entra ID single directory only. |
| LR37c-13 | The test sign-in is an ordinary login through the ticket's first application (no side-effect-free test mode); revisit with the maintainer. |
| LR37c-14 | `google-apps` (Phase C) is OpenID Connect with Google: a login succeeds only when the verified ID token's `hd` equals `options.domain` and `email_verified` is true (the email suffix and the `hd` request parameter prove nothing). `user_id` is `google-apps\|{lowercase email}` (Auth0's default) or the Google subject with `map_user_id_to_id`; both settings are immutable. Auth0's `admin_access_token`, `admin_refresh_token` and `admin_access_token_expiresin` are refused, `ext_*` flags are stored only, `allow_setting_login_scopes` and `handle_login_from_social` must be false. |
| LR37c-15 | The Directory API grant comes from an administrator consent on the tenant host: an operator gets a sealed 15-minute link from `POST /api/system/tenants/{tenant}/connections/{id}/directory-provisioning/consent`; the administrator approves offline read-only Directory API scopes; the callback `https://{host}/directory-provisioning/callback` (registered on the Google OAuth client) checks the sealed attempt cookie, state, PKCE, nonce and `hd`, and keeps the refresh token, sealed to tenant and connection, only after a Directory API call proves administrator access. Auth0 runs this step from its Dashboard. Storage is `scim.v1` capability version 3 (migration 0048). |
| LR37c-16 | Synchronization lists the domain's users (and all or selected groups with their user members), creates and updates users with the configured mapping (default `email`←`primaryEmail`, `name`←`name.fullName`, `given_name`←`name.givenName`, `family_name`←`name.familyName`, `picture`←`thumbnailPhotoUrl`), blocks suspended, archived and removed users (sessions, refresh tokens, back-channel logout) and lifts only blocks it set; groups of a `google-apps` connection belong to synchronization. Runs on demand and every 40 minutes when automatic; `last_synchronization_status` is `success` or `failed` with a fixed error text. |
| LR37c-9 | A path-less PATCH value key that parses as an attribute path (`name.givenName`, URN-qualified extension attributes, as Entra ID sends) is set at that path. |

Observation points Q1–Q19 (spec §9 and implementation) are listed in
[plan-1-followups.md](../superpowers/plan-1-followups.md#plan-37c-observation-points).

## D-0160: AD/LDAP connections through the AD/LDAP Connector (Plan 38a)

**Contract frozen and implemented 2026-11-23; merged with maintainer
approval after green plan-branch CI.** Operator guide:
[AD/LDAP](../ad-ldap.md). The
[spec](../superpowers/specs/2026-11-16-zeroauthy-ad-ldap-design.md) and
[plan](../superpowers/plans/2026-11-16-zeroauthy-plan-38a-ad-ldap.md)
reserve D-0160–0169. Maintainer rulings (2026-11-22): zeroauthy speaks the
connector protocol (no native LDAP bind); the E2E suite runs the pinned
connector release against its own mock LDAP server; replicas forward hub
requests over internal HTTPS. No live Auth0 tenant was observed by the
implementer.

Sources: [AD/LDAP connections](https://auth0.com/docs/authenticate/identity-providers/enterprise-identity-providers/active-directory-ldap),
[Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(`ConnectionOptionsAD`, `ConnectionProvisioningTicketUrl`, `get_status`
with the 404 message `not connected to any node`, read 2026-11-22), and
`auth0/ad-ldap-connector` (MIT) v8.0.5 at
`474ff00e0cb687fdc9d70acd84588c07d4e90519` (2026-11-11), read 2026-11-23,
studied, not copied.

**Wire protocol** (every message confirmed by the E2E suite running the
real connector):

| Step | Message | Source |
|---|---|---|
| Ticket information | `GET {ticket}/info` → JSON with `adHub` (required, else "Wrong ticket url"), `connectionName`, `connectionDomain`, `certAuth`, `kerberos`, `realm.name`, `realm.postTokenUrl`; 404 means "Does this connection still exist?" | `lib/provisioningTicket.js`, `server.js` 100–113 |
| Registration | `POST {ticket}` JSON `{certs: [base64 DER], signInEndpoint: "{SERVER_URL}/wsfed", agentMode, agentVersion}`; the response's `signingKey` becomes `TENANT_SIGNING_KEY` | `lib/configureConnection.js`, `server.js` 124–131 |
| Both run at every connector start | the ticket is therefore reusable, not single-use (LR38a-4) | `server.js` `startup` |
| Latency test | after connecting, `GET https://{ticket host}/test` ten times; the connector exits unless each answers 2xx (found by the E2E suite) | `latency_test.js`, `server.js` 146 |
| CA certificates | the connector replaces Node's CA list with the system store or `SSL_CA_PATH` (a directory of `.pem`/`.crt`/`.cer`), so a private CA goes there, not in `NODE_EXTRA_CA_CERTS` | `lib/add_certs.js` |
| Hub | WebSocket to `adHub` (`http` → `ws`), frames are JSON `{n, p}`; unparseable frames are ignored | `ws_validator.js` 17, 45–99 |
| Connector authentication | `{n:"authenticate", p:{jwt}}`, RS256 with the connector's private key, claims `iss` = connection name, `aud` = realm name, `exp` = 1 minute, no other claims | `ws_validator.js` 347–358 |
| Answer | `authenticated` (the connector starts pinging every 5 s, 4 s pong timeout, reconnects after 5 misses) or `authentication_failure` (the connector exits) | `ws_validator.js` 56–81, 104–133 |
| Requests | `authenticate_user`, `search_users`, `list_groups`, `change_password` (only with the connector's `ENABLE_WRITE_BACK`), each `{jwt}` HS256 with the signing key, claims `pid`, `username`, `password`, `escaped`, `search`, `limit`; a token that fails verification is dropped without reply | `ws_validator.js` 142–345 |
| Replies | `{pid}_result`, `{pid}_search_users_result`, `{pid}_list_groups_result`, `{pid}_change_password_result` with `{profile}` or `{err, profile?}`; `err` is the serialized error (`name`, `message`) | same |
| Error classes | `WrongUsername`, `WrongPassword`, `AccountDisabled`, `AccountExpired`, `AccountLocked`, `PasswordExpired`, `PasswordChangeRequired` (the last two succeed when the connector allows them), `InsufficientAccessRightsError`, `PasswordComplexityError`; anything else is unexpected and the connector exits after replying | `lib/errors/*`, `lib/users.js` `getDetailedError` |
| Profile | default mapping: `id` (objectGUID, uid or cn), `displayName`, `name.familyName`, `name.givenName`, `nickname`, `groups`, `emails[{value}]`, plus `dn`, `sAMAccountName`, `userPrincipalName`, `department`, `organizationUnits` and other directory attributes; customers may replace the mapper | `lib/defaultProfileMapping.js`, `lib/users.js` `enrichProfile` |
| Kerberos | the connector's `GET /wsfed` signs a WS-Fed token (issuer `connectionDomain`, audience the realm) and posts it to `realm.postTokenUrl`, accepting a `wreply` only when it equals that URL | `endpoints.js`, `lib/wsfederation-responses.js` |

**Local rulings:**

| ID | Ruling |
|---|---|
| LR38a-1 | No zeroauthy-side credential cache; `disable_cache` is stored and returned. |
| LR38a-2 | The hub requires TLS: a TLS listener, or a proxy trusted with `server.trust_proxy_headers` that sends `X-Forwarded-Proto: https`; there is no development exemption (tests use TLS servers). |
| LR38a-3 | Replica-to-replica forwarding over HTTPS (`server.replica_url`, `server.replica_ca_file`), signed with an HMAC key derived from the connection's signing key (sealed by the master key), with a one-minute window and single-use nonces; the receiver answers from its own sockets only. |
| LR38a-4 | One provisioning ticket per connection, created with it, sealed in the store and returned as `provisioning_ticket_url`. It stays valid for the connection's life because the connector reads and posts it at every start (the spec's single-use ticket would break connector restarts). Auth0's own connector behaves the same way, so this follows Auth0 and touches no OIDC behavior; the deviation from the written spec was accepted by the maintainer (2026-11-23). |
| LR38a-5 | A registration adds the connector's certificate to `certs`, keeping the two most recent (the OpenAPI maximum); sockets authenticated with an evicted certificate are closed. The signing key is generated once per connection and returned to every registration, so several connectors can serve one connection. |
| LR38a-6 | Connector-managed options (`agentIP`, `agentMode`, `agentVersion`, `signInEndpoint`, `certs`, `thumbprints`, `thumbprints_sha384`) sent through the Management API are ignored and the stored values kept, so Deploy CLI exports round-trip. |
| LR38a-7 | Hub tokens must verify against a stored certificate, carry the connection's name as `iss`, the realm `urn:auth0:{tenant}:{connection}` as `aud`, and an `exp` at most 5 minutes ahead; a token is accepted once. |
| LR38a-8 | User ID `ad\|{connection}\|{profile.id}`. `displayName` → `name`, `name.givenName` → `given_name`, `name.familyName` → `family_name`, `nickname`, the first `emails` value → `email` (verified only when the profile says `email_verified: true`); `groups` and the other directory attributes are kept as identity profile data. |
| LR38a-9 | Error mapping: `WrongUsername`, `WrongPassword` → wrong credentials; `AccountDisabled`, `AccountExpired`, `AccountLocked` → user blocked; `PasswordExpired`, `PasswordChangeRequired` → password change required; anything else, a timeout or no connector online → the connection is not available. Nothing falls back. |
| LR38a-10 | Kerberos redirects only on the host the ticket names (the connector accepts one `postTokenUrl`); elsewhere the username/password form is shown. |
| LR38a-11 | Requests time out after 10 s; at most 64 are in flight per connection. |
| LR38a-12 | Directory passwords change through `PATCH /api/v2/users/{id}` (password alone) and the connector's `change_password` (it needs `ENABLE_WRITE_BACK`); the hosted forgot-password flow is not offered for `ad` connections, whose passwords live in the directory. The sign-in name is kept as identity provider data `ad_username` for it. Final, not a follow-up (maintainer, 2026-11-23): the directory owns the password, and resets outside it are left to the directory's administrators. |
| LR38a-13 | `groups` and the connector profile's other attributes are identity provider data (`identities[].profileData`), not root attributes (D38-4). |
| LR38a-14 | A connector socket silent for 30 s is closed (the connector pings every 5 s); session rows are refreshed every 30 s and count as online for 90 s. |

## D-0210: My Account API — authentication methods and factors (Plan 42a)

**Contract frozen and implemented 2026-11-25 (local verification;
plan-branch CI and maintainer approval pending).** Operator guide:
[My Account API](../my-account-api.md). Contract:
[`api/myaccount.yaml`](../../api/myaccount.yaml). The
[spec](../superpowers/specs/2026-11-16-zeroauthy-my-account-api-design.md)
and [plan](../superpowers/plans/2026-11-16-zeroauthy-plan-42a-my-account-api.md)
reserve D-0210–0219. No live Auth0 tenant was observed by the implementer.

Sources: Auth0's My Account OpenAPI 1.0
(`https://auth0.com/docs/oas/myaccount/myaccount-api-oas.json`, read
2026-11-25) and the [My Account API guide](https://auth0.com/docs/manage-users/my-account-api).
Served: `GET /factors` (Early Access), the five GA
`/authentication-methods` operations and `POST .../{id}/verify`. Not
served: connected accounts (Plan 43), consents and consent signing keys
(Early Access), profile (beta).

What the OpenAPI fixes and zeroauthy follows: server `https://{host}/me/v1`
on the canonical host or a custom domain; one scope per operation
(`read:me:factors`, `read|create|update|delete:me:authentication_methods`,
`verify` under `create:`); `202` with `auth_session` and a `Location`
header from `POST` (`{type}|new` for passkey and password); `201` from
`verify`; the per-type method members (`AuthenticationMethod*`) and
creation responses (`barcode_uri`/`manual_input_code`, `recovery_code`,
`authn_params_public_key`, the password `policy`); `ErrorResponse`
(`type`, `status`, `title`, `detail`, `validation_errors[]`) with the
`x-correlation-id` header; at most 20 listed methods.

**Local rulings:**

| ID | Ruling |
|---|---|
| LR42a-1 | `GET /factors` (Early Access) is served: it is read-only and every enrollment UI needs it. |
| LR42a-2 | `push-notification` enrollment answers `400` (Guardian push is not supported). |
| LR42a-3 | `auth_session` is opaque, single use, bound to user, application and type, and expires after 5 minutes. |
| LR42a-4 | Activation is the existence of the system API `https://{canonical host}/me/` (`Auth0 My Account API`, `is_system`, user policy `require_client_grant`, client policy `deny_all`, `allow_offline_access`); the console, `POST /api/v2/resource-servers` with that identifier and the seed create it, deleting it deactivates. |
| LR42a-5 | Method IDs equal the Management API's; password methods, which the Management API does not list, are `password|{base64url(identity user ID)}`. |
| LR42a-6 | Method names are at most 100 characters. |
| LR42a-7 | Seed shorthand `my_account_api: {active: true}` (local extension). |
| LR42a-8 | `email` enrollment accepts only the user's verified email address: every zeroauthy email challenge requires the method's address to equal it (D-0059). |
| LR42a-9 | The API is a system API, but tokens for it are ordinary user tokens: client grants and the refresh decision apply, client credentials and token exchange are refused; RBAC is not applied (system APIs carry no permissions) and multi-resource refresh does not cover it. |
| LR42a-10 | Audience per host: `https://{request host}/me/` names the tenant's one My Account API (the canonical identifier is accepted on every host too); a token carries the audience of the host it was issued on, and `/me/v1` accepts only its own host's audience. |
| LR42a-11 | Only confirmed methods are listed (passkeys always are); pending enrollments are not methods. Password methods carry the identity's user ID without the provider, like stored passkeys (Plan 33b). |
| LR42a-12 | An `auth_session` is spent when verify takes it, before the proof is checked: a wrong code ends the enrollment; the MFA proof throttle still counts it. It also binds the method ID, so a verify on another ID does not spend it. |
| LR42a-13 | `recovery-code` needs only its Guardian factor and replaces any earlier code at verify. My Account enrollments never create a recovery code on the side (hosted and `/mfa` flows still do). |
| LR42a-14 | Passkeys use the native passkey ceremony bound to the application and the identity's connection; WebAuthn keys use the MFA ceremony with an API binding. Both accept the RP origin and the application's `web_origins` under the RP ID. The platform rule (another usable factor first) applies. New WebAuthn keys are named `Security key` or `This device`. |
| LR42a-15 | Password changes run the reset path (policy, history, breached passwords; sessions, refresh tokens and reset links end; history and post-change-password Actions). Custom-database (non-import) connections answer `400 password_change_not_supported`. The start answers `id: password\|new`. |
| LR42a-16 | Deleting a password clears the own identity's hash and is allowed only when a passkey or another password remains; a linked identity's password answers `400`. Names (≤ 100 characters, no control characters) may be set on passkeys, WebAuthn, TOTP, email and phone methods. |
| LR42a-17 | The API's contract is hand-written (no generated types, as for SCIM) and pinned by `TestMyAccountContracts`; `/me/v1` follows the tenant's client-origin CORS with GET, POST, PATCH and DELETE. |

Observation points Y1–Y10 are listed in
[plan-1-followups.md](../superpowers/plan-1-followups.md#plan-42a-observation-points).

## D-0220: My Organization API — Phase A (Plan 42b)

**Contract frozen and Phase A implemented 2026-11-25 (local verification;
plan-branch CI and maintainer approval pending).** Operator guide:
[My Organization API](../my-organization-api.md). Contract:
[`api/myorg.yaml`](../../api/myorg.yaml). The
[spec](../superpowers/specs/2026-11-16-zeroauthy-my-organization-api-design.md)
and [plan](../superpowers/plans/2026-11-16-zeroauthy-plan-42b-my-organization-api.md)
reserve D-0220–0229. Maintainer ruling (2026-11-25): build Phase A while
Auth0 marks the API Early Access. No live Auth0 tenant was observed.

Sources (LR42b-1): Auth0's My Organization OpenAPI **1.0.0**
(`https://auth0.com/docs/oas/myorganization/myorganization-api-oas.json`,
read 2026-11-25, SHA-256
`1f5a90535df8c932c98ea7de66b1516a912e5b695bd3aafe1465e8a43d7d0dbe`), the
[guide](https://auth0.com/docs/manage-users/my-organization-api) and the
Management OpenAPI's `ClientMyOrganization*Configuration` schemas. Every
operation is Early Access.

Served (Phase A): `GET /config`, `GET|PATCH /details`, `GET /members`,
`GET /members/{user_id}`, `POST /delete-memberships`,
`GET|POST /members/{user_id}/roles`, `POST .../unassign-roles`,
`GET /roles`, `GET|POST /member-invitations`,
`GET /member-invitations/{id}`, `GET .../roles`,
`POST /delete-member-invitations`, `GET /user-stores`. Not yet served
(Phase B): domains, identity providers, provisioning, SCIM tokens,
`GET /config/identity-providers`.

What the sources fix and zeroauthy follows: audience and base
`https://{domain}/my-org/` on the canonical host or a custom domain, used
consistently; user access `require_client_grant`, machine-to-machine
`deny-all`; only user-bound tokens; access tokens live 600 s; final
permissions are the client grant ∩ the user's RBAC permissions ∩ consent;
the ID token carries `urn:auth0:my_org_current_user_permissions` when the
audience is requested; each application has a
`my_organization_configuration` (`allowed_strategies`,
`connection_deletion_behavior`, `third_party_client_access`,
`invitation_landing_client_id`, `enforce_permission_ceiling`,
`enforce_self_assignment_restriction`, profile IDs), without which the API
refuses its tokens; `roles` on `GET /members` only with
`read:my_org:member_roles`; invitations take `invitees[]` (≤ 10, each
`email` and `roles`), `inviter.name`, `user_store_id` or
`identity_provider_id`, `ttl_sec` (default 7 days, ≤ 30); bulk deletes
take one member or ≤ 10 invitations; problem-style errors with
`validation_errors`; the `my_organization_api_*` log events.

**Local rulings:**

| ID | Ruling |
|---|---|
| LR42b-1 | The Early Access OpenAPI version is pinned above (version and hash); re-read before Phase B. |
| LR42b-2 | Roles an administrator may list and assign are those the operator marked visible to the My Organization API (a local role flag, MO-1). The permission ceiling and self-assignment restriction are the application's `enforce_permission_ceiling` and `enforce_self_assignment_restriction`, off by default as at Auth0. |
| LR42b-3 | (Phase B) Unverified domain claims expire after 7 days. |
| LR42b-4 | An application without `my_organization_configuration` gets `403` from the API. |
| LR42b-5 | Administrators' `my_org` permissions come from organization member roles with permissions on the My Organization API (RBAC is allowed on this system API only), intersected with the client grant; tokens need an organization and carry `org_id`. |
| LR42b-6 | Client credentials are refused (user-bound tokens only); machine-to-machine access is a follow-up. |
| LR42b-7 | `GET /user-stores` is served in Phase A (invitations need a user store): the organization's enabled database connections. |
| LR42b-8 | The organization's last member holding a role with `my_org` permissions cannot lose it, through unassignment or membership deletion (`409`, MO-2). |
| LR42b-9 | Storage is the `my_org.v1` capability (tables `my_org_client_configs`, `my_org_visible_roles`; migration 0050, renumbered at merge); deleting a client, role or tenant deletes its rows. |
| LR42b-10 | The My Organization API keeps RBAC on and its 600-second lifetime: `PATCH /resource-servers` may not change either (the Deploy CLI's system-API update, which sends the stored values, is accepted). Only system APIs whose identifier ends `/my-org/` accept role permissions. Name `My Organization API`; `allow_offline_access` true. |
| LR42b-11 | Role visibility is the local field `my_organization_visible`, written by `PATCH /roles/{id}` and shown by `GET /roles/{id}` only; unassignment also needs visible roles; the ceiling applies to invitation roles. |
| LR42b-12 | `delete-memberships` keeps the member's role assignments (as the Management API's member removal, D-0055). `roles` on members needs the scope and a `fields` filter that keeps `roles`. |
| LR42b-13 | Invitations are always emailed (through the `user_invitation` template, as the Management API's); the landing application must exist; list and get show unexpired invitations with `invitation_url` and `ticket_id`. Invitation issuance is shared with the Management API (`internal/orginvite`). |
| LR42b-14 | User stores are the organization's enabled database connections; `access_level` defaults to `none`; the list filters are accepted and not applied. An organization that does not exist is `404`; a non-member, a token without `org_id` or an application without a configuration is `403`. |

Observation points MO-1…MO-8 are listed in
[plan-1-followups.md](../superpowers/plan-1-followups.md#plan-42b-observation-points).

## D-0221: My Organization API — Phase B (Plan 42b)

**Contract frozen and Phase B implemented 2026-11-26 (local verification;
plan-branch CI and maintainer approval pending).** Record:
[Phase B record](../superpowers/2026-11-26-plan-42b-phase-b-implementation-record.md).
Plan: [Plan 42b Phase B](../superpowers/plans/2026-11-26-zeroauthy-plan-42b-phase-b-my-organization-sso.md).
Contract: [`api/myorg.yaml`](../../api/myorg.yaml). Maintainer request
(2026-11-26) to plan and build Phase B; spec §8.2 is satisfied (Plans 36,
37a and 37c have merged). No live Auth0 tenant was observed.

Sources: the same pinned My Organization OpenAPI **1.0.0** as D-0220
(re-read 2026-11-26, SHA-256
`1f5a90535df8c932c98ea7de66b1516a912e5b695bd3aafe1465e8a43d7d0dbe`,
unchanged), the [guide](https://auth0.com/docs/manage-users/my-organization-api)
(its log event table) and Plan 37c's connection profiles and SCIM.

Served (Phase B, 24 operations): `GET /config/identity-providers`;
`GET|POST /domains`, `GET|DELETE /domains/{domain_id}`,
`POST /domains/{domain_id}/verify`, `GET /domains/{domain_id}/identity-providers`;
`GET|POST /identity-providers`, `GET|PATCH|DELETE /identity-providers/{idp_id}`,
`PUT …/update-attributes`, `POST …/detach`, `POST …/domains`,
`DELETE …/domains/{domain}`; `GET|POST|DELETE …/provisioning`,
`PUT …/provisioning/update-attributes`, `GET|POST …/provisioning/scim-tokens`,
`GET|DELETE …/scim-tokens/{idp_scim_token_id}`. The system API gains the
18 scopes of these operations (30 in all); APIs activated before Phase B
gain them at startup. Not served: the OpenAPI's scopes without operations
in 1.0.0 (identity provider tests, clients, client grants, groups,
organization deletion) and `cross_app_access_resource_app`.

| ID | Ruling |
|---|---|
| LR42b-15 | My Organization domains are the organization's discovery domains (one list, Plan 30 rows): Management API changes show here and the reverse. New ones get `ord_` + 22 characters; `dd_` IDs from the Management API stay valid in paths. `verification_host` stays `_zeroauthy-org.{domain}`; the Management API's `PATCH … status: verified` attestation stays available to operators. |
| LR42b-16 | `verify` looks up TXT records at `verification_host` through the deployment's bounded resolver (the custom-domain resolver, five-second deadline): a matching value sets `verified`; no match or `NXDOMAIN` sets `failed`; a resolver error or limit leaves the status and answers `503`. It answers `202` with the domain after the lookup. |
| LR42b-17 | A pending or failed domain created through this API expires 7 days after creation (LR42b-3) and is deleted when next read. `POST /domains` answers `409` when the organization has the domain or another organization of the tenant has it verified; `verify` sets `failed` when another organization verified it first. |
| LR42b-18 | Identity providers are enterprise connections of the seven OpenAPI strategies enabled on the organization with `organization_access_level` other than `none`; any other ID is `404`. Created ones get `organization_access_level: full`, are enabled for the token's application and the invitation landing application, and are named by the request `name` (`409` when taken in the tenant). The strategy must be in the application's `allowed_strategies`. `PATCH` fields need the access levels the OpenAPI states (`403` otherwise); `DELETE` needs `full`. A connection also enabled on another organization is not one organization's: its deletion and connection-level changes (display name, options, domains, provisioning) are `403` at any access level; organization settings and `detach` still work. |
| LR42b-19 | An identity provider's `domains` are its connection's `domain_aliases`; each must be a verified domain of the organization. `domain_verification` is always `optional` (the OpenAPI's value when not configured): neither connection profiles nor `my_organization_configuration` carry the setting in the Management API, so the `none` and `required` modes are not reachable. Deleting an organization domain removes it from the organization's providers. A domain already on another provider of the organization is `409`. |
| LR42b-20 | zeroauthy has no User Attribute Profiles: identity provider `attributes` is `[]` and its `update-attributes` returns it unchanged; provisioning `attributes` is the SCIM mapping (`user_attribute` the Auth0 field, `provisioning_field` the SCIM path, flags false) and its `update-attributes` returns it unchanged. |
| LR42b-21 | Provisioning is allowed when the connection profile enables `provisioning` for the strategy, or, without a profile, when the strategy supports SCIM (Plan 37c). Token limits are the Management API's (2 active; beyond is `400`). `token_lifetime` defaults to the profile's `default_expiry`, else its `max_allowed_expiry`, else no expiry; `null` is refused when the profile sets a maximum; scopes must be within the profile's (default all five). |
| LR42b-22 | `GET /config/identity-providers` reads the application's `connection_profile_id`. Without one: `can_set_*` false, one entry per allowed strategy with empty `enabled_features` and `provisioning_methods`. `domain_verification` is `optional` (LR42b-19). A profile value `optional` for `show_as_button` or `assign_membership_on_login` gives `can_set_* = true`; `none` or `required` fixes the value. |
| LR42b-23 | With `connection_deletion_behavior: allow_if_empty`, deleting a provider whose connection has users is `400`. `detach` removes only the organization connection, at any access level but `none`. |
| LR42b-24 | Log events are Auth0's (the guide's table): `my_organization_api_domain_{succeeded,failed}` for domains and `my_organization_api_idp_{succeeded,failed}` for identity providers, their domains, provisioning and SCIM tokens; `my_organization_api_config_failed` for configuration failures. Details carry the operation, IDs and reason, never options, secrets or tokens. The in-process Management API calls also log, as client `my-organization-api`. Amended 2026-12-23: one event per operation, for every change and every refused request of an authenticated caller; successful reads are not logged, since Auth0 lists no succeeded code for its read-only resources. |

Observe later: **MO-9** Auth0's verification host and TXT format; **MO-10**
whether domains share the Management discovery-domain IDs; **MO-11** the
access level of providers an administrator creates; **MO-12** attribute
refresh with User Attribute Profiles; **MO-13** the SCIM token limit's
status.

## D-0250 — Plan 38c tenant network ACLs (2026-11-29)

**Status:** implemented on `plan-38c-network-acls` (2026-11-29); [record](../superpowers/2026-11-16-plan-38c-implementation-record.md), [guide](../network-acls.md).

**Authority:** [Plan 38c design](../superpowers/specs/2026-11-16-zeroauthy-network-acls-design.md),
Auth0's [Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(read 2026-11-29, SHA-256 `59b333c466a71ab769a67791d946a3618bb07e8be7dbdf51f4b26ba566f0bffe`:
`/network-acls`, `NetworkAclRule`, `NetworkAclMatch`, `NetworkAclAction`)
and the tenant access control list pages. No live Auth0 call was made.

**Rulings (2026-11-29, delegated by the maintainer to the design's
recommendations):** geo and ASN signals are stored and never match (§8.1);
the system tenant is exempt (§8.2).

| Ruling | Contract |
|---|---|
| LR38c-1 | `geo_country_codes`, `geo_subdivision_codes` and `asns` are stored; a rule using them never matches, and writes answer with a `Warning` header naming them. |
| LR38c-2 | `auth0_managed` lists are stored and never match, with the same warning. |
| LR38c-3 | `match.http_message_signature` (Early Access) is refused with `400`; `/api/v2/keys/network-acls` is not served. |
| LR38c-4 | At most 10 ACLs per tenant and 20 values per signal, for every tenant. |
| LR38c-5 | The system tenant (console and system API) is never subject to tenant ACLs. |
| LR38c-6 | Priorities are unique within a tenant: a create or update reusing one is `409` (the OpenAPI's documented `409`; replaces the design's tie rule). |
| LR38c-7 | With both `match` and `not_match`, a request matches when `match` matches and `not_match` does not. |
| LR38c-8 | `log` is monitoring mode: the match is counted and evaluation continues. |
| LR38c-9 | Changes reach every replica within 10 s and the writing replica at once. |
| LR38c-10 | IDs are UUIDs (the OpenAPI caps them at 36 characters). |
| LR38c-11 | JA3 and JA4 signals read only the operator-trusted headers (`trusted_ja3_header`, `trusted_ja4_header`); with none configured they never match. |
| LR38c-12 | `/healthz` and `/readyz` are never evaluated. |
| LR38c-13 | `authentication` covers every tenant endpoint but `/api/v2/`, `/oidc/register` and SCIM (SCIM is covered by `tenant` only); `user_agents` match exactly, `hostnames` case-insensitively without the port; the two connecting-IP lists count as one signal. |
| LR38c-14 | A create beyond the limit is `400 too_many_network_acls`; an unknown ACL is `404 inexistent_network_acl`. |
| LR38c-15 | A replica that cannot read the store keeps its last rules (none if it never loaded them). |

Observation points N1–N9 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0240 — Plan 38d Management API gaps (2026-11-29)

**Status:** implemented on `plan-38d-management-gaps` (2026-11-29); [record](../superpowers/2026-11-16-plan-38d-implementation-record.md).

**Authority:** [Plan 38d design](../superpowers/specs/2026-11-16-zeroauthy-management-gaps-design.md)
and Auth0's [Management OpenAPI](https://auth0.com/docs/oas/management/v2/management-api-oas.json)
(read 2026-11-29, SHA-256 `59b333c466a71ab769a67791d946a3618bb07e8be7dbdf51f4b26ba566f0bffe`).
No live Auth0 call was made. The OpenAPI lists 490 operations; on
2026-11-29 zeroauthy lacked 111 (6 of them Plan 38c's, in review). This
plan adds the GA operations no other plan owns; the remaining gaps are
`/keys/encryption*` (Plan 45a), `/prompts/rendering` (Plan 44), the
verifiable-credential templates (not planned) and the Early Access
routes (tracked).

**Rulings (2026-11-29, delegated by the maintainer to the design's
recommendations):** verifiable-credential verification templates are
"not planned" until a user asks (§8.1); `/keys/encryption*` belongs to
Plan 45a (§8.2).

| Ruling | Contract |
|---|---|
| LR38d-1 | `/keys/encryption*` is Plan 45a's (master-key rotation). |
| LR38d-2 | Effective roles and permissions include group sources (Plan 37c's groups are on `main`). Role `sources` are `direct` and `groups`; permission `sources` are `direct` and `roles` (the OpenAPI's enums, which settle G1). |
| LR38d-3 | `public_key` device credentials are data only: no grant reads them. |
| LR38d-4 | `revoke-access` runs synchronously and answers `202`. |
| LR38d-5 | Risk assessments never answer the subscription `403`. |
| LR38d-7 | Retired Rules, rules-configs and Hooks: creates `403 feature_retired` naming Actions, reads and updates of an ID `404`, deletes `204` (the OpenAPI lists no `404` for these deletes). |
| LR38d-8 | A user's own token for the Management API (not client credentials) is accepted only with the current-user device scopes (plus `openid`, `profile`, `email`, `offline_access`) and only for its own subject; any other scope is `401`. |
| LR38d-9 | Known devices are bound to the sign-in connection; `remember_for` applies to newly recorded devices; records without a connection no longer count. |
| LR38d-10 | `/clients` `q` is a bounded Lucene subset (fields `name`, `client_id`, `app_type`, `is_first_party`; `field:value`, quotes, trailing `*`, `AND`/`OR`; at most 1000 bytes and 16 terms), only with checkpoint paging and without the other client filters; `/logs` `search` and `q` combine with AND; non-date log sorts need `logs` capability version 2 on storage plugins. |
| LR38d-11 | Effective permissions skip grants the API no longer declares (as tokens do); an unknown `resource_server_identifier` returns an empty list. |
| LR38d-6 | `testdata/auth0-list-params.json` freezes the OpenAPI's GET query parameters; `TestListParameterAudit` fails when a documented parameter of a served route is not declared and not a named gap. |

Observation points G2–G9 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0280 — Plan 45c infrastructure hardening (2026-11-29)

**Status:** implemented on `plan-45c-infrastructure` (2026-11-29); [record](../superpowers/2026-11-16-plan-45c-implementation-record.md).

**Authority:** [Plan 45c design](../superpowers/specs/2026-11-16-zeroauthy-infrastructure-hardening-design.md),
the Plan 17, 19, 20, 23, 24 and 27 follow-ups, Auth0's "Exponential backoff for SMS" page (read
2026-11-16), the Cloudflare and Route 53 DNS APIs, RFC 2136, RFC 8945 and RFC 8555 §8.4. No live
Auth0 call was made.

**Rulings (2026-11-29, delegated by the maintainer to the design's recommendations):**
Cloudflare, Route 53 and RFC 2136 DNS-01 providers with CNAME delegation (§6.1); the backoff values
of design §3 (§6.2); the dev-only `@axe-core/playwright` pin for the console accessibility audit.

| Ruling | Contract |
|---|---|
| LR45c-1 | Console/system "Try" runs of custom database scripts and Actions: 10 per minute per operator and tenant, then `429` with `Retry-After`. |
| LR45c-2 | Custom public signing keys are published in `/.well-known/jwks.json` only on custom domains the tenant marks; zeroauthy never verifies its own tokens with them. |
| LR45c-3 | Phone backoff: 3 immediate MFA sends, then waits of 1, 2, 4, 8, 16 and 32 minutes (cap), ±10 % jitter; an idle period equal to the current wait steps down one level; 24 h without sends resets. |
| LR45c-4 | RFC 2136 dynamic update and TSIG (HMAC-SHA256) are implemented on the standard library: no DNS module is added. |
| LR45c-5 | The custom-domain mark is `domain_metadata.zeroauthy_publish_custom_jwks = "true"` (refines LR45c-2). |
| LR45c-6 | The CORS index is a per-replica cache of each tenant's origins keyed by a client revision that every client write bumps in its transaction; stores without revisions (plugins) keep the scan. |
| LR45c-7 | Orphaned upstream tokens are those without an identity row; batches of 500, each delete re-checking. |
| LR45c-8 | Certificate attempts are reserved before network I/O; jitter ±10 % on the 1 min–6 h schedule; an ACME `Retry-After` may exceed the cap. |
| LR45c-9 | Phone backoff keys `user:<id>` or `phone:<E.164>`; SMS and voice share one schedule; a refused send refunds its fixed-budget reservation. |
| LR45c-10 | Route 53 takes static access keys only; DNS provider credentials are file references (at most 4 KiB). |

Observation points I1–I5 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0260 — Plan 45a security hardening (2026-11-29)

**Status:** implemented on `plan-45a-security-hardening` (2026-11-29); [record](../superpowers/2026-11-16-plan-45a-implementation-record.md).

**Authority:** [Plan 45a design](../superpowers/specs/2026-11-16-zeroauthy-security-hardening-design.md),
Auth0's Management API OpenAPI (`/keys/encryption*`), RFC 6797 (HSTS), RFC 5649 (AES key wrap with
padding), the Linux Landlock and seccomp documentation, the PostgreSQL `sslmode` and MySQL driver
`tls` parameters. No live Auth0 call was made.

**Rulings (2026-11-29, delegated by the maintainer to the design's recommendations):**
§9.1 the key hierarchy is confirmed: server root → per-tenant master key (TMK) → per-record data
key, sealed in envelope v2; v1 envelopes stay readable. §9.2 when Landlock or seccomp cannot be
applied on Linux the runner refuses to start unless `ZEROAUTHY_RUNNER__UNSANDBOXED=1`. §9.3 an
unencrypted database connection warns in 1.x; `storage.require_tls=true` refuses it. §9.4 an
external KMS as root is a later plan.

| Ruling | Contract |
|---|---|
| LR45a-1 | Root kid = first 16 hex characters of SHA-256 of the key. |
| LR45a-2 | Startup refuses, naming the kid, when a referenced root key is missing. |
| LR45a-3 | An imported customer root replaces the server root for that tenant. |
| LR45a-4 | Rekey deactivates the old TMK, then destroys it once no value uses it. |
| LR45a-5 | Outbound runner policy is enforced in the kernel where feasible (K4). |
| LR45a-6 | `Strict-Transport-Security: max-age=31536000` only on TLS zeroauthy terminates, or on every response with `server.hsts`; `includeSubDomains` and `preload` are opt-in, and `preload` needs `includeSubDomains`. |
| LR45a-7 | Storage plugins without `key_hierarchy.v1` stay on v1 envelopes and the keys API answers `501`. |
| LR45a-8 | `server.hsts` sends the header whatever the request's scheme: browsers ignore it over plain HTTP (RFC 6797 §8.1), so it needs no proxy-header trust. |
| LR45a-9 | Database TLS: PostgreSQL `sslmode` missing (or `PGSSLMODE`), `disable`, `allow` or `prefer`, and MySQL `tls` missing, `false` or `preferred`, are clear-text risks unless every host is loopback or a unix socket. Messages never quote the DSN. |
| LR45a-10 | A storage plugin's stderr reaches the log through `logscrub.ScrubLine` (sensitive key pairs, bearer and basic credentials, JWTs), cut at 8 KiB per line and limited to 100 lines per 10 s; suppressed lines are counted. |
| LR45a-11 | K1: `CKM_RSA_AES_KEY_WRAP` as the OpenAPI states: RSA-OAEP (SHA-256, MGF1-SHA-256, empty label) under a 3072-bit wrapping key encrypts a fresh AES-256 key, which wraps the 32-byte customer key with RFC 5649 key wrap with padding; 424 bytes, base64 in `wrapped_key`. |
| LR45a-12 | Envelope v2 stores `uint32(len(AAD)) ‖ AAD` before the wrapped data key so a generic migration can rewrap it; opening still requires the caller's AAD to match at both layers. AAD holds identifiers, not secrets. |
| LR45a-13 | Customer key IDs are generated when the record is created (before key material exists) and keep that ID on import; TMK IDs are random. |
| LR45a-14 | K3: a tenant has one current customer key (active or pre-activation); another `create` answers `409`. Only `customer-provided-root-key` can be created; other types answer `400`. |
| LR45a-15 | K2: the list shows one synthetic data-key entry per TMK generation; record data keys are not enumerated. |
| LR45a-16 | A deactivated TMK is destroyed once nothing references it and 24 h have passed (protects values in flight). |
| LR45a-17 | v1 values whose AAD is not stored beside them stop `keys rewrap` instead of being guessed; they are converted after they expire. Records over 1 MiB fail a rewrap batch explicitly. |
| LR45a-18 | Sandbox: `RLIMIT_NPROC` cannot be 1 (Linux counts threads), so it is a 4096 ceiling and seccomp allows only thread-style `clone` (no `clone3`); `RLIMIT_AS` leaves room for V8's reservation and `RLIMIT_DATA` bounds writable memory to the heap limit plus 1 GiB; Landlock grants the exact runtime files Node needs (libraries, DNS, TLS, time zones). |
| LR45a-19 | K4: TCP destinations are not filtered in the kernel (no seccomp notifier); the JavaScript guard refuses unix sockets only, and the status reports `TCP unrestricted`. |
| LR45a-20 | The sandbox self-test result is a small operator read, `GET /api/system/runner-sandbox`, shown on the console's Actions page. |

Observation points K1–K4 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0290 — Plan 46 release leftovers (2026-11-29)

**Status:** implemented on `plan-46-release-leftovers` (2026-11-29); [record](../superpowers/2026-11-16-plan-46-leftovers-implementation-record.md).

**Authority:** [Plan 46 leftovers design](../superpowers/specs/2026-11-16-zeroauthy-release-leftovers-design.md),
RFC 8628 (device authorization grant). No live Auth0 call was made.

**Closed as already done (design §1):** `govulncheck` in CI, the conformance gate as the release's
last step, upgrade and rollback notes.

**Rulings (2026-11-29, delegated by the maintainer):** §5.1 as many console languages as possible
in this plan; §5.2 they ship marked beta until a fluent speaker reviews each; §5.3 the Android TV
sample has no CI workflow and is built manually per release.

| Ruling | Contract |
|---|---|
| LR46-1 | Release builds (`X.Y.Z`, `X.Y.Z-rc.N`) link to the docs at tag `vX.Y.Z…`; every other version (`dev`, snapshots) links to `main`. |
| LR46-2 | French is the first console translation (the hosted pages' second language). |
| LR46-3 | Unreviewed locales show as beta in the language menu. |
| LR46-4 | The TV sample uses no Auth0 SDK. |
| LR46-5 | The version reaches the console as `<meta name="zeroauthy-version">` in the admin page, beside the existing base-domain meta (the console's bootstrap), not as an API member. |
| LR46-6 | Console catalogs other than English load on demand, one chunk each; a saved language loads before the first paint. |
| LR46-7 | Joined text uses messages with placeholders (`sentences`, `labeledValue`, `labelWithNote`, `nameWithNote`), so each language orders the parts; a test refuses `t(...) +`. |
| LR46-8 | Log type descriptions (`logs.types`, from `internal/logrules/inventory.json`) stay English in every catalog. |
| LR46-9 | Shipped console languages (all beta, machine-assisted): French, German, Spanish, Italian, Brazilian Portuguese, Dutch, Polish, Swedish, Japanese, Simplified Chinese, Korean, Turkish, Ukrainian, Czech, Danish, Finnish, Norwegian Bokmål, Romanian, Hungarian, Indonesian, Vietnamese, Greek, Bulgarian, Croatian, Slovak, Slovenian, Catalan, Thai and Hindi. Right-to-left languages wait for RTL layout support. |

## D-0230 — Plan 44 ACUL and the remaining Universal Login modes (2026-11-30)

**Status:** merged 2026-11-30 (PR #120); [record](../superpowers/2026-11-16-plan-44-implementation-record.md), [guide](../acul.md).

**Authority:** [Plan 44 design](../superpowers/specs/2026-11-16-zeroauthy-acul-design.md), Auth0's
Management OpenAPI (`/prompts/rendering`, `/prompts/{prompt}/screen/{screen}/rendering`, the `Acul*`
schemas), the ACUL documentation, and `@auth0/auth0-acul-js` 1.11.0 (MIT, from
`github.com/auth0/universal-login`; read for screen names and context field names only, recorded per
behaviour, no code copied, CLEAN_ROOM.md). No live Auth0 call was made.

**Rulings (2026-11-30, delegated by the maintainer to the design's recommendations):** §11.1 Classic
Login is not built; §11.2 the content-security boundary of design §6 is confirmed (tag and attribute
allowlist, mandatory SRI, the CSP); §11.3 ACUL is served on the canonical host as well as custom
domains (LR44-5); §11.4 `@auth0/auth0-acul-js` 1.11.0 is pinned for the E2E lane only (verified on
npm: MIT, Auth0's repository).

| Ruling | Contract |
|---|---|
| LR44-1 | Renderings for screens zeroauthy lacks are stored, never served. |
| LR44-2 | SRI `integrity` required on scripts and stylesheets. |
| LR44-3 | `advanced` needs at least one script head tag. |
| LR44-4 | Head-tag, context and filter limits as design §3. |
| LR44-5 | ACUL served on canonical and custom hosts. |
| LR44-6 | State + transaction cookie + same-origin check replace the CSRF field on ACUL posts. |
| LR44-7 | An ACUL post needs an `Origin` header equal to the transaction's origin; a missing `Origin` is refused even with a same-origin `Referer` (stricter than design §7). The transaction records the ACUL screen it served (`HostedLoginState.ACULScreen`); SDK posts carry no hosted revision, so the transition's compare-and-swap is their concurrency guard. |
| LR44-8 | The host page sends `Referrer-Policy: same-origin`, not design §6's `no-referrer`: under `no-referrer` browsers send `Origin: null` on the form post (found by the E2E lane). No referrer leaves zeroauthy's origin. |
| LR44-9 | SDK actions mapped onto the standard handlers: `deny` → `decline` (consent), `resend-code` → `resend`, `switch-to-voice`/`switch-to-sms` → `switch`; actions zeroauthy does not implement (`google-one-tap`, `pick-country-code`, `pick-authenticator`, `switch-to-otp-auth`, `skip-password`, `back-to-login`, `resend-email-action`, `back-action`, `pick-sms`, `pick-email`) fall to the screen's default submit. |
| LR44-10 | Reset ticket pages (`reset-password`, `-error`, `-success`) stay standard: their form is bound to a reset ticket, not a login transaction. |
| LR44-11 | `client_metadata` is stored and returned (amends D-0039, which accepted and ignored it): ACUL client filters match on it. An empty value is `{}`. |
| LR44-12 | Rendering validation errors name the field and rule (`head tag 0: valid SRI required`), never a submitted value. |
| LR44-13 | Passkey-first (`webauthn_platform_first_factor`) offers both conditional autofill and the passkey button on identifier-first login, overriding a connection's presentation preference (not its prerequisites); secondary-action slots sit in the footer outside the credential form; a Guardian `phone` ticket enrolls the configured SMS/voice factor. |

Observation points Z1–Z6 are listed in `docs/superpowers/plan-1-followups.md`.

## D-0201 — Plan 38e Forms and Flows Phase 2 (2026-11-30)

**Status:** merged 2026-11-30 (PR #121); [record](../superpowers/2026-11-29-plan-38e-implementation-record.md).

**Authority:** [Phase 2 design](../superpowers/specs/2026-11-29-zeroauthy-forms-flows-phase2-design.md),
brainstormed with the maintainer 2026-11-29; the frozen Phase 1 catalog (`internal/ffschema/catalog.json`, D-0200);
Stripe's public `POST /v1/customers` API. No live Auth0 or Stripe call in tests.

| Ruling | Contract |
|---|---|
| LRFF2-1 | The builder is a structured editor; no canvas (maintainer). |
| LRFF2-2 | Vendor steps and the `CUSTOM`, `FILE`, `SOCIAL` components are built on request (maintainer); no iframes for tenant code. |
| LRFF2-3 | Automatic Stripe customers are a post-login Action template, not a flow (flows run only from forms). |
| LRFF2-4 | The template's failure policy defaults to letting the login continue. |
| LRFF2-5 | The builder preserves every member it does not edit; the JSON tab stays. |
| LRFF2-6 | Console checks never reject what the server's catalog validation accepts. |
| LRFF2-7 | The builder imports the frozen catalog directly as a lazy chunk (no generator script), so it cannot drift from the server's copy. |
| LRFF2-8 | Arrays inside a property panel are edited as JSON; a step's components and a flow's actions have their own outline editors. |

## D-0183 — Plan 39e GitHub Enterprise recipes (2026-12-01)

Auth0's GitHub connection (`github`) has no GitHub Enterprise support: its
guide covers github.com only and the connection takes no host or base URL
(read 2026-12-01,
<https://auth0.com/docs/authenticate/identity-providers/social-identity-providers/github>).
Auth0 customers reach GitHub Enterprise through a custom social connection
(`oauth2`) or through the SAML2 Web App add-on. Auth0's own GitHub SAML
guides are no longer published (the old pages redirect to an index or 404,
2026-12-01). Spec: `docs/superpowers/specs/2026-12-01-zeroauthy-github-enterprise-design.md`.

| Ruling | Contract |
|---|---|
| No `github` host options | `github` keeps refusing `authorizationURL`, `tokenURL`, `api_host`, `github_enterprise_url` and `device_flow` (D-0181 unchanged). An enterprise option would go beyond Auth0 and let an operator-supplied host reach the outbound transport. |
| `oauth2` recipe | Documented in `docs/social-connections.md#github-enterprise` for GitHub Enterprise Server (`https://HOST/login/oauth/*`, API `https://HOST/api/v3`) and GHE.com (API `https://api.SUBDOMAIN.ghe.com`). User ID is GitHub's numeric `id` (`oauth2|<connection>|<id>`, not `github|<id>`); only the verified primary email is used; `User-Agent: zeroauthy` and no `X-GitHub-Api-Version` (Server releases differ). |
| GHE.com web URLs | GitHub documents the GHE.com API host but not the OAuth app authorize and token URLs; the recipe assumes `https://SUBDOMAIN.ghe.com/login/oauth/*` and the guide says to check them. Unconfirmed. |
| SAML recipe | Documented in `docs/saml.md#github-enterprise`: persistent NameID from `user_id`, `nickname`→`username`, `name`→`full_name`, `email`→`emails`, RSA-SHA256/SHA-256. ACS and audience per GitHub: Server `https://HOST/saml/consume` and `https://HOST`; Cloud organization `https://github.com/orgs/ORGANIZATION/saml/consume` and `https://github.com/orgs/ORGANIZATION`; Cloud enterprise `https://github.com/enterprises/ENTERPRISE/saml/consume` and `https://github.com/enterprises/ENTERPRISE`. GitHub's pages name the Signature and Digest Method fields but not their options; RSA-SHA256/SHA-256 is zeroauthy's default and the guide says to match it. |
| Private networks | A GitHub Enterprise Server reachable only on a private address can't be used: the guarded outbound client calls public addresses only, as Auth0's cloud can't reach a private host. |
| Tests | Both lanes load the recipe blocks verbatim from the guides (`tests/e2e/social/recipe.mjs`) against fixture hosts; no live GitHub call. |

GitHub pages read on 2026-12-01:

- <https://docs.github.com/en/enterprise-server@latest/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps>
- <https://docs.github.com/en/enterprise-cloud@latest/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps>
- <https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency/network-details-for-ghecom>
- <https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency/about-github-enterprise-cloud-with-data-residency>
- <https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency/feature-overview-for-github-enterprise-cloud-with-data-residency>
- <https://docs.github.com/en/rest/using-the-rest-api/getting-started-with-the-rest-api> (User-Agent required)
- <https://docs.github.com/en/rest/users/emails> (`user:email` scope)
- <https://docs.github.com/en/enterprise-server@latest/admin/managing-iam/iam-configuration-reference/saml-configuration-reference>
- <https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/saml-configuration-reference>
- <https://docs.github.com/en/enterprise-cloud@latest/organizations/managing-saml-single-sign-on-for-your-organization/enabling-and-testing-saml-single-sign-on-for-your-organization>
- <https://docs.github.com/en/enterprise-server@latest/admin/managing-iam/using-saml-for-enterprise-iam/configuring-saml-single-sign-on-for-your-enterprise>

## Provider button icons — ACUL presentation (2026-12-02)

The hosted login resolves each connection's icon from a validated absolute
HTTPS `options.icon_url`, then its built-in provider mark, then a generic mark.
ACUL receives that same resolved URL at
`transaction.alternate_connections[].options.icon_url`. It never receives the
connection's raw options wholesale.

Auth0's [ACUL SDK reference](https://auth0.com/docs/customize/login-pages/advanced-customizations/reference)
links its public SDK documentation. The documented
[enterprise connection options](https://auth0.github.io/universal-login/auth0-acul-js/interfaces/Screens.EnterpriseConnection.html)
expose `iconUrl`; the public `EnterpriseConnectionContext` interface uses the
wire key `options.icon_url` (auth0/universal-login,
commit `1ac6b67dd1d140e321761fd4df93765d25f5a4a2`,
[`packages/auth0-acul-js/interfaces/models/transaction.ts`](https://github.com/auth0/universal-login/blob/1ac6b67dd1d140e321761fd4df93765d25f5a4a2/packages/auth0-acul-js/interfaces/models/transaction.ts)).
Its `SocialConnection` interface documents no icon field. Reusing
`options.icon_url` for social connections is therefore a zeroauthy extension,
not a claim of documented social SDK parity. No hosted Auth0 page, image,
template or SDK implementation was used.

Built-in asset URLs use the Go binary's `vcs.revision` build setting, falling
back to the existing build version for source archives and development tests
without VCS metadata. The branding preview replaces exact embedded provider
asset paths with generated SVG data URLs, so they render in its opaque-origin
sandbox without network access. Other images remain blocked. Hosted and ACUL
pages allow same-origin built-in assets in CSP. Configured standard pages
allow only the exact branding, template and resolved social-icon origins;
unconfigured standard pages and ACUL retain their HTTPS image policy.

## Provider button icon uploads (2026-12-02)

Auth0 documents `options.icon_url` for custom OAuth 2 connections in
[its public connection documentation](https://auth0.com/docs/authenticate/identity-providers/social-identity-providers/oauth2).
The system endpoint `POST /api/system/tenants/{tenant}/connection-icons` is
an original zeroauthy extension, not an Auth0 endpoint. It accepts bounded
raw PNG, JPEG or WebP bytes with matching declared and sniffed types, uses
the SHA-256 digest as the immutable image identifier, and returns an absolute
URL on the tenant's canonical HTTPS host. Re-uploading the same bytes is
idempotent, including when the tenant has reached the 200-icon limit.

Uploads require a console operator with both signed and persisted target
tenant grants, following the existing system API authorization model in
which operators hold every management scope. The handler also checks
`update:connections`. Serving is public on the owning tenant's hosts, uses
only the stored raster type, and sends nosniff, an isolated CSP and immutable
caching headers. Unsupported storage plugins return
`501 connection_icons_unavailable` on upload and 404 on retrieval. Image bytes
are never included in upload logs.

## New applications enable every connection (2026-12-14)

Auth0's tenant flag `flags.enable_client_connections` ("Enable Application
Connections", default `true`) enables all current connections for each new
application, as described in
[its tenant settings documentation](https://auth0.com/docs/get-started/tenant-settings).
zeroauthy stored the flag without acting on it, so a new application had no
connection and its hosted login page said "No login method is enabled for
this application" (issue #154). `POST /api/v2/clients` now adds a new
first-party application to every connection of the tenant, in the same
transaction, unless the flag is `false`.

Local choices: third-party applications are never added, since Auth0 limits
them to domain-level connections, and neither are clients registered through
`/oidc/register` or Client ID Metadata Documents, which are third-party. The
reserved system tenant is skipped, so its `Operators` connection stays
enabled for `zeroauthy-console` only. `zeroauthy seed` keeps the
`enabled_clients` lists the file gives.

## Callback query parameters in the token request's redirect_uri (2027-01-01)

RFC 6749 §4.1.3 requires the `redirect_uri` of an `authorization_code`
exchange to be identical to the authorization request's. Issue #209 reports
that Auth0 also accepts the full callback URL, with `code` and `state` still
attached; this was not observed on an Auth0 tenant here. By maintainer ruling
zeroauthy stays compliant by default, and
`ZEROAUTHY_COMPAT__NONCOMPLIANT_REDIRECT_URI_CALLBACK_QUERY=1` opts in.

Local choices with the switch on: everything before the query must be
identical, every query parameter of the original `redirect_uri` must be
present with the same values, added parameters are ignored, and a fragment is
refused. Client authentication, PKCE and single use of the code are unchanged.
