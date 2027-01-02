# Changelog

All notable changes to zeroauthy are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `ZEROAUTHY_COMPAT__NONCOMPLIANT_REDIRECT_URI_CALLBACK_QUERY=1` lets the
  `authorization_code` exchange accept a `redirect_uri` that still carries the
  callback's query parameters. Off by default: RFC 6749 requires the same value
  as in the authorization request (#209).

## [1.0.0]

The first stable release:
[stability](docs/stability.md) says what will not break between 1.x releases,
and [compatibility](docs/compatibility.md) lists what is missing. It contains
everything in the release candidates below, plus these changes since
1.0.0-rc.3.4.

### Added

- LOX24 as a phone provider for SMS and voice, a zeroauthy extension. See
  [phone providers](docs/phone-providers.md).
- Hosted pages in German, Spanish and Italian, and a complete French
  translation.
- `GET /api/v2/stats/daily` reports `refreshed_users`: users who reused a
  session or refreshed a token that day.
- [How the code is organised](docs/architecture.md), a guide to the source and
  its Go packages.

### Changed

- Daily statistics count only fresh logins as `logins`. Reusing a session,
  including the console signing in silently on reload, no longer counts, so
  totals can go down. Migration 0067 corrects past days from the logs still
  kept.
- Console: fields for users, roles, applications, connections, organizations
  and domains search by name instead of asking for an ID.
- Console: on small screens the navigation is a modal drawer, and pages use the
  full width.
- Dependency updates for Go and the console.

### Fixed

- My Account API: a password change applies only to the user's own database
  identity, and only where the connection allows password sign-in and is
  enabled for the application; otherwise it answers `400`
  `password_change_not_supported`. The last-method check no longer counts a
  password whose connection has password sign-in off, or a passkey while
  passkeys are unavailable to the user. See the
  [My Account API](docs/my-account-api.md).
- My Organization API: changes to members, roles, invitations, organization
  details, domains and identity providers, and refused requests, are recorded
  in the [tenant logs](docs/logs.md#my-organization-api-emitters-plan-42b).
  They left no entry before.
- Console: corrected Turkish, and wrong terms, provider names and untranslated
  labels in 11 languages.
- Documentation: reviewed against the code. Guides no longer describe shipped
  features as missing. Notable corrections: the server master key **can** be
  rotated ([encryption keys](docs/encryption-keys.md)), the adaptive MFA policy
  needs risk assessments turned on ([MFA](docs/mfa.md)), and custom databases
  do run the `verify`, `delete` and `change_email` scripts
  ([custom databases](docs/custom-db.md)).

### Upgrading

- From 1.0.0-rc.3.4 a rolling upgrade works: migration 0067 is not a breaking
  one. From an older version, read [upgrading](docs/upgrading.md) first.
- Storage plugins that store logs must be rebuilt to report `refreshed_users`.

## [1.0.0-rc.3.4]

A point release on rc.3.3: the console's navigation is reorganised and its
forms are tidied up.

### Changed

- Console: Email provider and Phone provider are their own pages in the
  Settings group of the sidebar. They are used to sign in and verify users,
  so they sit with the tenant-wide settings rather than under Branding as on
  Auth0. Branding keeps Phone templates and Email templates (Templates and
  Preview).
- Console: Passwordless is one page with Email and SMS tabs, each linking to
  its provider page.
- Console: Actions shows Library, Triggers, Execution lookup, Token exchange
  profiles and Modules as a tab bar. Actions logs stays under Monitoring.
- Console: Multi-factor auth has a Settings tab (policy, enrollment flags,
  security-key user verification, refresh provider availability) and one tab
  per factor holding that factor's provider, template and phone settings.
- Console URLs changed with these pages: `/phone-providers` is now
  `/phone-provider`, the Email provider is at `/email-provider`, and
  `/passwordless/email` and `/passwordless/sms` are `/passwordless?tab=email`
  and `?tab=sms`. The old paths are not redirected.
- Docker base images are pinned by digest.

### Fixed

- Console: buttons beside labelled fields line up with the inputs instead of
  the labels (Action dependencies and secrets, Execution lookup, trigger
  bindings, organization and user roles, SCIM and directory-sync mappings,
  self-service revoke, and the search rows).
- Console: the Organizations pager has space above it.

## [1.0.0-rc.3.3]

A point release on rc.3.2: read replicas, loading indicators across the
console, new applications that can sign in straight away, and dependency
and Go security updates.

### Added

- Read replicas for PostgreSQL and MySQL: `storage.replica_dsn` sends the
  login path's configuration reads, JWKS, and Management user and log
  search to a replica, with a lag bound (`storage.replica_max_lag`, default
  2s) and automatic fallback to the primary. Credentials, sessions, tokens,
  codes, MFA and every security decision keep reading the primary. See
  [read replicas](docs/deployment.md#read-replicas). Migration 0066 adds
  the `replica_heartbeats` table.
- `storage.max_open_conns` sets the database connection pool size
  (default 20, as before).
- A JMeter login load test in `tests/load/` for BlazeMeter, with a local
  podman stack that checks the test plan still works (not a benchmark).

### Changed

- A new first-party application starts with every connection of its tenant
  enabled, as on Auth0, so its hosted login page works at once. The tenant
  flag `flags.enable_client_connections` (default `true`) turns this off.
  Third-party applications and the Admin tenant's `Operators` connection
  are left out. The console's Quick start shows the "no connection"
  reminder only while an application has none (#154).
- Console: every area filled by a request shows a spinner while it loads.
  Reloads (paging, filters, search, refresh) keep what is on screen and
  overlay the spinner, and the spinner stops moving under reduced motion.
- Dependency updates: the MySQL driver (1.11.0), SQLite (modernc 1.64.0),
  the console's npm packages, and the pinned GitHub Actions.

### Fixed

- Console: closing Create tenant (Escape, Cancel or ×) returns keyboard
  focus to the tenant switcher (#167).
- Console: on phones, a populated Users table scrolls inside its own area
  instead of making the whole page scroll sideways (#169).

### Security

- Configuration keys ending in `dsn` are secret in the configuration
  reference, and log scrubbing masks fields named like `dsn`.
- Go 1.27.5 (building from source needs it) fixes GO-2026-7037, GO-2026-7038,
  GO-2026-7039 and GO-2026-7049 in `net/http`, `mime/multipart` and
  `encoding/json`; `golang.org/x/net` v0.64.0 fixes GO-2026-7051 and
  GO-2026-7052.

## [1.0.0-rc.3.2]

A point release on rc.3.1: accessibility fixes in the console and on the
hosted login pages, and clearer tenant domain editing.

### Changed

- Console: the browser tab title names the page, its open dialog and the
  tenant (for example "Users · acme · zeroauthy console"). After moving to
  another page, focus goes to its heading so screen readers announce it.
  See [console](docs/console.md).
- Tenant domains (Create tenant and Settings > Domains): each domain's
  status and its − button sit on the same line as the domain. The first
  domain is required and has no − button, so one always remains. **Check
  domain connection status** (formerly Check again) shows only while a
  domain is not working.
- Hosted login pages: sign-in, sign-up, password reset, passwordless,
  device-code and MFA code forms let the browser flag an empty required
  field before sending, instead of answering "Incorrect email/username or
  password". The server still validates every field.

### Fixed

- Hosted login pages: an error message is tied to its fields
  (`aria-invalid`, `aria-describedby`), so screen readers read it with the
  field.
- Console: the social and enterprise connection type options are named by
  the button text they show (WCAG 2.5.3).
- `make e2e-a11y` also audits the hosted sign-in (with its error state),
  sign-up and reset pages, the console's titles and focus, and the
  connection type list.

## [1.0.0-rc.3.1]

A point release on rc.3: console layout fixes and dependency updates for
security advisories in build and test tooling.

### Changed

- Console modals: Save and Cancel sit in a footer pinned to the bottom of
  the modal while a long form scrolls. Detail screens with tabs
  (applications, APIs, connections, social connections, users, roles,
  organizations, groups) open full screen at a fixed size and keep each
  tab's save button at the end of its form. See
  [console](docs/console.md).
- Custom domains: **Add domain** is a primary button in the page title that
  opens a modal explaining what to add, the certificate choices and the DNS
  steps that follow. Encryption keys: importing a customer-provided root key
  happens in a modal opened from a primary button.
- Create organization, Create role and Create user are primary buttons, like
  the other create actions.
- npm dependencies of the console's build and test tooling and of the E2E
  suites updated for Dependabot advisories (cross-spawn, minimatch, glob,
  joi, qs, body-parser); `npm audit` reports none. The server binary's Go
  dependencies are unchanged.
- The threat model covers the My Account API's boundaries.

### Fixed

- Console: on Users, Roles and Groups the search fields and their buttons
  line up; text fields, selects and buttons share one height, and the users
  search row wraps on narrow screens.
- Console: the social and enterprise connection type lists were cut off
  inside the create modal.

## [1.0.0-rc.3]

The third release candidate. Since rc.2: tenant administration in the
console, provider-managed domains for hosting providers, rolling upgrades
with a new-version notice, provider logos on login buttons, PostgreSQL
search indexes, Go 1.27.4 and dependency updates.

### Added

- Tenant administration in the console: the `system` tenant is shown as the
  **Admin Tenant**, with why it cannot be deleted or have its domain
  changed; other tenants have a **Danger zone** that deletes them after
  their name is typed. Domains are edited one per row (+ and −) when
  creating a tenant and in a new **Settings > Domains** tab, which asks
  before removing a domain that works. Home shows each domain's status
  from an HTTPS probe (new `GET /api/system/tenants/{name}/domains/status`,
  `server.domain_check.allow_private_networks`) with the CNAME record to
  add when it fails, and a domain another tenant uses is refused with that
  tenant's name. See [console](docs/console.md#tenant-settings-and-protection)
  and [deployment](docs/deployment.md#domain-status).
- Hosting providers: with `hosting.domains_token`, the new
  `GET /api/system/hosting/domains` lists every tenant domain so a provider
  can attach it to its platform; `hosting.managed_domains` tells customers
  so in the console, and `server.domain_check.cname_target` sets the CNAME
  target it names. See [deployment](docs/deployment.md#hosting-providers).
- Rolling upgrades: an older release keeps serving on a database a newer
  one migrated, unless a migration marked as breaking says otherwise (those
  are listed under **Breaking upgrade**). `/readyz` reports the version and
  schema state. See [upgrading](docs/upgrading.md#rolling-upgrades).
- New-version notice: operators with Admin Tenant access see on Home when a
  newer release is available. zeroauthy checks GitHub's releases feed about
  twice a day; `update_check.enabled: false` turns it off. See
  [update check](docs/deployment.md#update-check).
- Provider logos on login buttons: the hosted login page shows each
  provider's official logo (or an original look-alike for defunct providers)
  inside the themed **Continue with …** button, as does the console's new
  social type typeahead, which previews each button and keeps Custom OAuth 2
  pinned. Connections take a custom `options.icon_url` or an uploaded PNG,
  JPEG or WebP icon served from the tenant's host (migration 0064). See
  [social connections](docs/social-connections.md#connection-icons) and
  [connection icons](docs/connection-icons.md).
- Console layout polish: sidebar groups start collapsed and expand
  independently (headings in bold red, remembered per browser), the sidebar
  closes with |← and reopens with ☰, every create action is a button beside the page
  title, network ACLs, log streams, event streams, forms, flows, vault
  connections and self-service SSO create and edit in modals at their
  existing addresses, Self-service SSO and Forms use tabs kept in the
  address, and the enterprise connection type is a typeahead. See
  [console](docs/console.md#screens).
- GitHub Enterprise recipes (Plan 39e): a documented `oauth2` connection for
  signing in with GitHub Enterprise Server and GHE.com accounts, and a
  documented SAML2 Web App add-on setup for GitHub Enterprise Cloud and
  Server signing people in through zeroauthy. Both are tested verbatim from
  the guides in `make e2e-github` and `make e2e-saml`. As on Auth0, the
  `github` connection itself stays github.com only. See
  [social connections](docs/social-connections.md#github-enterprise) and
  [SAML](docs/saml.md#github-enterprise).

- PostgreSQL search indexes: user search (default order, exact and prefix
  matches on email, username and the name fields, identity terms such as
  the console's connection filter) and log search by user and application
  name use indexes, built concurrently after migrations; contains searches
  on email and name use `pg_trgm` when available. The protection-receipt
  sweep and the Actions job purge are indexed on every driver (migration
  0065). User searches skip counting matches unless `include_totals=true`.
  See [deployment](docs/deployment.md#postgresql-search-indexes).

### Changed

- Building from source needs Go 1.27.4 (was 1.26.11); release binaries and
  the image are built with it. Go 1.27.4 fixes GO-2026-6859 in `net/http`.
- Dependency updates: the PostgreSQL, MySQL and SQLite drivers, `x/net`,
  the console's Vue, vue-i18n, vue-router and test tooling, and the CI
  actions. The console type-checks with TypeScript 7's native compiler
  through `typescript-native-bridge`.
- The README is now a setup guide (Podman, Quadlet, upgrades, removal); the
  compatibility matrix was replaced by [compatibility](docs/compatibility.md).

### Fixed

- The SAML guide's mapping example had the profile path and the attribute
  name the wrong way round.

## [1.0.0-rc.2]

The second release candidate. Since rc.1: Forms and Flows with a visual
builder, ACUL and the remaining Universal Login modes, passkeys and WebAuthn,
token exchange, Token Vault, CIBA,
dynamic client registration, the My Account and My Organization APIs,
SAML, WS-Federation, SCIM, AD/LDAP, network ACLs, per-tenant master keys
with key rotation and customer-provided keys, a Linux sandbox for tenant
code, and the console in 29 more languages (beta).

**Before upgrading, read [upgrading](docs/upgrading.md).** This version
migrates the database (up to migration 0063) and seals new secrets in a new
envelope format under per-tenant master keys: rolling back past it means
restoring the pre-upgrade backup. On Linux, Actions and custom database
runners refuse to start when the sandbox cannot be applied, unless
`ZEROAUTHY_RUNNER__UNSANDBOXED=1`.

### Fixed

- Actions and custom database scripts on Linux could not resolve hostnames:
  the runner sandbox (Plan 45a) refused `sendmmsg`, which glibc's DNS client
  uses, so every `fetch` to a named host failed with `EAI_AGAIN`. Found by
  the live Stripe check.

### Added

- Forms and Flows Phase 2 (Plan 38e): a structured visual builder in the
  console for forms (an outline of steps, components and nodes with
  keyboard reordering, schema-generated property panels, a read-only
  diagram) and flows (an action list with a condition editor), keeping
  every member it does not edit; a "Stripe customer" post-login Action
  template that gives each user a Stripe customer, stores
  `app_metadata.stripe_customer_id` and adds it to the tokens; and a guide
  to doing vendor steps with the HTTP step until each is built on request.
  See [Forms and Flows](docs/forms-and-flows.md) and
  [Stripe customers](docs/stripe-customers.md).
- ACUL and the remaining Universal Login modes (Plan 44): advanced rendering
  of Universal Login screens with your own UI built on Auth0's ACUL SDK
  (`/api/v2/prompts/.../rendering` routes, a host page exposing
  `window.universal_login_context`, SRI-required head tags, a strict CSP,
  SDK form posts bound to the transaction cookie and origin), a console
  rendering editor, Deploy CLI `screenRenderers`, social button layout,
  secondary-action slots, `transaction.custom_domain` in templates,
  passkey-first identifier login and phone factors on MFA enrollment
  tickets. Client `client_metadata` is now stored. Migration 0063. See
  [ACUL](docs/acul.md) and [branding](docs/branding.md).
- Release leftovers (Plan 46): the console in 29 more languages, all marked beta until a fluent speaker reviews them (French, German, Spanish, Italian, Brazilian Portuguese, Dutch, Polish, Swedish, Japanese, Simplified Chinese, Korean, Turkish, Ukrainian, Czech, Danish, Finnish, Norwegian Bokmål, Romanian, Hungarian, Indonesian, Vietnamese, Greek, Bulgarian, Croatian, Slovak, Slovenian, Catalan, Thai and Hindi), loaded on demand; docs links that follow the server's release (`<meta name="zeroauthy-version">`), with the version and changelog link on Home; and an Android TV device-flow sample (`examples/android-tv`). See [i18n](docs/i18n.md#the-console) and [device flow](docs/device-flow.md).
- Security hardening (Plan 45a): sealed values now use envelope v2 under a
  per-tenant master key (migration 0062; v1 stays readable and `zeroauthy
  keys rewrap` converts it); server master key rotation with
  `security.previous_master_keys_file`, online startup rewrap and `zeroauthy
  keys status|rewrap`; Auth0's `/api/v2/keys/encryption` routes for rekey and
  customer-provided root keys (`CKM_RSA_AES_KEY_WRAP` import) with a console
  page; a Linux Landlock, seccomp and rlimit sandbox for the Actions and
  custom database runners (refuses to start without it unless
  `runner.unsandboxed`), one shared runner prelude, and retirement of a
  runner process whose log or mask budget is spent; HSTS on TLS zeroauthy
  terminates (`server.hsts` behind a proxy); a startup warning or refusal
  (`storage.require_tls`) for database connections without TLS; and scrubbed,
  capped, rate-limited storage plugin stderr. See
  [encryption keys](docs/encryption-keys.md), [Actions](docs/actions.md#linux-sandbox)
  and [upgrading](docs/upgrading.md).
- Infrastructure hardening (Plan 45c): durable, replica-shared certificate
  retry schedules (1 minute to 6 hours, ACME `Retry-After` honoured);
  DNS-01 through Cloudflare, Route 53 and RFC 2136 (TSIG) besides
  DigitalOcean, with CNAME delegation of `_acme-challenge`; custom public
  signing keys published on marked custom domains; a per-tenant CORS
  origin cache (exact, about 2000× faster with many clients); a sweep of
  orphaned upstream token records; Try and Action test runs limited to 10
  per minute per caller and tenant; enforced exponential backoff for MFA
  SMS and voice sends; serialized Actions deploy, bind and delete on
  MySQL; and an axe accessibility audit of every console route.
  Migrations 0059–0061. See [custom domains](docs/custom-domains.md),
  [signing keys](docs/signing-keys.md) and
  [attack protection](docs/attack-protection.md).
- Management API gaps (Plan 38d): users' effective roles and permissions
  (direct and through groups, always equal to what a token carries),
  `revoke-access`, device credentials (public keys and refresh-token
  entries, with users' own current-user tokens), risk assessment settings
  with connection-bound known devices and `clear`, a client's enabled
  connections, the remaining retired Rules and Hooks routes, and every
  documented list parameter on the routes zeroauthy serves (`/clients` `q`
  and checkpoints, `/roles` and `/custom-domains` checkpoints, `/logs`
  `search` and `sort`, …). Console: effective access on the user page,
  Revoke all access, Risk assessment settings. Storage plugins need
  `device_credentials.v1`; migration 0058. See
  [Management API](docs/management-api.md).
- Network ACLs (Plan 38c): `/api/v2/network-acls` with first-match
  enforcement on every tenant request (block, allow, redirect and
  monitoring rules on client and connecting IPs, hostnames, user agents
  and trusted JA3/JA4 headers), unique priorities, at most 10 per tenant,
  changes on every replica within 10 s, `acls_summary` logs, the console
  page with a local test panel, seed `network_acls` and the Deploy CLI
  `networkACLs` round trip. Geo, ASN and Auth0-managed lists are stored and
  never match. Storage plugins need `network_acls.v1`; migration 0057. See
  [Network ACLs](docs/network-acls.md).
- Forms and Flows, Phase 1 (Plan 38b): the forms, flows, executions and
  Flows Vault connection Management APIs in Auth0's JSON (validated against
  the frozen OpenAPI schemas; vault setups sealed and write-only), hosted
  forms with steps, flow and router nodes, `api.prompt.render` in post-login
  and password-reset-post-challenge with `event.prompt`, the `{{ }}`
  expression helpers and the core flow actions (FLOW, JSON, XML, JWT, OTP,
  EMAIL, HTTP and AUTH0). Vendor integrations are stored but not run.
  Console editors, seed and Deploy CLI round trips. Storage plugins need
  `forms_flows.v1`; migration 0056. See [Forms and Flows](docs/forms-and-flows.md).
- Token Vault (Plan 43): users connect accounts at Google, Microsoft,
  GitHub, OIDC/Okta, generic OAuth 2.0 and the OAuth 2.0 social providers
  through the My Account connected-accounts routes, and first-party
  applications exchange a refresh or access token for the provider's access
  token (`federated-connection-access-token` grant, refreshed when it
  expires within 60 s). Disconnecting, user deletion and connection deletion
  revoke the provider token best effort. `GET
  /api/v2/users/{id}/connected-accounts`, the console's user tab and
  application grant, seed `connected_accounts`, and the `seta`/`feta` log
  events. Storage plugins need `token_vault.v1`. See
  [Token Vault](docs/token-vault.md).

- Actions III (Plan 40): session and refresh-token effects, browser account
  linking, external authentication methods, local risk and event signals,
  per-client `/userinfo` custom claims, signup fields/custom database IDs and
  organization context for custom database scripts. Persisted Action console
  output now follows the 256-character aggregate limit. See [Actions](docs/actions.md).

- Tier 2 social providers (Plan 39d): Baidu, Bitly, d Account, Dwolla,
  Evernote (and sandbox, OAuth 1.0a), Exact Online, Planning Center,
  SoundCloud, 37signals, Untappd, VK, Weibo, WordPress.com and Yandex.
  Fitbit and Instagram connections are stored and exported but sign-in is
  refused, because those providers retired the APIs. See
  [social connections](docs/social-connections.md).
- Remaining social providers, Tier 1 (Plan 39b): Facebook, LinkedIn, X
  (Twitter, OAuth 2.0 or 1.0a), Amazon, PayPal (and sandbox), Salesforce
  (and sandbox and community), Yahoo, LINE, Dropbox, Box, Bitbucket and
  Shopify, each from a provider descriptor with Auth0's option flags; the
  generic `oauth1` strategy; native Google ID-token and Facebook
  session-info token exchanges. Storage plugins need `social.v1`. See
  [social connections](docs/social-connections.md).
- CIBA with the email channel (Plan 41c): `POST /bc-authorize` lets a
  first-party confidential application ask a user to approve a sign-in;
  the user approves through the emailed `async_approval` link at
  `/bc-verify` and the application polls `/oauth/token` with
  `urn:openid:params:grant-type:ciba`. Clients gain
  `async_approval_notification_channels`. Migration 0053 adds the request
  store (storage plugins need `ciba.v1`). See [CIBA](docs/ciba.md).
- Dynamic Client Registration and Client ID Metadata Documents (Plan 41b):
  open RFC 7591 registration at `/oidc/register` creates third-party `tpc_`
  applications; an HTTPS metadata document URL can be a `client_id`, with
  `POST /api/v2/clients/cimd/preview` and `/register` for administrators
  and the seed's `cimd_clients`; client grants accept `default_for:
  third_party_clients`. Migration 0052 adds the client fields and the
  external client ID index (storage plugins need `cimd.v1`). See
  [Dynamic Client Registration](docs/dynamic-client-registration.md).
- My Organization API (Phase A): `/my-org/v1` lets organization
  administrators manage their organization's details, members, member
  roles and invitations, scoped by the token's organization. Activation
  creates the system API `https://{canonical host}/my-org/`;
  administrators' permissions come from organization roles; applications
  carry `my_organization_configuration`; roles carry
  `my_organization_visible`. Migration 0050 adds its storage (storage
  plugins need `my_org.v1`). See
  [My Organization API](docs/my-organization-api.md).
- My Organization API Phase B: organization administrators claim domains
  and verify them through DNS, create and manage their organization's
  enterprise identity providers (connections linked to the organization),
  link verified domains for home realm discovery, and set up SCIM
  provisioning with tokens. The system API gains 18 scopes (added at
  startup to activated APIs). Migration 0051 adds domain claims. Domain
  verification uses `server.custom_domains.dns_resolver`. See
  [My Organization API](docs/my-organization-api.md).
- My Account API: `/me/v1` lets signed-in users list, enroll, verify,
  rename and delete their own passkeys, WebAuthn keys, TOTP, email and phone
  factors, recovery codes and passwords, and list the factors the tenant
  offers. Activation creates the system API `https://{canonical host}/me/`
  (console, Management API or seed `my_account_api`); applications get
  access through user client grants; each host has its own audience. See
  [My Account API](docs/my-account-api.md).
- WS-Federation: the WS-Fed Web App add-on (`addons.wsfed`, with realms in
  the new `client_aliases`) makes zeroauthy a WS-Fed identity provider with
  signed SAML 1.1 tokens, federation metadata and sign-out, and `adfs`
  enterprise connections sign users in through ADFS or any WS-Fed identity
  provider. Migration 0045 adds `client_aliases` (unique per tenant) and
  `form_template`; storage plugins need the `wsfed.v1` capability. Console,
  seed and Deploy CLI support accompany it. See
  [WS-Federation](docs/ws-federation.md).
- SAML 2.0: the SAML2 Web App add-on (`addons.samlp`) makes zeroauthy a
  SAML identity provider, with `api.samlResponse` in post-login Actions, and
  `samlp` enterprise connections sign users in through upstream SAML
  identity providers. Both directions support the Redirect and POST bindings
  and signed single logout. Migration 0044 adds client add-ons, session SAML
  participants and the assertion replay table; storage plugins need the
  `saml.v1` capability. Console, seed and Deploy CLI support accompany it.
  See [SAML](docs/saml.md).

- OIDC claims requests, phone/address/profile claims, requested MFA step-up,
  per-client ID token algorithms, back-channel logout with durable delivery,
  and enterprise upstream global revocation. Console, seed and Deploy CLI
  support accompany the settings. See [logout](docs/logout.md).
  Global revocation tolerates an upstream clock up to 60 seconds ahead and
  accepts a one-element `aud` array.

- Refresh Tokens II: strict rotation overlap and conversion, multi-resource
  and session-bound online tokens, downstream DPoP, grant/session revocation,
  token/session metadata and device history, and client-credentials quotas.
  Console, seed and Deploy CLI support accompany the new Management routes.
  See [refresh tokens](docs/refresh-tokens.md) and [upgrade notes](docs/upgrading.md).

- Enterprise OIDC and Okta login: front-channel form post, explicit endpoints,
  PKCE modes, claim mapping and userinfo, signed client assertions, encrypted
  ID tokens, upstream PAR, public connection keys and home realm discovery.
  Migration 0041 preserves existing back-channel connections and stores sealed
  connection keys. See [enterprise connections](docs/enterprise-connections.md).

- GitHub social connection (`github`): OAuth app sign-in with S256 PKCE, the
  Auth0 scope flags, a numeric `github|<id>` identity and a verified primary
  email required when `email` is on. GitHub Enterprise, device flow and token
  refresh are not supported. See [the guide](docs/social-connections.md#github).

- Sign in with Apple web login and native iOS authorization-code exchange,
  operator-owned signing keys, private-relay profiles and first-login names.
  Console, seed and Deploy CLI support include stored native-social switches;
  Google and Facebook native exchanges remain deferred to Plan 39b. Migration
  0037 adds native-social client persistence. See [the guide](docs/social-connections.md).

### Changed

- Hosted login now completes MFA before showing consent. Accepting an invitation,
  assigning membership, creating a session and recording the login commit with
  authorization. Abandoning a fresh login at either prompt leaves those changes
  unapplied. Post-login Actions retain their position.
- Management clients listing a user's organizations need `read:organizations`.
  Listing organization members requires `read:organization_members`, plus
  `read:organization_member_roles` when including roles. User search on v2/v3
  ignores the legacy `connection` parameter. See [upgrading](docs/upgrading.md).
- Console Management calls for custom-host tenants and passwordless test sends
  use the system host. The admin CSP derives its connection sources from server
  configuration.
- User updates can clear eight nullable profile attributes and request phone
  verification. Verification jobs and tickets accept an organization for a
  member. Email-provider reads expose configured public credential members and
  support field projection.
- New signup codes last 900 seconds. Send limits distinguish connection and
  purpose. Brute-force protection records the first refused attempt in each
  settled block. PostgreSQL and MySQL lock the affected counters in key order.
- The MFA sweep removes stale unconfirmed authenticators. User lists batch MFA
  lookups and authorization codes capture MFA evidence at issue time.
- The tenant JWKS (`/.well-known/jwks.json`) no longer includes `alg` on the
  signing keys, for every tenant and for keys created earlier. One key signs
  both RS256 and PS256 tokens, and jose-based verifiers such as
  `express-oauth2-jwt-bearer` refused PS256 tokens against a key marked
  `RS256`. Verifiers that select keys by `kid` are unaffected (D-0063, C19).

## [1.0.0-rc.1]

The first public release: an **early preview** for people to try. It covers
what most Auth0 tenants use, but not everything; the
[compatibility matrix](docs/compatibility.md) lists the gaps, and the
[roadmap](docs/superpowers/specs/2026-10-19-zeroauthy-management-roadmap-design.md)
lists what comes next (Plans 35 onward).

### Added

- **Authentication API and hosted Universal Login.** Authorization code with
  PKCE, client credentials, refresh tokens with rotation, password and
  password-realm grants, `/dbconnections` signup and password change, logout,
  consent and third-party applications, pushed authorization requests (PAR),
  and the device authorization flow. OpenID Foundation certified for the Basic,
  Config and Form Post OP profiles (commit `38b4229`).
- **Multi-factor authentication.** One-time passwords (any authenticator app),
  email, SMS and voice, recovery codes, MFA policies, remember-browser, hosted
  MFA prompts, `mfa_required` and the MFA grants, Actions `multifactor` and
  `challengeWith*` APIs, Guardian and user authentication-method APIs.
- **Passwordless and phone.** Email and SMS passwordless connections, magic
  links and the OTP grant, phone identifiers on database connections, phone
  password reset, Twilio and Amazon SNS senders, and custom phone providers
  through Actions.
- **Management API.** Applications, APIs and client grants, connections
  (database, custom database, Google, Microsoft, generic OAuth 2 and OIDC,
  email accounts, passwordless), users with search, sessions, tickets and
  import/export including password hashes, tenant settings, attack protection,
  signing keys, email providers and templates, phone providers and templates,
  branding and custom text, custom domains with automatic certificates, roles
  and permissions, Actions and Modules, organizations with invitations, logs,
  log streams, stats and event streams.
- **Admin console** for all of the above.
- **Storage.** SQLite, PostgreSQL 14+ and MySQL 8.0.17+, an in-memory store,
  and gRPC storage plugins (protocol `store.v1` with negotiated capabilities).
- **Tooling compatibility.** Tested as a black box with node-auth0, the Auth0
  CLI, the Auth0 Deploy CLI, Auth0 SPA JS, auth0-react, nextjs-auth0,
  auth0-auth-js, express-openid-connect and Auth0.NET.
- **Releases.** Static binaries for linux/amd64, linux/arm64 and darwin/arm64
  with SHA-256 checksums, and a multi-arch container image on GHCR.
- **Testing kit.** Run zeroauthy as a disposable, seeded login server for
  local and CI end-to-end tests with real logins: `server.tls_self_signed`
  generates a throwaway CA and certificate at startup, and
  [docs/testing.md](docs/testing.md) with `examples/testing/` provides a seed,
  docker compose, a GitHub Actions job and sample tests.
- **Configuration reference.** [docs/configuration.md](docs/configuration.md)
  lists every setting with its `ZEROAUTHY_*` environment variable and
  default, generated from the code.
- **Request rate limits** on the Authentication API (`security.rate_limit`).

### Known limitations

- WebAuthn, passkeys, SAML, WS-Federation, enterprise directories, CIBA, JAR
  and token exchange are not implemented yet (Plans 33b and 35–44).
- Auth0 Deploy CLI 9.x cannot export Guardian factor providers because of a
  bug in the tool itself; the server's provider API works (D-0059).

[Unreleased]: https://github.com/occupysaas/zeroauthy/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.0
[1.0.0-rc.3.4]: https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.0-rc.3.4
[1.0.0-rc.3.3]: https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.0-rc.3.3
[1.0.0-rc.3.2]: https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.0-rc.3.2
[1.0.0-rc.3.1]: https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.0-rc.3.1
[1.0.0-rc.3]: https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.0-rc.1
