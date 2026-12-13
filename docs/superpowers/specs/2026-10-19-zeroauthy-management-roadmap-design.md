# zeroauthy — Design: finishing the Management API (roadmap, Plans 19 onward)

- **Status:** Draft for maintainer review (2026-10-19); Plans 29 onward and the follow-up plans 39–47 refreshed 2026-10-28
- **Date:** 2026-10-19
- **Scope:** every Auth0 Management API v2 resource not covered by slices 1–4 (applications, APIs, client grants, database connections, users and jobs), broken into plans with an order, dependencies and a short design each.
- **Inputs:** the management design (`2026-10-18-zeroauthy-management-design.md`), the users design (`2026-10-19-zeroauthy-users-design.md`), the compatibility matrix, the follow-ups file, and the maintainer's 2026-10-19 rulings.

## 0. Where we are (2026-11-29)

**Merged to `main`:** Plans 1–35 and 33b, 36, 37a–c, 38a, 38b, 39a–d, 40,
41a–c, 42a, 42b, 43, 45b and 48, plus the 1.0 preview's core release
pipeline (Plan 46 core, [RELEASING.md](../../../RELEASING.md)). Every
parallel-paths track that needed no further ruling is done.

**What is left** (each has a merged spec and plan unless noted; the open
rulings are in the table below):

| Item | Plan | Blocked on |
|---|---|---|
| X1 | maintainer-only item | maintainer |
| — | 47 hosted zeroauthy | not designed yet |
| — | 38e Forms and Flows Phase 2 (**merged** 2026-11-30, PR #121) | vendor steps, CUSTOM/FILE/SOCIAL deferred, built on request (D-0201) |

Open follow-ups from the merged plans are in their implementation records
and in [plan-1-followups.md](../plan-1-followups.md) (observation points).

### Designed 2026-11-16 (spec and plan merged; implementation status below)

Every remaining parallel-paths item except X1 (maintainer-only) has a spec and
an implementation plan. S1 / Plan 39a (Apple) is implemented and merged into `main` (2026-11-17, plan-branch CI green at `74752598`). O3 / Plan 45b is [implemented](../2026-11-16-plan-45b-implementation-record.md) (all 14 tasks). As of 2026-11-29, F1–F5, P2–P6, S2, A1, A2, U1, U2 and O3 are merged too; the rows below say which. Rulings the maintainer still has to give are listed
per item; items without rulings can start as soon as their track allows.

| Item | Plan | Spec | Rulings needed before (parts of) implementation |
|---|---|---|---|
| F1 | 36 enterprise OIDC (**merged** 2026-11-19, PR #70) | [spec](2026-11-16-zeroauthy-enterprise-oidc-design.md) | none |
| P2 | 48 refresh tokens II (**merged** 2026-11-21, PR #73) | [spec](2026-11-16-zeroauthy-refresh-tokens-ii-design.md) | none |
| P3 | 41a OIDC extras, logout (**merged** 2026-11-21, PRs #74, #76) | [spec](2026-11-16-zeroauthy-oidc-extras-logout-design.md) | none (ruled 2026-11-17: no front-channel logout; spec-compliant defaults; certify logout right after 41a merges) |
| P4 | 41b DCR and CIMD (**merged** 2026-11-26, PR #102) | [spec](2026-11-16-zeroauthy-dynamic-client-registration-design.md) | none |
| P5 | 41c CIBA (email channel; **merged** 2026-11-26, PR #103) | [spec](2026-11-16-zeroauthy-ciba-design.md) | none |
| P6 | 43 Token Vault (**merged** 2026-11-29, PR #112) | [spec](2026-11-16-zeroauthy-token-vault-design.md) | none (ruled 2026-11-28: first-party only; best-effort revocation; separate vault) |
| F2 | 37a SAML (**merged** 2026-11-22, PR #81) | [spec](2026-11-16-zeroauthy-saml-design.md) | none (ruled 2026-11-21: vendor goxmldsig + etree; E2E `@node-saml/node-saml` and `samlify`; SHA-1/RSA-1_5 opt-in only) |
| F3 | 37b WS-Fed and ADFS (**merged** 2026-11-23, PR #85) | [spec](2026-11-16-zeroauthy-ws-federation-design.md) | none (inherits F2's) |
| F4 | 37c SCIM, groups, self-service (**merged** 2026-11-24, PR #87) | [spec](2026-11-16-zeroauthy-scim-self-service-design.md) | none (ruled 2026-11-22: phases A → B → C; Phase C with fixture Directory API coverage, live check later) |
| F5 | 38a AD/LDAP (**merged** 2026-11-24, PR #88) | [spec](2026-11-16-zeroauthy-ad-ldap-design.md) | none (ruled 2026-11-22, recommended options: Auth0 AD/LDAP Connector protocol, not a native LDAP bind; E2E pins the connector release with its mock LDAP server; replica forwarding over internal HTTPS) |
| S1 | 39a Apple | [spec](2026-11-16-zeroauthy-apple-design.md) | **done** (merged 2026-11-17, [record](../2026-11-16-plan-39a-implementation-record.md)) |
| S2 | 39b social providers (GitHub split out as 39c, **merged** 2026-11-19, PR #71; Tier 1, `oauth1` and native Google/Facebook **merged** 2026-11-27, PR #105; Tier 2 (Plan 39d) **merged** 2026-11-28, PR #107; S2 complete; GitHub stays on its adapter, ruled 2026-11-28) | [spec](2026-11-16-zeroauthy-social-providers-design.md) | ruled 2026-11-27: Tier 1 order as listed, Tier 2 later, fixtures only; Tier 2 (Plan 39d): retired providers stored and refused, GitHub not ported |
| S3 | 39e GitHub Enterprise recipes (implemented 2026-12-01 on `plan-39e-github-enterprise`, [record](../2026-12-01-plan-39e-implementation-record.md)) | [spec](2026-12-01-zeroauthy-github-enterprise-design.md) | none (maintainer 2026-12-01: documented and tested recipes, no `github` host options) |
| A1 | 40 Actions III (**merged** 2026-11-28, PR #109) | [spec](2026-11-16-zeroauthy-actions-iii-design.md) | none |
| A2 | 38b Forms and Flows, Phase 1 (**merged** 2026-11-29, PR #111) | [spec](2026-11-16-zeroauthy-forms-flows-design.md) | none (ruled 2026-11-28: structured JSON console, no visual builder; vendor integrations deferred, no vendor chosen; LR38b-4, -8, -9 confirmed) |
| U1 | 42a My Account API (**merged** 2026-11-26, PR #98) | [spec](2026-11-16-zeroauthy-my-account-api-design.md) | none (seed shorthand optional) |
| U2 | 42b My Organization API (**merged** 2026-11-26: Phase A PR #99, Phase B PR #100) | [spec](2026-11-16-zeroauthy-my-organization-api-design.md) | none (ruled 2026-11-25: build while Early Access; Phase B requested 2026-11-26) |
| H1 | 44 ACUL (**merged** 2026-11-30, PR #120) | [spec](2026-11-16-zeroauthy-acul-design.md) | none (ruled by delegation 2026-11-30: no Classic Login; §6 boundary; canonical host allowed; SDK 1.11.0 E2E only; D-0230) |
| M1 | 38d Management gaps (**merged** 2026-11-29, PR #115) | [spec](2026-11-16-zeroauthy-management-gaps-design.md) | none (ruled by delegation 2026-11-29: verifiable-credential templates not planned; `/keys/encryption` is Plan 45a's) |
| O1 | 38c network ACLs (**merged** 2026-11-29, PR #114) | [spec](2026-11-16-zeroauthy-network-acls-design.md) | none (ruled by delegation 2026-11-29: geo/ASN stored, never match; system tenant exempt) |
| O2 | 45a security hardening (**merged** 2026-11-29, PR #117) | [spec](2026-11-16-zeroauthy-security-hardening-design.md) | none (ruled by delegation 2026-11-29: hierarchy confirmed; sandbox refuses without opt-out; DB TLS warns in 1.x; external KMS a later plan; D-0260) |
| O3 | 45b flow and API fixes (**merged** 2026-11-18, PR #64) | [spec](2026-11-16-zeroauthy-flow-api-fixes-design.md) | none |
| O4 | 45c infrastructure (**merged** 2026-11-29, PR #116) | [spec](2026-11-16-zeroauthy-infrastructure-hardening-design.md) | none (ruled by delegation 2026-11-29: Cloudflare, Route 53, RFC 2136 with CNAME delegation; design §3 backoff; `@axe-core/playwright` 4.14.0) |
| O5 | 46 leftovers (**merged** 2026-11-30, PR #119) | [spec](2026-11-16-zeroauthy-release-leftovers-design.md) | none (ruled by delegation 2026-11-29: as many languages as possible, 29 shipped beta; no reviewer yet; TV sample built manually, no CI; D-0290) |

Decision-ID blocks follow the parallel-paths design; migrations in the plans
carry provisional numbers (0037 onward) and are renumbered at merge.

### Done

| Plans | What |
|---|---|
| 1–6 | Core server, keys, discovery, client credentials, hosted login, code flow with PKCE, refresh rotation, logout, i18n, password grants, signup and reset, email, SQL drivers |
| 7–8 | gRPC storage plugins; custom database connections (Node runner, import mode) |
| 9–11 | Consent and third-party apps, PAR, device flow |
| 12 | OIDF conformance in CI (Basic, Config, Form Post, RP-Initiated: passing locally) |
| 13 | Management API foundation, operators and console sign-in, **applications** |
| 14 | **APIs** (resource servers) and **client grants** |
| 15 | **Database connections** and enabled clients |
| 16 | Console frame: every section routed, planned pages previewed |
| 17–18 | Users, search, identities, sessions, refresh tokens, grants, tickets; import/export and verification-email jobs |
| 19 | Tenant settings, attack protection, user blocks and shared password-flow enforcement |
| 20 | Managed signing keys, stored-only custom JWKS, console controls and local Deploy CLI migration for supported families |
| 21–23 | Email providers/templates, branding and Universal Login, custom domains and automatic certificates |
| 24–25 | Generic OAuth/OIDC, Google and Microsoft personal/work/school account connections |
| 26 | Tenant roles/direct permissions, runtime RBAC, four token profiles, console and Deploy CLI role migration |
| 27 | Actions I: post-login/credentials-exchange, npm builds, redirect/continue, Management API, console, seed and Deploy CLI; /userinfo custom claims deferred |
| 28 | Actions II: signup, post-change-password, reset-page and custom-email triggers, durable job queue, Modules, console, seed and Deploy CLI; secrets isolated per tenant, not per module (D-0054) |
| 29–30 | Organizations I and II: members, roles, connections, organization login, invitations, client grants, discovery domains |
| 31–32 | Logs, log streams and stats; event streams |
| 33 | MFA I: OTP, email, recovery codes, policies, remember browser, hosted prompts, MFA grants and APIs (WebAuthn moved to Plan 33b) |
| 33b | Passkeys and WebAuthn MFA: passkeys on database connections, security keys and device biometrics, native passkey APIs and grant, per-host relying party IDs |
| 34 | Passwordless and phone: email/SMS connections, magic links, OTP grant, Twilio/SNS/custom providers, SMS and voice MFA, phone identifiers and reset |
| 35 | Client credentials: `private_key_jwt`, JAR, token exchange profiles (merged 2026-11-15, PR #17) |
| 39a | Sign in with Apple: web and native login, ES256 client secrets, console, seed and Deploy CLI (merged 2026-11-17) |
| 36 | Enterprise OIDC: `oidc`, `okta`, Entra extras, connection keys (PR #70) |
| 37a–c | SAML (PR #81), WS-Federation and ADFS (PR #85), SCIM, groups, self-service SSO and Google Workspace provisioning (PR #87) |
| 38a | AD/LDAP through the Auth0 AD/LDAP Connector protocol (PR #88) |
| 38b | Forms and Flows, Phase 1: forms, flows, executions, Flows Vault, hosted forms, `api.prompt.render`, core flow actions (PR #111) |
| 39b–d | Social providers: GitHub (PR #71), Tier 1 with `oauth1` and native Google/Facebook (PR #105), Tier 2 (PR #107) |
| 40 | Actions III: session and refresh-token effects, account linking, external authentication methods, `/userinfo` claims (PR #109) |
| 41a–c | OIDC extras and logout (PRs #74, #76), Dynamic Client Registration and CIMD (PR #102), CIBA with the email channel (PR #103) |
| 42a–b | My Account API (PR #98) and My Organization API (PRs #99, #100) |
| 43 | Token Vault and connected accounts (PR #112) |
| 45b | Flow and API fixes (PR #64) |
| 46 core | Release pipeline: tagged releases, GHCR images (1.0 early preview) |
| 48 | Refresh tokens II (PR #73) |

### Management API coverage by resource

Auth0's Management API reference has about 40 resource groups. Status of each:

| Status | Count | Resources |
|---|---|---|
| **Done / implemented locally** | 38 | signing keys (custom public-key publication deferred); clients, resource-servers, client-grants, connections (database strategy); users, users-by-email, tickets, grants, sessions and refresh tokens (Plan 17); jobs (Plan 18); tenant settings, attack protection, user blocks (Plan 19); email provider and templates (Plan 21); branding, themes, prompts/custom text (Plan 22); custom domains (Plan 23); social strategies I (Plan 24), Microsoft/Google email-account connections (Plan 25), roles and permissions (Plan 26), Actions I and II (Plans 27–28), Organizations I (Plan 29); logs, log streams and stats (Plan 31); and, merged by 2026-11-29, organizations II, event streams, client credentials / token exchange, enterprise OIDC, guardian (MFA, passkeys), passwordless and phone branding, SAML/WS-Fed/SCIM/self-service, AD/LDAP, forms and flows (Phase 1) |
| **Remaining** | — | `/keys/encryption*` (Plan 45a, implemented), `/prompts/rendering` (Plan 44); verifiable-credential templates not planned; Early Access routes tracked |
| **Not planned** | 4 | rules, rules-configs, hooks (end-of-life on Auth0), customer-managed encryption keys |

The future Additional social providers plan is deferred without an assigned number and is not an extra counted resource group here.

Read as the roadmap's resource groupings, the nine groups that were still planned on 2026-11-03 (about 70% done then) are implemented as of 2026-11-29, network ACLs (Plan 38c) and the Plan 38d gaps too. Read as work, the remaining plans are larger than the finished Management API ones, because most carry a runtime feature (MFA, Actions, organizations, social login) rather than only endpoints. The Authentication API side (sub-project 1) is complete apart from what those features add.

## 1. Goal and ground rules

**Goal:** zeroauthy is a 1:1 drop-in replacement for Auth0's Management API. "Finished" means every resource in Auth0's public Management API reference, except the ones listed in §5 as not planned, is either:
- **implemented:** the endpoints answer in Auth0's shape, and the behaviour they configure actually happens at login, token or email time; or
- **stored, not enforced:** accepted, stored and returned so tools such as `auth0-deploy-cli` round-trip, while the feature behind it is visibly marked as not enforced yet (the D-0042 pattern). This is a temporary state, never the end state for a plan's own resources.

**Parity rule.** The endpoints alone are not parity: a role that never reaches a token, or a branding theme that never reaches a page, is a broken drop-in. Each plan therefore includes the runtime work (Authentication API, hosted pages, emails) that its resources configure. That makes several plans "feature" plans with a Management API face, and it is why the sub-project 2 features (MFA, passwordless, social, Actions) appear in this roadmap.

**Every plan keeps the established shape** (Plans 13–17):
1. A changelog review since the last one (core spec §13).
2. **Task 1: observation** on the maintainer's dev tenant for points the docs leave open, by a separate observer session, in `docs/compat/observations/` (CLEAN_ROOM.md). Some resources need a paid Auth0 plan or add-on; where the maintainer's tenant cannot show the behaviour, the documented behaviour is followed and the gap is logged (as for permissive third-party clients, D-0025).
3. Store changes in memory, SQL and gRPC drivers with storetest; a migration; proto fields and RPCs.
4. Endpoints in `api/management.yaml`, contract-tested; shared rules in a `*rules` package used by seed, API and console.
5. Runtime work, localized through the catalog.
6. Console pages: the Plan 16 preview becomes live.
7. Black-box E2E: `auth0-cli` where it has commands, `node-auth0` or `go-auth0` otherwise, Playwright for hosted pages and the console, and from Plan 20 the growing `auth0-deploy-cli` round trip.
8. Docs, compatibility matrix, decisions, follow-ups.

**Design depth.** Plans marked **short** can be planned directly from their section here after Task 1. Plans marked **full** need their own brainstorming and design document first, because they carry product decisions this roadmap cannot settle (a runtime, a protocol, a new UI flow).

## 2. Order

Ordered by dependencies first, then by how much a typical tenant (and the maintainer's own use) relies on the resource, then by size. The maintainer may reorder anything without breaking a dependency in the "needs" column.

| Plan | Area | Depth | Needs |
|---|---|---|---|
| 17 | Users, tickets, grants, sessions, refresh tokens (users design) | short (done) | — |
| 18 | Jobs: user import with hashes, export, verification email (users design) | short (done) | 17 |
| 19 | Tenant settings, attack protection, user blocks | short (done) | 17 |
| 20 | Signing keys, `auth0-deploy-cli` round trip | short (done) | 19 |
| 21 | Email provider and email templates | short (done) | 19 |
| 22 | Branding: themes, settings, Universal Login page templates, prompts and custom text | full (done) | 21 |
| 23 | Custom domains with automatic certificates | full (done) | 19 |
| 24 | Social connections I: generic OAuth 2 and OIDC, Google | full (done) | 17 |
| 25 | Email-account sign-in: Microsoft personal and work/school; Google/Gmail/Workspace coverage | full (done) | 24 |
| 26 | Roles and permissions (RBAC) | short (done) | 17 |
| 27 | Actions I: runtime, post-login, credentials exchange, npm dependencies, the Actions API | full (done) | 26 |
| 28 | Actions II: signup, password/reset, custom email and Modules | full (done) | 27 |
| 29 | Organizations I: organizations, members, roles, enabled connections, login with an organization | full (done) | 26 |
| 30 | Organizations II: invitations, client grants, discovery domains | full (done) | 29, 21 |
| 31 | Logs, log streams, stats | full (done) | 19 |
| 32 | Event streams | full (done; documented local limitations) | 31 |
| 33 | MFA I: OTP, email, recovery codes, WebAuthn, policies, the MFA API, user authentication methods | full (done; WebAuthn → 33b) | 21, 27 |
| 33b | Passkeys and WebAuthn MFA: connection passkey options, client `mobile`, native passkey APIs, security-key settings | full | 33, 23 |
| 34 | Passwordless and phone: email and SMS connections, phone providers and templates, MFA by SMS and voice | full (done) | 33 |
| 35 | Client credentials: `private_key_jwt`, JAR, token exchange profiles | short (done) | 27 |
| 36 | Remaining enterprise OIDC: `oidc`, `okta`, Entra extras, connection keys (`waad` sign-in moves to 25) | short | 24, 25 |
| 37 | SAML and WS-Federation (sub-project 4), SCIM, self-service SSO profiles | full | 36 |
| 38 | AD/LDAP connector, Forms and Flows, network ACLs, remaining resources | full | 27, 37 |
| 39 | Additional social providers (Apple, Facebook, GitHub, …) | short (Apple full; 39a Apple done) | 24 |
| 40 | Actions III: newer triggers, Early Access members, `/userinfo` claims | short | 28, 22 |
| 41 | OIDC protocol extras, CIBA, formal OIDF certification | full | 33, 35 |
| 42 | My Account API and My Organization API | full | 30, 33 |
| 43 | Token Vault and connected accounts | full | 24, 35 |
| 44 | ACUL and the remaining Universal Login modes | full | 22, 29, 33 |
| 45 | Operational hardening sweep | short | — |
| 46 | Release pipeline, packaging, samples | short | 45 |
| 47 | Hosted zeroauthy (multi-tenant SaaS) | full | 29, 31, 46 |
| 48 | Refresh tokens II: rotation conversion, strict leeway, grant-revocation cascade, multi-resource and session-bound tokens | short | 17, 3 |

Plans 17 and 18 come from the users design. Plan 37 is sub-project 4 of the core spec and may itself split. Plans 39–47 are follow-ups (§3a): 39, 40 and 45 can run at any point after their dependencies; 41 should follow 33 and 35 so the certification run covers JAR and `acr`; 47 comes last.

## 3. Plans

### Plan 19 — Tenant settings, attack protection, user blocks (slice 5a)

**Implementation records (2026-10-25):** [standalone spec](2026-10-21-zeroauthy-tenant-settings-attack-protection-design.md), [implementation plan](../plans/2026-10-21-zeroauthy-plan-19-tenant-settings-attack-protection.md), and operator guides ([tenant settings](../../tenant-settings.md), [attack protection](../../attack-protection.md)). Tasks 1–12 are implemented, reviewed and verified. The final whole-branch review's legacy suspicious-IP transition finding was fixed and re-reviewed. Local SQLite/PostgreSQL/MySQL, race, console, source, CLI/SDK/browser and conformance checks passed with the documented warning/review/skip counts. No live Auth0 tenant or CAPTCHA/breach provider was called.

**Endpoints:**
- `GET/PATCH /api/v2/tenants/settings`: every documented field. Enforced where zeroauthy has the feature: `friendly_name`, `picture_url`, `support_email`, `support_url`, `default_audience`, `default_directory`, `session_lifetime`, `idle_session_lifetime`, `enabled_locales`, `device_flow`, `pushed_authorization_requests_supported`, `skip_non_verifiable_callback_uri_confirmation_prompt`, `session_cookie.mode` and `allowed_logout_urls`. Flags (except read-only disable_impersonation), `default_redirection_uri`, `error_page`, `customize_mfa_in_postlogin_action` and other inventoried future fields are stored, not enforced, until their plan.
- `/api/v2/attack-protection/brute-force-protection`, `/breached-password-detection`, `/suspicious-ip-throttling`, `/bot-detection`, `/captcha`.
- `/api/v2/user-blocks` (by identifier, by user ID; list and unblock), `/api/v2/anomaly/blocks/ips/{ip}` (check and unblock).

**Runtime:**
- Login throttles move into the store (the Plan 2, 5 and 6 multi-instance follow-ups), using the frozen documented/local rules (connection and identity plus optional IP for brute force; IP for suspicious-IP throttling), with Auth0's thresholds as defaults and the `shields` (`block`, `user_notification`, `admin_notification`) and `allowlist`.
- Breached password detection: checks at signup, login and reset against a k-anonymity range API (Have I Been Pwned's Pwned Passwords, opt-in, outbound HTTPS) or an offline list file; Auth0's shields (`block`, `user_notification`, `admin_notification`) and stages.
- CAPTCHA: server-side verification for the documented providers zeroauthy can reach (reCAPTCHA v2 and Enterprise, hCaptcha, Friendly Captcha v1); providers that need a vendor contract (Arkose, Auth Challenge, Simple CAPTCHA) stored but unavailable; required challenges fail closed. Turnstile has no frozen wire contract. Bot detection levels drive when the CAPTCHA appears.
- The "blocked account" and "breached password" notification emails wait for Plan 21; until then the `user_notification` shield logs a warning (a decision).

**Console:** Tenant settings (General, Sessions, Advanced, Languages) and Attack protection become live; the user detail gains "unblock" for brute-force blocks.

**E2E:** `auth0 tenant-settings` and `auth0 protection` commands (auth0-cli), a Playwright brute-force lockout and unblock, a breached-password refusal against a local mock range API.

### Plan 20 — Signing keys and the `auth0-deploy-cli` round trip (slice 5b)

**Design and execution records (2026-10-25):** [standalone spec](2026-10-25-zeroauthy-signing-keys-deploy-cli-design.md) and [implementation plan](../plans/2026-10-25-zeroauthy-plan-20-signing-keys-deploy-cli.md). Managed signing APIs, stored-only custom JWKS, console controls and offline bootstrap are implemented. Local Deploy CLI YAML/directory generated/preserved-credential round trips pass for clients, APIs, grants and tenant settings. Database/provider/attack-protection handlers are explicitly tool-unsupported pending their required APIs. Upstream observer evidence remains unavailable. See [signing-keys.md](../../signing-keys.md), [deploy-cli.md](../../deploy-cli.md), and the plan's acceptance record.

**Endpoints:** `GET /api/v2/keys/signing`, `GET /api/v2/keys/signing/{kid}`, `POST /api/v2/keys/signing/rotate`, `PUT /api/v2/keys/signing/{kid}/revoke`; GET/PUT/DELETE `/api/v2/keys/custom-signing` stores custom **public** JWKS. Public documentation describes custom-domain key distribution, not private-key signing; the draft defers publication to Plan 23 and prohibits using uploaded keys for zeroauthy's internal token verification. `/api/v2/keys/encryption` (customer-managed root key) is listed in §5.

**Runtime:** the key manager exposes rotate and revoke through the API; previous keys are retained until explicit revocation. Custom public keys remain outside canonical JWKS and internal token trust.

**Round trip:** `auth0-deploy-cli` export from an Auth0 tenant (the maintainer's dev tenant), import into zeroauthy, export from zeroauthy, and compare. Resource types that zeroauthy does not have yet are listed in `AUTH0_EXCLUDED`; each later plan removes its types from that list, so the round trip grows with the roadmap. Open decisions carried from the follow-ups and settled here: keeping client IDs and secrets on migration (D-0039), the system API name (D-0041).

**Console:** Signing keys under Settings (list, rotate, revoke with confirmation).

**E2E:** `auth0-deploy-cli` in YAML and directory formats; `auth0 api` for the key endpoints.

### Plan 21 — Email provider and email templates

**Implementation record (2026-10-25):** [standalone design](2026-10-25-zeroauthy-email-provider-templates-design.md), [implementation plan](../plans/2026-10-25-zeroauthy-plan-21-email-provider-templates.md), and [operator guide](../../email.md). Implemented and covered by local Go, SQL, SDK, deploy-cli and browser lanes. Live upstream observation and paid-provider delivery were not performed; formal OIDF certification is not claimed.

**Endpoints:** `GET/POST/PATCH/DELETE /api/v2/emails/provider`; `POST /api/v2/email-templates` and `GET/PUT/PATCH /api/v2/email-templates/{templateName}` for every documented template name (`verify_email`, `verify_email_by_code`, `auth_email_by_code`, `reset_email`, `reset_email_by_code`, `welcome_email`, `blocked_account`, `stolen_credentials`, `enrollment_email`, `mfa_oob_code`, `user_invitation`, `change_password`, `password_reset`, `async_approval` and any added since).

**Runtime:**
- Tenant providers: SMTP, SendGrid, Mailgun, Mandrill, SparkPost, SES, Azure Communication Services, MS365 and Resend. The server-wide driver remains the fallback when no tenant provider is enabled. `custom` delivery is provided by the Plan 28 Actions trigger; other enabled providers retain their transport.
- Restricted Liquid evaluator with bounded parsing and execution; no external Liquid engine dependency. Provider credentials are envelope-encrypted and write-only. See `docs/email.md` for TLS, outbound policy, template escaping and secret reinjection.
- Verification, reset, welcome and user security notices are active. Code, MFA, invitation and approval templates remain stored-only until their workflows are implemented. Welcome and security sends use durable claims; uncertain sends are not retried.

**Console:** Provider, template and isolated preview pages are implemented. Zeroauthy-specific system-host preview and test-send routes target an authenticated operator's authorized tenant and verified address; details are in D-0047 and `docs/email.md`.

**E2E:** node-auth0 `emails` and `emailTemplates`; actual deploy-cli YAML/directory import; Playwright signup, verification, welcome replay and second-tenant SMTP isolation. `make e2e-email` runs the dedicated browser lane and is included in CI. Local conformance results and unavailable handlers are recorded in the Plan 21 acceptance record.

### Plan 22 — Branding and Universal Login (full design)

**Implemented (2026-10-26):** [spec](2026-10-25-zeroauthy-branding-universal-login-design.md), [plan](../plans/2026-10-25-zeroauthy-plan-22-branding-universal-login.md), [acceptance record](../plan-22-implementation-record.md), and [operator guide](../../branding.md).

**API and persistence:** All 16 branding/theme/template/prompt/custom-text/partial operations, scoped tenant isolation, canonical configuration with CAS, seed ownership and one-time legacy migration. Memory, SQLite, PostgreSQL, MySQL and additive gRPC support are verified. Creating a theme activates it; deleting the default restores base branding.

**Runtime:** Original hosted pages use typed theme styles and a bounded Liquid/HTML/CSS subset with trusted head/widget insertion and built-in fallback. Identifier-first database login binds both steps to the existing authorization transaction and protection pipeline. Four partial slots on login/identifier/password/signup support accessible transient `ulp-` fields. Locale aliases share one custom-text resource. Email rendering retains its existing mode and limits.

**Console:** Accessible resource editors preserve drafts, reject stale replies and handle uncertain writes. Synthetic preview renders saved settings plus drafts in a capability-free sandbox with no network access.

**Verified boundaries:** Actual pinned Node SDK and Auth0 CLI exercise all 16 operations; branded and baseline browser/email lanes and local OpenID conformance pass. Strict Deploy CLI YAML/directory × generated/preserved credential migrations cover unblocked families. Plan 23 supersedes the former unavailable-template result with real custom-domain inventory and strict template-body round trips. Exact live upstream observation is unavailable; no certification or unrestricted Auth0-template parity is claimed.

**Deferred/stored-only:** Classic, WebAuthn/social controls, Actions validation/forwarding, organization context and ACUL require later plans. Custom domains are implemented by Plan 23. Captured partial values remain in the expiring transaction and never reach metadata, tokens, mail or custom database scripts. Tenant JavaScript and arbitrary HTML/CSS are rejected. Tenant templates supersede the old filesystem template-directory follow-up.

### Plan 23 — Custom domains with automatic certificates (implemented)

[Design](2026-10-26-zeroauthy-custom-domains-design.md),
[implementation record](../2026-10-26-plan-23-implementation-record.md),
[operator guide](../../custom-domains.md).

**API/storage:** Nine scoped operations (including Test and default selection),
TXT ownership proof, one normalized global host owner, pinned canonical identity,
additive memory/SQLite/PostgreSQL/MySQL/gRPC state and fenced TLS leases.

**Runtime:** Managed HTTP-01/TLS-ALPN-01 ACME, encrypted shared account/orders/keys,
renewal/expiry, cross-replica challenges, authenticated customer proxies and
bounded public-only diagnostics. Deployment-owned apex/wildcard DNS-01 uses
DigitalOcean, as a local extension. Authentication artifacts and notification
links retain their public origin; canonical Management API audiences stay stable.

**Console/tooling:** Accessible add/detail/proof/diagnostics/default controls,
one-time secret recovery, stale-response guards and bounded polling. Pinned
SDK/CLI exercise nine operations; strict Deploy CLI migrations include real
domains and nonempty Universal Login template body files, with explicit
proof/default staging and canonical-default preparation.

**Boundaries:** Exact live Auth0/provider behavior is unobserved. RP ID and custom
public signing JWKS remain stored-only; ACUL, prompt-partial domain context,
additional DNS providers and challenge delegation remain follow-ups. The operator
guide defines fleet rollout/rollback and legacy noncanonical reauthentication.

### Plan 24 — Social connections I: generic OAuth 2 and OIDC, Google (full design; slice 6a)

**Draft design and plan (2026-10-26):** [standalone spec](2026-10-26-zeroauthy-social-connections-design.md) and [implementation plan](../plans/2026-10-26-zeroauthy-plan-24-social-connections.md). Includes the basic `oidc` back-channel strategy ahead of Plan 36; enterprise discovery and remaining OIDC features stay there. Implemented 2026-10-26: see the [implementation record](../2026-10-26-plan-24-implementation-record.md) and [operator guide](../../social-connections.md).

**Endpoints:** `/api/v2/connections` accepts strategies `oauth2` and `google-oauth2` with their documented `options`; `/users/{id}/identities` link and unlink social identities; `federated-connections-tokensets` stays out.

**Runtime:** federated login from `/authorize` (`connection=` and buttons on the login page), state and PKCE to the upstream, ID token validation for OIDC upstreams, profile mapping into Auth0's normalized profile (`identities[].isSocial`, `access_token` storage rules), `set_user_root_attributes`, upstream token storage as Auth0 stores it (readable with `read:user_idp_tokens`), matching imported users by provider user ID (the users design import keeps `identities`).

**Full design questions:** the upstream-token storage policy, how Auth0's `fetchUserProfile` script for `oauth2` runs (Node runner from Plan 8 or Actions), account linking (Auth0 links nothing automatically; zeroauthy matches that).

**E2E:** a mock OIDC provider in a container; auth0-cli `connections` with the new strategies; Google against the maintainer's dev credentials, manual and optional.

### Plan 25 — Microsoft and Google email-account sign-in

**Implemented 2026-10-27:** see the [implementation record](../2026-10-26-plan-25-implementation-record.md) and [operator guide](../../email-account-connections.md). [Standalone spec](2026-10-26-zeroauthy-email-account-connections-design.md) and [implementation plan](../plans/2026-10-26-zeroauthy-plan-25-email-account-connections.md). Add `windowslive` for Microsoft personal accounts (including Outlook/Hotmail) and the `waad` Microsoft Entra work/school sign-in subset brought forward from Plan 36. Preserve and explicitly verify existing `google-oauth2` support for Gmail, other Google accounts and Google Workspace. This is account authentication, not mailbox access or outbound email delivery. **Full**, because organizational issuer/key validation and safe identity migration require more than provider profiles.

**Deferred: Additional social providers (future plan, number unassigned).** Move `apple`, `facebook`, `github`, `linkedin`, `twitter`, `amazon`, `discord`, `slack` and the remaining social list here. Apple is implemented by Plan 39a; remaining providers belong to Plan 39b. Do not implement these in Plan 25 or renumber Plans 26–39.

### Plan 26 — Roles and permissions (RBAC)

**Implemented and locally verified (2026-10-27):** [standalone spec](2026-10-27-zeroauthy-roles-permissions-design.md), [implementation plan](../plans/2026-10-27-zeroauthy-plan-26-roles-permissions.md), [implementation record](../2026-10-27-plan-26-implementation-record.md), and [operator guide](../../rbac.md). Tenant roles, direct permissions, runtime RBAC, four token dialects and live console controls are implemented. Groups and organization roles remain deferred. All local SQL/race/console/SDK/CLI/browser/Deploy CLI checks pass; local OpenID conformance has zero failed modules with warning/review/skip counts recorded. Live observations remain unavailable.

**Endpoints:** `/api/v2/roles` (CRUD), `/roles/{id}/permissions`, `/roles/{id}/users`, `/users/{id}/roles`, `/users/{id}/permissions`; resource server `enforce_policies` and `token_dialect` values `access_token_authz`, `rfc9068_profile`, `rfc9068_profile_authz` become enforced (D-0041 lists them inert).

**Runtime:** with RBAC on, requested scopes are capped by the user's permissions; the `permissions` claim appears for the `_authz` dialects; client credentials unaffected, as on Auth0.

**Console:** Roles list and detail (permissions, users); a Roles tab on user detail; RBAC switches on API detail.

**E2E:** auth0-cli `roles` and `users roles`; express-oauth2-jwt-bearer `requiredScopes` against a token carrying permissions.

### Plan 27 — Actions I (full design)

**Implemented and locally verified (2026-10-28); final independent review
pending:** [spec](2026-10-27-zeroauthy-actions-design.md),
[plan](../plans/2026-10-27-zeroauthy-plan-27-actions.md),
[implementation record](../2026-10-27-plan-27-implementation-record.md) and
[operator guide](../../actions.md). Fourteen Management operations, immutable
versions, encrypted secret snapshots, ordered bindings, post-login and
credentials-exchange run through the shared permission-sandboxed Node runner.
Npm dependency builds, store-backed replica artifacts, redirect/continue,
console, durable create-only seed ownership and Actions-capable plugins are
implemented. Remaining triggers/Modules and /userinfo custom-claim echo remain
deferred; unsupported security APIs fail closed.

**Verification:** complete SQL/race/console, SDK/CLI/browser and all four local
Deploy CLI cells finished successfully; local OpenID conformance has zero
failed modules, with warning/review/skip counts retained in the record. The
first full Go run's local diagnostic timeout and successful retry are recorded.
Live upstream observation remains unavailable. This is local implementation
evidence, not formal certification or a claim that all Actions APIs exist.

### Plan 28 — Actions II

**Done (2026-10-28):** [spec](2026-10-28-zeroauthy-actions-ii-design.md), [plan](../plans/2026-10-28-zeroauthy-plan-28-actions-ii.md), [record](../2026-10-28-plan-28-implementation-record.md). Adds pre-/post-user-registration, post-change-password, password-reset-post-challenge and custom-email-provider; durable encrypted jobs with leases/retries; ten Modules operations, immutable pins, console, seed and Deploy CLI. CLI/SDK/browser and four-cell Deploy acceptance passed; the final whole-branch review and its fix wave are recorded, including the D-0054 limit that secrets are separated only per tenant, not per module. Phone triggers remain Plan 34; custom token exchange Plan 35; event streams Plan 32.

**Scope:** `pre-user-registration` (blocking), `post-user-registration`, `post-change-password` (non-blocking, durable job queue), `password-reset-post-challenge` (blocking, can redirect), `custom-email-provider` (retryable; Plan 21's stored `custom` provider becomes live); Actions Modules (ten operations, pinned per Action version, tombstones); console, seed and Deploy CLI.

**Deferred by the spec:** `send-phone-message`/`custom-phone-provider` → 34; `custom-token-exchange` → 35; `event-stream` → 32; `api.authentication.*` → 33; `api.prompt.render` → 38; `password-hash-migration`, `login-post-identifier`, `signup-post-identifier`, `post-credential-validation` and Early Access members (custom user IDs through `api.user.setUserId`, risk signals, `security_context` JA3/JA4) → 40. The public changelog now lists `setUserId` at signup as available; Plan 40's Task 1 rechecks its status.

### Plan 29 — Organizations I (full design)

**Done.** Implemented locally: [operator guide](../../organizations.md) and
[verification record](../2026-10-28-plan-29-implementation-record.md).
D-0055 observed corrections supersede original defaults. The EA connections
compatibility subset and empty client-grants read shipped for Deploy CLI;
Plan 30 retains full entitlement/grant/discovery workflows. Independent final
branch review is recorded separately from Task 14 regression results.

**Endpoints:** `/api/v2/organizations` (CRUD, `name/{name}` lookup), `/organizations/{id}/members`, `/members/{user_id}/roles`, `/organizations/{id}/enabled_connections` (`assign_membership_on_login`, `show_as_button`, `is_signup_enabled`), `/users/{id}/organizations`; client fields `organization_usage`, `organization_require_behavior` become enforced (inert since D-0039).

**Runtime:** `organization` parameter at `/authorize`; the organization prompt (`pre_login_prompt`, `post_login_prompt`, `no_prompt`); `org_id` and `org_name` claims; membership checks; organization branding and Liquid context on hosted pages; organization-scoped roles in tokens; `event.organization` in post-login and organization registration triggers.

**Carried in:** per-tenant operators (the Plan 13 follow-up): the system API sets an operator's tenant list and tenant-scoped operator tokens, as a short sub-design. Hosted-signup `is_signup_enabled` per organization connection.

**Console:** Organizations list and detail (members, connections, roles, branding).

**E2E:** auth0-cli `orgs`; auth0-spa-js with `organization`; Playwright login through the organization prompt.

### Plan 30 — Organizations II

**Design:** [Organizations II](2026-10-29-zeroauthy-organizations-ii-design.md).
**Implementation:** [Plan 30](../plans/2026-10-29-zeroauthy-plan-30-organizations-ii.md).

Organizations II implementation is in final verification. See the
[implementation record](../2026-10-29-plan-30-implementation-record.md) for actual
SDK/CLI/browser and driver outcomes, including unavailable checks.

The implementation includes invitation CRUD and durable delivery, application
login forwarding and verified-account acceptance, application entitlement,
client-subject grant associations and explicit-organization M2M enforcement,
domain attestation/email discovery, bounded organization search, EA connection
enablement/local names/delegation metadata, password-change organization context,
console management and create-only seed configuration. The existing pinned
Deploy tool supports a smaller documented policy subset and rejects unsupported
active policy during offline preflight.

Domain verification is administrator attestation, not automated DNS proof. MFA
is unavailable in the platform; first-time federated invitation provisioning
fails closed while existing provisioned federated accounts are supported.
Token quotas and default M2M organization selection remain Plan 35, groups and
inherited roles Plan 38, SAML/WS-Fed organization login Plan 37, and the
My Organization API/self-service organization administration Plan 42.

### Plan 31 — Logs, log streams, stats (complete locally)

**Complete locally (2026-11-01):** [spec](2026-10-30-zeroauthy-logs-streams-stats-design.md), [implementation plan](../plans/2026-10-30-zeroauthy-plan-31-logs-streams-stats.md), [record](../2026-10-30-plan-31-implementation-record.md), and [operating guide](../../logs.md). Tasks 1–16, bootstrap privacy repair, final review fixes and local acceptance are complete. [Final validation](../2026-11-01-plan-31-final-validation.md) records exact source identities, retries, skips and conformance outcomes; [review and decisions](../2026-11-01-plan-31-final-review.md) records the remaining local limitations.

**Runtime:** tenant logs/page/checkpoint/user reads, streams CRUD and stats; asynchronous scrubbed recording, memory/SQL/gRPC persistence, retention, bounded Lucene queries and six delivery adapters. EventBridge/EventGrid configurations stay suspended without delivery. The frozen inventory lists 60 emitted targets and 120 deferred codes; the [source/event-test audit](../2026-10-31-plan-31-task-16a2-audit.md) maps all 60, without claiming fresh execution of every test. Recording may drop events without failing the initiating request; daily counters follow persisted batches.

**Console:** Logs search/detail and unfiltered Live, bounded failure-only view, Actions logs/execution console and explicit denial reason, Log streams/health, daily activity and active users on Home. Operator diagnostics are local extensions; public execution shape remains unchanged.

**Acceptance:** the production SQLite fixture exercises the deny/fix/retry Action journey, modern/bundled legacy node-auth0 reads/stats, all HTTP stream formats, restart replay and representative-secret sink scanning. The deny/fix/retry journey and pinned CLI filtered/unfiltered list, tail and stream CRUD passed. Final Go race, three-backend SQL, console/source checks, required E2E and conformance commands passed with recorded skips and warning/review outcomes; the initial timeout and stale browser fixture failures remain visible in the record.

### Plan 32 — Event streams

**Done locally (2026-11-02):** [spec](2026-11-01-zeroauthy-event-streams-design.md), [plan](../plans/2026-11-01-zeroauthy-plan-32-event-streams.md), [record](../2026-11-01-plan-32-implementation-record.md), [operator guide](../../event-streams.md). Tasks 1–13 implement transactional catalog events, sealed write-only webhook authorization, webhook/Action destinations, failure recovery, SSE resume, memory/SQL/Events-v1 plugin storage, console, seed and Deploy CLI. EventBridge remains stored disabled; groups wait for Plan 38. No signature header is invented. Task 14 local HTTPS browser/SDK/CLI/SSE acceptance, whole-branch review, correctness fixes and fresh final regression are complete. All twelve commands exited 0 on fixed source; [actual skips and conformance warning/review outcomes](../2026-11-02-plan-32-postfix-validation.md) remain explicit. Separate Auth0 observer evidence E1–E8 is unavailable; local choices remain documented in D-0058.

### Plan 33 — MFA I (full design)

**Designed 2026-11-02:** [spec](2026-11-02-zeroauthy-mfa-design.md), [plan](../plans/2026-11-02-zeroauthy-plan-33-mfa.md) (14 tasks, D-0059, migration 0033). Trimmed for v1.0 on 2026-11-02: WebAuthn MFA and passkeys move to Plan 33b, after 1.0. **v1.0 scope:** [release scope](2026-11-02-zeroauthy-v1-release-scope.md) (accepted 2026-11-02) sets what ships before 1.0 and reorders the remaining plans.

**Done locally (2026-11-03):** Tasks 1–13 implement the runtime and administration; Task 14 adds the production MFA acceptance harness and the final regression. The whole-branch review found one Critical (MFA API tokens obtainable with a password alone) and six Important defects (no MFA record purge, five-minute TOTP page expiry, stale-email and disabled-factor lockouts, tickets spent on GET, tenant-wide enrollment scans); all are fixed with regressions, and the affected packages (race), three-dialect SQL, source checks and `make e2e-mfa` exited 0 on fixed source. The repository-wide race suite and other E2E targets were not rerun after the fixes. Recorded failures, skips and warnings stay distinct from passes: the pinned Deploy CLI provider-export matrix still fails, and conformance reports warning/review/skip outcomes. The [implementation record](../2026-11-02-plan-33-implementation-record.md) and D-0059 retain unobserved M1–M9 gaps; deferred review Minors are in the Plan 1 follow-ups.

**Endpoints:** `/api/v2/guardian/factors` (`GET`, `PUT /{name}`), `/guardian/policies`, `/guardian/enrollments/{id}`, `POST /guardian/enrollments/ticket`, `/guardian/factors/sms|phone/...` templates and providers stored for Plan 34; user endpoints `/users/{id}/authentication-methods` (CRUD), `/users/{id}/enrollments`, `DELETE /users/{id}/multifactor/{provider}`, `POST /users/{id}/recovery-code-regeneration`, `POST /users/{id}/multifactor/actions/invalidate-remember-browser`.

**Runtime:** enforced factors `otp`, `email`, `recovery-code`; WebAuthn flags stored until Plan 33b; policies (`all-applications`, `confidence-score`, never); MFA prompts on hosted login with remember-browser; the Authentication API `/mfa/associate`, `/mfa/challenge`, `/mfa/authenticators` and the `mfa-otp`, `mfa-oob`, `mfa-recovery-code` grants with `mfa_required` (the Plan 5 follow-up); `api.multifactor.enable` in post-login Actions; the MFA email templates from Plan 21. `push-notification` (needs Auth0's Guardian app) and `duo` stay stored, not enforced (§5).

**Carried in:** `api.authentication.challengeWith`/`challengeWithAny` and `api.multifactor.enable` (fail closed since Plans 27–28) in post-login and `password-reset-post-challenge`; tenant `customize_mfa_in_postlogin_action` (stored since Plan 19); passkey connection options (D-0042) (WebAuthn hosted-page controls and RP ID enforcement remain Plan 33b); `acr`/`amr` values needed by Plan 41.

**E2E:** `make e2e-mfa` covers Playwright enrollment/challenge with an independent RFC 6238 generator, recovery, remember/invalidate, SSO and Actions; pinned node-auth0 Guardian/user APIs, auth0-auth-js plus raw MFA grants, raw Auth0 CLI APIs, and representative-secret scans. Default backends are SQLite and memory; PostgreSQL/MySQL use isolated SQL DSNs. Recorded results remain distinct from pending final-matrix checks.

### Plan 33b — Passkeys and WebAuthn MFA (full design)

**Designed 2026-11-05:** [spec](2026-11-05-zeroauthy-passkeys-webauthn-design.md), [plan](../plans/2026-11-05-zeroauthy-plan-33b-passkeys-webauthn.md) (19 tasks, D-0062, migration 0035, store capability `webauthn.v1`). Operator guide: [passkeys](../../passkeys.md).

**Complete (2026-11-08):** all 19 tasks are implemented and reviewed. Task 19's `make e2e-passkeys` passed on SQLite and memory, and plan-branch CI run [42455574557](https://github.com/occupysaas/zeroauthy/actions/runs/42455574557) passed every job (race tests, SQL databases, console, all E2E suites, conformance) at `03e51b9`. The final regression fixed older-schema migration tests broken by 0035, the Plan 15 and Plan 33 journeys meeting the new passkey and security-key UI, and a `requires_other_factor` Guardian row extension the Deploy CLI would have carried into Auth0 (removed; D-0062). The whole-branch review fixes landed, and the maintainer ruled that a key on another domain enrolls only a new security key (LR33b-5, D-0062). Merged to `main` as `2f0f8d6`. Follow-ups: Actions MFA ordering ([follow-ups](../plan-1-followups.md)); deferred review minors (double MFA evaluation on finish, duplicated `webauthn.v1` capability checks, hard-coded native options timeout, challenge-table KV use, login-page writes per view).

### Plan 34 — Passwordless and phone (full design)

**Designed 2026-11-03:** [spec](2026-11-03-zeroauthy-passwordless-phone-design.md), [plan](../plans/2026-11-03-zeroauthy-plan-34-passwordless-phone.md) (16 tasks, D-0060, migration 0034). Maintainer rulings 2026-11-03: the whole scope ships in one plan (passwordless first; SMS/voice MFA, phone identifiers and phone reset included); Twilio required, Amazon SNS as the first native extension provider, `custom-phone-provider` Actions for the rest; Vonage, Azure Communication Services and more mail providers are later follow-ups; existing phone data is checked when phone identifiers are enabled, never rewritten by migration.

**Acceptance in progress (2026-11-03):** Tasks 1–15 are implemented and committed: passwordless/phone APIs and runtime, storage/Phone v1, Actions, SMS/voice MFA, phone identifiers/reset, console, seed and focused Deploy CLI compatibility. Task 16 adds production acceptance and final regression. Whole-branch final review remains a separate pending gate at the user’s requested stopping point. [Implementation record](../2026-11-03-plan-34-implementation-record.md).

**Endpoints:** `/api/v2/connections` with strategies `email` and `sms` and their options (templates, OTP length and lifetime, brute force); `/api/v2/branding/phone/providers` (`twilio`, `custom`) and `/branding/phone/templates` (CRUD, test); `/guardian/factors/sms|phone` providers and templates go live.

**Provider ruling (maintainer, 2026-11-02):** behaviour should match Auth0, but zeroauthy is not tied to Twilio. Ship built-in Twilio **and native** non-Twilio SMS providers. Candidates are Amazon SNS, Vonage and Azure Communication Services; Task 1 sets the final list. Extra provider names are a marked extension, and Auth0's documented values keep their meaning. `custom-phone-provider` Actions remain for anything else. MFA and password-reset messages use the same providers. Email already supports multiple providers (Plan 21).

**Runtime:** `/passwordless/start` and the `passwordless/otp` grant; code and magic-link login on hosted pages; SMS through Twilio or the `send-phone-message`/`custom-phone-provider` Actions; MFA by SMS and voice; phone-based password reset (the management design follow-up); phone numbers as identifiers (`attributes` stored since D-0042 become enforced).

**Carried in:** the `send-phone-message` and `custom-phone-provider` Action triggers (deferred by Plan 28). Maintainer note (2026-10-28): users will want SMS choices beyond Twilio, such as Amazon SNS and Azure Communication Services. Decided 2026-11-02: native providers beyond Twilio are in scope (see the provider ruling above), alongside `custom-phone-provider`. Also: the phone-provider-protection API (unblocks Deploy CLI's attack-protection handler, Plan 20), passwordless bot policy (Plan 19 owner), and the code-based email templates (`verify_email_by_code`, `auth_email_by_code`, `reset_email_by_code`, stored-only since Plan 21).

### Plan 35 — Client credentials, JAR, token exchange

`/api/v2/clients/{id}/credentials` (CRUD) with `public_key` and `x509_cert` credentials; `private_key_jwt` client authentication at `/oauth/token`, `/oauth/par` and `/oauth/revoke`; JAR (`request` objects signed with those keys); `signed_request_object` client settings; `/api/v2/token-exchange-profiles` with the custom token exchange grant and its Action (Plan 28). mTLS client auth and RAR are listed in §5 for a later decision. Also carries the `custom-token-exchange` trigger (deferred by Plan 28), its tenant protection settings (Plan 19 owner), `HS256`/`PS256` and `signing_secret` for resource servers, and lifts D-0035 (`request_not_supported`). **Short.**

**Designed 2026-11-08:** [spec](2026-11-08-zeroauthy-client-credentials-jar-token-exchange-design.md), [plan](../plans/2026-11-08-zeroauthy-plan-35-client-credentials-jar-token-exchange.md) (16 tasks, D-0063, migration 0036, store capability `client_credentials.v1`). Guides: [client authentication](../../client-authentication.md), [custom token exchange](../../token-exchange.md).

**Implemented (2026-11-15):** all 16 tasks are implemented, and Tasks 1 to 15 are reviewed; [record](../2026-11-08-plan-35-implementation-record.md). `make e2e-client-auth` (pinned auth-js, node-auth0, express-oauth2-jwt-bearer, auth0-cli 1.37.0, Deploy CLI 9.1.0 handlers, the console and a representative-secret audit) is wired into the plan-branch CI and passed in run 43761646827. The E2E check resolved C19: signing JWKs are now published without `alg`. Merge is pending green CI and maintainer approval. Follow-ups: `verify_email` sends nothing yet; the tenant MFA policy is not applied to exchanges (C20); the Deploy CLI four-cell matrix does not yet carry token exchange profiles; the Task 15 deferrals ([follow-ups](../plan-1-followups.md)).

### Plan 36 — Enterprise OIDC connections

Remaining `oidc` and `okta` enterprise features, front-channel OIDC, home-realm discovery by `domain_aliases`, and `/api/v2/connections/{id}/keys` (`GET`, `POST .../rotate`) for connections that sign requests. Also `GET /api/v2/connections/{id}/status`, and `DELETE /api/v2/connections/{id}/users?email=`. Basic `oidc` back-channel login was brought forward to Plan 24; the public-cloud v2 `waad` work/school sign-in subset was implemented in Plan 25. This plan retains Entra features beyond that subset and must not reimplement its login adapters. **Short**, on Plans 24–25's federation core.

**Designed 2026-11-16 (paths item F1):** [spec](2026-11-16-zeroauthy-enterprise-oidc-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-36-enterprise-oidc.md) (16 tasks, D-0120, one migration numbered at merge, store capability `connection_keys.v1`). Adds front channel, explicit endpoints, claim mapping, PKCE modes, `private_key_jwt` and encrypted ID tokens towards the provider, upstream PAR, `okta`, home realm discovery (also `waad`), connection keys, delete-users-by-email and status. `/status` is AD/LDAP only on Auth0 (F5); Okta Universal Logout moves to P3; Entra Graph groups to F4.

**Implemented and locally verified/reviewed (2026-11-18):** all 16 tasks on
`plan-36-enterprise-oidc`; full CI and maintainer approval remain before merge.
See the [implementation record](../2026-11-16-plan-36-implementation-record.md).

### Plan 37 — SAML, WS-Federation, SCIM, self-service SSO (full design; sub-project 4)

SAML as identity provider (`samlp` addon on clients) and as service provider (`samlp` connections), WS-Federation (`wsfed` addon, `adfs` connection), `/samlp/{client_id}` metadata, SAML logout; `/api/v2/connections/{id}/scim-configuration` (and tokens) with an inbound SCIM 2.0 server; `/api/v2/self-service-profiles` and SSO tickets with the self-service setup flow. Directory groups from SCIM and enterprise connections (Plan 26 left groups out) land here if Auth0 documents a groups resource at build time. Likely two or three plans after its design.

**Split by the parallel paths:** F2 = 37a SAML, F3 = 37b WS-Federation and ADFS, F4 = 37c SCIM and self-service SSO. **37a designed 2026-11-16:** [spec](2026-11-16-zeroauthy-saml-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-37a-saml.md) (10 tasks, D-0130): the IdP addon (SSO, metadata, SLO, IdP-initiated, `api.samlResponse`) and SP connections (ACS, metadata, encryption, IdP-initiated, SLO, keys). Defaults the docs omit come from Auth0's MIT `node-samlp`. Rulings needed: the XML-signature implementation (recommended: vendor goxmldsig + etree into `internal/third_party`), E2E npm pins, and SHA-1. **37b designed 2026-11-16 (F3):** [spec](2026-11-16-zeroauthy-ws-federation-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-37b-ws-federation.md) (6 tasks, D-0140): the `wsfed` addon (passive requestor, SAML 1.1 RSTR, metadata, sign-out; defaults from Auth0's MIT `node-wsfed`) and `adfs` connections, on 37a's XML core. **37b implemented 2026-11-22** on branch `plan-37b-wsfed` (D-0140, LR37b-1…14; [record](../2026-11-22-plan-37b-implementation-record.md)); merge pending CI and maintainer approval. **37c designed 2026-11-16 (F4):** [spec](2026-11-16-zeroauthy-scim-self-service-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-37c-scim-self-service.md) (three phases, D-0150): (A) inbound SCIM 2.0 with directory groups and group roles (groups are GA on Auth0, so they ship), (B) self-service SSO profiles, tickets, the hosted assistant and connection profiles, (C) Google Workspace directory provisioning.

### Plan 38 — AD/LDAP, Forms and Flows, the rest (full design)

- **AD/LDAP:** the `ad` strategy. Auth0's AD/LDAP connector is open source (MIT); the design decides whether zeroauthy speaks that connector's protocol (so existing connectors keep working) or ships its own LDAP bind.
- **Forms and Flows:** `/api/v2/forms`, `/api/v2/flows`, `/flows/{id}/executions`, `/flows/vault/connections`; `api.prompt.render` in Actions (fails closed since Plan 28); a visual flow builder is a large console project.
- **Network ACLs:** `/api/v2/network-acls` with enforcement at the edge of every tenant request; the October 2026 changelog added an Early Access tenant ACL rule editor, so the rule shape is rechecked at build time.
- **Pre-1.0 review additions:** `/api/v2/keys/encryption*` (BYOK, GA in Auth0) and Early Access `/keys/network-acls*`; HTTP message signatures for tenant ACLs (changelog 2026-10-29); OAS routes no plan names yet: `/sessions/{id}/revoke`, `/users/{id}/revoke-access`, effective roles/permissions and the `*/search` routes; silently ignored list parameters (`/clients` `q`/`is_global`/`from`/`take`, `/roles` `from`/`take`); `GET /logs` sorting beyond `date`.
- **Remaining resources** listed at build time from Auth0's reference: `/api/v2/device-credentials`, `/api/v2/user-attribute-profiles`, `/api/v2/connection-profiles`, `/api/v2/risk-assessments` settings, and anything Auth0 adds while the roadmap runs (the changelog review feeds this plan).

**Split by the parallel paths:** F5 = 38a AD/LDAP, A2 = 38b Forms and Flows, O1 = 38c network ACLs, M1 = 38d. **38d designed 2026-11-16:** [spec](2026-11-16-zeroauthy-management-gaps-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-38d-management-gaps.md) (9 tasks, D-0240). The spec assigns every one of the 195 Auth0 OAS operations missing on 2026-11-16 to an owner: effective roles/permissions, `revoke-access`, client connections, device credentials, risk-assessment settings, the retired rules/hooks routes and the list-parameter audit stay here; `/keys/encryption*` moves to O2; groups, connection profiles and self-service to F4; Early Access resources are tracked only. Open: verifiable-credential templates (proposed for §5). **38c designed 2026-11-16 (O1):** [spec](2026-11-16-zeroauthy-network-acls-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-38c-network-acls.md) (6 tasks, D-0250): first-match tenant ACLs on every tenant request; geo/ASN and Auth0-managed lists stored but never match (no data; maintainer to confirm); HTTP message signatures wait for GA. **38a designed 2026-11-16 (F5):** [spec](2026-11-16-zeroauthy-ad-ldap-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-38a-ad-ldap.md) (7 tasks, D-0160). Recommended: speak Auth0's MIT AD/LDAP Connector protocol (provisioning ticket, AD hub WebSocket, WS-Fed for Kerberos) so installed connectors keep working, using `golang.org/x/net` already in `go.mod`; the maintainer decides between that and a native LDAP bind. **38b designed 2026-11-16 (A2):** [spec](2026-11-16-zeroauthy-forms-flows-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-38b-forms-flows.md) (9 tasks, D-0200), Phase 1: forms, flows, executions, core vault apps (HTTP, JWT, Auth0), a pure-Go expression evaluator and engine with the core actions, hosted form rendering and `api.prompt.render`. The 18 vendor integrations are stored now and executed in a Phase 2 plan; console builder scope is for the maintainer.

## 3a. Follow-up plans (after Plan 38)

Work that earlier plans deferred or that sits outside the Management API reference but matters for a drop-in replacement. Numbers are proposals; the maintainer may reorder them, and each starts with Task 1 observation and a changelog review like the plans above.

### Plan 39 — Additional social providers

`apple`, `facebook`, `github`, `linkedin`, `twitter`, `amazon`, `discord`, `slack` and the rest of Auth0's social strategy list, on Plan 24's federation core (deferred from Plan 25). Apple needs the client-secret JWT, `form_post` callback and private-relay email handling, so it gets a full design; the others are profile mapping plus a fixture provider each. Extends the Deploy CLI federated fixture lane. **Short, Apple full.**

**Split by the parallel paths:** S1 = 39a Apple, S2 = 39b the rest. **39a merged to `main` through `74752598`:** [spec](2026-11-16-zeroauthy-apple-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-39a-apple.md) (8 tasks, D-0170). Includes the native iOS authorization-code exchange and the client `native_social_login`/`mobile.ios` fields; S2 adds the Google and Facebook native exchanges. **39b designed 2026-11-16 (S2):** [spec](2026-11-16-zeroauthy-social-providers-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-39b-social-providers.md) (8 tasks, D-0180): data-driven descriptors for every remaining OpenAPI social strategy in two tiers (order for the maintainer to confirm), generic `oauth1`, Twitter on OAuth 2.0 and 1.0a, and native Google and Facebook. Marketplace-only providers (Discord, Slack, …) use generic `oauth2` examples. **39c GitHub, split out of S2 (maintainer, 2026-11-18):** [spec](2026-11-16-zeroauthy-github-connection-design.md), [plan](../plans/2026-11-18-zeroauthy-plan-39c-github.md) (D-0181), branch `plan-39-github-social` (implemented 2026-11-18, awaiting plan-branch CI; [record](../2026-11-18-plan-39c-implementation-record.md)); a 1.0 stretch item, ahead of the rest of 39b. GitHub Enterprise is left for later. Rulings: a login without a verified primary email is refused when `email` is on; an imported `scope` must equal the flags' effective scope; 39b decides later whether to port GitHub to a descriptor.

### Plan 40 — Actions III

Triggers Auth0 lists that Plan 28 deferred: `password-hash-migration`, `login-post-identifier`, `signup-post-identifier`, `post-credential-validation`, each only once Auth0 documents its event and `api`; Early Access members that reach general availability (`api.user.setUserId` in `pre-user-registration`, risk signals, `security_context`). Also the `/userinfo` custom-claim echo deferred by Plan 27, Actions validation of Plan 22's transient `ulp-` fields, and the Plan 27/28 deferred-minor ledgers (console log aggregate cap, sandbox probe assertions). Pre-1.0 review additions (the first-factor entries in `event.authentication.methods` moved to Plan 33b, K11): `event.refresh_token`, `event.session` on token grants, `last_password_reset`/`multifactor` on the post-login user; the custom-database script `context` argument (`enableScriptContext`). **Short**, on Plans 27–28.

**Implemented on plan-40-actions-iii; verification in progress:** [record](../2026-11-16-plan-40-implementation-record.md). **Designed 2026-11-16 (paths item A1):** [spec](2026-11-16-zeroauthy-actions-iii-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-40-actions-iii.md) (10 tasks, D-0190). Adds post-login `api.session`, `api.refreshToken` (metadata members need Plan 48), `setPrimaryUser`, `recordMethod`, local risk assessments, and the newer event members. The four newer trigger IDs and `api.user.setUserId` are still undocumented on 2026-11-16 and stay deferred.

### Plan 41 — OIDC protocol extras, CIBA and formal certification

The Plan 12 follow-ups: the `claims` parameter, `acr_values`, `address`/`phone` scopes and the remaining `profile` claims; front-channel and back-channel logout; Dynamic Client Registration (`/oidc/register`, Auth0's tenant flag); CIBA (`/bc-authorize`, the `async_approval` template stored since Plan 21). Then the formal OpenID certification submission under the open-source fee waiver (maintainer signs and submits), adding the new profiles (back-channel logout, Dynamic OP, FAPI only if Auth0 supports it) and a `client_secret_post` variant run. Pre-1.0 review additions: whether `/authorize` may omit `redirect_uri` (Auth0's reference lists it optional); the RFC 8707 `resource` parameter (`resource_parameter_profile: compatibility`, stored only today). Implicit/Hybrid profiles only where Auth0 behaviour passes; each spec-vs-Auth0 conflict goes to the maintainer (spec-compliant default plus an opt-in non-compliant environment variable). **Full.**

**Split by the parallel paths:** P3 = 41a, P4 = 41b Dynamic Client Registration, P5 = 41c CIBA. **41a implementation in progress on plan-41a-oidc-extras-logout:** [verification record](../2026-11-16-plan-41a-implementation-record.md); designed 2026-11-16: [spec](2026-11-16-zeroauthy-oidc-extras-logout-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-41a-oidc-extras-logout.md) (14 tasks, D-0080). Adds `oidc_support`, per-client `HS256`/`PS256` ID tokens and global token revocation (from Plan 36); no Front-Channel Logout (Auth0 has none; maintainer to confirm). New follow-up found: Session Transfer Tokens (Native to Web SSO, client `session_transfer`) are on no plan yet. **41b designed 2026-11-16 (P4):** [spec](2026-11-16-zeroauthy-dynamic-client-registration-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-41b-dynamic-client-registration.md) (8 tasks, D-0090): open RFC 7591 registration with Auth0's strict/permissive modes, CIMD clients (GA Management routes, Early Access tenant flags) and the Dynamic OP conformance plan. **41c designed 2026-11-16 (P5):** [spec](2026-11-16-zeroauthy-ciba-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-41c-ciba.md) (6 tasks, D-0100): CIBA in poll mode over Auth0's documented **email** approval channel (`async_approval` template plus a hosted approval page), so Guardian push is not needed; push-only clients are refused.

### Plan 42 — My Account API and My Organization API

Auth0's end-user-facing APIs outside `/api/v2`: the My Account API (users manage their own authentication methods, passkeys and connected identities) and the My Organization API (organization administrators manage members, invitations and roles; Early Access since 2026-09, with log events). Both reuse Plans 30 and 33 and need their own audiences, scopes and consent. **Full.**

**Split by the parallel paths:** U1 = 42a My Account, U2 = 42b My Organization. **42a designed 2026-11-16:** [spec](2026-11-16-zeroauthy-my-account-api-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-42a-my-account-api.md) (8 tasks, D-0210), from Auth0's My Account OpenAPI (`/docs/oas/myaccount/myaccount-api-oas.json`): GA authentication methods plus the factors list. Connected accounts belong to Plan 43 (P6); consents, consent signing keys, the profile routes and the Authentication Assurance default policy are pre-GA and tracked only. Auth0 also publishes `/docs/oas/myorganization/myorganization-api-oas.json` for U2. **42b designed 2026-11-16 (U2):** [spec](2026-11-16-zeroauthy-my-organization-api-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-42b-my-organization-api.md) (6 tasks, D-0220). Phase A (config, details, members, invitations, member roles, scoped by the token's `org_id`) is ready to build. The whole API is Early Access on Auth0, so building it now is a maintainer call (proposed: yes, for the self-service use case). Phase B (domains with real DNS verification, organization-owned identity providers, provisioning) waited for Plans 36, 37a and 37c. **Both phases merged 2026-11-26:** Phase A (PR #99, [record](../2026-11-16-plan-42b-implementation-record.md)), Phase B (PR #100, [plan](../plans/2026-11-26-zeroauthy-plan-42b-phase-b-my-organization-sso.md), [record](../2026-11-26-plan-42b-phase-b-implementation-record.md), D-0221). 42a merged the same day (PR #98).

### Plan 43 — Token Vault and connected accounts

`federated-connections-tokensets` and the token-exchange path that lets an application obtain a user's upstream provider tokens (Auth0's Token Vault, used by its AI-agent features), which Plan 24 explicitly left out. Needs Plan 24's sealed upstream-token storage and Plan 35's token exchange. **Full**, because refresh, revocation and consent policy are product decisions.

**Designed 2026-11-16 (paths item P6):** [spec](2026-11-16-zeroauthy-token-vault-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-43-token-vault.md) (6 tasks, D-0110): the My Account Connected Accounts flow, the vault with provider refresh, and Auth0's federated-connection access-token exchange (refresh-token and access-token subjects). Proposed policy for the maintainer: first-party clients only, best-effort upstream revocation, vault separate from login identities. The privileged worker exchange is Early Access and is tracked only. **Merged 2026-11-29** (PR #112, [record](../2026-11-16-plan-43-implementation-record.md), [guide](../../token-vault.md)); policy ruled as proposed.

### Plan 44 — ACUL and the remaining Universal Login modes

Advanced Customizations for Universal Login (tenant-built screens through the prompt rendering API), Classic Login, WebAuthn-first and social controls on hosted pages, prompt partials with custom-domain context: all deferred by Plans 22–23. ACUL runs tenant JavaScript in the browser, which Plan 22 rejects today, so the design must settle the content-security boundary first. Unblocks the Deploy CLI ACUL export. Pre-1.0 review addition: the phone factor on MFA enrollment tickets. **Full.**

**Designed 2026-11-16 (paths item H1):** [spec](2026-11-16-zeroauthy-acul-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-44-acul.md) (10 tasks, D-0230). The host-page contract comes from Auth0's MIT ACUL SDK (`auth0/universal-login`, `auth0-acul-js-v1.11.0`). Four maintainer rulings gate Tasks 2–10: Classic Login (proposed: not built), the content-security boundary (allowlisted head tags, mandatory SRI, strict CSP), ACUL on the canonical host, and an E2E pin of `@auth0/auth0-acul-js`.

### Plan 45 — Operational hardening sweep

Open items from the follow-ups file with no feature home: general Authentication API rate limiting and shared device-activation counters (Plans 2, 11, 19); custom-script Try limiting; CORS origin index for large tenants; orphaned sealed-token sweep (Plan 24); a durable retry schedule for hosted wildcard certificates, additional DNS providers and challenge delegation (Plan 23); custom public signing JWKS publication (Plans 20, 23); the Plan 27 MySQL deploy/delete freshness closure; a Playwright accessibility audit of the console. **Short**; may split by area.

**Pre-1.0 review (2026-11-03).** The 1.0 subset fixed before the release:
general Authentication API rate limiting, the Actions and custom-database
unix-socket blocks, multi-line `X-Forwarded-For`, the hosted MFA first-enroll
race, `SECURITY.md` and an oldest-schema upgrade test. Deferred here:
enforcing the `phone-provider-protection` exponential send backoff (changelog
2026-10-30; stored only in 1.0); master-key rotation with versioned sealed
formats; an OS-level runner sandbox and one shared Actions/custom-database
runner prelude; retiring a tenant runner when its log-capture window or mask
cap is spent instead of muting it; moving pre-MFA side effects (invitation
acceptance, membership, `last_login`/`logins_count`, session creation, the M1
consent ordering) after MFA; HSTS when zeroauthy terminates TLS; database TLS
defaults; scrubbing plugin stderr; replacing the per-tenant attack-protection
row lock; signup verification code lifetime (900 s) and per-connection send
scope; the brute-force `limit_sul` duplication; the console passwordless
"send test" CORS path; the admin CSP header listing tenant domains;
`PATCH /users` nulls and `verify_phone_number`; `organization_id` on
verification jobs and tickets; narrowing `GET /users/{id}/organizations`
scopes; the v1-only `connection` filter; non-secret email-provider fields
(`api_user`, `region`, `smtp_*`) on `GET /emails/provider`.

**Split by the parallel paths:** O2 = 45a security hardening, O3 = 45b flow and API fixes, O4 = 45c infrastructure. **45a designed 2026-11-16:** [spec](2026-11-16-zeroauthy-security-hardening-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-45a-security-hardening.md) (12 tasks, D-0260): envelope v2 with per-tenant master keys, root-key rotation, Auth0's `/keys/encryption*` customer-managed keys (moved from Plan 38d), a Landlock/seccomp runner sandbox with one shared prelude, retirement on spent budgets, HSTS, database TLS checks and plugin stderr scrubbing. Four maintainer rulings gate parts of it (spec §9). **45b implemented (O3):** [spec](2026-11-16-zeroauthy-flow-api-fixes-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-45b-flow-api-fixes.md) (14 tasks, D-0270): the eleven flow and API findings above plus Plan 33 minors M3/M6/M7; Actions keep their position relative to MFA (2026-11-08 ruling). **45c designed 2026-11-16 (O4):** [spec](2026-11-16-zeroauthy-infrastructure-hardening-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-45c-infrastructure-hardening.md) (11 tasks, D-0280): durable certificate retries, Cloudflare/Route 53/RFC 2136 DNS-01 with CNAME delegation (maintainer to confirm), custom JWKS publication, a CORS origin index, the orphaned-token sweep, Try limiting, enforced phone backoff, the Plan 27 MySQL freshness closure and an axe accessibility audit.

### Plan 46 — Release pipeline, packaging and samples

Versioned releases, container images and checksums; the conformance gate as the release's last step (Plan 12 follow-up); upgrade and rollback notes across migrations; the Android TV device-flow sample app (Plan 11 follow-up); console translations beyond English if not done earlier. **Short.** Core done 2026-11-03 for 1.0: `release.yml` (release branches only), reproducible `scripts/dist.sh` archives, the multi-arch image, `CHANGELOG.md`, `RELEASING.md`. Left: versioned docs links from the console, `govulncheck` in CI if not added for 1.0, the Android TV sample and translations. **Leftovers designed 2026-11-16 (O5):** [spec](2026-11-16-zeroauthy-release-leftovers-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-46-release-leftovers.md) (5 tasks, D-0290). `govulncheck`, the conformance release gate and the rollback notes are already done; what remains is versioned console docs links, a French console catalog (beta until reviewed) and the Android TV sample.

### Plan 47 — Hosted zeroauthy

The maintainer's hosting offer: tenant sign-up, subdomain and droplet provisioning through the DigitalOcean CLI, per-tenant quotas and isolation, billing hooks, backup/restore, and a decision on per-tenant keys (revisits customer-managed encryption keys, §5). Builds on per-tenant operators (29), logs (31) and the release pipeline (46). A product of its own rather than an Auth0 parity item. Pre-1.0 review addition: a tenant can hold another tenant's custom domain hostname indefinitely after verification fails; shared deployments need claim expiry or proof before reservation. **Full.**

### Plan 48 — Refresh tokens II

Implementation, local checks and whole-branch review are complete on
`plan-48-refresh-tokens-ii`, including the authorized DPoP extension.
Full plan-branch CI remains pending. [Verification record](../2026-11-16-plan-48-implementation-record.md).

Proposed by the pre-1.0 review. Turning on rotation converts existing non-rotating tokens on their next exchange and deletes the client's other non-rotating tokens (Auth0's documented behaviour); the rotation `leeway` accepts only the immediately previous token; deleting a user grant revokes the refresh tokens issued under it; the refresh grant re-checks the API's `allow_offline_access`; multi-resource and session-bound refresh tokens. **Short.**

**Designed 2026-11-16 (paths item P2):** [spec](2026-11-16-zeroauthy-refresh-tokens-ii-design.md), [plan](../plans/2026-11-16-zeroauthy-plan-48-refresh-tokens-ii.md) (12 tasks, D-0070, one migration numbered at merge, store capability `refresh_tokens_ii.v1`). "Session-bound" is Auth0's Online Refresh Tokens (`allow_online_access`, `online_access`). Also carries `token_quota` (from Plan 35), the `/refresh-tokens` list/bulk-revoke/metadata routes, session metadata and `POST /sessions/{id}/revoke` (moved from Plan 38's OAS gap list); `/users/{id}/revoke-access` and `/device-credentials` stay with Plan 38d (M1).

## 4. Cross-cutting work and where it lands

| Item | Plan |
|---|---|
| Rate-limit headers and a Management API limiter (Plan 13 follow-up) | 19 |
| Store-backed throttles and send limits for multi-instance deployments | 19 |
| Tenant log for Management API writes (Plan 13 follow-up) | 31 |
| Per-tenant operators (Plan 13 follow-up): system API and tenant-scoped operator tokens | 29 (alongside organization membership; short sub-design); hosting needs it in 47 |
| Keeping client IDs and secrets on migration (D-0039), the system API name (D-0041) | 20 |
| `HS256`/`PS256` and `signing_secret` for resource servers | 35 |
| Inert client and grant fields from D-0039/D-0041 | the plan owning each feature (organizations 29–30, RAR §5, token encryption §5) |
| Stored-not-enforced connection options from D-0042 | passkeys 33, attributes and phone 34, MFA 33, `display_name`/`show_as_button` 22 |
| Console translations beyond English | any plan; no dependency |
| Console loading states: a spinner wherever a GET fills the screen (C1, 2026-12-12; [record](../2026-12-12-plan-console-loading-states-implementation-record.md)) | [C1](../plans/2026-12-12-zeroauthy-console-loading-states.md); every later console screen follows the AGENTS.md spinner rule |
| `auth0-deploy-cli` round trip | grows from Plan 20 onward; each plan removes its resource types from `AUTH0_EXCLUDED` |
| Deploy CLI database migration (needs Actions) and attack-protection handler (needs phone-provider protection) | 28, 34 |
| Durable job queue (Plan 28) reused for log streams, event streams and invitations | 31, 32, 30 |
| Action APIs that fail closed until their feature exists: `api.authentication.*`, `api.multifactor.*`, `api.prompt.render` | 33, 38 |
| SMS providers beyond Twilio: through `custom-phone-provider` examples, not native providers | 34 |
| General Authentication API rate limits, device counters, script Try limits | 45 |
| OIDF certification submission and new profiles | 41 (local conformance runs every plan) |

## 5. Not planned (with reasons)

- **Rules, Hooks, rules-configs** (`/api/v2/rules`, `/rules-configs`, `/hooks`): end-of-life on Auth0 in favour of Actions. `GET` returns empty lists so `auth0-deploy-cli` exports work; writes answer as Auth0 answers for a tenant without them (Task 1 of Plan 20 records it).
- **Customer-managed encryption keys** (`/api/v2/keys/encryption`, BYOK): zeroauthy's master key is already the operator's own; Plan 47 revisits it for the hosted offer.
- **Guardian push notifications and Duo:** need Auth0's own app or a vendor contract. Stored, not enforced.
- **Vendor-contract CAPTCHA (Arkose) and Auth0's own bot challenge:** stored, not enforced.
- **Marketplace, integration catalogues, extensions:** dashboard features with no Management API surface worth matching.
- **Deprecated endpoints** (already listed in the matrix).
- **mTLS client authentication, RAR, token encryption, DPoP:** each a separate protocol feature; a decision when a user asks.

Anything here can move into a plan by maintainer decision.

## 6. Risks

- **Size.** Plans 22, 27, 31, 33, 37, 41 and 44 are each larger than any plan so far; their full designs should split them further rather than grow single plans.
- **Observation limits.** Some resources need paid Auth0 plans (organizations at scale, enterprise connections, log streams, custom domains with managed certificates). Task 1 records what the maintainer's tenant can show; the rest follows the docs and is logged.
- **Moving target.** Auth0 ships Management API changes monthly. The changelog review before each plan keeps the roadmap current; Plan 38 collects new Management API resources and Plans 40–43 the newer runtime APIs (Early Access items are tracked, not built, until Auth0 documents them as available).
- **Runtime security.** Actions, Liquid templates and email templates run tenant-supplied code or markup. Each full design must state the sandbox (no environment, no host files, limits), as D-0022 did for custom databases.
