# Features at Auth0 parity

This page lists the Auth0 features zeroauthy implements, as of
1.0.0. Each item links to its guide. Where a
feature works but part of it is stored only or differs from Auth0, the
difference is noted in *italics*. Gaps are on the
[compatibility page](docs/compatibility.md), and deliberate differences are
recorded in [decisions](docs/compat/decisions.md).

"Parity" here means zeroauthy follows Auth0's public documentation and passes
tests with Auth0's own SDKs and tools. Almost nothing was compared against a
live Auth0 tenant; where Auth0 doesn't document a behaviour, zeroauthy
chose its own and recorded the choice.

zeroauthy is an independent, clean-room project and is not affiliated with
Auth0 or Okta.

## Authentication API and OpenID Connect

- **OpenID Certified**: Basic OP, Config OP and Form Post OP (2026-10-30).
  RP-Initiated Logout passes locally but isn't certified. [Conformance](docs/conformance.md)
- **Discovery and JWKS**: `/.well-known/openid-configuration` (lists only the
  grants that are implemented) and `/.well-known/jwks.json` (current, next and
  previous keys).
- **`/authorize`**: `response_type=code` with PKCE (S256); `response_mode`
  `query`, `fragment`, `form_post` and `web_message`; `prompt` `none`, `login`
  and `consent`; `max_age`, `connection`, `screen_hint=signup`,
  `login_hint`, `organization`, `invitation`, `ui_locales`.
- **`/oauth/token` grants**:
  - authorization code (ID token with `at_hash`, `sid`, `nonce`)
  - client credentials
  - refresh token
  - `password` and `password-realm`
  - device code (RFC 8628)
  - MFA grants: OTP, OOB and recovery code
  - passwordless OTP
  - native passkey
  - custom token exchange (`urn:ietf:params:oauth:grant-type:token-exchange`)
  - CIBA (`urn:openid:params:grant-type:ciba`)
  - Token Vault (`federated-connection-access-token`)
  - native Apple, Google and Facebook token exchange
- **`/userinfo`** (GET and POST); standard profile, email, phone and address
  claims; bounded `claims` requests across authorize, PAR and JAR.
  [Logout](docs/logout.md)
- **Requested MFA step-up**: the multi-factor `acr_values`.
- **ID token signing per client**: RS256, PS256 or HS256.
- **Pushed authorization requests**: `POST /oauth/par`, `request_uri`,
  client `require_pushed_authorization_requests`.
  *`response_type=token` is refused.* [PAR](docs/par.md)
- **JWT-secured authorization requests (JAR)**: signed `request` objects at
  `/authorize` and `/oauth/par`, and `signed_request_object.required`.
  [Client authentication](docs/client-authentication.md)
- **Device authorization flow**: `/oauth/device/code`, the `/activate` screens
  and the tenant `device_flow` charset and mask. [Device flow](docs/device-flow.md)
- **CIBA, email channel**: `POST /bc-authorize`, the emailed `async_approval`
  link, poll mode. *Guardian push, ping and push delivery aren't implemented.*
  [CIBA](docs/ciba.md)
- **Dynamic Client Registration**: open RFC 7591 registration at
  `/oidc/register` (third-party `tpc_` clients), Client ID Metadata Documents,
  `default_for: third_party_clients` grants. *No RFC 7592 and no initial
  access tokens.* [DCR](docs/dynamic-client-registration.md)
- **Client authentication**: client secrets and `private_key_jwt` (RS256,
  RS384 and PS256 keys, two per application, protected against replay).
  *Mutual TLS isn't supported.* [Client authentication](docs/client-authentication.md)
- **Revocation**: `/oauth/revoke` revokes the whole refresh-token family.
- **Logout**: `/v2/logout` and `/oidc/logout` (RP-initiated, with a
  confirmation page), back-channel logout with durable delivery, and global
  revocation from OIDC and Okta connections. *No front-channel logout.*
  [Logout](docs/logout.md)
- **Database endpoints**: `/dbconnections/signup` and
  `/dbconnections/change_password`.
- **Passwordless**: `/passwordless/start` and `/passwordless/verify_redirect`,
  email and SMS codes, magic links. *Magic links are sent from the API only,
  not from the hosted prompt.* [Passwordless](docs/passwordless.md)
- **Consent and third-party applications**: `prompt=consent`, scope
  descriptions, skipping consent for first-party clients, the `strict` and
  `permissive` modes. [Consent](docs/consent.md)
- **Access policies**: `subject_type_authorization` (user and client access
  to APIs), `redirection_policy`, the confirmation prompt for callback URLs
  that can't be verified, domain connections.
- **Access token signing**: RS256, PS256 and HS256 API access tokens; the four
  token dialects; RBAC with `enforce_policies`. [RBAC](docs/rbac.md)

## Refresh tokens and sender constraint

- Rotation with reuse detection and leeway, conversion between rotating and
  non-rotating tokens, strict overlap.
- Multi-resource refresh tokens (MRRT).
- Online refresh tokens bound to a session.
- Token and session metadata, device history.
- List and bulk revocation, revocation cascading from grants and sessions.
- Client-credentials quotas.
- DPoP for downstream APIs (`proof_of_possession`), including public clients.

[Refresh tokens](docs/refresh-tokens.md), [DPoP](docs/dpop.md)

## Universal Login (hosted pages)

- Login, signup, password reset, email verification, consent and logout pages
  (`/u/*`).
- Identifier-first login, and passkey-first identifier login.
- Organization prompt and picker, invitation acceptance.
- MFA prompts: OTP, email, SMS, voice, recovery codes, security keys, device
  biometrics; enrollment tickets.
- Passwordless code prompts.
- Branding: themes, page templates (a restricted Liquid, HTML and CSS
  subset), custom text, partials (four slots on login, identifier, password
  and signup), social button layout, secondary-action slots.
  *Arbitrary page JavaScript isn't supported.* [Branding](docs/branding.md)
- **Advanced Customizations (ACUL)**: the `/prompts/.../rendering` routes, a
  host page that exposes `window.universal_login_context`, tested with
  `@auth0/auth0-acul-js`. [ACUL](docs/acul.md)
- **Languages**: `ui_locales`, `Accept-Language`, `enabled_locales`,
  per-tenant custom text. Hosted pages come in English, French, German,
  Spanish and Italian. [i18n](docs/i18n.md)
- **Forms for Actions**: forms with steps, flow and router nodes, shown by
  `api.prompt.render`. [Forms and Flows](docs/forms-and-flows.md)

## Connections

- **Database**: password policy (complexity, history, dictionary, personal
  data), username rules, phone identifiers, signup and password reset by
  phone, passkeys.
- **Custom database**: Auth0's `login`, `get_user`, `create`, `verify`,
  `change_password`, `delete` and `change_email` scripts, and import
  (lazy migration) mode. Scripts run in Node.js inside a Linux sandbox.
  [Custom DB](docs/custom-db.md)
- **Social**, 36 strategies:
  - Google, Apple (web and native iOS), GitHub, Microsoft personal
    (`windowslive`)
  - Tier 1: Facebook, LinkedIn, X/Twitter, Amazon, PayPal (and sandbox),
    Salesforce (and sandbox and community), Yahoo, LINE, Dropbox, Box,
    Bitbucket, Shopify
  - Tier 2: Baidu, Bitly, d Account, Dwolla, Evernote (and sandbox), Exact
    Online, Planning Center, SoundCloud, 37signals, Untappd, VK, Weibo,
    WordPress.com, Yandex
  - Generic `oauth2` and `oauth1`
  - GitHub Enterprise Server and GHE.com through a documented `oauth2`
    recipe, as on Auth0, whose `github` connection is github.com only
    ([GitHub Enterprise](docs/social-connections.md#github-enterprise))

  *Fitbit and Instagram connections are stored, but sign-in is refused
  because those providers retired their APIs.* [Social connections](docs/social-connections.md)
- **Enterprise**:
  - OIDC and Okta: front and back channel, claim mapping, PAR, encrypted ID
    tokens, connection keys, home realm discovery.
    [Enterprise connections](docs/enterprise-connections.md)
  - Microsoft Entra ID (`waad`). [Email-account connections](docs/email-account-connections.md)
  - Google Workspace (`google-apps`), with directory provisioning.
    [Directory provisioning](docs/directory-provisioning.md)
  - SAML (`samlp`): Redirect and POST bindings, encrypted assertions, signed
    single logout. *No artifact binding, SOAP or ECP.* [SAML](docs/saml.md)
  - ADFS and WS-Federation (`adfs`). [WS-Federation](docs/ws-federation.md)
  - Active Directory and LDAP (`ad`) through Auth0's own AD/LDAP Connector,
    including Kerberos. [AD/LDAP](docs/ad-ldap.md)
- **Passwordless**: email and SMS connections.
- **Account linking**: by Management API, and from Actions in the browser.

## Identity provider add-ons

- **SAML2 Web App** (`addons.samlp`): zeroauthy acts as a SAML identity
  provider, with `api.samlResponse` in Actions and single logout, including
  for GitHub Enterprise Cloud and Server
  ([GitHub Enterprise](docs/saml.md#github-enterprise)). [SAML](docs/saml.md)
- **WS-Fed Web App** (`addons.wsfed`): SAML 1.1 tokens, federation metadata,
  sign-out. *No WS-Trust and no JWT tokens.* [WS-Federation](docs/ws-federation.md)

## Multi-factor authentication and passkeys

- One-time passwords (any authenticator app), email, SMS and voice, recovery
  codes.
- Security keys and device biometrics (WebAuthn roaming and platform).
- MFA policies, remember browser, `mfa_required`, Actions `api.multifactor`
  and `challengeWith*`.
- Guardian factor and provider APIs, users' authentication-method APIs,
  enrollment tickets.
- Passkeys on database connections: autofill, button, signup, progressive
  and local enrollment, the native Passkey APIs, per-host relying party IDs.

*Push notifications (Guardian app) and Duo are stored but not enforced.*
[MFA](docs/mfa.md), [Passkeys](docs/passkeys.md)

## Actions and extensibility

- **Eleven triggers**: `post-login`, `credentials-exchange`,
  `pre-user-registration`, `post-user-registration`, `post-change-password`,
  `password-reset-post-challenge`, `custom-email-provider`,
  `custom-phone-provider`, `send-phone-message`, `event-stream` and
  `custom-token-exchange`.
- Drafts, builds, versions, deploy, trigger bindings, secrets, npm
  dependencies, `api.cache`, redirect and continue, Actions Modules.
- Post-login: MFA, access and ID token claims, `/userinfo` claims, session and
  refresh-token effects, account linking, SAML response setters, external
  authentication methods, risk and event signals, `api.prompt.render`.
- The Management API's twenty-four `/api/v2/actions` operations.
- **Forms and Flows**: forms, flows, executions and the Flows Vault in Auth0's
  JSON. Flow actions: FLOW, JSON, XML, JWT, OTP, EMAIL, HTTP and AUTH0. The
  console has a visual builder. *Vendor flow actions (Slack, HubSpot, Stripe,
  …) are stored but don't run; use an HTTP step instead.*
  [Forms and Flows](docs/forms-and-flows.md)

[Actions](docs/actions.md)

## Token exchange and Token Vault

- **Custom token exchange**: profiles at `/api/v2/token-exchange-profiles`
  and the `custom-token-exchange` Action. [Token exchange](docs/token-exchange.md)
- **Token Vault**: users connect accounts (Google, Microsoft, GitHub,
  OIDC/Okta, OAuth 2 and the OAuth 2 social providers) through the My Account
  API, and applications exchange a refresh or access token for the
  provider's access token. [Token Vault](docs/token-vault.md)

## Organizations (B2B)

- Create, read, update and delete organizations, and look them up by name.
- Members and member roles, enabled connections, invitations.
- Organization login prompt and picker, auto-membership on signup.
- `org_id` and `org_name` claims, checked again on every refresh.
- Organization branding and Actions context.
- Client grants for organizations, machine-to-machine access with an
  explicit organization.
- Discovery domains and email discovery, organization search.
- Directory groups with organization group roles.

*Domain verification through the Management API is an administrator
attestation. The My Organization API does verify domains through DNS.*
[Organizations](docs/organizations.md), [Organization search](docs/organization-search.md)

## User-facing APIs

- **My Account API** (`/me/v1`): users list, enroll, verify, rename and
  delete their own passkeys, WebAuthn keys, TOTP, email, phone, recovery
  codes and password; factors; connected accounts.
  *Consents and profile aren't served.* [My Account API](docs/my-account-api.md)
- **My Organization API** (`/my-org/v1`): every operation of the OpenAPI
  1.0.0, including details, members, roles, invitations, user stores, domains
  with DNS verification, the organization's enterprise identity providers
  and SCIM provisioning. [My Organization API](docs/my-organization-api.md)

## Management API v2

Machine-to-machine tokens for the `https://<tenant>/api/v2/` audience, scopes,
errors, pagination (page and checkpoint), `fields`, and every documented list
parameter on the routes zeroauthy serves. [Management API](docs/management-api.md)

| Area | Routes |
|---|---|
| Applications | `/clients` (with `rotate-secret`), `/clients/{id}/credentials`, `/clients/{id}/connections`, `/clients/cimd/preview` and `/register`, client add-ons |
| APIs | `/resource-servers`, `/client-grants`, `/grants` |
| Connections | `/connections` with enabled clients, status, keys, SCIM configuration and tokens |
| Users | `/users` (search engine v3), `/users-by-email`, identities (link and unlink), sessions, refresh tokens, roles, permissions, effective roles and permissions, authentication methods, organizations, connected accounts, `revoke-access`, user blocks |
| Sessions and tokens | `/sessions`, `/refresh-tokens`, `/device-credentials` |
| Tickets | password change, email verification, MFA enrollment, self-service SSO |
| Jobs | user import, user export, verification email ([user import](docs/user-import.md)) |
| Roles | `/roles` with permissions and members |
| Groups | directory groups and group roles ([SCIM](docs/scim.md)) |
| Organizations | `/organizations` with members, roles, connections, invitations, client grants, discovery domains |
| Tenant | `/tenants/settings` ([tenant settings](docs/tenant-settings.md)) |
| Attack protection | brute force, suspicious IP throttling, breached passwords, bot detection, CAPTCHA, user blocks, IP anomalies ([attack protection](docs/attack-protection.md)) |
| Risk assessment | settings, connection-bound known devices, `clear` |
| Keys | signing keys (rotate, revoke), custom signing JWKS, `/keys/encryption` (rekey, customer-provided root keys) ([signing keys](docs/signing-keys.md), [encryption keys](docs/encryption-keys.md)) |
| Email | `/emails/provider` (`smtp`, `sendgrid`, `mailgun`, `mandrill`, `sparkpost`, `ses`, `azure_cs`, `ms365`, `resend`, custom), `/email-templates` ([email](docs/email.md)) |
| Phone | phone providers (Twilio, custom, plus `sns` and `lox24` as extensions), phone templates ([phone providers](docs/phone-providers.md)) |
| Guardian | factors, policies, phone and SMS providers, templates, enrollments |
| Branding | branding, themes, page templates, prompts, custom text, partials, ACUL rendering |
| Custom domains | `/custom-domains` with TXT verification and automatic certificates ([custom domains](docs/custom-domains.md)) |
| Actions | `/actions` (24 operations), Modules, triggers, bindings, executions |
| Forms and Flows | `/forms`, `/flows`, executions, Flows Vault connections |
| Token exchange | `/token-exchange-profiles` |
| Self-service SSO | `/self-service-profiles`, custom text, SSO tickets ([self-service SSO](docs/self-service-sso.md)) |
| Network ACLs | `/network-acls` with block, allow, redirect and monitoring rules ([network ACLs](docs/network-acls.md)) |
| Logs | `/logs` (search, sort, checkpoint), `/log-streams`, `/stats` ([logs](docs/logs.md)) |
| Event streams | `/event-streams` with deliveries and redelivery ([event streams](docs/event-streams.md)) |
| Retired | Rules and Hooks routes answer as Auth0 does after their retirement |

## Provisioning and enterprise self-service

- **Inbound SCIM 2.0** for `samlp`, `oidc`, `okta` and `waad`: Users and
  Groups, filters, Entra and Okta PATCH shapes, attribute mapping, hashed
  tokens. *No bulk operations, sorting or ETags.* [SCIM](docs/scim.md)
- **Self-service SSO**: profiles, SSO tickets and the hosted setup assistant
  for `samlp`, `oidc`, `okta`, `waad` and `adfs`. [Self-service SSO](docs/self-service-sso.md)
- **Google Workspace directory provisioning**: users and groups, on demand and
  every 40 minutes. [Directory provisioning](docs/directory-provisioning.md)
- **User import and export**: imports Auth0's password hash formats (bcrypt,
  PBKDF2, scrypt, Argon2, HMAC, MD4 to SHA-512, LDAP), upgraded to argon2id at
  sign-in. Exports never contain password hashes. [User import](docs/user-import.md)
- **User search**: Auth0's search query syntax. *Results are immediately
  consistent.* [User search](docs/user-search.md)

## Security and attack protection

- Brute-force protection, suspicious IP throttling, user blocks and IP
  anomalies.
- Breached-password detection, with user notification emails.
  *Administrator notices and unblock links aren't sent.*
- Bot detection; CAPTCHA with reCAPTCHA v2 and Enterprise, hCaptcha and
  Friendly Captcha. *Arkose and Auth Challenge are stored only.*
- Network ACLs. *Geo, ASN and Auth0-managed lists are stored but never
  match.* [Network ACLs](docs/network-acls.md)
- Signing key rotation and revocation, customer-provided root keys
  (`CKM_RSA_AES_KEY_WRAP`).

[Attack protection](docs/attack-protection.md)

## Email, phone and notifications

- Nine email provider integrations plus `custom-email-provider` Actions.
- Fourteen email templates: verification and reset (link and code), welcome,
  security notices, MFA, organization invitations and CIBA approval.
- [Phone providers](docs/phone-providers.md) (Twilio and custom Actions) for
  passwordless and MFA. *Amazon SNS (text only) and LOX24 (text and voice) are
  zeroauthy extensions.*

## Logs and events

- Tenant logs with Auth0's event codes and the `/logs` search.
- Log streams: `http`, `datadog`, `splunk`, `sumo`, `segment`, `mixpanel`.
  *`eventbridge` and `eventgrid` are stored, never delivered.*
- Event streams: user, organization and enterprise-connection events to
  webhooks and `event-stream` Actions, retries, redelivery.
  *Group events aren't emitted, and there's no Amazon EventBridge delivery.*
- Daily stats and active users.

[Logs](docs/logs.md), [event streams](docs/event-streams.md)

## Custom domains

- Custom domains with TXT verification, an issuer that follows the domain
  serving the request, and custom public signing keys.
- Automatic certificates (ACME HTTP-01, TLS-ALPN-01 and DNS-01 through
  DigitalOcean, Cloudflare, Route 53 and RFC 2136), a zeroauthy extension.

[Custom domains](docs/custom-domains.md)

## Tested Auth0 SDKs and tools

These run unchanged against zeroauthy in the test suites:

- **SDKs**: auth0-spa-js, auth0-react, nextjs-auth0, express-openid-connect,
  auth0-auth-js, node-auth0, auth0 (legacy) 7.4, Auth0.NET,
  express-oauth2-jwt-bearer, `@auth0/auth0-acul-js`.
- **Tools**: the Auth0 CLI and the Auth0 Deploy CLI (round trips in YAML and
  directory formats). *The Deploy CLI can't export Guardian factor
  providers because of a bug in the tool itself.* [Deploy CLI](docs/deploy-cli.md)
- [Migrating from Auth0](docs/migrating-from-auth0.md) describes how to move
  a tenant.

## Not at parity

| Area | Gap |
|---|---|
| MFA | Guardian push notifications and Duo are stored but not enforced |
| Protocol | Implicit and hybrid flows; front-channel logout; mutual TLS; RFC 7592 and initial access tokens |
| CIBA | Guardian push, ping and push delivery modes |
| SAML / WS-Fed | Artifact binding, SOAP and ECP; WS-Trust; WS-Fed JWT tokens |
| AD/LDAP | A native LDAP bind; hosted forgot-password for `ad` users |
| Social | GitHub device flow and token refresh |
| Forms and Flows | Vendor actions and vault apps; `PAYMENT`, Google Maps, verifiable credentials, `CUSTOM`, `FILE` and `SOCIAL` components |
| Network ACLs | Geo, ASN and Auth0-managed list signals |
| Attack protection | Administrator notification emails, unblock links, Arkose and Auth Challenge CAPTCHA |
| Event streams and logs | Group and organization group-role events; Amazon EventBridge and Azure Event Grid delivery |
| My Account API | Consents, consent signing keys, profile |
| Management API | Early Access routes, verifiable-credential templates |
| Universal Login | Arbitrary page JavaScript; Classic Login (`universal_login_experience: classic` is stored only) |
| My Organization API | User Attribute Profiles; creating `pingfederate` providers |
| Legacy | Rules, Hooks, `/oauth/ro`, `/delegation`, `/tokeninfo`, `/oauth/access_token`, impersonation (all retired by Auth0) |
