# Compatibility

zeroauthy aims to be a drop-in replacement for Auth0's Authentication API and
Management API: point an Auth0 SDK or tool at a zeroauthy tenant domain and it
should work unchanged. Version 1.0 does not cover
everything. This page lists the gaps first, then a summary of what works.
The full list of features at parity is in [FEATURES.md](../FEATURES.md), and
deliberate differences are recorded in [decisions](compat/decisions.md).

zeroauthy is an independent, clean-room project and is not affiliated with
Auth0 or Okta.

## Not supported

| Area | Missing | Status |
|---|---|---|
| MFA | Push notifications (Guardian app) and Duo: settings are stored, not enforced | not planned yet |
| Protocol | Implicit and hybrid flows (`response_type=token`, `id_token`) | only where Auth0's behaviour passes the OIDF profiles |
| Protocol | Front-channel logout, mutual TLS, RFC 7592 client management, initial access tokens | not scheduled |
| CIBA | Guardian push, ping and push delivery (the email channel and poll mode work) | not scheduled |
| SAML and WS-Federation | SAML artifact binding, SOAP and ECP; WS-Trust active endpoints; WS-Fed JWT tokens | not scheduled |
| AD/LDAP | A native LDAP bind and the hosted forgot-password flow for `ad` users (the AD/LDAP Connector works) | not scheduled |
| Social login | GitHub device flow and token refresh (GitHub Enterprise works through [documented recipes](social-connections.md#github-enterprise)); Fitbit and Instagram sign-in (retired by the providers) | not planned |
| Universal Login | Classic Login (`universal_login_experience: classic` is stored only); arbitrary page JavaScript | not planned |
| Forms and Flows | Vendor flow actions and vault apps (stored, not run; use an HTTP step); `PAYMENT`, Google Maps, verifiable credentials, `CUSTOM`, `FILE` and `SOCIAL` form components (stored, rendered unavailable) | built on request |
| Network ACLs | Geo, ASN and Auth0-managed list signals (stored, never match); HTTP message signatures and `/keys/network-acls` | not scheduled |
| Attack protection | Administrator notification emails and unblock links in user notices; Arkose, Auth Challenge and Simple CAPTCHA (stored only) | not scheduled |
| Event streams | Group and organization group-role events; Amazon EventBridge delivery (configurations are stored disabled) | not scheduled |
| Log streams | `eventbridge` and `eventgrid` (stored, never delivered) | not scheduled |
| My Account API | Consents, consent signing keys, profile | not scheduled |
| My Organization API | User Attribute Profiles; creating `pingfederate` providers | not scheduled |
| Management API | Early Access routes, verifiable-credential templates | not planned |
| Legacy | Rules, Hooks, rules configs (retired by Auth0), deprecated endpoints (`/oauth/ro`, `/delegation`, `/tokeninfo`, `/oauth/access_token`), impersonation | not planned |

Some fields are accepted and stored so that exports and tools round-trip, but
have no effect yet; the feature guides label them "stored only".

## Supported

| Area | What works | Guide |
|---|---|---|
| OpenID Connect | Discovery, JWKS, authorization code with PKCE, `form_post` and `web_message`, `/userinfo`, standard claims and bounded `claims` requests, requested MFA step-up, per-client ID token algorithms, RP-initiated and back-channel logout, global revocation from OIDC/Okta connections. OpenID Certified (Basic, Config and Form Post OP, 2026-10-30) | [conformance](conformance.md), [logout](logout.md) |
| OAuth grants | Client credentials, password and password-realm, refresh token, device authorization, PAR, JAR, MFA grants, passwordless OTP, native passkey, custom token exchange, CIBA (poll mode, email channel), Token Vault, native Apple/Google/Facebook exchanges, revocation | [device flow](device-flow.md), [PAR](par.md), [token exchange](token-exchange.md), [CIBA](ciba.md), [Token Vault](token-vault.md) |
| Refresh tokens and sender constraints | Rotation and conversion, strict overlap, MRRT, session-bound online tokens, metadata, grant/session revocation, client-credentials quotas and downstream DPoP | [refresh tokens](refresh-tokens.md), [DPoP](dpop.md) |
| Dynamic registration | Open RFC 7591 registration at `/oidc/register`, Client ID Metadata Documents, default grants for third-party applications | [Guide](dynamic-client-registration.md) |
| Client authentication | Client secrets, `private_key_jwt` (RS256, RS384, PS256 keys, two per application), JWT-secured authorization requests (JAR), `HS256` and `PS256` API access tokens | [client authentication](client-authentication.md) |
| Universal Login | Login, signup, password reset, consent, identifier-first and passkey-first, organization prompts, MFA prompts, passwordless codes, languages, branding, page templates, partials, Advanced Customizations (ACUL), forms shown by Actions | [branding](branding.md), [ACUL](acul.md), [consent](consent.md) |
| Connections | Database, custom database (Auth0 scripts, import mode), passwordless email and SMS, 36 social strategies (Google, Apple, GitHub, Microsoft, Facebook, LinkedIn, X and the rest of Auth0's list, generic OAuth 2 and OAuth 1) | [custom DB](custom-db.md), [social](social-connections.md), [passwordless](passwordless.md) |
| Enterprise connections | OIDC and Okta, Entra ID (`waad`), Google Workspace with directory provisioning, SAML (`samlp`), ADFS, AD/LDAP through Auth0's connector, home realm discovery | [enterprise](enterprise-connections.md), [SAML](saml.md), [WS-Federation](ws-federation.md), [AD/LDAP](ad-ldap.md) |
| Identity provider add-ons | SAML2 Web App (`addons.samlp`) and WS-Fed Web App (`addons.wsfed`) | [SAML](saml.md), [WS-Federation](ws-federation.md) |
| Provisioning | Inbound SCIM 2.0, directory groups with group roles, self-service SSO, user import with Auth0 password hashes, user export (without hashes) | [SCIM](scim.md), [self-service SSO](self-service-sso.md), [user import](user-import.md) |
| MFA and passkeys | One-time passwords, email, SMS and voice, recovery codes, security keys, device biometrics, passkeys, policies, remember browser, Guardian and authentication-method APIs | [MFA](mfa.md), [passkeys](passkeys.md) |
| Actions | Eleven triggers, Modules, secrets and npm dependencies; post-login with MFA, claims, session/refresh effects, linking, risk signals and `/userinfo` claims; Forms and Flows with the core flow actions | [Actions](actions.md), [Forms and Flows](forms-and-flows.md) |
| Organizations | Members, roles, connections, invitations, discovery domains, search, machine access, the My Organization API | [organizations](organizations.md), [My Organization API](my-organization-api.md) |
| My Account API | `/me/v1` authentication methods, factors and connected accounts | [Guide](my-account-api.md) |
| Management API | Applications, APIs and grants, connections, users (search, linking, sessions, tickets, effective access, import and export), roles, groups, organizations, tenant settings, attack protection, risk assessment, signing and encryption keys, email and phone providers and templates, Guardian, branding, prompts and ACUL rendering, custom domains, Actions and Modules, Forms and Flows, token exchange profiles, self-service SSO, network ACLs, logs, log streams, stats, event streams | [Management API](management-api.md) |
| Security | Brute-force protection, suspicious IP throttling, breached passwords, bot detection, CAPTCHA (reCAPTCHA, hCaptcha, Friendly Captcha), network ACLs, customer-provided root keys | [attack protection](attack-protection.md), [network ACLs](network-acls.md), [encryption keys](encryption-keys.md) |
| Operations | SQLite, PostgreSQL, MySQL (with optional read replicas), gRPC storage plugins; automatic certificates for custom domains; admin console | [deployment](deployment.md), [console](console.md) |

## Tested clients

These Auth0 SDKs and tools run unmodified against zeroauthy in the test
suites: auth0-spa-js, auth0-react, nextjs-auth0, express-openid-connect,
auth0-auth-js, node-auth0, Auth0.NET, express-oauth2-jwt-bearer,
`@auth0/auth0-acul-js`, the Auth0 CLI and the Auth0 Deploy CLI.
The Deploy CLI cannot export Guardian factor providers because of a bug in the
tool itself ([MFA guide](mfa.md#deploy-cli-and-troubleshooting)).
Versions, and what each client exercises, are in
[black-box clients](compat/blackbox-clients.md).

Found something that behaves differently from Auth0's documentation? Please
open an issue with the Auth0 documentation link.

## Protocol notes

- APIs are requested with `audience`. The tenant's resource parameter
  compatibility profile also accepts one `resource`, and refuses conflicting or
  multiple targets.
- `claims` requests cannot widen the granted scopes or expose user or app
  metadata.
- Three environment variables turn on
  [non-standard behaviour](configuration.md#compatibility-switches) for clients
  that need it.
