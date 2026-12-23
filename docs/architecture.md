# How the code is organised

This page is for people reading or changing zeroauthy's source. It explains
how the parts fit together, follows a login through the code, and says what
every Go package is for. For running zeroauthy, start with
[deployment](deployment.md); for building and testing it, with
[CONTRIBUTING.md](../CONTRIBUTING.md).

- [The big picture](#the-big-picture)
- [What happens at startup](#what-happens-at-startup)
- [How a request is routed](#how-a-request-is-routed)
- [Following a login](#following-a-login)
- [Following a Management API call](#following-a-management-api-call)
- [Ideas used everywhere](#ideas-used-everywhere)
- [Where do I look for…?](#where-do-i-look-for)
- [Package reference](#package-reference)

## The big picture

zeroauthy is one Go binary. It serves the login pages, the OAuth and OpenID
Connect endpoints, the Management API and the admin console, runs its
background workers, and keeps its data in SQLite, PostgreSQL, MySQL, an
external storage plugin, or memory (for tests).

```
  browser / app / SDK / console
              │  HTTPS
              ▼
  internal/server      routes and middleware: which tenant, which API
              │
   ┌──────────┼───────────────┬──────────────────┐
   ▼          ▼               ▼                  ▼
 authz      login           oauth               mgmt
 /authorize hosted pages    /oauth/token        /api/v2, /api/system
   │          │               │                  │
   └──────────┴───────┬───────┴──────────────────┘
                      ▼
  feature packages     identity, mfa, passkey, federation, actions,
                       email, phone, protection, orglogin, …
                      │
          ┌───────────┼───────────────┐
          ▼           ▼               ▼
       *rules        keys            store (interface)
   what is valid   sealing and        │
                   signing            ▼
                         sqlstore │ memory │ grpcstore (plugin)
```

Four kinds of package make up most of `internal/`:

- **Endpoint packages** turn HTTP requests into calls and results into
  responses: `authz`, `login`, `oauth`, `oidc`, `mgmt`, `myaccount`, `myorg`,
  `scim`, `samlidp`.
- **Feature packages** hold behaviour several endpoints share: `identity`,
  `mfa`, `federation`, `actions`, `protection`.
- **Rules packages** (`clientrules`, `connrules`, `orgrules`, …) say what a
  valid setting is and what its default is. The Management API, the seed file
  and the console all go through the same rules.
- **Foundations** know nothing about login: `store`, `keys`, `secrets`,
  `httpx`, `config`.

## What happens at startup

`zeroauthy serve` ([`cmd/zeroauthy/serve.go`](../cmd/zeroauthy/serve.go))
loads the configuration and calls `app.New`, then `Serve`, in
[`internal/app/app.go`](../internal/app/app.go). That file is the best single
place to see how everything is connected. In order, it:

1. checks the master key, before touching any database;
2. opens the store and applies or checks the database migrations;
3. sets up the key hierarchy that seals secrets (`keys.TenantWrapper`), and
   refuses to start with the wrong master key;
4. wraps the store so that changes also record tenant events (`events.Wrap`);
5. applies the seed file, if there is one, and creates or repairs the
   reserved `system` tenant whose users are the console's operators;
6. makes sure every tenant has signing keys;
7. builds the services (email, MFA, Actions, federation and the rest) and
   hands them to `server.New`, which returns the HTTP handler.

`Serve` then starts the listener and the background workers: the log writer
and log retention, log and event stream delivery, jobs, Action jobs,
certificate renewal, and a sweeper that deletes expired records every ten
minutes. On shutdown it stops the workers and writes out any queued logs.

## How a request is routed

[`internal/server/server.go`](../internal/server/server.go) registers every
route. **The host name decides the tenant**: `tenant.Resolver` looks the host
up and puts the tenant in the request's context, and an unknown host gets a
404. Handlers read it from there and pass the tenant ID to every store call.

| Path | Hosts | Handled by |
|---|---|---|
| `/authorize`, `/continue` | tenant | `authz` |
| `/u/*`, `/login/callback`, `/activate`, `/device/*` | tenant | `login` (`/u/forms/*` by `authz` and `forms`) |
| `/oauth/*`, `/bc-authorize`, `/passkey/*`, the `/mfa/*` API | tenant | `oauth` |
| `/userinfo`, `/.well-known/*`, `/oidc/logout`, `/v2/logout` | tenant | `oidc` |
| `/dbconnections/*` | tenant | `dbconn` |
| `/passwordless/*` | tenant | `passwordless` |
| `/samlp/*`, `/wsfed/*` | tenant | `samlidp`, `login` |
| `/oidc/register` | tenant | `dcr` |
| `/scim/v2/connections/{id}/*` | tenant | `scim` |
| `/me/v1/*` | tenant | `myaccount` |
| `/my-org/v1/*` | tenant | `myorg` |
| `/api/v2/*` | tenant and system | `mgmt` |
| `/api/system/*`, `/api/console/*` | system only | `mgmt` |
| `/admin/*` | system only | the console's static files (`console`) |

On tenant hosts the middleware runs in this order: resolve the tenant, apply
its network access lists, rate limit, CORS, load the page branding, then the
handler. The Management API has its own chain, which adds authentication.

## Following a login

The common case is a browser app using the authorization code flow with a
username and password.

1. **`/authorize`**: `authz` validates the request (`validate.go`) and looks
   for a session cookie (`session`). With no usable session it saves the
   request as an *authentication transaction* and redirects to `/u/login`.
2. **`/u/login`**: `login` loads the transaction, `hostedlogin`, `ui` and
   `i18n` render the page in the tenant's branding and the user's language.
3. **Password submitted**: `protection` checks for brute force, suspicious
   IPs and breached passwords; `identity` checks the password against the
   store, or through the tenant's own scripts with `customdb`. A social or
   enterprise button instead goes out through `federation` and returns to
   `/login/callback`.
4. **First factor done**: `login` calls `authz.BeginLogin`. The user is *not*
   logged in yet: a pending login is attached to the transaction.
5. **`authz.finish`** (`handlers.go`) decides what is still needed, in this
   order: organization choice (`orglogin`), API access (`access`),
   post-login Actions (`actions`), MFA (`mfa`), a passkey prompt, consent.
   Each can send the browser to another page and resume here afterwards.
6. **Everything satisfied**: the session is committed, a one-time code is
   stored, and the browser is redirected to the app. The session and the
   code are written in one step, so a refused login leaves no session behind.
7. **`/oauth/token`**: `oauth` authenticates the application
   (`clientauth.go`), picks the grant's handler
   (`grant_authorization_code.go`), checks the code and PKCE, and
   `oauth.Minter` builds the tokens, signed with the tenant's key from
   `keys`.

Other grants are the `grant_*.go` files in `internal/oauth`. Device and CIBA
logins reuse the same transaction and `finish` step. A SAML or WS-Federation
application enters through `samlidp`, which hands over to `authz` and gets the
result back as an assertion instead of a code.

## Following a Management API call

Take `PATCH /api/v2/clients/{id}`:

1. The route and its Go types come from
   [`api/management.yaml`](../api/management.yaml), compiled into
   `internal/gen/mgmtapi`.
2. `mgmt.Auth` checks the bearer token: a machine-to-machine application's
   token for this tenant, or a console operator's.
3. A small adapter in `internal/server/mgmtapi*.go` states which scopes the
   route needs and calls the handler in `mgmt` (`clients.go`).
4. The handler merges the change and asks `clientrules` whether the result
   is valid.
5. It saves through `store`, and answers in Auth0's shape and error format.

The console is only a client of this API plus `/api/system` and
`/api/console`; it has no private way into the server.

To add an endpoint: edit the YAML contract, run `make generate`, write the
handler, add the adapter with its scopes, and test it against the contract.

## Ideas used everywhere

**One store interface, several drivers.** Code depends on `store.Store`,
never on SQL. The memory, SQL and plugin drivers must all pass the same
suite, `pkg/storetest`. A new storage method needs all drivers, the plugin
protocol, a migration per SQL dialect if the schema changes, and suite
coverage.

**Transactions.** `store.WithTx` passes your function a `tx` store. Use it
for every read and write inside, never the outer store: with the memory
driver that would deadlock. The same goes for sealing secrets inside a
transaction: bind the wrapper with `keys.ForStore`.

**Secrets are sealed or hashed.** Passwords and tokens that only need
checking are hashed (`secrets`, `passhash`). Secrets that must be read back
are encrypted by `keys` under a per-tenant key, which is itself encrypted by
the server's master key; see [encryption keys](encryption-keys.md).

**Logs and events are different things.** *Logs* (`logs`) describe what
happened, such as a failed login. They are queued and written in the
background, so they never slow a login down. *Events* (`events`) describe
changed data, such as a new user, and are saved in the same transaction as
the change, so they can't disagree with it. Each has its own delivery worker:
`logstream` and `eventstream`.

**Tenant code runs outside the server.** Actions and custom database scripts
run in sandboxed Node.js processes (`noderunner`), a separate one per tenant.
Social profile scripts have their own runner (`federation/script`), which
starts a new process for every run and has no direct network access. None of
them sees the server's environment or another tenant's data.

**Outbound requests are guarded.** Addresses that tenants configure are
fetched through clients that restrict private networks, redirects and
response sizes. Don't use a plain `http.Client` for them.

**Generated code is never edited by hand.** `make generate` rebuilds
`internal/gen/*`, `proto/store/v1/*.pb.go` and
[configuration.md](configuration.md).

**References in comments.** `D-0053` is an entry in
[compat/decisions.md](compat/decisions.md), which records how and why a
behaviour matches Auth0. "Plan 37a" and "LR42a-5" refer to the design
documents and rulings under `docs/superpowers/`.

## Where do I look for…?

| I want to change… | Start in |
|---|---|
| a login page's logic | `internal/login`, one file per kind of page |
| a login page's HTML | `internal/ui/templates` |
| hosted page or email translations | `internal/i18n/locales` |
| what a token contains | `internal/oauth/minter.go`, `internal/claims` |
| a grant type | `internal/oauth/grant_*.go` |
| when consent or MFA is asked for | `internal/access`, `internal/mfa/decide.go` |
| a social provider | `internal/federation/providers` |
| what Actions can do | `internal/actions`, `internal/actions/runner.mjs` |
| a Management API endpoint | `api/management.yaml`, then `internal/mgmt` |
| the validation of a setting | the matching `*rules` package |
| a configuration key | `internal/config`, then `make generate` |
| the database schema | `internal/store/sqlstore/migrations` and [the migration rules](../CONTRIBUTING.md#database-migrations) |
| a console page | `console/src/pages` |

## Package reference

### Commands and wiring

| Package | What it does |
|---|---|
| `cmd/zeroauthy` | The command line: `serve`, `seed`, `migrate`, `migration`, `admin`, `keys`, `version` |
| `cmd/zeroauthy-store-memory` | A sample storage plugin: the memory driver served over the plugin protocol |
| `internal/app` | Builds every service from the configuration, starts and stops the workers |
| `internal/server` | Builds the HTTP handler: routes, middleware, scopes per Management route |
| `internal/config` | Reads the YAML file and `ZEROAUTHY_*` variables |
| `internal/config/gendoc` | Generates [configuration.md](configuration.md) from the config structs |
| `internal/compat` | Explicit opt-ins to protocol behaviour that differs from the OpenID specifications |
| `internal/seed` | Applies a [seed file](deployment.md#seed-files): tenants, applications, APIs, users |
| `internal/deploymigration` | Turns an Auth0 Deploy CLI export into an import that keeps credentials |
| `internal/system` | The reserved `system` tenant and its operators |
| `internal/tenantsetup` | Set-up steps shared by the seed, the system tenant and tenant creation |
| `internal/buildinfo`, `internal/updatecheck` | The running version, and whether a newer release exists |
| `console` | The Vue admin console, embedded in the binary |
| `api` | The OpenAPI contracts, embedded in the binary |

### Hosts, TLS and HTTP

| Package | What it does |
|---|---|
| `internal/tenant` | Maps a host name to its tenant; issuer and API identifiers |
| `internal/hostname` | Decides when two host names are the same |
| `internal/customdomain` | Custom domains: validation, ownership proof, proxy admission |
| `internal/domaincheck` | Checks that a tenant's domain really reaches this deployment |
| `internal/dnsprovider` | Creates the DNS records that certificate challenges need |
| `internal/certificates` | Obtains, stores and renews TLS certificates (ACME) |
| `internal/selfsigned` | A throwaway certificate authority for test environments |
| `internal/httpx` | Small HTTP helpers: JSON errors, client IP, guarded clients |
| `internal/ratelimit` | The Authentication API's request limits |
| `internal/netacl` | Tenant network access control lists |

### Login and hosted pages

| Package | What it does |
|---|---|
| `internal/authz` | `/authorize`, and everything between "password accepted" and "code issued" |
| `internal/login` | The hosted pages: login, signup, reset, MFA, consent, device, social callback |
| `internal/session` | Login session cookies and lifetimes |
| `internal/access` | Decides whether an application may get tokens for an API and whether to ask for consent |
| `internal/identity` | Signs in and registers database users; password policy |
| `internal/identity/dictionary` | The common-password lists |
| `internal/loginid` | Rules for emails, usernames and profile fields |
| `internal/identifiercode` | One-time codes that verify an email address or phone number |
| `internal/signupactions` | Connects sign-ups to the registration Actions |
| `internal/passwordless` | Email and SMS passwordless login |
| `internal/passkey` | Passkey sign-up and login |
| `internal/webauthn` | The WebAuthn cryptography behind passkeys and security keys |
| `internal/rpid` | Which domain a passkey belongs to on a given host |
| `internal/mfa` | Multi-factor enrolment, challenges and the decision to require them |
| `internal/protection` | Brute-force, suspicious-IP and breached-password protection, CAPTCHA |
| `internal/orglogin` | Organization membership and policy during login |
| `internal/forms`, `internal/flows` | Forms shown during login, and the flows and expressions they run |
| `internal/ffschema` | The schema for forms and flows |
| `internal/ui` | HTML templates and rendering, with a strict content security policy |
| `internal/ui/assets/providers` | Provider logos for sign-in buttons |
| `internal/hostedlogin` | A tenant's page templates, themes, partials and CSS |
| `internal/tenantview` | A tenant's settings as pages and emails show them, with localized text |
| `internal/acul` | Advanced customizations: pages drawn by the tenant's own JavaScript |
| `internal/i18n` | Translations for hosted pages and emails |
| `internal/liquid` | The safe subset of Liquid used in templates |

### Tokens and protocols

| Package | What it does |
|---|---|
| `internal/oauth` | `/oauth/token` and its grants, PAR, revocation, device and backchannel requests, the MFA API |
| `internal/oidc` | Discovery, JWKS, `/userinfo`, logout endpoints |
| `internal/claims` | The standard OpenID Connect claims for a user |
| `internal/clientcred` | Applications that authenticate with a key instead of a secret |
| `internal/dpop` | DPoP proofs, which bind a token to a key |
| `internal/devicecode` | User codes for the device flow |
| `internal/ciba` | Validates backchannel authentication requests |
| `internal/dcr` | Open dynamic client registration |
| `internal/cimd` | Applications described by a metadata document at their client ID's URL |
| `internal/logout` | Backchannel logout notifications |
| `internal/samlidp` | zeroauthy as a SAML and WS-Federation identity provider |
| `internal/samlcore` | SAML XML: safe parsing, signatures, encryption |
| `internal/tokenvault` | Stores users' provider tokens for applications to use |

### Connections to other identity systems

| Package | What it does |
|---|---|
| `internal/federation` | Login through social and enterprise providers |
| `internal/federation/providers` | One description file per social provider |
| `internal/federation/rules` | Valid options for each kind of connection |
| `internal/federation/script` | Runs custom OAuth2 profile scripts in Node.js |
| `internal/federation/oauth1sig` | OAuth 1.0a request signatures |
| `internal/adhub` | AD/LDAP, through Auth0's connector agent |
| `internal/customdb` | Custom database scripts |
| `internal/scim` | Inbound SCIM provisioning |
| `internal/dirsync` | Google Workspace directory synchronization |
| `internal/selfservice` | The assistant a customer uses to set up their own SSO |
| `internal/connicons` | Uploaded connection icons |

### Management, account and organization APIs

| Package | What it does |
|---|---|
| `internal/mgmt` | The Management API and the console's system API |
| `internal/myaccount` | The My Account API: a user's own factors and connected accounts |
| `internal/myorg` | The My Organization API: organization administrators manage their organization |
| `internal/orgidp` | Translates identity provider settings for the My Organization API |
| `internal/orginvite` | Organization invitations |
| `internal/authmethods` | Lists a user's authentication methods the same way in both user APIs |
| `internal/resourceview` | Turns users, connections and organizations into API JSON |
| `internal/dbconn` | `/dbconnections/*`: signup and change password |
| `internal/userlink` | Links two user accounts |
| `internal/usersearch`, `internal/orgsearch`, `internal/logsearch` | Parse the search languages for users, organizations and logs |
| `internal/jobs` | Background jobs: user import, export, verification emails |
| `internal/passhash` | Verifies password hashes imported from other systems |

### Actions, messages, logs and events

| Package | What it does |
|---|---|
| `internal/actions` | Runs Actions: triggers, the event object, the results |
| `internal/actions/build` | Installs an Action's npm dependencies in a sandbox |
| `internal/actionresult` | The outcomes an Action can produce |
| `internal/noderunner` | The sandboxed Node.js process pool |
| `internal/runnerprelude` | Hardening code loaded into every runner |
| `internal/email` | Renders and sends email |
| `internal/email/providers` | SMTP, Amazon SES, Microsoft 365, Azure and API-based email providers |
| `internal/phone` | Sends SMS and voice messages through the configured provider |
| `internal/phonenumber` | Phone number parsing and countries |
| `internal/awssig` | Signs requests to AWS |
| `internal/logs` | Records tenant logs in the background; retention |
| `internal/logscrub` | Removes secrets before anything is logged |
| `internal/logstream` | Delivers logs to external destinations |
| `internal/events` | Records tenant events with the change that caused them |
| `internal/events/eventcontext` | Carries who and what caused an event |
| `internal/eventstream` | Delivers events to external destinations |

### Rules

Mostly pure validation and defaults, shared by everything that writes a
setting.

| Package | Rules for |
|---|---|
| `internal/actionsrules` | Actions, triggers and modules |
| `internal/apirules` | APIs (resource servers) |
| `internal/brandingrules` | Branding, themes and prompt text |
| `internal/clientrules` | Applications |
| `internal/connrules` | Connections |
| `internal/emailrules` | Email providers and templates |
| `internal/eventrules` | Event types and streams |
| `internal/exchangerules` | Token exchange profiles |
| `internal/logrules` | Log types and streams |
| `internal/mfarules` | MFA factors and policies |
| `internal/myorgrules` | An application's My Organization API settings |
| `internal/orgrules` | Organizations |
| `internal/phonerules` | Phone providers and passwordless settings |
| `internal/protectionrules` | Attack protection |
| `internal/quotarules` | Token quotas |
| `internal/rbacrules` | Roles and their assignments |
| `internal/settingsrules` | The schema vocabulary other settings rules use |
| `internal/signingrules` | Signing keys, including imported ones |
| `internal/tenantrules` | Tenant settings |
| `internal/userrules` | Users |
| `internal/webauthnrules` | Passkeys and WebAuthn |

### Keys and storage

| Package | What it does |
|---|---|
| `internal/keys` | Signing keys and rotation; encrypts every stored secret |
| `internal/keycert` | Certificates for signing keys |
| `internal/secrets` | Argon2id hashing, random identifiers and tokens |
| `internal/store` | The storage interfaces and the data types |
| `internal/store/sqlstore` | SQLite, PostgreSQL and MySQL, with migrations and read replicas |
| `internal/store/memory` | In-memory storage for tests and demos |
| `internal/store/grpcstore` | Storage over gRPC, for plugins |
| `internal/store/protectionstate` | Attack-protection state changes shared by the drivers |
| `internal/storage` | Opens the right driver for a DSN |
| `proto/store/v1` | The plugin protocol |
| `pkg/store` | The storage types, for plugins outside this repository |
| `pkg/storeplugin` | The kit for writing a storage plugin |
| `pkg/storetest` | The test suite every driver must pass |

`pkg/` is the only Go code meant for other modules; see
[stability](stability.md) for what is covered.

### Generated, vendored and test code

| Package | What it does |
|---|---|
| `internal/gen/authapi`, `internal/gen/mgmtapi` | Generated from the contracts in `api/` |
| `internal/third_party/argon2`, `internal/third_party/etree`, `internal/third_party/goxmldsig` | Copies of third-party code kept in the repository |
| `internal/testutil/*` | Test helpers: contract checks, replica reads, wall-clock limits |
| `internal/actions/actionstest`, `internal/noderunner/guardtest`, `internal/logout/logouttest`, `internal/passhash/passhashtest`, `internal/webauthn/webauthntest` | Test helpers for the package they sit beside |
| `tests/e2e`, `tests/conformance`, `tests/load` | End-to-end suites, OpenID conformance, the load test |
