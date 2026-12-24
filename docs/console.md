# The admin console

zeroauthy ships a web console at `/admin/` on the **system host**. It manages
tenants and their applications through the same public APIs that scripts use
([management-api.md](management-api.md)), plus the system API that only the
system host serves.

## Where it lives

The console is served by the **Admin Tenant** (`system` in the API and in
configuration), zeroauthy's own tenant whose users are the operators. It is
the tenant you sign in to in order to add, edit and remove tenants, so it
cannot be deleted and its domain cannot be changed from the console:

- with `server.base_domain: example.com`, at `https://system.example.com/admin/`;
- otherwise at `https://<server.system_host>/admin/`, for example
  `server.system_host: system.localhost:8443` in development.

No other tenant may use that host. The console is built into the binary
(`console/dist`, embedded with `go:embed`), so it needs no Node.js at run
time.

## The first operator

On the server, with the same configuration file as `serve`:

```bash
zeroauthy admin create --email you@example.com --config zeroauthy.yaml
```

It prints a one-time link, valid for one hour. Open it, choose a password
(at least 12 characters), then go to `/admin/` and sign in. Run the command
again for a new link. In a container, run it inside the running container
(`docker exec zeroauthy zeroauthy admin create --email you@example.com`); see
the [set-up steps](../README.md#set-up).

Automated installs can set `ZEROAUTHY_BOOTSTRAP__ADMIN_EMAIL` instead: on a
start that finds no operator, the server creates that one and writes its
one-hour setup link to a private (0600) file in the host's temporary
directory. The server log contains only that file's path (`setup_file`), the
email and the validity, never the link. Read the file on the server, open the
link, and delete the file. Passwords are never taken from configuration.

More operators can be invited from the **Operators** screen (system tenant
only) or the system API (`POST /api/system/operators`). An operator can manage
every tenant (`["*"]`) or only a list of tenants; see
[per-tenant operators](organizations.md#per-tenant-operators).

## Signing in

Signing in is an ordinary authorization code flow with PKCE against the
system tenant's hosted login page, for the client `zeroauthy-console`.
The console keeps its tokens in memory only. Reloading a page signs in
again silently through the system tenant's session; signing out ends that
session.

## Screens

- **Header:** the brand (black bar, "authy" in red), the tenant switcher
  (with "Create tenant"), links to the docs and the source, the language
  menu (globe icon) and the account menu (theme, sign out). Below 768px the
  ☰ button opens a modal drawer over the page. Escape, the close button, a tap
  outside or a section link closes it. Docs and Source move to the bottom and
  the tenant and account chips shorten, so the header never scrolls sideways.
- **Sidebar:** one list of sections in groups: Home; Applications
  (Applications, APIs); Authentication (Database, Passwordless, Social,
  Enterprise, Self-service SSO); User management (Users, Roles, Groups,
  Organizations); Security (Attack protection, Multi-factor auth, Network
  ACLs, Encryption keys); Actions (Actions, Forms);
  Branding (Universal Login, Phone templates, Email templates, Custom
  domains); Monitoring (Logs, Log streams, Event streams, Actions logs);
  Settings (Tenant settings, Email provider, Phone provider); System (Operators, system tenant
  only). Every section is live. The current section stays marked on its
  detail and create screens too. Section headings work as an accordion. Open a
  group to see its links and close the previous group. Select the same
  heading again to collapse it. On wide screens the |← button beside Home
  closes the sidebar so the page can use the full width. The ☰ button in
  the header reopens it. The browser remembers the sidebar setting and the
  last group you expanded. Feature guides: [Actions](actions.md),
  [MFA](mfa.md), [passwordless](passwordless.md),
  [phone providers](phone-providers.md), [organizations](organizations.md),
  [roles](rbac.md), [logs](logs.md), [event streams](event-streams.md).
- **Modals:** creating, editing and deleting happen in modals over the
  section's list, so the sidebar keeps its place. Create actions are
  buttons at the right of the page title. Applications, APIs, database,
  social and enterprise connections, users, roles, organizations, custom
  domains, self-service SSO profiles, network ACLs, forms, flows and vault
  connections, log streams and event streams open their create form and
  their detail (edit) screen as a modal at its own address (connection
  profiles have a create modal only) (`/t/<tenant>/users/new`,
  `/t/<tenant>/users/<id>`), so direct links still work; closing it returns
  to the list, which reloads. A modal closes only with its X, its Cancel
  button or Escape, never with a click outside it, and focus returns to
  what opened it. Deletes and other consequential actions ask in a modal
  rather than a browser prompt. A form's Save and Cancel sit in a footer
  pinned to the bottom of the modal while its content scrolls. Detail
  screens with tabs (applications, APIs, connections, users, roles,
  organizations, groups) and the form and flow builders open in a modal
  that fills nearly the whole window; tabbed screens keep each tab's save
  button at the end of its form. Closing a builder with unsaved changes
  asks before discarding them.
- **Tabs:** Self-service SSO (Profiles, Connection profiles) and Forms
  (Forms, Flows, Vault connections) split their lists into tabs; the
  selected tab is kept in the address (`?tab=flows`), so a reload or a link
  returns to it.
- **Loading:** every area shows a spinner while its data loads, and only
  that area: a tab, a panel, a table or a select waits on its own. A reload
  (a new page, search or filter) keeps the shown rows, dimmed under a
  spinner, until the new ones arrive. Background polls (live log tails,
  Action builds, custom domain verification) show a small spinner by the
  status or heading and leave the screen usable. With reduced motion the
  spinner stops turning and shows "Loading…".
- **Connection types:** a new social or enterprise connection starts with a
  search box of connection types; its settings appear once a type is chosen.
  Each choice previews the login button with the provider's logo, and Custom
  OAuth 2 stays first in the social list whatever is typed. The connection
  lists show each connection's logo.
- **Connection icons:** a connection's settings show its type and login
  button read-only (the type cannot change) and an **Icon** field: an HTTPS
  address, an uploaded PNG, JPEG or WebP image (up to 256 KiB), or nothing
  for the built-in logo. See
  [connection icons](social-connections.md#connection-icons).
- **Actions:** the Actions library (create, edit, build, deploy and test
  Actions), trigger flows, Modules and Token exchange profiles (a subject
  token type bound to a deployed `custom-token-exchange` Action); see
  [Actions](actions.md).
- **Home:** the tenant's domains, each with its status: a green check when
  `https://<domain>` reaches this deployment and this tenant with a valid
  certificate, otherwise a red X whose tooltip gives the reason (the name
  does not resolve, a private address, no valid TLS certificate, a timeout,
  a refused connection, another server or another tenant) and the CNAME
  record to add, pointing at the Admin Tenant's host. Results are cached for
  a minute; while a domain shows an X, **Check domain connection status**
  probes anew. Then the discovery URL and
  Management API identifier, the number of applications, and a banner when the seed file
  defines the tenant: edits to what the seed defines are overwritten at the
  next start. With `seed_mode: create_only` the seed never overwrites, so
  there is no banner.
- **APIs:** a paged list of the tenant's APIs, system ones marked. **Create
  API** asks for a name and an identifier (fixed afterwards). Each API has
  - **Settings:** name, identifier, signing algorithm (RS256, PS256 or HS256; an
    HS256 secret is hidden until revealed), token
    lifetimes, offline access, skipping consent, and the user and application
    access policies;
  - **Permissions:** the scopes the API defines; removing one that is
    granted to applications asks first and removes it from those grants;
  - **Machine-to-machine applications:** a switch per application of that
    type that authorizes it for the API, the permissions it gets (or all of
    them, including ones added later), and a shortcut to create an
    application;
  - **Danger zone:** delete (type the name or identifier), which also
    deletes the API's grants and users' consents. The tenant's own
    Management API shows only the token lifetimes and cannot be deleted.
- **Connections:** a paged list of the tenant's database connections with the
  number of applications each is enabled for. **Create connection** asks for a
  name (letters, digits, hyphens). Each connection has
  - **Settings:** sign-up and username options; options zeroauthy stores but
    does not act on yet sit in their own group, marked "saved, not enforced
    yet";
  - **Password policy:** length, character types, identical and sequential
    characters, over-long passwords (truncate or refuse; switching to refuse
    locks out users who still type a long one), history, dictionary (en_10k,
    en_100k, your own words), personal data and brute-force protection, with a
    checker that tries a password in the browser (it does not have the embedded
    dictionary lists);
  - **Custom database:** the scripts in an editor, configuration values and
    **Try**. Configuration values are write-only: once saved they are never
    shown again. Try runs the saved script with test arguments and shows the
    result, console output and errors on the page only; configuration values
    in them are replaced with `■■■■■■■■`, but a script that encodes or splits
    a value can still reveal it, and console output is lost when a script
    times out. Ten tries per minute;
  - **Applications:** a switch per application that enables the connection;
  - **Danger zone:** delete (type the name), which shows the user count and
    deletes the connection's users.
- **Applications:** a paged list with a type filter; **Create** asks for a
  name and a type (native, single-page, regular web, machine to machine)
  and applies defaults for that type; each application has
  - **Settings:** domain, client ID and secret (masked, with reveal and
    copy), name, callback, logout and origin URLs. Validation errors from
    the API appear on the field they concern;
  - **Advanced:** grant types, token endpoint authentication (including
    Private Key JWT, with the keys that verify the assertion), signed request
    objects (JAR: whether one is required and which keys verify it), custom
    token exchange (first-party applications only), ID token lifetime,
    refresh token rotation and expiration, PAR, and whether it is a first- or
    third-party application (fixed at creation);
  - **OIDC and logout**, **SAML2 Web App**, **WS-Fed Web App** and **Refresh
    tokens:** see [logout](logout.md), [SAML](saml.md),
    [WS-Federation](ws-federation.md) and [refresh tokens](refresh-tokens.md);
  - **Credentials:** the public keys or certificates registered for the
    application, at most two. The PEM is never shown again after it is added.
    A storage plugin without client credentials support shows a notice
    instead;
  - **Connections:** the tenant's connections, each with a switch for whether
    the application can sign users in with it;
  - **APIs:** the APIs the application may request tokens for, with the
    permissions it has for each; authorize another, change permissions or
    revoke;
  - **Quick start:** snippets with the application's details filled in. A
    machine-to-machine application gets the token request and a call with it
    for each API it is authorized for; other types get the authorization URL
    and configuration for auth0-spa-js, auth0-react, nextjs-auth0 and
    express-openid-connect. The secret appears only after you reveal it. A new
    application starts with every connection of the tenant enabled (the
    tenant flag `enable_client_connections`, on unless set to `false`); while
    an application has no connection, the panel reminds you to enable one in
    the Connections tab, since no user can sign in with it until you do;
  - **Danger zone:** rotate the secret (the old one stops working at once)
    and delete (type the name to confirm).
- **Users:** a paged list (50 a page; only the first 1000 results can be
  paged through) with columns for name and email, connection, logins, last
  login and a Blocked tag, sortable by clicking the headings. The search box
  takes Auth0's v3 query syntax (`name:ada`, `blocked:true`,
  `app_metadata.plan:pro`); the help button beside it lists examples and links
  to the [query guide](user-search.md). The connection filter matches users
  with any identity on the selected connection and combines with the search text.
  **Create user** asks for a connection, an email (and a username when the
  connection requires one), a password, checked as you type against the
  connection's rules, and whether to send the verification email. Each user has
  - **Details:** the user ID, created date, email and phone (the phone is only
    stored; no code is sent to it), and the profile: name, given name, family
    name, nickname and picture URL. **Actions** blocks or unblocks the user,
    changes the password or email, creates a password-change link or a
    verification link (shown once), queues a verification email and deletes
    the user (type the name). Blocking does not end
    sessions or refresh tokens the user already holds; revoke them in the
    Sessions tab;
  - **Metadata:** `user_metadata` and `app_metadata` as JSON. **Review changes**
    shows what was added, changed and removed before it is sent. `app_metadata`
    is read-only when your account cannot change it;
  - **Identities:** the user's linked identities, **Unlink** for each
    secondary, and **Link another user**, which searches database users to
    merge into this one (the other user stops existing as a separate user);
  - **Sessions and devices:** sign-in sessions and refresh tokens with
    device, IP address and applications, revoked one by one or all at once.
    Ending sessions leaves refresh tokens alone, and the reverse;
  - **Authorized applications:** the users' grants (consents), each revocable;
  - tabs for the user's MFA methods, connected accounts, organizations, roles,
    groups, permissions and automatic login blocks;
  - **Raw JSON:** the user as the API returns it.
- **Operators** (system tenant): the operators, **Invite operator** (shows a
  one-hour link once) and remove (never the last one).

Applications created in the console are never touched by the seed. Users are managed through the same Management API ([management-api.md](management-api.md#users)) the console calls.

## Import and export

Open **Users → Import and export**. Select a JSON file and a database
connection; custom databases appear only in import mode. Choose whether to
upsert existing users and send completion email. The file picker refuses
files above 511000 bytes, leaving room for multipart framing within the
server's 512000-byte request limit. The jobs list polls pending work every three
seconds while the page is visible, shows the final summary and weak-hash
count, and opens masked errors with their codes and paths.

For export, choose one connection or all, CSV or newline-delimited JSON,
an optional limit, and fields. Add metadata subfields and output names as
needed (30 fields maximum). **Download** fetches a fresh short-lived URL on
every click. Job history and files are retained for 24 hours. User detail's
**Actions → Send verification email** queues a job; the list shows its result.
See [user-import.md](user-import.md) for supported hashes and reset advice.

## Security

- The console's Content Security Policy allows its own scripts and styles
  and sets `frame-ancestors 'none'`. Its `connect-src` allows its own origin,
  the canonical system host, and the HTTPS base-domain wildcard when
  configured. Console Management requests for custom hosts go through the
  system host.
- The Management API and system API accept cross-origin calls only from the
  system host's origin.
- Operator tokens are bound to the console client and checked against the
  stored operator on every request, so removing an operator takes effect
  at once.
- Light and dark themes (system, light or dark, chosen in the account menu
  and kept in the browser); every control is keyboard-accessible (target:
  WCAG 2.2 AA). The tab title names the page, its open dialog and the
  tenant, and after moving to another page focus goes to its heading so
  screen readers announce it. `make e2e-a11y` audits every console route,
  the typeahead's options and the hosted sign-in, sign-up and reset pages.
- Language: English and 29 more languages, marked beta until a fluent speaker
  has reviewed them. Choose one in the globe menu; the browser remembers it.
  Before you choose, the console uses the browser's language if it has it,
  otherwise English. See [translating zeroauthy](i18n.md).
- Fields that need a user, role, application, connection, organization or
  domain search by name as you type. Where a field also takes an ID that is
  not in the list, paste it.
- Font: Glacial Indifference (Regular and Bold) by Alfredo Marco Pradil,
  SIL Open Font License 1.1, converted to WOFF2 and bundled; the license
  text ships as `assets/OFL.txt` next to the fonts and is listed in `NOTICE`.

## Developing

```bash
make console      # npm ci, lint, typecheck, Vitest, regenerate API types, build dist/
```

State lives in Pinia stores (tenants, preferences, session; tokens are never
stored in one), styling is Tailwind v4 over theme tokens, and the sections
are defined once in `console/src/layout/sections.ts`, which drives the
sidebar and the routes. To ship a planned section, set its status to live
and replace its preview.

The console signs in against the origin it is served from, so try changes
by rebuilding and restarting zeroauthy, then opening `/admin/` on the system
host.

`console/dist` and the generated `console/src/api/schema.d.ts` are committed;
CI rebuilds them and fails on a difference.


## Tenant settings and protection

**Tenant settings** is live: General, Sessions, Languages, Domains and
Advanced tabs save only edited fields. **Domains** (not on the Admin Tenant)
edits the tenant's domains one per row, each with its status and a −
button on the same line, and + to add a row. The first domain has no −
button, so one always remains: the built-in `<name>.<base_domain>` host,
or without a base domain the first row, which is required (the canonical
host can't be removed either). **Check domain connection status** shows
while a domain has an X. A domain another tenant uses is refused with
that tenant's name, and removing a domain that works asks first.
**Create tenant** takes domains the same way, and its first domain is
required. General ends with a **Danger
zone** on every tenant but the Admin Tenant: **Delete tenant** asks you to
type the tenant's name, then deletes it with all its users, applications,
connections, settings and logs. Session units are explicit; hosted language choices
are independent of console language. Stored-only settings and seed overwrite
behavior are labeled. See [tenant-settings.md](tenant-settings.md).

**Attack protection** is live with six independently saved feature panels (brute
force, suspicious IP, breached passwords, bot detection, risk assessment and
CAPTCHA),
checker-availability information and IP anomaly lookup/unblock. CAPTCHA
credential inputs stay blank after save; editing a provider requires complete
replacement credentials. Unsupported providers and deferred notifications
remain labeled. Tenant switches discard dirty state and ignore stale replies.

User detail's **Automatic blocks** controls inspect and clear login blocks,
with confirmation, separately from administrative Block. See
[attack-protection.md](attack-protection.md#inspect-unblock-and-recover) for
recovery when console login is blocked.

**Signing keys** and **Custom signing keys** are separate Settings tabs. The
managed tab shows public certificate metadata, allows certificate downloads,
and requires confirmation for rotation or eligible previous-key revocation.
The custom-key tab accepts public JWKS only and labels the data stored-only:
it does not sign tokens or authorize token verification.

**Universal Login** has live branding settings, theme, page-template, prompts,
custom-text, partials, rendering ([ACUL](acul.md)) and synthetic-preview tabs. Active theme components have
keyboard-usable controls; JSON preserves stored-only fields. Drafts survive tab
changes and errors. Failed reads lock writes, stale tenant/prompt/locale replies
are ignored, and uncertain writes refresh once without automatic retry. Preview
HTML only enters an iframe sandbox with no capabilities; images/fonts are
blocked and replaced with placeholders. See [branding.md](branding.md) for
syntax, limits, theme lifecycle and transient-field behavior.

## Custom domains

Branding → Custom domains lists verified and pending names and the configured
notification default. **Add domain** (top right) opens a modal that explains
what to add and the certificate choices: add a managed-TLS or customer-proxy
domain, publish the TXT proof, then Verify. DNS instructions distinguish proof from traffic routing.
The detail page shows certificate progress/expiry and safe retry errors; Test
checks bounded discovery connectivity. Only ready domains can become default;
Use canonical resets the pointer. A configured but unavailable default stays
visible. Relying Party ID sets the domain's scope for passkeys and security
keys ([passkeys](passkeys.md)).

The first successful proxy Verify reveals a one-time key. Save it to the proxy
secret manager before dismissing it. Navigation clears it; uncertain replies do
not trigger a second Verify. Delete/recreate is the recovery path. Failed reads
lock writes, and tenant/domain changes invalidate stale responses and polls.
See [custom-domains.md](custom-domains.md) for deployment trust and rollout.
