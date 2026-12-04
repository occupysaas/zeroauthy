# Domains just work on Hosted (item 7)

Written 2026-12-03 from a conversation with the maintainer.

## Intent

authrizer sells Hosted zeroauthy: one DigitalOcean App Platform app, with
its own Postgres, per customer. Inside it the customer is the operator,
with full access to the Admin Tenant. The maintainer asked what happens
when those customers create tenants. Most of them know Auth0, so they will
probably do what Auth0 users do:

- **Tenants on the provider's hostname**, a few of them, one per
  environment (dev, staging, prod), with no DNS work.
- **Their own subdomain**, such as `login.theircompany.com`, for
  production at least.

On App Platform neither works by itself:
- App Platform routes, and issues certificates for, only the domains
  listed in the app's spec;
- only authrizer can change that spec.

A customer who adds a domain in Settings → Domains today gets a red X that
never turns green.

**Goal:** on Hosted, every tenant works on its provider hostname at once,
and a domain the customer adds in zeroauthy goes live by itself once their
CNAME is in place, without a support ticket.

## Non-goals

- **A tenant limit.** The maintainer considered one ("probably nothing"
  goes wrong if a customer makes 50 tenants). Tenants cost almost nothing
  inside an instance. Dropped.
- **Restricting which domains customers may add.** Also dropped.
- **zeroauthy calling authrizer.** There are no webhooks (approach B,
  below).
- **Self-hosted installs.** Nothing changes unless the new settings are set.
- **Auth0-style custom domains (`/api/v2/custom-domains`) on Hosted, for
  now.**
  - They need zeroauthy's own certificates (ACME), or a certificate of its
    own covering the `cd-<hex>` origin hosts. App Platform terminates TLS,
    so zeroauthy has neither, and creating one answers "unavailable".
  - The maintainer chose to leave that as is for now, with a message that
    points to Settings → Domains (§3).
  - A later plan may add a "the provider handles certificates" mode. This
    design is the "for now" path and can change.

## Anti-goals

- **Operator rights for authrizer.** authrizer must not get operator rights
  on customer instances to do this. A leaked authrizer credential must not
  expose tenants, users or keys.
- **Domains managed in two places.** Customers must not have to manage
  domains in authrizer's dashboard as well as in zeroauthy.

## Approaches considered

- **A, chosen. authrizer reconciles.** authrizer's job runner reads each
  instance's domains about once a minute and adds the missing ones to the
  app spec through the DigitalOcean API, or removes the gone ones.
  zeroauthy makes no new outbound calls, and a missed run fixes itself on
  the next one. The cost is up to a minute's delay.
- **B. zeroauthy notifies authrizer.** A signed request to a configured
  URL on each change. Faster, but zeroauthy needs a new outbound path and
  retries, and authrizer still needs A's reconciliation for missed events.
- **C. Domains managed in authrizer's dashboard.** authrizer would write
  domains to App Platform and to zeroauthy, and zeroauthy would hide its
  editor. One source of truth, but it splits the customer's experience and
  rebuilds a screen zeroauthy already has.

The maintainer chose A.

## Provider hostnames (authrizer's provisioner; no zeroauthy change)

App Platform supports wildcard domains when the parent domain is attached
to the same app. For each customer, authrizer:
- attaches `<customer>.authrizer.com` (primary) and
  `*.<customer>.authrizer.com` (wildcard) to the app;
- creates the DNS records;
- sets `ZEROAUTHY_SERVER__BASE_DOMAIN=<customer>.authrizer.com`.

The result:
- tenant `acme` answers at `acme.<customer>.authrizer.com`;
- the console answers at `system.<customer>.authrizer.com`;
- Auth0-style custom-domain origin aliases (`cd-<hex>.<customer>.authrizer.com`)
  are covered by the wildcard too.

## zeroauthy changes

### 1. Hosting config

A new `hosting` section, all of it unset on self-hosted installs:

- **`hosting.domains_token`**: a secret, supplied through the environment
  (`ZEROAUTHY_HOSTING__DOMAINS_TOKEN`).
  - When set, it enables the domains endpoint below.
  - Minimum length 32 characters.
  - Compared in constant time, against a hash of the configured value.
  - Never logged: add the field to `internal/logscrub`.
- **`hosting.managed_domains`** (bool): the hosting provider attaches
  domains to the deployment. It changes the console's status text (§3).
- **`server.domain_check.cname_target`** (string, optional): where the
  console tells customers to point their CNAME.
  - It defaults to `server.system_host`, as today.
  - authrizer sets it to the target App Platform needs.
  - Whether App Platform issues a certificate when the CNAME points at
    `<customer>.authrizer.com` or only when it points at the app's
    `*.ondigitalocean.app` host is unverified. This setting covers either
    answer.

### 2. `GET /api/system/hosting/domains`

- **Where:** on the system host, outside operator auth.
- **Auth:** `Authorization: Bearer <hosting.domains_token>`.
  - It answers 404 when the token isn't configured, so the endpoint is
    invisible on self-hosted installs.
  - It answers 401 on a wrong or missing token. Rate-limited like other
    requests.
  - The token grants this endpoint and nothing else.
- **Response:**

  ```json
  {
    "base_domain": "cust.authrizer.com",
    "domains": [
      {"domain": "login.theircompany.com", "tenant": "acme"}
    ]
  }
  ```

  - `domains` holds the tenants' listed domains (Settings → Domains),
    excluding those under `base_domain`, which the wildcard covers.
  - Auth0-style custom domains are not listed (see Non-goals). A later
    mode for them can add entries with a `kind` field without breaking
    this contract.
  - Domains are normalized, without ports. Sorted by domain.
  - `Cache-Control: no-store`.
- **Who may read what:** the list holds only hostnames, which DNS already
  makes public. It contains no tenant settings, users or keys.

### 3. Console status text

- **When `hosting.managed_domains` is true:** a domain that fails its check
  gets a tooltip that names the CNAME target and adds "Your hosting
  provider attaches new domains within a few minutes after the CNAME
  record is in place."
- **When it is false:** the text stays as it is now.
- **Translations:** the new string goes into all 30 languages.
- **Custom-domain errors:** when `hosting.managed_domains` is true,
  creating an Auth0-style custom domain still fails with the existing
  error code. Its message points to Settings → Domains instead of to
  ACME or TLS settings, both in the Management API response and in the
  console's custom-domain screen.

### 4. Docs

- `docs/deployment.md` gets a "Hosting providers" section: the config, the
  endpoint, and the reconcile loop a provider runs.
- `docs/configuration.md` is regenerated.
- CHANGELOG.
- The authrizer-website note
  (`docs/zeroauthy-integration-todo.md` §2) is rewritten from the old "cap"
  placeholder to the authrizer work below.

## authrizer side (written into authrizer-website, not built here)

- **Provisioner:**
  - attach the primary and wildcard domains;
  - set `BASE_DOMAIN`, `HOSTING__MANAGED_DOMAINS=true`,
    `HOSTING__DOMAINS_TOKEN` (random, stored encrypted per instance) and
    `DOMAIN_CHECK__CNAME_TARGET`.
- **Reconcile job, about every minute per active instance:**
  1. read the domains endpoint;
  2. diff it against the app spec's domains, ignoring the two authrizer
     domains;
  3. attach only domains whose CNAME already resolves to the target, so
     unowned names don't consume the account's domain quota;
  4. remove domains that are gone;
  5. update the spec in one change.
- **Account domain quota:** about 512 per DigitalOcean account after
  verification. Watch it; add a per-instance ceiling if abuse appears.
- **Spec updates may redeploy:** confirm that an App Platform spec update
  that only touches domains doesn't restart the app. If it does, batch the
  updates.

## Left to the builder

- Where the token check lives: a small handler in `internal/mgmt` or in
  `internal/server`, registered before operator auth.
- The store queries for both domain kinds across tenants, using existing
  list methods if they suffice.
- Test layout, following the existing `system_*_test.go` and console patterns.

## Verification

- **Go tests:**
  - config validation (token length; the endpoint is off when the token is
    unset);
  - the endpoint: 404 when unconfigured, 401 on a wrong token, and a 200
    body listing tenant domains, excluding base-domain hosts;
  - the hosted custom-domain error message;
  - a logscrub test for the token.
- **Console tests:** the managed-domains tooltip text and the CNAME target
  from the API.
- **E2E:** extend `m47-tenants.spec.mjs` or the API smoke to call the
  endpoint with the token on a server started with the hosting settings.
