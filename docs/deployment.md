# Deploying zeroauthy

How to run zeroauthy for real users. Start with the
[set-up steps in the README](../README.md#set-up) to see it work locally, then use
[examples/zeroauthy.yaml](../examples/zeroauthy.yaml) as your configuration.
Every key can also be set as a `ZEROAUTHY_*` environment variable (`__`
between levels); unknown keys stop the server at startup. The
[configuration reference](configuration.md) lists every key, its variable and default.

## Configuration: deployment DNS-01

All DNS provider keys are below `server.acme.hosted_wildcard` (environment
prefix `ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__`). Enable ACME and the
hosted wildcard first; see [custom domains](custom-domains.md#deployment-owned-wildcard).

| Key | Meaning |
| --- | --- |
| `provider` | `digitalocean` (default), `cloudflare`, `route53`, or `rfc2136`. |
| `zone` | DNS zone managed by the selected provider. Contains `base_domain`, or the configured delegation zone. |
| `token_file` | DigitalOcean or Cloudflare API bearer-token file. Required for those providers. |
| `zone_id` | Cloudflare zone ID or Route 53 hosted-zone ID. Required for those providers. |
| `access_key_id_file` | Route 53 AWS access-key ID file. Required for Route 53. |
| `secret_access_key_file` | Route 53 AWS secret access-key file. Required for Route 53. |
| `dns_update_server` | RFC 2136 authoritative server IP address and port, such as `192.0.2.53:53`. Required for RFC 2136. |
| `dns_update_transport` | RFC 2136 `udp` (default, TCP fallback on truncation) or `tcp`. |
| `tsig_key_name` | RFC 2136 TSIG key DNS name. Required for RFC 2136. |
| `tsig_secret_file` | Base64 HMAC-SHA256 TSIG secret file. Required for RFC 2136; decoded length 16–512 bytes. |
| `delegation_zone` | Optional controlled suffix for `_acme-challenge` CNAME targets; must be inside `zone`. Empty disables delegation. |

Credential files are read at startup, limited to 4096 bytes and trimmed of
surrounding whitespace. Use one credential per file and restrict file access
to the server. Credentials never enter tenant settings or exports. AWS keys
must authorize the selected hosted zone; temporary session credentials are
not supported. HTTP APIs use fixed HTTPS origins, checked public addresses,
no environment proxy, no redirects and ten-second deadlines. RFC 2136 uses
the configured authoritative server, which can be private; requests and
responses require HMAC-SHA256 TSIG. Configure the authoritative server to
allow this key to query TXT records and update only the challenge names.

## Checklist

1. A DNS name for zeroauthy, with a wildcard below it (see [DNS and hosts](#dns-and-hosts)).
2. TLS for those names, terminated by zeroauthy or by a proxy.
3. A database: SQLite for one server, PostgreSQL or MySQL for more.
4. A master key, stored outside the database and backed up separately.
5. An email provider (the default `log` driver only writes emails to the log).
6. Backups of the database and the master key, and a restore you have tried.

## DNS and hosts

zeroauthy picks the tenant from the request's host name.

- Set `server.base_domain`, for example `auth.example.com`. Tenant `acme` is
  then served at `acme.auth.example.com`, and the reserved `system` tenant,
  with the admin console at `/admin/`, at `system.auth.example.com`.
- Create a wildcard DNS record `*.auth.example.com` pointing at zeroauthy (or
  at your proxy). Tenant names are one DNS label.
- Without `base_domain`, set `server.system_host` for the console and give
  every tenant explicit `domains` when you create it.
- Tenants can also have customer-facing [custom domains](custom-domains.md)
  with ownership proof and automatic certificates.
- The reserved `system` tenant is shown in the console as the **Admin
  Tenant**: it hosts the console and its operators, cannot be deleted, and
  its host is fixed by configuration.

### Domain status

The console's Home page checks each tenant domain: zeroauthy fetches
`https://<domain>/.well-known/zeroauthy/domain-check`, through the same
guarded dialer as other outbound requests, and compares the answer with
keyed proofs derived from the master key, so only this deployment answering
for this tenant counts. To make a domain work, add a CNAME record from it to
the Admin Tenant's host (`system.<base_domain>` or `server.system_host`) and
give zeroauthy, or your proxy, a certificate for it. Domains that resolve to
private or loopback addresses are reported as such unless
`server.domain_check.allow_private_networks` is `true` (LAN and test
deployments). Results are cached for 60 seconds per domain.
`server.domain_check.cname_target` changes the host the console names as the
CNAME target (see [Hosting providers](#hosting-providers)).

The issuer of every token is `https://<host>/`, so the host your users and
SDKs see must stay stable. Changing `base_domain` changes every tenant's
issuer and Management API audience.

## TLS

SDKs require HTTPS. Choose one:

- **zeroauthy terminates TLS.** Set `server.tls_cert_file` and
  `server.tls_key_file` to a certificate covering `*.<base_domain>` (and
  `server.system_host` if it is outside the base domain). The files are read
  at startup, so restart after renewing them. Get a wildcard certificate from
  any ACME client that supports DNS-01 (certbot, lego, acme.sh).
- **zeroauthy issues the wildcard itself.** With a supported deployment DNS provider,
  `server.acme` plus `server.acme.hosted_wildcard` issues and renews
  `base_domain` and `*.base_domain` through DNS-01. See
  [custom domains](custom-domains.md#deployment-owned-wildcard).
- **A reverse proxy terminates TLS** and forwards plain HTTP to zeroauthy
  (next section).

`server.acme` on its own issues certificates for tenants' custom domains, not
for the base or system hosts.

**HSTS.** On TLS it terminates, zeroauthy sends
`Strict-Transport-Security: max-age=31536000`. Behind a TLS-terminating proxy
the proxy owns that policy; set `server.hsts: true` to have zeroauthy send the
header on every response instead (browsers ignore it over plain HTTP).
`server.hsts_include_subdomains` and `server.hsts_preload` add those
directives; preload needs include_subdomains, and both bind every subdomain
of the host to HTTPS for a year, so turn them on only when that holds.

### Self-signed TLS for testing

For CI, E2E tests and docker compose setups where zeroauthy stands in for
Auth0, `server.tls_self_signed: true` serves HTTPS without any certificate
files. At every start zeroauthy generates an in-memory ECDSA P-256 CA (valid
30 days) and a certificate it signs for `localhost`, `127.0.0.1`, `::1`, the
system host, `base_domain` and `*.base_domain`, every tenant domain known at
startup, and the names in `server.tls_self_signed_hosts`. Tenant domains
added later through the Management API get their own certificate from the
same CA on first connection; any other server name is refused.

```yaml
server:
  listen: ":8443"
  system_host: "localhost:8443"
  tls_self_signed: true
  tls_self_signed_ca_file: /shared/zeroauthy-ca.pem   # CA certificate only, never its key
  tls_self_signed_hosts: [zeroauthy]                  # e.g. the compose service name
```

Point your test runner at the CA file (`NODE_EXTRA_CA_CERTS`,
`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, a JVM truststore). The CA changes on
every start, so read the file after zeroauthy is up; the startup log shows
its SHA-256 fingerprint and path. With environment variables use
`ZEROAUTHY_SERVER__TLS_SELF_SIGNED=true`,
`ZEROAUTHY_SERVER__TLS_SELF_SIGNED_CA_FILE=...` and a comma-separated
`ZEROAUTHY_SERVER__TLS_SELF_SIGNED_HOSTS=zeroauthy,10.0.0.5`.

This is for testing only: zeroauthy logs a warning, and refuses to start if
it is combined with `tls_cert_file`/`tls_key_file` or `server.acme`. The
[testing guide](testing.md) has a complete compose and CI setup built on it.

## Behind a reverse proxy

Run zeroauthy on an internal port (`server.listen: ":8080"`, no `tls_*`
settings) and have the proxy:

- terminate TLS for `*.<base_domain>`;
- pass the original `Host` header, or set `X-Forwarded-Host` to it;
- append the client's address to `X-Forwarded-For`.

Then tell zeroauthy to trust those headers, and only from the proxy:

```yaml
server:
  listen: ":8080"
  base_domain: auth.example.com
  trust_proxy_headers: true
  trusted_proxy_cidrs: ["10.0.0.10/32"]   # your proxy's address(es)
```

With `trust_proxy_headers`, the tenant comes from `X-Forwarded-Host` and the
client address (used by brute-force protection, logs and sessions) from the
rightmost `X-Forwarded-For` entry, so put exactly one trusted proxy in front.
Without `trusted_proxy_cidrs` the headers are trusted from every peer, and a
client could pick its own tenant or address; zeroauthy logs a warning in that
case. Never enable it when clients can reach zeroauthy directly.

Example with Caddy, which keeps `Host` and sets `X-Forwarded-For` (a wildcard
certificate needs a Caddy build with your DNS provider's module):

```
*.auth.example.com {
  tls { dns <your-dns-provider> }
  reverse_proxy 10.0.0.20:8080
}
```

## Master key

The master key (32 random bytes, base64) encrypts signing keys, client
secrets, connection and provider credentials, MFA secrets and TLS material in
the database.

```bash
openssl rand -base64 32 > /etc/zeroauthy/master.key
chmod 0400 /etc/zeroauthy/master.key
```

Point `security.master_key_file` at it (or pass `ZEROAUTHY_SECURITY__MASTER_KEY`
from a secret manager). Every server sharing a database needs the same key.

- **It can be rotated** without losing data; follow
  [encryption keys](encryption-keys.md#rotating-the-server-master-key). If the
  key leaks, rotate it straight away, finish with `zeroauthy keys rewrap` and
  remove the old key. That does not protect a database copy someone already
  took with the old key: rotate the signing keys, client secrets and provider
  credentials in it too.
- **A database backup is useless without it**, and a lost key cannot be
  recovered. Back it up, separately from the database backups, somewhere you
  can reach when the server is gone.
- Anyone holding both a database copy and the key can read every tenant's
  secrets. Store them apart.

## Choosing a database

| Driver | DSN | Use |
|---|---|---|
| SQLite | `sqlite:///var/lib/zeroauthy/zeroauthy.db` | One server. Simplest; the container image default (`/data`). |
| PostgreSQL 14+ | `postgres://user@host:5432/zeroauthy?sslmode=verify-full` | Several servers. Create the database with a UTF-8 `LC_CTYPE`. |
| MySQL 8.0.17+ | `mysql://user:pass@host:3306/zeroauthy?tls=true` | Several servers. MariaDB is not supported. |

PostgreSQL and MySQL can also serve part of the reads from a
[read replica](#read-replicas).

Use verified TLS to a remote database: pgx defaults to `sslmode=prefer`,
which an attacker on the network can downgrade, and the MySQL driver sends
plain text unless you add `tls=true` (or `tls=skip-verify` only for testing).
At startup zeroauthy warns when a PostgreSQL DSN has no `sslmode` (and no
`PGSSLMODE`) or uses `disable`, `allow` or `prefer`, or a MySQL DSN has no
`tls`, `tls=false` or `tls=preferred`, unless every host is loopback or a unix
socket. `storage.require_tls: true` (`ZEROAUTHY_STORAGE__REQUIRE_TLS=true`)
refuses to start instead; it is off by default in 1.x.
Keep passwords out of the config file (`ZEROAUTHY_STORAGE__DSN`).

Schema changes are applied by `zeroauthy migrate` or by
`storage.auto_migrate: true`; see [upgrading](upgrading.md). `memory://` is
for tests only.

### PostgreSQL search indexes

After applying migrations, PostgreSQL also builds the indexes behind user
search, the console's connection filter and log search by user and
application name. They are built with `CREATE INDEX CONCURRENTLY`, so the
first migration after an upgrade can take a while on a large users or logs
table without blocking sign-ins or writes; later runs find them in place and
finish at once. An index left invalid by an interrupted build is rebuilt on
the next run.

Contains searches (`name:*garcia*`, `email:*@example.com`) use the `pg_trgm`
extension when it is available. zeroauthy uses it when it is installed and
otherwise tries `CREATE EXTENSION IF NOT EXISTS pg_trgm`; if the server does
not offer it or the role may not create it, startup logs that once and
carries on, and only those searches stay slow. A database owner can enable
it later with `CREATE EXTENSION pg_trgm;` and the next migration builds its
indexes. Case-insensitive search needs no extension (no `citext`): emails
and usernames are lowercased when stored and searches compare lowercased
values.

**PostgreSQL locale.** Create the database with a UTF-8 `LC_CTYPE`, for
example `CREATE DATABASE zeroauthy LC_CTYPE 'C.UTF-8' TEMPLATE template0`
(the official PostgreSQL images default to `en_US.utf8`). Under `C` or
`POSIX`, `lower()` folds ASCII letters only, so case-insensitive user search
and sort would miss non-ASCII matches (`Émilie` vs `émilie`) that the other
drivers find. zeroauthy logs a warning at startup in that case and still
runs.

**MySQL migrations.** MySQL commits DDL implicitly, and most early
migrations cannot resume after a partial failure: if a MySQL migration
fails, restore the backup instead of rerunning it
([upgrading](upgrading.md#mysql-back-up-before-you-migrate)).

### Read replicas

A PostgreSQL or MySQL deployment can send part of its reads to a read
replica: set `storage.replica_dsn` (`ZEROAUTHY_STORAGE__REPLICA_DSN`) to a
replica of the database in `storage.dsn`, with the same driver. Every write,
and every read not listed below, still goes to `storage.dsn`. Without
`replica_dsn` nothing changes.

```yaml
storage:
  dsn: postgres://zeroauthy@db-primary:5432/zeroauthy?sslmode=verify-full
  replica_dsn: postgres://zeroauthy@db-replica:5432/zeroauthy?sslmode=verify-full
  replica_max_lag: 2s   # default; 1s to 1m
  max_open_conns: 50    # per pool; default 20
```

**Setting up replication.** Use the database's own replication:
PostgreSQL streaming replication (a hot standby, for example from
`pg_basebackup -R`) or MySQL replication with GTIDs (the replica with
`super_read_only=ON`). Managed services work the same way: give
`replica_dsn` an RDS or Aurora reader endpoint, a Cloud SQL read replica or
an Azure read replica. Prefer one replica address per server: the lag check
measures the replica its own connection reaches, so behind a reader
endpoint, DNS round robin or a pooler (PgBouncer, ProxySQL) that spreads
connections over several replicas, a request can land on one that lags
further than `replica_max_lag`. Use such a front end only when it is
lag-aware itself, for example ProxySQL with `max_replication_lag`. The whole
database must replicate, including the
`replica_heartbeats` table: don't filter tables out of replication.

**What reads the replica.** Only reads that tolerate a moment's lag, and
only when the code reading them asks for the replica:

- on every request, the tenant lookup by host;
- on `/authorize` and the hosted login pages, the application, connection
  and API (audience) lookups, and the hosted login page settings (branding,
  prompts, texts, templates, screen rendering);
- the audience lookup on token requests;
- `/.well-known/jwks.json`;
- Management API user search (`GET /api/v2/users`) and log search
  (`GET /api/v2/logs` with `q`, `page` or `sort`), which Auth0 also
  documents as eventually consistent.

Credentials and sign-in state always read the primary: users (apart from
the Management API search above), passwords and blocked status, sessions,
authorization codes, refresh tokens, MFA, brute-force counters and other
protection state, grants, roles, client authentication on token requests
(a rotated secret stops working at once), log checkpoints (`from`/`take`),
and every Management API read of a single object or before an update.

Settings read with those lookups can lag, though: the tenant's own settings
(session lifetimes, logout URLs, domains, and attack-protection settings
such as bot detection and the suspicious-IP allow-list), and an API's token
settings such as its access-token lifetime. Turning off an API's offline
access is checked again on the primary before a refresh token is used.

**Lag.** Each server writes a heartbeat to the primary every 500ms and
reads it back from the replica. While the replica is more than
`replica_max_lag` behind, unreachable, or on an older schema than the
primary (during an upgrade), every read goes to the primary; reads return
to the replica once it catches up. A replica that is down never stops the
server or fails `/readyz`. Changes are logged once each:
`read replica skipped; reads use the primary` (WARN, with `reason`
`unreachable`, `lag`, `schema` or `heartbeat`) and
`read replica healthy; serving replica reads` (INFO).

An application or connection created a moment ago works at once: a lookup
the replica doesn't find yet is retried on the primary. Edits and deletions
of applications, connections, APIs, login page settings and tenant settings
(including attack-protection settings and domains) can take up to
`replica_max_lag` to reach sign-ins. A replica read that takes longer than
1s (one row) or 5s (a list or search) is retried on the primary.

**Pool size.** `storage.max_open_conns` sets the connection pool of the
primary and, separately, of the replica, per server. Size it so that all
servers together stay under the database's connection limit.

`replica_dsn` follows the same TLS rules as `dsn` (see above), and
`storage.require_tls` applies to it. `zeroauthy migrate` and the other
commands never connect to the replica. Load tests run in BlazeMeter with
the JMeter plan in [`tests/load`](../tests/load/README.md).

### Storage plugins

`storage.dsn: plugin:///abs/path/to/binary?arg=x&arg=y` runs an external
gRPC storage plugin; each `arg` becomes one argument of the binary, and
`security.master_key` is required.

A plugin is a Go program that calls `pkg/storeplugin.Serve` with any
`store.Store`; `cmd/zeroauthy-store-memory` is a minimal template. Check your
driver by running `storetest.Run` (package `pkg/storetest`) with a factory
that calls `storeplugin.Open` on your built binary. Transactions work across
the boundary; see decision D-0021 in [compat/decisions.md](compat/decisions.md)
for the protocol. Rebuild plugins against the current `pkg/storeplugin`
when the release notes say so: missing RPCs fail closed with an upgrade
diagnostic ([stability](stability.md)).

## Seed files

A seed file declares tenants, APIs, applications, grants, connections and
users, for installs managed from version control and for test fixtures.
Point `seed` (`ZEROAUTHY_SEED`) at it; [tests/e2e/seed.yaml](../tests/e2e/seed.yaml)
shows every field in use. The seed never touches what the console or the
Management API created.

- `seed_mode: apply` (the default) applies the seed at every start and
  overwrites what it defines. The console marks those objects "defined by
  the seed".
- `seed_mode: create_only` (`ZEROAUTHY_SEED_MODE=create_only`) only creates
  what does not exist yet and changes nothing that does, so edits made in
  the console survive a restart.

`zeroauthy seed --config <file>` applies it without starting the server; it
needs a migrated database and follows the same `seed_mode`. `--file` (`-f`)
applies another seed file instead of the configured one. With `memory://`
storage it only checks the seed: nothing is kept.

## Hosting providers

A provider that runs zeroauthy for customers, on a platform that only
routes and issues certificates for domains it was told about (DigitalOcean
App Platform, for example), can let customers' domains work by themselves.
The customer adds a domain in **Settings > Domains**; the provider reads the
list and attaches the domain to the platform.

```yaml
server:
  base_domain: cust.provider.example   # with *.cust.provider.example attached
  domain_check:
    cname_target: cust.provider.example  # the host the platform wants CNAMEs on
hosting:
  managed_domains: true                  # the console says the provider attaches domains
  # domains_token: from ZEROAUTHY_HOSTING__DOMAINS_TOKEN, 32 characters or more
```

With `hosting.domains_token` set, `GET /api/system/hosting/domains` on the
system host answers a request carrying `Authorization: Bearer <token>`:

```json
{
  "base_domain": "cust.provider.example",
  "domains": [
    {"domain": "login.customer.example", "tenant": "acme"}
  ]
}
```

- It lists every tenant's domains from Settings > Domains, lower-case and
  without ports, sorted. Hosts under `base_domain` are left out: the
  wildcard covers them. Auth0-style custom domains are not listed.
- The token grants this endpoint and nothing else. A wrong or missing
  token gets 401; without the setting the endpoint answers 404, on tenant
  hosts too. It is rate limited like the Authentication API.

The provider's reconcile loop, about once a minute:

1. Read the endpoint.
2. Compare it with the domains attached to the platform, ignoring the
   provider's own two (`base_domain` and its wildcard).
3. Attach a new domain only once its CNAME resolves to the target, so names
   the customer does not control do not use up the platform's domain quota.
4. Detach domains that are gone.

With `hosting.managed_domains`, the console's tip for a domain that does not
work yet adds that the provider attaches it within a few minutes of the
CNAME record. Auth0-style custom domains (`/api/v2/custom-domains`) need
zeroauthy's own certificates, so on such a platform creating one answers
503 `custom_domain_unavailable`, with a message that points to Settings >
Domains.

## Several servers and job workers

Every server needs the same database, master key and configuration. Each one
runs background job workers (user imports and exports, verification emails,
Actions jobs):

- `jobs.workers` (default 2): Management API jobs per process. Set it to `0`
  on processes that should only serve requests.
- `actions.job_workers` (default 2): durable Actions jobs per process.
- With `server.acme`, `server.acme.deployment_id` must be the same on every
  replica.

The Actions `api.cache` is local to each server, and so are the request
rate limits (`security.rate_limit`, default 50 requests per second with a
burst of 200 per tenant, client IP and endpoint group): with N servers behind
a load balancer a client can reach N times the configured rate, so divide the
rate by the number of replicas if you need a fixed total. Behind a proxy the
limits key on the client address only when the proxy headers are trusted
(above). See [attack protection](attack-protection.md#request-rate-limits).
SQLite cannot be shared between hosts; use PostgreSQL or MySQL for more than
one server.

## Node.js for Actions and custom databases

Actions, custom database scripts and social profile scripts run in Node.js
(22.13 or later; profile scripts need 25 or later). The container image ships
Node 26. With the binary, install Node yourself or set `actions.node` and
`custom_db.node`. Set `actions.cache_dir` to a writable absolute path for a
service account. If tenants are not trusted, also restrict outbound network
access and run zeroauthy under a dedicated user or container; see the security
sections of [Actions](actions.md) and [custom databases](custom-db.md).

## Email

Configure `email.driver: smtp` (or tenant email providers in the console) so
password-reset, verification, MFA and invitation emails reach users. See
[email](email.md).

## Backups

Back up two things, separately:

1. **The database.** SQLite: copy the file while the server is stopped, or
   use `sqlite3 zeroauthy.db ".backup backup.db"` while it runs. PostgreSQL:
   `pg_dump -Fc`. MySQL: `mysqldump --single-transaction`.
2. **The master key**, plus your configuration and TLS material. After
   [rotating the key](encryption-keys.md#rotating-the-server-master-key), keep
   the old key for as long as you keep backups made with it.

Test a restore: start a separate zeroauthy with the restored database and the
master key that backup was made with, and check that you can sign in to the console and get a
token. Always back up before an [upgrade](upgrading.md).

## Health

Two endpoints answer on any host, over the configured listener:

- `GET /healthz` (liveness) returns `{"status":"ok"}` whenever the process
  serves requests. It never touches storage, so a database outage does not
  get a healthy server restarted.
- `GET /readyz` (readiness) checks that storage (the database or storage
  plugin) answers within two seconds: `{"status":"ok","version":"1.0.0",
  "schema":{"version":67,"latest":67,"floor":0}}`, or `503` with
  `{"status":"unavailable",...}`. Point load-balancer health checks and
  orchestrator readiness probes here, so a server that cannot reach its
  storage stops receiving traffic. `version` is the release and `schema`
  the database's migration state (see
  [rolling upgrades](upgrading.md#rolling-upgrades)); `schema` is absent on
  stores without SQL migrations.

## Update check

zeroauthy checks for new releases so the console can tell operators with
Admin Tenant access that one is available. About twice a day each server
fetches `https://api.github.com/repos/occupysaas/zeroauthy/releases?per_page=20`
over HTTPS. The request sends nothing about the instance but a
`User-Agent: zeroauthy/<version>` header; results stay in memory.
Development builds (`dev`) never check. A stable release compares against
stable releases only, a release candidate against every release.

- Turn it off with `update_check.enabled: false`
  (`ZEROAUTHY_UPDATE_CHECK__ENABLED=false`), for example when a hosting
  provider manages upgrades.
- Point it at a mirror with `update_check.url` (https only, GitHub's
  releases API format); add `update_check.allow_private_networks: true`
  when the mirror is on a private network.

The console reads the result from `GET /api/system/version`.

## Logs

Logs are JSON on stdout
(`log.format: text` for humans); secrets are scrubbed. Tenant activity logs
and log streams are in [logs](logs.md).
