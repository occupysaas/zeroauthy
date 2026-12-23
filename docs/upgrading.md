# Upgrading

Read the [changelog](../CHANGELOG.md) for the version you are moving to, then:

1. **Back up** the database (see [deployment](deployment.md#backups)). Make
   sure you still have the master key; the backup is useless without it.
2. **Stop** zeroauthy, on every server that shares the database.
3. **Migrate** with the new binary:

   ```bash
   zeroauthy migrate --config /etc/zeroauthy/zeroauthy.yaml
   ```

   It prints the schema versions it moved between. With
   `storage.auto_migrate: true` (the container image's default), `serve`
   does this at startup instead; back up first all the same.
4. **Start** the new version on every server.

Without `auto_migrate`, `serve` refuses to start against a schema that is
behind the binary ("run zeroauthy migrate"). A schema ahead of the binary is
accepted only when no newer migration breaks older versions; see
[rolling upgrades](#rolling-upgrades). Storage plugins
must be rebuilt against the new `pkg/storeplugin` when the release notes say
so; see [stability](stability.md).

On the first startup after the Plan 45b email-provider change, zeroauthy
moves public credential fields into the existing public config column and
reseals the private credentials. Each provider update is atomic and restart
resumes the backfill. Stop older replicas before starting the new binary.
Rolling back after this conversion requires restoring the pre-upgrade backup
because older releases cannot read the new provider envelope.

With the container image:

```bash
docker pull ghcr.io/occupysaas/zeroauthy:<new version>
docker rm -f zeroauthy
docker run ... ghcr.io/occupysaas/zeroauthy:<new version>   # same options as before
```

## Rolling upgrades

From the first release after v1.0.0-rc.2, moving **one release forward**
with a rolling deploy (new servers start, migrate and take traffic while the
old ones still run, as Kubernetes, DigitalOcean App Platform and similar
platforms do) is supported unless the new release has a breaking migration:

- Migrations are additive by default: an older binary keeps working on the
  newer schema. When it starts on one, it logs `database schema is newer
  than this binary but compatible` with both versions and serves.
- A migration that older releases cannot survive is marked as breaking. The
  changelog lists it under **Breaking upgrade**, naming the migration, and
  older binaries refuse the database with `migration N breaks older
  versions`. For those releases, use the stop, migrate, start steps above,
  and restore the backup to roll back.
- Skipping releases is supported only with stop, migrate, start.
- `GET /readyz` reports the running version and the schema state, so a
  deploy can check which version answers and whether the database moved:

  ```json
  {"status":"ok","version":"1.0.1","schema":{"version":67,"latest":67,"floor":0}}
  ```

  `schema.version` is the database's, `latest` is the newest migration the
  binary knows, and `floor` is the newest migration that breaks older
  versions. Stores without SQL migrations (memory, plugins) report no
  `schema`.

Releases up to v1.0.0-rc.2 predate this and refuse any newer schema; from
them, upgrade with stop, migrate, start.

**With a read replica**, migrations run on the primary and reach the
replica through replication. Until the replica has them, each server sees
the replica's schema behind the primary's and reads from the primary only
(`reason=schema`), then returns to the replica; nothing needs to be done.
See [read replicas](deployment.md#read-replicas).

Operators with Admin Tenant access see a notice on the console's Home when
a newer release is out; see [update check](deployment.md#update-check).

## Rolling back

Migrations only go forward; there are no down migrations. An older binary
keeps working on a newer schema unless one of the newer migrations is a
[breaking one](#rolling-upgrades), and then it refuses to start. To roll back
past a breaking migration, or to undo the data changes too:

1. Stop the new version everywhere.
2. Restore the database backup taken before the upgrade.
3. Start the old version with the same master key.

Changes made after the upgrade (new users, sessions, settings) are lost with
the restore, so decide quickly.

## MySQL: back up before you migrate

MySQL commits schema changes (DDL) immediately, so a migration cannot be
rolled back if it fails part way. Only migrations 20, 21, 29–35 and
38–41 resume safely when rerun. The others, including every migration from 42
on, do not: if one of them fails or the process stops mid-way, the database is
left between two schema versions.

- Take a backup (for example `mysqldump --single-transaction`) before running
  `zeroauthy migrate` against MySQL, or before starting a new version with
  `storage.auto_migrate: true`.
- If a MySQL migration fails, restore the backup, fix the cause, and migrate
  again. Do not just rerun `zeroauthy migrate` on the partly migrated database.

PostgreSQL and SQLite run each migration in a transaction; a failed migration
rolls back and can be retried.

## Plan 35: client authentication, signed requests and token exchange

This release adds `private_key_jwt`, signed authorization requests (JAR),
HS256 and PS256 API tokens and custom token exchange. When you upgrade:

- **Migration 0036** adds the client credential, token exchange profile and
  assertion-replay tables; the nullable `clients` columns
  `client_authentication_methods`, `signed_request_object` and
  `token_exchange`; `resource_servers.signing_secret_sealed`; and
  `pushed_auth_requests.signed`. It is forward only; back up first as above.
- **Published signing keys lose `alg`.** The tenant's JWKS now lists each
  signing key without an `alg` member (RFC 7517 makes it optional), so a
  verifier accepts both RS256 and PS256 tokens signed with that key. `kty`,
  `use`, `kid`, `n` and `e` are unchanged. A verifier that required `alg` in
  the JWK needs a configured algorithm.
- **Discovery changes** when the store supports client credentials: it lists
  `private_key_jwt` in `token_endpoint_auth_methods_supported`, the accepted
  assertion and request-object signing algorithms, and
  `request_parameter_supported: true`.
- **Request object errors.** A malformed, unverifiable or unconfigured signed
  `request` now answers `invalid_request_object`; it used to answer
  `request_not_supported`. An unsigned (`alg` none) object is still
  `request_not_supported`.
- **Throttle rate for custom token exchange.** Tenants initialised before this
  release keep the `pre-custom-token-exchange` rate they were created with,
  8640000 ms. The documented default is 600000 ms: set it with the
  attack-protection API (see [attack protection](attack-protection.md)) to
  get it.
- **Storage plugins** need the `client_credentials.v1` capability for the new
  features. Without it, the new Management API writes answer `501`, and
  `private_key_jwt`, signed requests and token exchange are unavailable; the
  other features keep working. See [stability](stability.md).

## Plan 39a: Sign in with Apple

Migration **0037** adds the native-social client JSON column in SQLite,
PostgreSQL and MySQL. Apply migrations before starting the new server, or use
`storage.auto_migrate`; gRPC store plugins must also be rebuilt for the
additive client and identity fields. Existing mobile settings are preserved.
Old clients default to native social login disabled.

Apple connections require the operator's Services ID, Team ID, Key ID and
PKCS#8 P-256 `.p8` key. Seed keys use `file://` or `env://` references; Deploy
CLI exports omit the key and imports require explicit credential reinjection.
Enable native Apple separately per application and set its iOS bundle ID.
See [social connections](social-connections.md) and D-0170.

## Plan 45b flow and API changes

**Organization read scopes.** Before upgrading, update client grants and
request fresh Management API tokens for the operations each integration uses.

| Operation | Required scopes |
|---|---|
| `GET /api/v2/users/{id}/organizations` | `read:organizations` |
| `GET /api/v2/organizations/{id}/members` | `read:organization_members` |
| The member list with roles included | `read:organization_members` and `read:organization_member_roles` |

A token carrying only `read:users` now receives HTTP 403 on the user
organizations endpoint. A roles-only token receives 403 on the member list.
For user searches that filter by connection, move the filter into
`q=identities.connection:"connection_name"`. The legacy `connection` argument
applies only to the unsupported v1 engine.

**Login and MFA.** Users see consent after MFA. Invitation consumption,
membership, login statistics and the new session become durable at successful
authorization. A native passkey MFA exchange already pending at upgrade can
require a fresh login. Codes issued before the MFA snapshot migration omit MFA
from the resulting ID token's `amr`. Newly issued signup verification codes
last 900 seconds. Per-identifier send counters start fresh under their new
connection- and purpose-specific keys.

**Storage.** Apply migrations 0038–0040. They add the brute-force first-denial
claim, verification-ticket organization and authorization-code MFA timestamp,
and index abandoned authenticator cleanup. A block already active at upgrade
may produce one `limit_wc` on its next refusal. Upgrade storage plugins to
support the denial claim, organization-bound verification (Organizations II
version 2), code MFA snapshots and batched factor reads. The email-provider
backfill and rollback requirements are described at the start of this guide.

**Console Management requests and CSP.**

The `/admin/` CSP allows its own origin, the configured HTTPS base-domain
wildcard when present, and the canonical system host. For tenants using
custom hosts, the bundled console sends Management requests to
`/api/console/tenants/{name}/api/v2/*` on the system host. If a reverse
proxy uses path allowlists, allow `/api/console/*` on the system host and
pass the `Authorization` header. The bundled console and server ship together.
Reload an open console after upgrading to pick up the new client and CSP.
Existing tenant Management endpoints and M2M credentials continue to work
on their configured hosts.

## Plan 45a: key hierarchy, runner sandbox, HSTS and database TLS

- **Rollback:** from the first start, newly sealed values use envelope v2 with
  a per-tenant master key (migration 0062). Older versions cannot open them,
  so rolling back past this release means restoring the pre-upgrade backup.
  Values sealed earlier stay readable; `zeroauthy keys rewrap` converts them.
- **Master key rotation** is now supported: see
  [encryption keys](encryption-keys.md#rotating-the-server-master-key).
- **Runner sandbox:** on Linux, Actions and custom database runners refuse to
  start when Landlock or seccomp cannot be applied. A container runtime whose
  seccomp profile blocks `landlock_*` or `seccomp` calls needs a profile that
  allows them, or `ZEROAUTHY_RUNNER__UNSANDBOXED=1` to opt out. Check the
  console's Actions page after upgrading.
- **HSTS:** responses over TLS that zeroauthy terminates now carry
  `Strict-Transport-Security: max-age=31536000`.
- **Database TLS:** a PostgreSQL or MySQL connection to a remote host that does
  not require TLS logs a warning at startup; `storage.require_tls` refuses it.

## Plan 48: refresh tokens, DPoP and quotas

Back up before applying the forward-only refresh-token migration. Old records remain offline and gain no invented proof or
parent history. Upgrade every replica and rebuild plugins for
`refresh_tokens_ii.v1` before enabling the new features.

Overlap behavior is stricter: only the immediately previous rotating token
can be retried inside leeway. Older-token retries revoke the entire family;
serialize refresh and save the latest token. Legacy rotated records without
provable parent history fail closed on retry. Configuration conversion starts
a new lifetime and atomically invalidates the matching previous token set.

Grant deletion now revokes matching refresh tokens. Explicit session revoke
also revokes offline tokens; ordinary logout/session deletion still preserves
offline tokens. Online tokens end with their session. An absent DPoP binding setting enables
strict binding for new offline credentials on upgraded tenants. Set
`dpop_strict_refresh_token_binding` to `false` to retain per-API binding.
Existing credentials keep their original binding. Public online
clients need DPoP, including nonce retry; see [DPoP](dpop.md).

Stored valid tenant quota defaults remain effective after migration. Limits
are enforced only on successful client-credentials issuance; partial PATCH
preserves omitted limits. Read [refresh tokens and quotas](refresh-tokens.md)
for the Management routes, configuration and console reset-all limitation.

## 1.0.0: daily statistics

Migration 0067 counts fresh logins apart from users who only reused a session
or refreshed a token, so daily login totals can go down after the upgrade. It
corrects past days from the logs still kept; days whose logs were purged stay
as they were. During a rolling upgrade, servers still on the old version keep
counting the old way. Upgrade log storage plugins together with the server.
