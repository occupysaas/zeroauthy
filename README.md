# zeroauthy

[![Latest release](https://img.shields.io/github/v/release/occupysaas/zeroauthy)](https://github.com/occupysaas/zeroauthy/releases/latest)
[![Build and tests](https://img.shields.io/github/actions/workflow/status/occupysaas/zeroauthy/release.yml?branch=release&label=build%20%26%20tests)](https://github.com/occupysaas/zeroauthy/actions/workflows/release.yml)
[![CodeQL](https://github.com/occupysaas/zeroauthy/actions/workflows/github-code-scanning/codeql/badge.svg?branch=main)](https://github.com/occupysaas/zeroauthy/actions/workflows/github-code-scanning/codeql)
[![Fuzzing](https://img.shields.io/github/actions/workflow/status/occupysaas/zeroauthy/cflite_batch.yml?branch=main&label=fuzzing)](https://github.com/occupysaas/zeroauthy/actions/workflows/cflite_batch.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/occupysaas/zeroauthy/badge)](https://scorecard.dev/viewer/?uri=github.com/occupysaas/zeroauthy)
[![Go version](https://img.shields.io/github/go-mod/go-version/occupysaas/zeroauthy)](go.mod)
[![Vue version](https://img.shields.io/github/package-json/dependency-version/occupysaas/zeroauthy/vue?filename=console%2Fpackage.json&label=Vue)](console/package.json)
[![License](https://img.shields.io/github/license/occupysaas/zeroauthy)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/occupysaas/zeroauthy)](https://github.com/occupysaas/zeroauthy/stargazers)

[![Listed on Remade](docs/pics/listed-on-remade.svg)](https://remade.wiki/)
[![OpenID Certified](https://img.shields.io/badge/OpenID-Certified-F78C40?logo=openid&logoColor=white)](https://openid.net/certification/certified-openid-providers-profiles/)

An open-source, self-hostable identity server that speaks Auth0's
Authentication and Management APIs. Point an existing Auth0 SDK or tool at a
zeroauthy tenant and it works with no code changes.

- **Mostly at parity with Auth0.** Hosted login, MFA, passkeys,
  passwordless, social and enterprise connections, Actions, organizations
  and the Management API all work. Check the
  [compatibility page](docs/compatibility.md) for what is different or
  missing before you rely on it, and
  [migrating from Auth0](docs/migrating-from-auth0.md) to move a tenant.
- **OpenID Certified** for the Basic, Config and Form Post OP profiles
  ([conformance](docs/conformance.md)).
- **A clean-room implementation** built from public documentation and open
  standards, not affiliated with Auth0 or Okta ([CLEAN_ROOM.md](CLEAN_ROOM.md)).
- **Also a test stand-in:** one container with known tenants, apps and users
  lets your test suite run real Auth0 logins locally and in CI
  ([testing guide](docs/testing.md)).

![The zeroauthy admin console: a tenant's applications](docs/pics/console-applications.png)

![The zeroauthy admin console: a tenant's applications](docs/pics/console-applications-light.png)

## Set up

This gets zeroauthy running on your machine with Podman, signs you in to the
admin console and creates a first tenant. It takes about five minutes.
Every `podman` command works the same with `docker`.

### What you need

- Podman (or Docker)
- `openssl`, to make a master key
- A browser. Browsers send `*.localhost` to your own machine, and the
  console lives at `system.localhost`.

zeroauthy only speaks HTTPS, even locally: tokens name an `https://` issuer
and Auth0 SDKs require it. Below, zeroauthy makes its own local certificate;
for a real server see [TLS](docs/deployment.md#tls).

### 1. Make a master key

```bash
openssl rand -base64 32 > master.key
chmod 0600 master.key
```

The master key encrypts signing keys and secrets in the database. Keep it
safe: the data is unreadable without it. To change it later, follow
[encryption keys](docs/encryption-keys.md#rotating-the-server-master-key).

### 2. Start zeroauthy

```bash
podman run -d --name zeroauthy -p 8443:8443 \
  -v zeroauthy-data:/data \
  -e ZEROAUTHY_SERVER__LISTEN=:8443 \
  -e ZEROAUTHY_SERVER__SYSTEM_HOST=system.localhost:8443 \
  -e ZEROAUTHY_SERVER__TLS_SELF_SIGNED=true \
  -e ZEROAUTHY_SERVER__TLS_SELF_SIGNED_CA_FILE=/data/ca.pem \
  -e ZEROAUTHY_SECURITY__MASTER_KEY="$(cat master.key)" \
  ghcr.io/occupysaas/zeroauthy:1.0.0
```

- Use the newest tag from the
  [releases page](https://github.com/occupysaas/zeroauthy/releases).
- The image stores SQLite in the `zeroauthy-data` volume and updates its
  schema when it starts. It includes Node.js for Actions.
- Emails (verification, password reset) are written to the log until you set
  up an [email provider](docs/email.md): `podman logs zeroauthy`.

Check that it answers:

```bash
podman cp zeroauthy:/data/ca.pem zeroauthy-ca.pem
curl --cacert zeroauthy-ca.pem https://localhost:8443/healthz
# {"status":"ok"}
```

### 3. Trust the local certificate

zeroauthy signed its certificate with a local CA, now in
`zeroauthy-ca.pem`. Either accept the browser warning for
`https://localhost:8443` and `https://system.localhost:8443`, or import
`zeroauthy-ca.pem` into your browser's or system's trusted authorities. The
CA is new on every start, so copy it again after a restart. Node apps trust
it with `NODE_EXTRA_CA_CERTS=zeroauthy-ca.pem`.

### 4. Create the first operator

Operators are the admin console's users.

```bash
podman exec zeroauthy zeroauthy admin create --email you@example.com
```

It prints a one-time link, valid for an hour. Open it, choose a password of
at least 12 characters, and sign in at <https://system.localhost:8443/admin/>.

### 5. Create a tenant, an application and a user

In the console:

1. Open the tenant switcher in the header, choose **Create tenant**, name
   it `acme` and give it the domain `localhost:8443`. The new tenant
   already has the database connection `Username-Password-Authentication`.
2. In `acme`, open **Applications → Create application**, pick an application type and
   set its callback and logout URLs. Its **Connections** tab shows
   `Username-Password-Authentication` already on.
3. Open **Users → Create user**.

Your app now uses `localhost:8443` as its Auth0 domain, with the client ID
(and secret) from the application's Settings tab. Its **Quick start** tab has
SDK snippets. [First login from an app](docs/quickstart.md) walks through a
complete Node.js example and the Management API.

### Keep it running

With Podman, a [Quadlet](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
file runs zeroauthy as a systemd service that starts at boot. Store the
master key as a Podman secret:

```bash
podman secret create zeroauthy-master-key master.key
```

Save this as `~/.config/containers/systemd/zeroauthy.container` (or under
`/etc/containers/systemd/` for a root service):

```ini
[Unit]
Description=zeroauthy

[Container]
Image=ghcr.io/occupysaas/zeroauthy:1.0.0
ContainerName=zeroauthy
PublishPort=8443:8443
Volume=zeroauthy-data:/data
Environment=ZEROAUTHY_SERVER__LISTEN=:8443
Environment=ZEROAUTHY_SERVER__SYSTEM_HOST=system.localhost:8443
Environment=ZEROAUTHY_SERVER__TLS_SELF_SIGNED=true
Environment=ZEROAUTHY_SERVER__TLS_SELF_SIGNED_CA_FILE=/data/ca.pem
Secret=zeroauthy-master-key,type=env,target=ZEROAUTHY_SECURITY__MASTER_KEY

[Service]
Restart=always

[Install]
WantedBy=default.target
```

Then replace the container from step 2 with the service:

```bash
podman rm -f zeroauthy
systemctl --user daemon-reload
systemctl --user start zeroauthy
loginctl enable-linger "$USER"   # keep a rootless service running after you log out
```

With Docker, add `--restart unless-stopped` to the `docker run` in step 2.

### Upgrade

Back up the `zeroauthy-data` volume and your master key, then run the new
image with the same options: `podman pull` the new tag and recreate the
container, or change `Image=` in the Quadlet file and run
`systemctl --user daemon-reload && systemctl --user restart zeroauthy`. See
[upgrading](docs/upgrading.md) for rolling upgrades and rollbacks.

### Without a container

Release binaries for linux/amd64, linux/arm64 and darwin/arm64 are on the
[releases page](https://github.com/occupysaas/zeroauthy/releases); check
them against `SHA256SUMS`. The binary is static. Actions and custom
database scripts need Node.js 22.13 or later, and custom social profile
scripts need Node.js 25 or later; nothing else does.

```bash
tar xzf zeroauthy_*_linux_amd64.tar.gz && cd zeroauthy_*_linux_amd64
ZEROAUTHY_SERVER__LISTEN=:8443 \
ZEROAUTHY_SERVER__SYSTEM_HOST=system.localhost:8443 \
ZEROAUTHY_SERVER__TLS_SELF_SIGNED=true \
ZEROAUTHY_SERVER__TLS_SELF_SIGNED_CA_FILE=zeroauthy-ca.pem \
ZEROAUTHY_SECURITY__MASTER_KEY="$(cat ../master.key)" \
ZEROAUTHY_STORAGE__DSN=sqlite://zeroauthy.db \
ZEROAUTHY_STORAGE__AUTO_MIGRATE=true \
  ./zeroauthy serve
```

In a second terminal, run `./zeroauthy admin create --email you@example.com`
with the same `ZEROAUTHY_*` variables, then continue at step 4.

### Remove it

```bash
podman rm -f zeroauthy
podman volume rm zeroauthy-data
```

## Going to production

Start from [examples/zeroauthy.yaml](examples/zeroauthy.yaml) and the
[deployment guide](docs/deployment.md), which covers each of these:

1. [DNS and hosts](docs/deployment.md#dns-and-hosts): a base domain with a
   wildcard, so tenant `acme` is served at `acme.auth.example.com`.
2. [TLS](docs/deployment.md#tls): your own certificate, automatic ACME
   certificates, or a [reverse proxy](docs/deployment.md#behind-a-reverse-proxy).
3. [A database](docs/deployment.md#choosing-a-database): SQLite for one
   server, PostgreSQL or MySQL for several.
4. [The master key](docs/deployment.md#master-key), stored outside the
   database and backed up separately.
5. [An email provider](docs/email.md).
6. [Backups](docs/deployment.md#backups) of the database and the master key,
   and a restore you have tried.

## Configuration

Settings come from a YAML file (`--config`) and `ZEROAUTHY_*` environment
variables, where `__` separates levels: `ZEROAUTHY_STORAGE__DSN` sets
`storage.dsn`. Unknown keys stop the server at startup. The
[configuration reference](docs/configuration.md) lists every setting with
its variable and default. Tenants, applications, APIs and users can also come
from a [seed file](docs/deployment.md#seed-files).

## Documentation

- **Running zeroauthy:** [deployment](docs/deployment.md),
  [configuration](docs/configuration.md), [upgrading](docs/upgrading.md),
  [console](docs/console.md), [tenant settings](docs/tenant-settings.md),
  [custom domains](docs/custom-domains.md), [email](docs/email.md),
  [phone providers](docs/phone-providers.md), [logs](docs/logs.md),
  [event streams](docs/event-streams.md),
  [encryption keys](docs/encryption-keys.md),
  [signing keys](docs/signing-keys.md),
  [stability promise](docs/stability.md)
- **Coming from Auth0:** [features at parity](FEATURES.md),
  [compatibility](docs/compatibility.md),
  [migrating from Auth0](docs/migrating-from-auth0.md),
  [Deploy CLI](docs/deploy-cli.md), [user import](docs/user-import.md),
  [conformance](docs/conformance.md)
- **Sign-in:** [MFA](docs/mfa.md), [passkeys](docs/passkeys.md),
  [passwordless](docs/passwordless.md),
  [social connections](docs/social-connections.md),
  [Microsoft and Google accounts](docs/email-account-connections.md),
  [custom databases](docs/custom-db.md), [consent](docs/consent.md),
  [logout](docs/logout.md), [attack protection](docs/attack-protection.md),
  [network ACLs](docs/network-acls.md)
- **Login pages:** [branding](docs/branding.md),
  [advanced customizations](docs/acul.md), [translations](docs/i18n.md),
  [connection icons](docs/connection-icons.md)
- **Enterprise:** [enterprise connections](docs/enterprise-connections.md),
  [SAML](docs/saml.md), [WS-Federation](docs/ws-federation.md),
  [AD/LDAP](docs/ad-ldap.md), [SCIM and groups](docs/scim.md),
  [directory provisioning](docs/directory-provisioning.md),
  [self-service SSO](docs/self-service-sso.md)
- **Tokens and protocols:** [refresh tokens](docs/refresh-tokens.md),
  [client authentication](docs/client-authentication.md),
  [DPoP](docs/dpop.md), [PAR](docs/par.md),
  [device flow](docs/device-flow.md), [CIBA](docs/ciba.md),
  [token exchange](docs/token-exchange.md),
  [Token Vault](docs/token-vault.md),
  [dynamic client registration](docs/dynamic-client-registration.md)
- **APIs:** [Management API](docs/management-api.md),
  [user search](docs/user-search.md),
  [My Account API](docs/my-account-api.md),
  [My Organization API](docs/my-organization-api.md)
- **Extending:** [Actions](docs/actions.md),
  [Forms and Flows](docs/forms-and-flows.md),
  [Stripe customers](docs/stripe-customers.md),
  [organizations](docs/organizations.md),
  [organization search](docs/organization-search.md), [RBAC](docs/rbac.md)
- **Testing your app:** [testing guide](docs/testing.md),
  [examples/testing](examples/testing)
- **How it works:** [how the code is organised](docs/architecture.md)

Every guide is in [docs/](docs/). Changes are in the
[changelog](CHANGELOG.md); report vulnerabilities as described in
[SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for building from source, running the
tests and how work is planned, and
[how the code is organised](docs/architecture.md) for a tour of the Go
packages. Releases are described in
[RELEASING.md](RELEASING.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
