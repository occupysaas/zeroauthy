# Security policy

zeroauthy is an identity server, so we take vulnerability reports seriously
and are grateful for them.

## Supported versions

Security fixes are released for the latest 1.x release. Older releases,
release candidates and builds from `main` are not patched separately: upgrade
to the latest release ([upgrading](docs/upgrading.md)). See
[stability](docs/stability.md) for what stays compatible between 1.x releases.

| Version | Supported |
|---|---|
| Latest 1.x release | Yes |
| Earlier releases, release candidates, unreleased `main` | No |

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a
security problem.**

Report it privately through GitHub's private vulnerability reporting:
open <https://github.com/occupysaas/zeroauthy/security/advisories/new>
(the **Security** tab of the repository, then **Report a vulnerability**).

If you cannot use GitHub, email **security@occupysaas.com** instead.

Please include:

- the zeroauthy version or commit, storage driver and relevant configuration
  (with secrets removed);
- the steps to reproduce, and what an attacker gains;
- whether you believe it is being exploited.

Never include real users' data, live tokens or the master key.

## What to expect

- We aim to acknowledge your report within 3 working days.
- We aim to send an initial assessment (confirmed or not, and a severity) within
  10 working days.
- We aim to release a fix for critical and high-severity issues within
  30 days of confirmation, and keep you informed until then.
- We publish a GitHub security advisory with the fix and credit you, unless
  you prefer otherwise. Please keep the issue confidential until the advisory
  is published.

This is a volunteer-maintained project, so these are targets, not contractual
guarantees.

Maintainers handle reports and other security incidents with the
[incident response plan](INCIDENT_RESPONSE.md).

## Scope

In scope:

- the zeroauthy server (`cmd/zeroauthy`, `internal/...`): the Authentication
  and Management APIs, hosted login, token issuance, tenant isolation, secret
  storage and the Actions and custom-database runners;
- the admin console served at `/admin/`;
- the storage plugin protocol and `pkg/` libraries;
- the release artefacts: binaries, the container image and their build
  pipeline.

Out of scope:

- vulnerabilities in third-party dependencies that zeroauthy does not expose
  (report them upstream; tell us if zeroauthy is affected);
- issues that need a malicious operator or someone who already holds the
  master key or database access;
- deployments that ignore the documented requirements (for example trusting
  proxy headers from every peer, or running untrusted tenants' Actions without
  the isolation in [Actions](docs/actions.md) and
  [custom databases](docs/custom-db.md));
- features listed as stored only or not supported on the
  [compatibility page](docs/compatibility.md);
- denial of service by sheer traffic volume.

Behaviour that differs from Auth0's documentation but is not a security
problem is a normal bug: please open a public issue.

The [threat model](THREAT_MODEL.md) describes what zeroauthy protects, its
trust boundaries and the operator's responsibilities behind this scope.
