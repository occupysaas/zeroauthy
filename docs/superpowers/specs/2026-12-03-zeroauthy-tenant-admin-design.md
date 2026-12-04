# Tenant administration — design

Date: 2026-12-03. Requested and approved by the maintainer in conversation
(items 1–6; item 7, hosted sub-tenant caps, is a later brainstorm).

## Why

zeroauthy tenants are not Auth0's: one tenant serves several domains, and the
`system` tenant hosts the console. The console hides this: the system tenant's
name does not say what it is for, tenants cannot be deleted from the UI,
domains are a whitespace-separated textarea at creation only, and nothing
shows whether a domain works.

## Goals

1. Show the reserved `system` tenant as **Admin Tenant**, explaining it is
   where operators sign in to manage tenants and that it cannot be deleted or
   have its domain changed. Display only: the name stays `system`.
2. Delete any other tenant from a Settings **Danger zone** after typing its
   name. Only the Admin Tenant is protected (maintainer ruling).
3. Home lists every domain of the tenant with a live status: a green circle
   check when it works, a red circle X otherwise, with a tooltip on adding a
   CNAME to the Admin Tenant host (maintainer ruling) and the failure reason.
4. Create tenant takes domains one per row with + and − buttons; examples use
   the console's own host (`acme.<parent of the console host>`).
5. Settings gets a **Domains** tab with the same rows and status, warning
   before a working domain is removed.
6. A domain already used by any tenant (listed domain, implicit
   `<name>.<base_domain>`, custom domain) is refused, naming the tenant.

## Approaches for the status check

1. **HTTPS probe with a keyed proof** (chosen by the maintainer): the server
   fetches `https://<domain>/.well-known/zeroauthy/domain-check` through the
   guarded dialer; the route answers an HMAC of the tenant ID and host under
   a key derived from the master key. Proves DNS, routing, TLS and that the
   answer came from this deployment and tenant.
2. DNS lookup only: cheaper, green while TLS or the proxy is broken.
3. Both: more UI for little gain.

## Design

- `internal/domaincheck`: `Token(key, tenantID, host)`, the probe route
  handler, and `Checker` (5 s timeout, no redirects, 4 KiB body limit, 60 s
  cache, guarded dialer; trusts the self-signed test CA when
  `server.tls_self_signed` is on). Reasons: `dns`, `private_address`, `tls`,
  `timeout`, `unreachable`, `wrong_server`, `wrong_tenant`.
- `server.domain_check.allow_private_networks` (default false) for LAN and
  test deployments.
- System API `GET /api/system/tenants/{name}/domains/status` (operator who
  manages the tenant) returns `{cname_target, domains: [{domain, ok, reason,
  implicit}]}`.
- `h.domains()` refuses another tenant's listed or implicit host and custom
  domains; tenant create refuses a name whose implicit host is listed
  elsewhere. Messages name the domain and tenant.
- Console: `DomainRows.vue` shared by the create dialog and the Domains tab;
  `DomainStatus.vue` icons with accessible labels and tooltip; Danger zone
  modal with type-to-confirm; Admin Tenant label and banner.

## Non-goals

- Renaming the `system` tenant or changing its API name.
- Automatic DNS changes; item 7 (sub-tenant caps).

## Left to the builder

Component names, copy wording, cache size.
