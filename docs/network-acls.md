# Network ACLs

Tenant network access control lists decide, before anything else runs,
whether a request to a tenant's hosts goes through (Plan 38c, D-0250). They
follow Auth0's Tenant Access Control List: up to 10 rules per tenant, each
with a priority, an action and the signals it matches.

## Rules

Create them with `POST /api/v2/network-acls` (scopes `read:`, `create:`,
`update:` and `delete:network_acls`), in the console under **Security →
Network ACLs**, or in the seed's `network_acls` list.

```json
{
  "description": "Management API from the office only",
  "active": true,
  "priority": 10,
  "rule": {
    "action": { "block": true },
    "scope": "management",
    "not_match": { "ipv4_cidrs": ["198.51.100.0/24"] }
  }
}
```

- **priority** (1–100, default 50) orders evaluation, lowest first. Two ACLs
  of a tenant cannot share a priority: that is `409`.
- **action** sets exactly one of `block`, `allow`, `log` or `redirect` (with
  an absolute `https` `redirect_uri`).
- **scope** chooses the requests: `management` (`/api/v2/`),
  `dynamic_client_registration` (`/oidc/register`), `authentication` (every
  other tenant endpoint except SCIM) or `tenant` (all of them, SCIM
  included).
- **match**, **not_match** or **match_all**. With both `match` and
  `not_match`, a request matches when `match` matches and `not_match` does
  not. Within one signal any value matches; different signals must all
  match, except that `ipv4_cidrs` and `ipv6_cidrs` together count as one,
  as do the two connecting-IP lists. Each signal takes up to 20 values.

## Evaluation

On every request to a tenant's canonical host and custom domains, the
active ACLs run in priority order and the first match applies:

- `block`: `403`. The Management API answers in its error shape, browsers
  asking for HTML get a short page, other callers get
  `{"error": "access_denied", "error_description": "Request blocked"}`.
- `allow`: the request continues and later rules are skipped.
- `redirect`: `302` to `redirect_uri`, without the original path or query.
- `log`: monitoring mode. The match is counted and evaluation continues, so
  a rule can be watched before it blocks.

No match lets the request through. `/healthz` and `/readyz` are never
evaluated, and neither is anything on the system tenant: a tenant's ACL
cannot lock an operator out of the console or the system API.

## Signals

| Signal | Compared with |
|---|---|
| `ipv4_cidrs`, `ipv6_cidrs` | The client IP. `X-Forwarded-For` counts only with `server.trust_proxy_headers`, and then only its rightmost entry, exactly as for rate limiting. Addresses or CIDRs. |
| `connecting_ipv4_cidrs`, `connecting_ipv6_cidrs` | The TCP peer, whatever the proxy settings. |
| `hostnames` | The request's host, case-insensitively, without the port. A rule can block the canonical host while custom domains keep working. |
| `user_agents` | The `User-Agent` header, exactly. |
| `ja3_fingerprints`, `ja4_fingerprints` | Only the headers named by `trusted_ja3_header` and `trusted_ja4_header`, which your terminating proxy must overwrite. With none configured they never match. |
| `geo_country_codes`, `geo_subdivision_codes`, `asns`, `auth0_managed` | Not evaluated: zeroauthy has no GeoIP, ASN or threat-list data. They are stored and exported, a rule using them never matches, and writes answer with a `Warning` header naming them. |

`match.http_message_signature` (Early Access at Auth0) is refused with
`400`, and `/api/v2/keys/network-acls` is not served.

## Changes and replicas

A write applies at once on the replica that made it. Other replicas compare
the tenant's ACL revision at most every 10 seconds and then load the new set
whole. If the store cannot be read, a replica keeps the rules it has (or
none, if it never loaded them) and logs a warning.

## Logs

Every 10 minutes each replica logs one `acls_summary` per rule that matched
there in the window: the rule ID, description, action, match count, the
window and up to 5 distinct client IPs. Blocked requests are not logged one
by one.

## Console

**Security → Network ACLs** lists the rules in priority order, flags
signals that never match and edits a rule's JSON. **Test a request**
evaluates a sample client IP, host, user agent and API in your browser with
the same rules as the server; nothing is sent.

## Seed and Deploy CLI

A seed tenant's `network_acls` entries are create bodies, validated like the
API's; an entry whose priority is already in use is left alone, so changes
made at runtime survive restarts. The pinned Deploy CLI 9.1.0 exports and
imports `networkACLs` (matched by priority); `networkACLKeys` is not
supported.

## Testing

`make e2e-network-acls` blocks, allows, redirects and matches the loopback
client IP over real requests, then runs the Deploy CLI round trip in YAML
and directory formats into fresh and existing targets.
