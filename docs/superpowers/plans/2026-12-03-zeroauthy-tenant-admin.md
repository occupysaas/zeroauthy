# Tenant administration — implementation plan

**Spec:** `docs/superpowers/specs/2026-12-03-zeroauthy-tenant-admin-design.md`

## Global constraints

- Outbound requests only through `httpx.GuardedDialer`; no redirects.
- The proof key is derived with `secrets.DeriveKey(master, "zeroauthy domain-check v1")`.
- Only the reserved tenant is undeletable; the API stays as it is.
- `console/dist` rebuilt twice with identical output.

## Review focus

1. A domain on a private network or with a broken certificate: red X, readable reason, no crash.
2. Another tenant's implicit host or custom domain added as a domain: refused, tenant named.
3. Removing a working domain: warning before saving.
4. Admin Tenant: no Danger zone, no Domains editing, banner shown.
5. Status endpoint: only operators who manage the tenant.

## Tasks

1. `internal/domaincheck` (token, route handler, checker) with tests; config option; wiring in app/server.
2. System API status endpoint (spec, generated code, handler, tests).
3. Domain conflict checks and named messages (tests first).
4. Console: Admin Tenant label/banner, Danger zone, DomainRows in create dialog, Domains tab, Home status; vitest.
5. E2E `m47-tenants.spec.mjs` + make target; docs, CHANGELOG; fast tier; console build twice; push; PR.
