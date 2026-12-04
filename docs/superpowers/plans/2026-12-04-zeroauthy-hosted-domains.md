# Hosted Domains Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** On a hosted deployment (authrizer), a hosting provider can read every tenant domain through a token-guarded endpoint and attach it, and the console tells customers that the provider will do so.

**Architecture:** There are three new settings: `hosting.domains_token`, `hosting.managed_domains` and `server.domain_check.cname_target`.
- `GET /api/system/hosting/domains` is registered on the system host, outside operator auth, and checked against the token. Without the token it is invisible (404).
- The domain-status response gains `hosting_managed`, and the console appends a hosting sentence to the CNAME tooltip.
- Creating an Auth0-style custom domain on a hosted deployment fails with a message that points to Settings → Domains.

**Tech Stack:** Go (chi, koanf config, oapi-codegen for `api/management.yaml`), Vue 3 + vue-i18n console (30 locales, parity test), Playwright E2E.

**Spec:** `docs/superpowers/specs/2026-12-03-zeroauthy-hosted-domains-design.md`

## Global Constraints

- Self-hosted installs change in no way while the new settings are unset. The endpoint answers 404, status text stays as today, and errors stay as today.
- The token grants `GET /api/system/hosting/domains` and nothing else. It is never logged. Compare it in constant time against a hash of the configured value.
- The response lists hostnames only: no tenant settings, users or keys.
- Auth0-style custom domains are not listed (spec Non-goals).
- New console strings go into all 30 languages. `console/dist` is rebuilt with `make console` twice, and the two outputs must be identical.
- Security-sensitive packages touched: `internal/mgmt`, `internal/server`, `internal/config`. Name them in the PR.

## Review Focus

1. **The endpoint on a tenant host** (not the system host) must 404, like other `/api/system/*` routes. Test it in Task 2.
2. **Domains with ports or upper case** (`Login.Example.com`, `localhost:8443`) are reported normalized and without the port. Base-domain hosts and the base domain itself are excluded, as is the reserved system tenant. Test it in Task 2.
3. **Token formatting:** a token with surrounding whitespace or a newline (common from secret files) is refused at startup with a clear error, rather than silently never matching. Test it in Task 1.
4. **Malformed `Authorization` headers** (missing, `Basic`, `Bearer` with nothing after it, a lowercase `bearer` scheme) get 401, never 500. A lowercase scheme with the right token is accepted. Test it in Task 2.
5. **`cname_target` given as a URL or with a port** (`https://x`, `x:443`) is refused at startup. A bare host is accepted. Test it in Task 1.

---

### Task 1: Hosting settings

**Files:**
- Modify: `internal/config/config.go` (new `Hosting` struct and field; `DomainCheck.CNAMETarget`; `validate`)
- Test: `internal/config/config_test.go`, `internal/logscrub/scrub_test.go`
- Regenerate: `docs/configuration.md` (`go generate ./internal/config`)

**Interfaces:**
- Produces:
  - `config.Hosting{DomainsToken string \`koanf:"domains_token"\`; ManagedDomains bool \`koanf:"managed_domains"\`}`, as `Config.Hosting \`koanf:"hosting"\``;
  - `config.DomainCheck.CNAMETarget string \`koanf:"cname_target"\``.

- [ ] **Step 1: Write the failing tests.** Add `TestHosting` in `config_test.go`, with `base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost}`:
  - The defaults are an empty token, `ManagedDomains == false` and an empty `CNAMETarget`.
  - A token of 32 `a` characters plus `ZEROAUTHY_HOSTING__MANAGED_DOMAINS=true` loads.
  - A 31-character token fails with an error containing `hosting.domains_token must be at least 32 characters`.
  - A token with a space, a tab or a trailing `\n` fails with `hosting.domains_token must not contain whitespace`.
  - `ZEROAUTHY_SERVER__DOMAIN_CHECK__CNAME_TARGET=cust.authrizer.com` loads.
  - `https://cust.authrizer.com`, `cust.authrizer.com:443` and `bad host` each fail with `server.domain_check.cname_target must be a host name`.
  - Add `TestSensitiveKeyHostingToken` in `scrub_test.go`, asserting `SensitiveKey("domains_token")`. This pins the existing `token` suffix rule.
- [ ] **Step 2: Run** `TMPDIR=/dev/shm/hd GOTMPDIR=/dev/shm/hd go test ./internal/config -run TestHosting`. Expected: build failure (`cfg.Hosting` undefined).
- [ ] **Step 3: Implement.**
  - Field comments become the generated docs, so write them for operators:
    - `DomainsToken`: "lets a hosting provider read every tenant domain at GET /api/system/hosting/domains. At least 32 characters; set it from the environment."
    - `ManagedDomains`: "says the hosting provider attaches tenant domains to the deployment; the console tells customers so."
    - `CNAMETarget`: "is the host the console tells customers to point their domain's CNAME at; it defaults to the system host."
  - Validation:
    - Token: check whitespace first, with `strings.ContainsFunc(t, unicode.IsSpace)`, then length.
    - `cname_target`: valid when `tenant.NormalizeHost(v) == strings.ToLower(v)`, it contains no `:`, `/` or space, and it passes the same host check the tenant domains use. Reuse the helper `h.domains()` relies on if it is exported. Otherwise apply `strings.Count`/`net.SplitHostPort` rules and record a ruling.
- [ ] **Step 4: Run** the tests again plus `go test ./internal/logscrub -run TestSensitiveKeyHostingToken`, then `go generate ./internal/config`. Expected: PASS. `docs/configuration.md` gains a `hosting` section, with `domains_token` marked **secret**.
- [ ] **Step 5: Commit** `feat(config): hosting settings for provider-managed domains`.

### Task 2: `GET /api/system/hosting/domains`

**Files:**
- Create: `internal/mgmt/system_hosting_domains.go`, `internal/mgmt/system_hosting_domains_test.go`
- Modify: `internal/mgmt/clients.go` (`Handlers` fields); `internal/server/server.go` (`Deps` fields, route); `internal/app/app.go` (wiring)
- Test: `internal/server/hosting_test.go`

**Interfaces:**
- Consumes: `config.Hosting`, `config.DomainCheck.CNAMETarget` (Task 1).
- Produces:
  - `mgmt.Handlers` fields:
    - `HostingTokenHash []byte`: the SHA-256 of `hosting.domains_token`; nil means off;
    - `HostingManaged bool`;
    - `CNAMETarget string`.
  - `func (h *Handlers) HostingDomains(w http.ResponseWriter, r *http.Request)`.
  - `func HostingTokenHash(token string) []byte`, which returns nil for "".
  - `server.Deps` fields `HostingDomainsToken string`, `HostingManaged bool` and `CNAMETarget string`, copied into `mh`.

- [ ] **Step 1: Write the failing handler test.** `TestHostingDomains` in package `mgmt_test`, with a memory store holding:
  - tenant `acme`, with domains `["Login.Example.com", "acme.base.test", "id.example.com:8443"]`;
  - tenant `beta`, with domains `["auth.beta.test"]`;
  - the reserved system tenant.

  Configure `h.HostingTokenHash = mgmt.HostingTokenHash(tok)` with a 40-character `tok`, and `BaseDomain = "base.test"`. Assert:
  - a correct `Authorization: Bearer <tok>` gives 200 with `Cache-Control: no-store`, and a body that is exactly `{"base_domain":"base.test","domains":[{"domain":"auth.beta.test","tenant":"beta"},{"domain":"id.example.com","tenant":"acme"},{"domain":"login.example.com","tenant":"acme"}]}`;
  - `bearer <tok>` (lowercase scheme) gives 200;
  - no header, `Basic xyz`, `Bearer ` and `Bearer <tok>x` each give 401 with JSON `{"statusCode":401,"error":"Unauthorized",...}`, using the `WriteError` shape;
  - with `HostingTokenHash == nil`, the right token gives 404.
- [ ] **Step 2: Write the failing route test.** `TestHostingDomainsRoute` in `internal/server`, using the existing `newMgmtEnvWith` with `d.HostingDomainsToken = tok`:
  - `GET https://<system host>/api/system/hosting/domains` with the token gives 200;
  - the same path on a tenant host gives 404;
  - an operator token (no hosting token) gives 401;
  - with `HostingDomainsToken` empty, the right token gives 404.
- [ ] **Step 3: Run** `go test ./internal/mgmt -run TestHostingDomains` and `go test ./internal/server -run TestHostingDomainsRoute`. Expected: build failures.
- [ ] **Step 4: Implement.**
  - The handler:
    - returns 404 (`mgmtNotFound` shape, i.e. `WriteError(w, 404, "not_found", "Not Found")`) when `HostingTokenHash` is nil;
    - parses `Authorization` with `strings.Cut(v, " ")` and `strings.EqualFold(scheme, "Bearer")`;
    - compares with `subtle.ConstantTimeCompare(sha256(token), h.HostingTokenHash)`;
    - lists with `h.Store.Tenants().List`, skipping `Reserved`.
  - Each domain is normalized with `tenant.NormalizeHost`, with the port stripped via `net.SplitHostPort`.
  - Excluded: the base domain and anything ending in `"."+base`.
  - The result is de-duplicated and sorted by domain.
  - Route, in `server.go`, before `r.Handle("/api/system/*", own)`:
    `r.With(d.Resolver.Middleware, systemOnly).Get("/api/system/hosting/domains", mh.HostingDomains)`.
  - `app.go` passes `cfg.Hosting.DomainsToken`, `cfg.Hosting.ManagedDomains` and `cfg.Server.DomainCheck.CNAMETarget`.
- [ ] **Step 5: Run** both tests, plus `go test ./internal/app`. Expected: PASS.
- [ ] **Step 6: Commit** `feat: GET /api/system/hosting/domains for hosting providers`.

### Task 3: Status response and custom-domain errors on Hosted

**Files:**
- Modify:
  - `api/management.yaml` (`TenantDomainStatus.hosting_managed`, required boolean), then regenerate with `make generate`;
  - `internal/mgmt/system_domain_status.go` (`cnameTarget`, the response);
  - `internal/mgmt/custom_domains.go` (errors).
- Test: `internal/mgmt/system_domain_status_test.go`, `internal/mgmt/custom_domains_test.go` (or the existing custom-domain test file)

**Interfaces:**
- Consumes: the `Handlers.HostingManaged` and `Handlers.CNAMETarget` fields (Task 2).
- Produces: the JSON field `hosting_managed` on `GET /api/system/tenants/{name}/domains/status`, and `console/src/api/schema.d.ts` regenerated.

- [ ] **Step 1: Write the failing tests.**
  - Status:
    - with `CNAMETarget: "cust.authrizer.com"` and `HostingManaged: true`, the response has `cname_target == "cust.authrizer.com"` and `hosting_managed == true`;
    - with neither set, `cname_target` is the system host without its port (as today) and `hosting_managed == false`.
  - Custom domains: with `HostingManaged: true` and a custom-domain service whose `ManagedEnabled` and `OriginTLSReady` are false, `POST /api/v2/custom-domains` for `type: auth0_managed_certs` gives 503 `custom_domain_unavailable`. The message is exactly `Custom domains through this API are not available on this hosted deployment. Add the domain in the console under Settings > Domains instead.` `self_managed_certs` gets the same message. With `HostingManaged: false`, the existing messages are unchanged.
- [ ] **Step 2: Run** `go test ./internal/mgmt -run 'TestSystemDomainStatus|CustomDomain'`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - `cnameTarget()` returns `h.CNAMETarget` when it is set.
  - Add `errCustomDomainHosted` (503, `custom_domain_unavailable`, the message above). `customDomainError` uses it for both unavailable errors when `h.HostingManaged` is true.
- [ ] **Step 4: Run** the tests, then `make generate` and `git diff --stat`. Expected: PASS. The generated mgmtapi and `schema.d.ts` change only for `hosting_managed`.
- [ ] **Step 5: Commit** `feat(mgmt): hosting-aware domain status and custom-domain errors`.

### Task 4: Console tooltip

**Files:**
- Modify:
  - `console/src/tenants/DomainStatusIcon.vue`, which takes a `hostingManaged` prop;
  - the callers `console/src/pages/Home.vue` and `console/src/tenants/DomainRows.vue`, which pass `status.hosting_managed`;
  - `console/src/locales/*.ts` (30 files).
- Test: `console/src/tenants/tenantAdmin.test.ts`

**Interfaces:**
- Consumes: `hosting_managed` (Task 3).
- Produces: the i18n key `tenantAdmin.hostingTip`, English text `Your hosting provider attaches new domains within a few minutes after the CNAME record is in place.`

- [ ] **Step 1: Write the failing test.** In `tenantAdmin.test.ts`, mount Home with a status reply of `{cname_target: 'cust.authrizer.com', hosting_managed: true, domains: [{domain: 'login.example.com', ok: false, reason: 'dns', implicit: false}]}`:
  - The tooltip text contains `Add a CNAME record for login.example.com pointing to cust.authrizer.com.` and the hostingTip sentence.
  - With `hosting_managed: false`, it does not contain the hostingTip sentence.
- [ ] **Step 2: Run** `npx vitest run src/tenants/tenantAdmin.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Append ` ` + `t('tenantAdmin.hostingTip')` to the tooltip when the prop is true.
  - Add the key to `en.ts` and translate it into the 29 other locales. Each locale's `tenantAdmin` block is a one-line JSON object; insert the key after `cnameTip`.
- [ ] **Step 4: Run** `npx vitest run` (whole console), `npx vue-tsc --noEmit` and `npm run lint`, then `make console` twice and compare the `console/dist` hashes. Expected: everything passes and the two builds are identical.
- [ ] **Step 5: Commit** `feat(console): tell hosted customers their provider attaches domains`.

### Task 5: E2E, docs, authrizer note, PR

**Files:**
- Modify:
  - `tests/e2e/config.yaml` (`hosting.domains_token`, a published test value of 40 characters ending `-not-for-production`);
  - `tests/e2e/m47-tenants.spec.mjs` (an API check);
  - `docs/deployment.md` (a "Hosting providers" section);
  - `CHANGELOG.md`;
  - `/mnt/nvme2/code/authrizer-website/docs/zeroauthy-integration-todo.md` §2 (a different repo; leave it uncommitted and tell the maintainer).

- [ ] **Step 1: E2E.** In `m47-tenants.spec.mjs`, after the tenant with two domains is created, use Playwright's `request` with `ignoreHTTPSErrors`:
  - `GET https://system.localhost:8443/api/system/hosting/domains` with the configured token gives 200, and `domains` contains `{domain: 'm47-nowhere.invalid', tenant: <the created tenant>}`.
  - The same request without the token gives 401.
  - `localhost:8443`-style entries appear without the port.
- [ ] **Step 2: Run** `./tests/e2e/run-browser.sh m47-tenants.spec.mjs` and `make e2e-a11y`. Expected: both pass.
- [ ] **Step 3: Docs.**
  - `docs/deployment.md`, "Hosting providers":
    - the three settings;
    - the endpoint, with an example response;
    - the reconcile loop a provider runs (read the endpoint, diff it, attach a domain only once its CNAME resolves to the target, detach what is gone);
    - that Auth0-style custom domains answer "unavailable" on a hosted deployment.
  - CHANGELOG `Unreleased` → Added.
  - Rewrite authrizer §2 from the "cap" placeholder to the provisioner and reconcile work in the spec's "authrizer side".
- [ ] **Step 4: Fast tier.**
  - `TMPDIR=/dev/shm/hd GOTMPDIR=/dev/shm/hd go test ./...` must exit 0.
  - `gofmt -l` on tracked files must print nothing.
- [ ] **Step 5: Final review, push `plan-hosted-domains`, open the PR** naming `internal/mgmt`, `internal/server` and `internal/config`. Merge only with green CI and the maintainer's approval.
