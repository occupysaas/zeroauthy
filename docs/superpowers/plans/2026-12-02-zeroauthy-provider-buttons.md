# Provider Login Buttons Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show each provider's official logo in the uniform themed login button, on the hosted login page and in the console. Let any connection use its own icon through `options.icon_url` or a tenant-hosted upload.

**Architecture:** Official SVGs and a manifest live in an embedded Go package (`internal/ui/assets/providers`). The hosted login serves them at `/u/assets/providers/…`, and the console imports the same files at build time. `ui.SocialButton` gains `Icon`, resolved in this order: `icon_url`, built-in, generic. Uploads go to a new optional store area, `ConnectionIcons`, which follows the `PromptRenderings` pattern across memory, SQL, gRPC and the plugin. The operator-only system API accepts uploads, and tenant hosts serve them at `/u/icons/{id}.{ext}`.

**Tech Stack:** Go (chi, `embed`, oapi-codegen system API, sqlstore migrations, gRPC store plugin), Vue 3 + reka-ui console, Playwright E2E.

**Spec:** `docs/superpowers/specs/2026-12-02-zeroauthy-provider-buttons-design.md`

## Global Constraints

- **Look:** the official logo inside the existing uniform button, before the translated "Continue with ${connectionName}" text. No per-provider button styling and no new theme setting.
- **Logo order:** `options.icon_url` when it parses as an absolute `https:` URL; otherwise the manifest asset for the strategy; otherwise the generic mark.
- **Uploads:**
  - Types: `image/png`, `image/jpeg` and `image/webp` only. The declared and sniffed types must agree. SVG is always refused.
  - At most 256 KiB (262144 bytes) each and 200 per tenant.
  - The id is the hex sha256 of the bytes.
- **Served upload headers:** the stored `Content-Type`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and `Cache-Control: public, max-age=31536000, immutable`.
- **Built-in assets:** embedded, served same-origin with `Content-Type: image/svg+xml`, `nosniff`, and immutable cache with `?v=<build revision>`.
- **Hosted page CSP:** `img-src 'self' https:`.
- **Clean room:** logos come only from the providers' own brand or press pages, recorded in the manifest. Nothing comes from Auth0.
- **Dependencies:** no new Go module or npm package.
- **Migration:** `0064_connection_icons.sql` for sqlite, postgres and mysql.
- **Translations:** every new console string goes into all 29 console locales, translated.
- **Packages:** the security-sensitive packages touched (`internal/ui`, `internal/login`, `internal/store`, `pkg/storeplugin`, `internal/mgmt`, `internal/server`) are named in the PR.
- **Commits:** `git commit -s` on branch `plan-provider-buttons`. No push until Task 8 is complete.
- **Testing:** run focused tests per task. The fast tier and E2E run in Task 8.

## Review Focus

1. **A file whose bytes are SVG or HTML, sent as `image/png` or named `.png`:** refused with 415, nothing stored. Pinned in Task 4.
2. **An `icon_url` of `http://…`, `javascript:…` or junk:** the login page falls back to the built-in logo and never renders the bad value in `src`. Pinned in Task 2.
3. **Tenant B's host asked for `/u/icons/<tenant A's id>.png`:** 404, the same as an unknown id. Pinned in Task 4.
4. **Two connections share one uploaded icon and one changes or is deleted:** the file stays until no connection references it. Pinned in Task 5.
5. **A storage plugin built before this feature:** uploads answer 501 with a clear message, the login page still renders, and so do the built-in logos. Pinned in Tasks 3 and 4.

---

### Task 1: Provider logo assets, manifest and resolver

**Files:**
- Create:
  - `internal/ui/assets/providers/*.svg`
  - `internal/ui/assets/providers/manifest.json`
  - `internal/ui/assets/providers/providers.go`
  - `internal/ui/assets/providers/providers_test.go`
  - `docs/connection-icons.md`
- Modify: `NOTICE`

**Interfaces:**
- Produces (package `providers`):
  - `var FS embed.FS` (the `*.svg` files)
  - `type Entry struct { File, SourceURL, GuidelinesURL, Retrieved, Kind, AliasOf, Notes string }` (JSON keys `file`, `source_url`, `guidelines_url`, `retrieved`, `kind`, `alias_of`, `notes`)
  - `func Manifest() map[string]Entry`, keyed by strategy or generic key
  - `func FileFor(strategy string) string` returns the svg file name. It resolves `alias_of`, and falls back to the generic file (`generic-saml.svg` for `samlp`, `generic-oidc.svg` for `oidc`, `generic-oauth2.svg` for `oauth2` and `oauth1`, `generic-directory.svg` for `adfs` and `ad`, `generic-oauth2.svg` otherwise).

- [ ] **Step 1: Write failing tests** in `providers_test.go`:
  - `TestEveryFederatedStrategyHasALogo`: for each strategy in the federated strategy list (use the server's own list, for example from `internal/federation`; locate it), `FileFor(s)` names a file that exists in `FS`.
  - `TestManifestMatchesFiles`: every manifest file exists, every svg is in the manifest, and `kind` is one of `official|lookalike|generic`.
    - `official` needs non-empty `source_url`, `guidelines_url` and `retrieved`.
    - `lookalike` needs `notes`.
  - `TestLookalikesForDefunctProviders`: `dwolla`, `bitly`, `thirtysevensignals` and `evernote` have kind `lookalike`.
  - `TestSVGsAreInert`: no file contains (case-insensitive) `<script`, `<foreignobject`, ` on[a-z]+=`, `href="http`, `href="//`, `xlink:href="http`, `@import` or `url(http`. Every file is valid XML with an `<svg` root and a `viewBox`, and is under 16 KiB.
- [ ] **Step 2: Run** `go test ./internal/ui/assets/providers/`. Expected: FAIL (package missing).
- [ ] **Step 3: Gather assets.**
  - Download each official mark from the provider's brand page and record `source_url`, `guidelines_url` and `retrieved` (2026-12-02 or the actual date).
  - Save the mark (not a full button) as SVG. Strip metadata, scripts and external refs.
  - Draw original look-alikes for the defunct providers and for any provider with no published asset, with `notes` saying why.
  - The sandbox variants use `alias_of`.
  - Write `providers.go` and `docs/connection-icons.md`, a table of strategy, kind and source taken from the manifest.
  - Add the trademark line to `NOTICE`: "Provider names and logos are trademarks of their owners and are used only to identify sign-in options."
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `feat(ui): official provider logo assets with provenance manifest`.

### Task 2: Logos on the hosted login page

**Files:**
- Modify:
  - `internal/ui/ui.go` (`SocialButton`, the CSP at the `img-src https:` line)
  - `internal/ui/templates/social.html`
  - `internal/ui/templates/layout.html` (button CSS)
  - `internal/login/social.go` (`socialButtons`)
  - `internal/ui/preview.go`, `internal/ui/screen.go`
  - `internal/server/server.go` (route)
- Create: `internal/ui/assets.go` (asset handler)
- Test:
  - `internal/ui/assets_test.go`
  - `internal/login/social_icons_test.go`
  - the existing CSP test in `internal/ui` (update the exact header)

**Interfaces:**
- Consumes: `providers.FileFor`, `providers.FS`.
- Produces:
  - `type SocialButton struct { Connection, Label, Icon string }`
  - `func IconFor(c *store.Connection, revision string) string` in `internal/login`. It returns the `icon_url` (validated https) or `/u/assets/providers/<file>?v=<revision>`.
  - Handler `ui.ProviderAsset(w, r)` mounted at `GET /u/assets/providers/{file}` on tenant hosts.

- [ ] **Step 1: Write failing tests.**
  - `TestIconForPrefersValidIconURL`:
    - `icon_url` `https://cdn.example/x.png` → returned as is.
    - `http://cdn.example/x.png`, `javascript:alert(1)`, `//cdn.example/x.png` and `not a url` → the built-in path for the strategy.
    - The `google-oauth2` strategy with no `icon_url` → `/u/assets/providers/google-oauth2.svg?v=<rev>`.
    - Strategy `samlp` → the `generic-saml.svg` path.
  - `TestProviderAssetServesEmbeddedSVG`:
    - GET `/u/assets/providers/github.svg` → 200 with the Global Constraints headers, and the body equals the embedded file.
    - `../manifest.json`, `nope.svg` and `manifest.json` → 404.
  - `TestLoginPageShowsLogoBeforeText`: render the login page with one Google button. The button contains `<img src="/u/assets/providers/google-oauth2.svg?v=` with `alt=""`, `width="20"` and `height="20"`, followed by the text "Continue with Google".
  - CSP test: the header contains `img-src 'self' https:` exactly.
  - Preview and ACUL: the preview of the login screen includes the `img`. The ACUL screen JSON for a social connection carries the icon (check Auth0's documented ACUL connection fields first; if none fits, add the field and a `docs/compat/decisions.md` entry).
- [ ] **Step 2: Run** `go test ./internal/ui/... ./internal/login/...`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Rewrite the `SocialButton` comment to the new rule.
  - The revision is the binary's build revision (find the existing version or revision variable).
  - The CSS centres the 20 px logo and text inside `.secondary` using existing theme variables only.
- [ ] **Step 4: Run** the same tests. Expected: PASS. Run `go vet ./internal/ui/... ./internal/login/...`.
- [ ] **Step 5: Commit** `feat(login): provider logos in login buttons`.

### Task 3: Connection icon storage

**Files:**
- Create:
  - `internal/store/connection_icons.go`
  - `internal/store/memory/connection_icons.go`
  - `internal/store/sqlstore/connection_icons.go`
  - `internal/store/sqlstore/migrations/{sqlite,postgres,mysql}/0064_connection_icons.sql`
  - `internal/store/grpcstore/connection_icons.go`
  - `pkg/storeplugin/connection_icons.go`
  - `pkg/storetest/connection_icons.go`
- Modify:
  - `proto/store/v1/store.proto` (regenerate with `make generate`)
  - `internal/store/memory/memory.go`, `internal/store/memory/tx.go`
  - `internal/store/sqlstore/tenants.go` (delete icons with the tenant)
  - `pkg/storetest/storetest.go`
- Test: the storetest conformance runners, which the existing memory, sqlite and grpc conformance tests already run.

**Interfaces:**
- Produces (package `store`, mirroring `prompt_renderings.go`):
  - `type ConnectionIcon struct { TenantID, ID, ContentType string; Data []byte; CreatedAt time.Time }`
  - The repository interface:

    ```go
    type ConnectionIcons interface {
      Put(ctx context.Context, icon *ConnectionIcon) error // idempotent on (TenantID, ID)
      Get(ctx context.Context, tenantID, id string) (*ConnectionIcon, error) // ErrNotFound
      Delete(ctx context.Context, tenantID, id string) error // idempotent
      Count(ctx context.Context, tenantID string) (int, error)
      ListOlderThan(ctx context.Context, before time.Time, limit int) ([]*ConnectionIcon, error) // Data omitted
    }
    ```

  - `ErrConnectionIconsUnavailable`, `ConnectionIconsProvider`, `ConnectionIconsSupporter`
  - `func IconStore(ctx context.Context, s Store) (ConnectionIcons, error)`
  - `func ValidateConnectionIcon(*ConnectionIcon) error`: tenant ≤ 64, id is 64 lowercase hex, type is in the allowed three, `0 < len(Data) ≤ 262144`.

- [ ] **Step 1: Write failing conformance tests** in `pkg/storetest/connection_icons.go`, registered in `storetest.go`:
  - `put/get round trip`: bytes and type equal.
  - `put twice is idempotent`: `Count` is 1.
  - `get from another tenant is ErrNotFound`.
  - `delete then get is ErrNotFound`, and a second delete returns nil.
  - `invalid icon is ErrInvalid`: a bad id, a bad type, empty data, and 262145 bytes.
  - `ListOlderThan honours before and limit`.
  - `deleting the tenant deletes its icons`.
  - Also `TestOldPluginReportsUnavailable` in the grpcstore tests: a server lacking the capability makes `IconStore` return `ErrConnectionIconsUnavailable`.
- [ ] **Step 2: Run** `go test ./internal/store/memory/ ./internal/store/sqlstore/ -run Conformance` (sqlite) and `go test ./internal/store/grpcstore/`. Expected: FAIL.
- [ ] **Step 3: Implement** all backends following `PromptRenderings` (capability RPC plus call RPC in proto).
  - The SQL table is `connection_icons(tenant_id, id, content_type, data, created_at)` with primary key `(tenant_id, id)`. Use a blob or bytea type per dialect, with an index on `created_at`.
- [ ] **Step 4: Run** the same commands. Expected: PASS. Then run `./scripts/test-sql.sh` (containers, per memory: docker is Podman), or `make test-group G=<store group>`, for postgres and mysql.
- [ ] **Step 5: Commit** `feat(store): connection icon storage (migration 0064)`.

### Task 4: Upload endpoint and icon serving

**Files:**
- Modify:
  - `api/management.yaml` (new system path; `make generate`)
  - `internal/server/mgmtapi.go`
  - `internal/server/server.go` (route `GET /u/icons/{name}`)
- Create:
  - `internal/mgmt/system_connection_icons.go` and its test
  - `internal/login/icons.go` (or `internal/ui`) and its test
- Modify: `internal/logscrub` only if a new field could carry secrets (icon bytes are never logged; assert it).

**Interfaces:**
- Consumes: `store.IconStore`, `store.ValidateConnectionIcon`.
- Produces:
  - `POST /api/system/tenants/{tenant}/connection-icons`
    - `operationId: uploadConnectionIcon`, `security: operatorToken`, scope `update:connections` on the target tenant.
    - The request body is raw (`image/png`, `image/jpeg` or `image/webp`).
    - `201 { "icon_url": "https://<tenant canonical host>/u/icons/<id>.<png|jpg|webp>" }`.
    - `x-source` names the Auth0 `icon_url` docs, and the description says it is a zeroauthy-specific extension.
  - `GET /u/icons/{id}.{ext}` on tenant hosts.

- [ ] **Step 1: Write failing tests** (`system_connection_icons_test.go`):
  - The happy path for each of the three types (fixture bytes generated in the test with `image/png` and `image/jpeg` encoders, plus a minimal valid WebP header): 201, and the URL host is the tenant's canonical host.
  - The same bytes uploaded again return the same URL, and the count is still 1.
  - Refused with 415, nothing stored: an SVG body declared `image/png`; a PNG declared `image/jpeg`; `text/html` bytes declared `image/png`; `Content-Type: image/svg+xml`.
  - 262145 bytes → 413.
  - The 201st distinct icon → 409 `too_many_icons`.
  - A missing `update:connections` scope → 403. An operator without a grant on the tenant → 403 or 404, matching `systemEmailTarget`.
  - A store without icon support → 501 `connection_icons_unavailable`.
  - Log capture: the log line has tenant, id, size and type, and no body bytes.

  Serving tests (`icons_test.go`):
  - GET on the owning tenant's host → 200 with exactly the Global Constraints headers.
  - The other tenant's host → 404.
  - A wrong extension for the stored type → 404.
  - A malformed id → 404.
- [ ] **Step 2: Run** `go test ./internal/mgmt/ -run ConnectionIcon` and `go test ./internal/login/ -run Icon`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Sniff with `http.DetectContentType`. For WebP, check `RIFF????WEBP`.
  - Read at most 262145 bytes with `io.LimitReader`.
  - `make check-sources` must pass.
- [ ] **Step 4: Run** the same tests. Expected: PASS. Then `go test ./internal/server/...`.
- [ ] **Step 5: Commit** `feat(mgmt): upload and serve connection icons`.

### Task 5: Icon cleanup

**Files:**
- Modify:
  - `internal/mgmt/connections.go` (after a successful `UpdateConnection` at line 531 and `DeleteConnection` at line 705)
  - `internal/app/sweeper.go`
- Create: `internal/connicons/cleanup.go` and its test

**Interfaces:**
- Produces (package `connicons`):
  - `func OwnedID(t *store.Tenant, iconURL string) (id string, ok bool)`. It is true only for `https://<t.Host>/u/icons/<64hex>.<ext>`.
  - `func ReleaseIfUnused(ctx context.Context, s store.Store, t *store.Tenant, iconURL string) error`. It deletes the upload when no connection of the tenant still references that URL.
  - `func Sweep(ctx context.Context, s store.Store, now time.Time) (int, error)`. It deletes uploads older than 24 h that no connection references, in batches of 100.

- [ ] **Step 1: Write failing tests:**
  - `TestOwnedID`: an own-host URL → ok; another host, a custom domain or a non-hex id → not ok.
  - `TestReleaseKeepsSharedIcon`: two connections reference one icon. Changing one keeps the file; changing the second deletes it.
  - `TestDeleteConnectionReleasesIcon`: through the mgmt handler, delete a connection with an owned `icon_url`, and the icon is gone.
  - `TestUpdateConnectionReleasesOldIcon`: a PATCH that changes `icon_url` deletes the old icon. A PATCH that leaves it unchanged keeps it.
  - `TestSweepRemovesOldUnreferenced`: an unreferenced icon older than 24 h is deleted. A referenced old one and an unreferenced fresh one stay.
  - Cleanup failures are logged, never failing the Management API request: a handler test with a failing icon store still returns 200 or 204.
- [ ] **Step 2: Run** `go test ./internal/connicons/ ./internal/mgmt/ -run 'Icon'`. Expected: FAIL.
- [ ] **Step 3: Implement.** The sweeper calls `connicons.Sweep` on its existing interval. `ErrConnectionIconsUnavailable` is a no-op.
- [ ] **Step 4: Run** the same tests. Expected: PASS. Then `go test ./internal/app/`.
- [ ] **Step 5: Commit** `feat: release connection icons no connection uses`.

### Task 6: Console logos, button preview and social typeahead

**Files:**
- Create:
  - `console/src/pages/connections/social/ProviderLogo.vue`
  - `console/src/pages/connections/social/ProviderButton.vue`
  - `console/src/pages/connections/social/provider-logos.test.ts`
- Modify:
  - `console/src/pages/connections/social/StrategyPicker.vue` (pinned option)
  - `console/src/pages/connections/social/Create.vue`
  - `console/src/pages/connections/social/List.vue`, `console/src/pages/connections/enterprise/List.vue`
  - `console/src/pages/connections/social/Create.test.ts`, `strategy-picker.test.ts`
  - `console/vite.config.ts` (only if the glob needs `server.fs.allow`)

**Interfaces:**
- Produces:
  - `<ProviderLogo :strategy="string" :icon-url?="string" />`: an `img` with `alt=""`, 20 px, resolved by the same order as `IconFor`.
    - Built-ins come from `import.meta.glob('../../../../../internal/ui/assets/providers/*.svg', { eager: true, query: '?url', import: 'default' })` and `manifest.json` for aliases and generics.
    - It falls back to the generic mark if the image fails to load.
  - `<ProviderButton :strategy :label :icon-url? />`: logo plus `t('social.continueWith', { name: label })`, styled as a secondary button, inert (`aria-hidden` within options; a plain `div`, not a `button`).
  - `StrategyPicker` gains the prop `pinned?: string`. The pinned strategy is always the first option, and is shown even when the search doesn't match.
  - Social `Create.vue` uses `StrategyPicker` with `pinned="oauth2"` and an `item` slot rendering `ProviderButton`. The draft strategy starts as `''`, exactly like enterprise. The enterprise picker renders the `item` slot with `ProviderButton` too.
  - New locale keys: `social.continueWith` ("Continue with {name}") and `social.custom` (label for the pinned option if needed), in all 29 locales.

- [ ] **Step 1: Write failing tests:**
  - `ProviderLogo resolves in order`: an `https` `iconUrl` → that src; `http:` → the built-in for the strategy; `samlp` → the generic saml file; `paypal-sandbox` → the paypal file.
  - `ProviderButton shows logo then text` "Continue with Google".
  - `social create shows only the picker until chosen`. The `#social-name` field is absent.
  - `Custom OAuth 2 is pinned`: typing "zzz" still shows exactly one option, `oauth2`. Typing "git" shows `oauth2` first, then GitHub.
  - `options preview the button`: each option contains an `img` and the "Continue with …" text.
  - `lists show logos`: the social list row has an `img` before the name.
  - Update existing social create tests to `chooseStrategy` (the `google-oauth2` default is gone).
- [ ] **Step 2: Run** `cd console && npx vitest run src/pages/connections`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests, then `npx vitest run src/locales`, `npm run lint` and `npm run typecheck`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): provider logos and button previews in the connection typeahead`.

### Task 7: Console edit view: read-only type and Icon field

**Files:**
- Create: `console/src/pages/connections/social/IconField.vue` and `icon-field.test.ts`
- Modify:
  - `console/src/pages/connections/social/Settings.vue`, `console/src/pages/connections/enterprise/Settings.vue`
  - `console/src/pages/connections/social/Create.vue` (IconField for `oauth2` only)
  - `console/src/api/client.ts`
  - locales

**Interfaces:**
- Consumes: `ProviderButton`, `ProviderLogo` (Task 6); `POST /api/system/tenants/{tenant}/connection-icons` (Task 4).
- Produces:
  - `api.uploadConnectionIcon(t: SystemTenant, file: File): Promise<{ icon_url: string }>`. It sends the raw body with the file's type through `this.request(this.systemOrigin, 'POST', …)` (extend `request` for a raw `Blob` body if needed).
  - `<IconField v-model="string" :strategy :label />`:
    - an https URL input;
    - a file input (`accept="image/png,image/jpeg,image/webp"`) that checks size ≤ 262144 and type before uploading, then sets the model to the returned URL;
    - a "Remove icon" button that clears it;
    - a live `ProviderButton` preview;
    - errors on the field.
  - Settings views show a read-only "Type" row (`ProviderButton` plus the strategy label) and an `IconField` bound to `options.icon_url`. Saving includes `icon_url` in the existing options PATCH, or omits it when it is empty.
  - New locale keys `social.icon`, `social.iconHint`, `social.iconUpload`, `social.iconRemove`, `social.iconTooLarge`, `social.iconType`, `social.iconLimit`, `social.iconHttps`, `social.type` (if not present), in all 29 locales.

- [ ] **Step 1: Write failing tests:**
  - `upload sets icon_url`: choose a 1 KiB PNG File. The API receives a POST to `/api/system/tenants/acme/connection-icons` with body type `image/png`, the field value becomes the returned URL, and the preview `img` src equals it.
  - `rejects before upload`: a 300 KiB file → `iconTooLarge`, no call. `image/svg+xml` → `iconType`, no call.
  - `server limit error shows`: a 409 reply → `iconLimit`.
  - `http URL refused`: typing `http://x/y.png` shows `iconHttps`, and saving is disabled.
  - `remove clears`: after removal the saved options have no `icon_url`.
  - `edit shows read-only type`: the social Settings for `github` show the GitHub button preview, and there's no strategy input or picker.
  - `enterprise edit shows icon field`: saving with an icon PATCHes `options.icon_url`.
- [ ] **Step 2: Run** `npx vitest run src/pages/connections`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests, then the locales parity test, lint and typecheck. Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): connection icon upload and read-only type on edit`.

### Task 8: E2E, docs, build, verification, PR

**Files:**
- Create: `tests/e2e/m-provider-icons.spec.mjs` (name it in the existing series, for example `m50-provider-icons.spec.mjs`), wired into the browser runner the way `m13` is.
- Modify:
  - `docs/social-connections.md`, `docs/console.md`, `docs/connection-icons.md`
  - `CHANGELOG.md`
  - `console/dist/**`

- [ ] **Step 1: Write the E2E spec:**
  - The seeded login page for an app with Google and GitHub connections shows two buttons, each with an `img` whose `src` starts with `/u/assets/providers/`. Each image loads with status 200 and type `image/svg+xml`, and the button text reads "Continue with …".
  - In the console, upload a PNG (generated in the test) as a Custom OAuth 2 connection's icon and save. Then the login page shows that button's `img` with `src` equal to the returned `/u/icons/…` URL, and fetching it returns 200 `image/png` with the `nosniff` and `sandbox` headers.
  - Fetching that icon URL on another tenant's host returns 404.
- [ ] **Step 2: Console checks:** `cd console && npm run lint && npm run typecheck && npx vitest run`. All pass. Record any timing flake verbatim.
- [ ] **Step 3: Build:** run `make console` twice. The outputs must be identical; commit.
- [ ] **Step 4: Fast tier:** `TMPDIR=/dev/shm/ppb GOTMPDIR=/dev/shm/ppb go test ./...`, then `gofmt -l $(git ls-files '*.go')` (expect empty), `make check-sources`, `govulncheck ./...`.
- [ ] **Step 5: E2E:** run `make e2e` (includes the new spec and m13) and `make e2e-a11y` once each, logged. Record the exit codes. The local a11y setup hang is known (it passes in CI); record it if it recurs.
- [ ] **Step 6: Screenshots** of the login page (light and dark, with Google, GitHub and a custom icon) and of the console typeahead and edit view, saved under `.superpowers/sdd/<plan>/`.
- [ ] **Step 7: Docs:** the login-button behaviour, the logo order, `icon_url` and uploads (limits, types, cleanup) in `docs/social-connections.md`. The console screens in `docs/console.md`. A CHANGELOG Unreleased entry.
- [ ] **Step 8: Final whole-branch review,** then push `plan-provider-buttons` and open a PR. The PR lists the security-sensitive packages touched and migration 0064. Report the CI run URL.
