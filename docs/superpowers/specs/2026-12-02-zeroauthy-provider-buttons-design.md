# Provider login buttons (project 2 of 2): design

Date: 2026-12-02. Status: awaiting maintainer approval.

## Intent

The maintainer wants sign-in choices that people recognise at a glance.
Today the hosted login page draws every federated connection as a plain
text button ("Continue with Google"), and the console picks a provider type
from a long radio list of names. People recognise the provider's own mark
faster than its name.

From the 2026-12-02 conversation:

- Use official provider marks everywhere: the hosted login page, the social
  create typeahead and the edit view. "Users recognize them instantly."
- If a provider is defunct, make something similar to its logo and colours.
- Custom connections need a way to add their own image.
- The social create provider type becomes a typeahead that shows each
  provider's login button, with Custom pinned. The configuration fields
  appear only once a type is chosen. On edit, show the type and its button
  read-only.

The maintainer chose (2026-12-02):

- **Look, option A:** the provider's official logo inside zeroauthy's
  uniform themed button, followed by the translated "Continue with …" text,
  as Auth0's Universal Login does. Not each provider's full branded button.
- **Custom images, option 2:** `options.icon_url` (Auth0's field) plus an
  upload stored per tenant and served from the tenant's own host.
- **Assets:** official assets downloaded from each provider's brand page,
  recorded in a manifest, with look-alikes for defunct or unpublished
  providers.

## Goals

1. Each social provider strategy, plus the enterprise strategies with a
   brand (Okta, Microsoft work or school, Google Workspace), has a logo
   asset. Generic marks cover SAML, OIDC, ADFS, AD/LDAP and Custom OAuth 2.
2. The hosted login page (the `social` and `social-buttons` templates)
   shows each button with its logo and translated text, in the existing
   theme (colours, borders, `social_buttons_layout`).
3. Logo selection follows this order:
   - the connection's `options.icon_url` when set;
   - otherwise the built-in asset for its strategy;
   - otherwise the generic mark.

   Auth0 also uses `icon_url` this way for custom and enterprise
   connections.
4. The console's social create shows a typeahead (the existing
   `StrategyPicker`, through its `item` slot). Each option is a preview of
   the button. Custom OAuth 2 is pinned first and stays visible whatever is
   typed. Nothing else shows until a type is chosen, as enterprise already
   does.
5. The social and enterprise edit views show the type and the button
   preview, read-only (the strategy can't change). The edit fields stay as
   they are.
6. Custom images. On any connection's edit view (and on create for Custom
   OAuth 2), an "Icon" field accepts an https URL or an uploaded file:
   - Files are PNG, JPEG or WebP, at most 256 KB, checked by magic bytes.
   - Uploads are stored per tenant and served from the tenant's canonical
     host.
   - The upload's absolute URL is written into `options.icon_url`, so the
     Management API, exports and the Deploy CLI see a plain Auth0-style
     field.
7. The console's social and enterprise lists show each connection's logo
   next to its name.

## Non-goals

- Each provider's full branded button (rejected in favour of option A).
- A theme setting to switch button styles (option C, rejected).
- SVG uploads, image resizing or editing, and an asset library screen.
- Changing which connections appear on the login page, or their order.
- New Management API fields. `icon_url` already exists and is validated.

## Anti-goals

- **No new third-party requests from the login page for built-in logos.**
  They are embedded in the binary and served from the page's own host. (A
  tenant's own remote `icon_url` is loaded the same way as its remote
  `logo_url` already is.)
- **No stored script.** Uploaded files are never served as anything but the
  sniffed raster type, with `X-Content-Type-Options: nosniff` and a
  restrictive CSP (`default-src 'none'; sandbox`). SVG is refused, even
  when renamed.
- **No cross-tenant reads or writes.** An upload belongs to one tenant. It
  is served only on that tenant's hosts, and an operator can upload only to
  tenants they manage.
- **No breaking the Auth0 shape.** `icon_url` stays a string URL, and
  exports and imports round-trip unchanged.
- **No logos that misrepresent a brand.** Official assets are used as the
  provider's guidelines say (clear space, no recolouring of marks that
  forbid it). Look-alikes for defunct providers are original drawings in
  the brand's spirit, not copies of artwork we lack rights to.

## Constraints

- Clean room (CLEAN_ROOM.md): no Auth0 code, templates, styles, images or
  copy. Provider logos come from the providers' own brand or press pages,
  never from Auth0.
- Security-sensitive packages touched: `internal/ui`, `internal/login`,
  `internal/store`, `pkg/storeplugin`, `internal/server` and the system API
  (`internal/mgmt`). Say so in the pull request. Security fixes need
  regression tests.
- Storage: one new table, in all five backends (memory, SQLite, Postgres,
  MySQL, gRPC plugin). Migration `0064` in `internal/store/sqlstore/migrations/{sqlite,postgres,mysql}`.
- Hosted page CSP: built-in logos need `img-src 'self'`. The page already
  allows `img-src https:` for `logo_url`, so a remote `icon_url` needs no
  change.
- No new Go module or npm package. Magic-byte checks use the standard
  library (`net/http.DetectContentType`, plus the WebP `RIFF....WEBP`
  header).
- The "Continue with ${connectionName}" text stays the translated catalog
  string. Every new console string goes into all 29 console locales.
  Hosted-page strings follow the hosted-login i18n catalog's rules.
- `console/dist` is rebuilt and committed (run `make console` twice).

## Approaches considered

**Look:**

- **A. Official logo in the uniform button (picked).** Auth0 parity, one
  consistent look, and the theme keeps controlling it.
- B. Each provider's full branded button. Strongest recognition, but it
  breaks with Auth0 and the theme settings. Rejected.
- C. A, plus a theme switch to B. Adds a setting Auth0 lacks. Rejected.

**Custom image:**

- 1. `icon_url` only. Smallest change, but users must host the image.
- **2. `icon_url` plus a tenant-hosted upload (picked).** Users can add
  their own image and the API stays Auth0's.
- 3. A data URI in `icon_url`. Bloats reads, surprises Auth0 tools, and
  loosens the CSP. Rejected.

**Where logos live:**

- **One embedded folder (picked):** `internal/ui/assets/providers/`, with
  SVGs and a `manifest.json`. It is served by the hosted login, and the
  console imports the same files at build time, as it already imports
  `internal/logrules/inventory.json`. Rejected: a copy in each place, and
  inline SVG in templates (it would need `template.HTML` trust).

## Design

### Assets

- `internal/ui/assets/providers/<strategy>.svg` for each strategy in
  `federatedStrategies`, plus `generic-saml.svg`, `generic-oidc.svg`,
  `generic-oauth2.svg` and `generic-directory.svg` (ADFS, AD/LDAP).
- Sandbox variants (`paypal-sandbox`, `evernote-sandbox`,
  `salesforce-sandbox`) reuse the main brand's file through manifest
  aliases. They are not separate drawings.
- `manifest.json` has one entry per strategy:
  - `file`;
  - `source_url` (the official download page);
  - `guidelines_url`;
  - `retrieved` (date);
  - `kind`: `official` | `lookalike` | `generic`;
  - `alias_of` (optional);
  - `notes` (for example "monochrome mark per guidelines").
- A Go test checks that every federated strategy resolves to a file, that
  every file is in the manifest, and that each SVG carries no `<script>`,
  no `on*` attributes, no external `href` and no `<foreignObject>`.
- Look-alikes are planned at least for `dwolla`, `bitly`,
  `thirtysevensignals` and `evernote`. Others become look-alikes when the
  builder finds no official asset (builder's call, recorded in the
  manifest).
- Docs list every logo and its source in `docs/connection-icons.md`. The
  `NOTICE` file gains a trademark line ("Provider names and logos are
  trademarks of their owners and are used only to identify sign-in
  options").

### Hosted login

- `ui.SocialButton` gains `Icon string`, a URL. The "never a remote icon"
  comment is rewritten to the new rule.
- `login.socialButtons` sets `Icon` in this order:
  - `options.icon_url` if it validates as https;
  - otherwise `/u/assets/providers/<file>` for the strategy (through the
    manifest);
  - otherwise the generic mark.
- A new route `GET /u/assets/providers/{file}` serves the embedded files:
  - `image/svg+xml`, `nosniff`, `Cache-Control: public, max-age=31536000, immutable`;
  - the build revision is in the URL (`?v=<revision>`) so updates refresh.

  Unknown names return 404.
- The templates render `<img src="{{.Icon}}" alt="" width="20" height="20">`
  before the text. The image is decorative because the text names the
  provider. CSS in the layout aligns logo and text and keeps the existing
  button classes and theme variables.
- The CSP gains `'self'` in `img-src` (the `ui.go` CSP builder). The test
  pins the exact header.
- The preview renderer (`internal/ui/preview.go`) and ACUL screen data
  (`internal/ui/screen.go`) carry the same `Icon`, so the branding preview
  and ACUL show logos too. ACUL exposes it the way Auth0's screen context
  does for connections. If Auth0 documents no field for it, record a
  zeroauthy-only addition in `docs/compat/decisions.md` (builder checks
  Auth0's ACUL docs).

### Uploads

- **Table** `connection_icons`: `tenant_id`, `id` (sha256 of the bytes,
  hex), `content_type`, `bytes`, `created_at`. The primary key is
  (`tenant_id`, `id`). Content addressing makes re-uploads idempotent.
- **Store interface:**
  - `PutConnectionIcon(ctx, tenantID, ct string, data []byte) (id string, err)`;
  - `GetConnectionIcon(ctx, tenantID, id) (ct string, data []byte, err)`;
  - `DeleteConnectionIcon(ctx, tenantID, id)`;
  - `CountConnectionIcons(ctx, tenantID)`.

  Implemented in all five backends, with the shared store contract tests
  extended.
- **Upload endpoint:** on the system API, which the console already
  authenticates as an operator, never the tenant Management API:
  `POST /api/system/tenants/{tenant}/connection-icons`, raw body.
  - `Content-Type` must be one of the three types, and the sniffed type
    must agree.
  - The size cap is 256 KB (413 above it), and there are at most 200 icons
    per tenant (409 above that).
  - The reply is `{ "icon_url": "https://<canonical host>/u/icons/<id>.<ext>" }`.

  (Builder's call: the exact path, matching the system API's conventions.)
- **Serve route:** `GET /u/icons/{id}.{ext}` on tenant hosts. It resolves
  the tenant from the host as every `/u/` route does, and answers 404 for
  another tenant's id. Headers: the stored `Content-Type`, `nosniff`,
  `Content-Security-Policy: default-src 'none'; sandbox`, and
  `Cache-Control: public, max-age=31536000, immutable`.
- **Cleanup:** when a connection's `icon_url` changes or the connection is
  deleted, delete the old upload if it was one of ours (same host and path
  shape) and no other connection of the tenant references it. Uploads no
  connection ever referenced are swept when older than 24 h, by the
  existing background job runner (builder's call: which runner).
- **Logging:** uploads log the tenant, id, size and type, never the bytes.

### Console

- `ProviderLogo.vue` takes `strategy` and `iconUrl?` and renders the
  resolved image (same order as the hosted login) at 20 px. The console
  imports the SVGs from `internal/ui/assets/providers` through a Vite glob,
  so they ship in `dist`.
- `ProviderButton.vue` is a preview of the hosted button: logo plus
  "Continue with {label}", styled like the hosted page's secondary button.
  It uses console colours; it is a preview, not the live theme.
- **Social create:** `StrategyPicker` replaces the radio list.
  - Its `item` slot renders `ProviderButton`.
  - `oauth2` (Custom OAuth 2) is always the first option, even when the
    search text doesn't match it.
  - The enterprise picker gets logos the same way.
  - Existing social create tests switch to `chooseStrategy`.
- **Edit views** (social and enterprise `Settings.vue`): a read-only "Type"
  row shows `ProviderButton` with the strategy name. Below it, an **Icon**
  field offers either an https URL input or "Upload image" (file input,
  PNG, JPEG or WebP, 256 KB).
  - Upload calls the endpoint, then sets the URL into the field.
  - Saving PATCHes `options.icon_url` as today's options editing does.
  - "Remove icon" clears it, so the built-in logo shows again.
  - A preview shows the result.
  - Errors (too big, wrong type, limit reached) appear on the field.
- **Lists:** social and enterprise lists show `ProviderLogo` before each
  name.

### Verification

- **Go:**
  - the manifest/asset test;
  - the SVG safety test;
  - icon resolution order (`icon_url` valid or invalid, built-in,
    generic);
  - the asset route (types, cache, 404);
  - upload validation: each type, SVG renamed `.png`, HTML with a PNG
    header claim, oversize, count limit, wrong tenant, non-operator;
  - serving headers;
  - cleanup on change and delete, keeping shared references;
  - store contract tests for all backends;
  - the exact CSP header test.
- **Console (vitest):**
  - typeahead with previews, Custom pinned on a non-matching search;
  - read-only type on edit;
  - icon field upload success and errors;
  - remove icon;
  - list logos.
- **E2E:**
  - the hosted login shows logos for a seeded Google and GitHub connection
    (the `img` src is same-origin and loads, status 200);
  - a console upload sets `icon_url`, and the login page shows that image;
  - `make e2e-a11y` stays green (decorative `alt=""`, contrast unchanged).
- Screenshots of the login page and console, light and dark, for the
  maintainer.

## Left to the builder

- Per-provider sourcing (official or look-alike), recorded in the manifest.
- The exact system API path.
- Which background runner sweeps unreferenced uploads.
- CSS details within the existing theme variables.
- Whether ACUL needs a compat decision entry.
