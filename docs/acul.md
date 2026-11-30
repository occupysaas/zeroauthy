# Advanced Customizations for Universal Login (ACUL)

A Universal Login screen can be switched from zeroauthy's standard page to
**advanced rendering**: zeroauthy then serves a small host page that loads
your own JavaScript and CSS, built with Auth0's ACUL SDK
(`@auth0/auth0-acul-js`), and gives it the screen's data as
`window.universal_login_context`. Your UI posts the same fields to the same
`/u/...` route as the standard page. Decisions: D-0230.

## Configure a screen

```http
PATCH /api/v2/prompts/login-id/screen/login-id/rendering
Authorization: Bearer <token with update:prompts>
Content-Type: application/json

{
  "rendering_mode": "advanced",
  "context_configuration": ["branding.settings", "screen.texts", "untrusted_data.submitted_form_data"],
  "default_head_tags_disabled": false,
  "head_tags": [
    {"tag": "script", "attributes": {"src": "https://cdn.example.com/login/index.js", "integrity": "sha384-…", "defer": true}},
    {"tag": "link", "attributes": {"rel": "stylesheet", "href": "https://cdn.example.com/login/index.css", "integrity": "sha384-…"}}
  ]
}
```

Also available: `GET` of the same path, `GET /api/v2/prompts/rendering`
(list, filter by `prompt`, `screen`, `rendering_mode`) and
`PATCH /api/v2/prompts/rendering` (bulk, at most 100 screens, all or
nothing). Scopes `read:prompts` and `update:prompts`. The Deploy CLI
(`prompts.screenRenderers`), `auth0 acul config list` and the console
(Branding → Universal Login → Rendering) use these routes.

`filters` limits advanced rendering to some clients, organizations or
domains (by `id` or `metadata` key/value); `match_type` `includes_any`
(default) or `excludes_any`. Clients, organizations and domains combine
with OR. A request that matches no filter gets the standard page.

## Security boundary

- **Head tags:** only `script` (`src`, `integrity`, `defer`, `async`,
  `type="module"`), `link` (`rel` stylesheet, preload, modulepreload or
  icon; `href`, `integrity`, `as`) and `meta` (`name`, `content`). URLs are
  absolute `https://`. `integrity` (SRI, `sha256`/`sha384`/`sha512`) is
  required on every script and stylesheet; zeroauthy adds
  `crossorigin="anonymous"`. No inline script, `style`, `base` or `iframe`.
  An `advanced` screen needs at least one script.
- **Content-Security-Policy** of the host page: scripts and connections
  only from your script origins (plus one nonce'd bootstrap), styles from
  your stylesheet origins, fonts from preloaded font origins, images from
  `https:` and `data:`, forms only to zeroauthy and this transaction's
  callback origin, no framing, `base-uri 'none'`. `unsafe-inline` and
  `unsafe-eval` never appear. Also `Referrer-Policy: same-origin` (no referrer leaves zeroauthy; `no-referrer` would make browsers send `Origin: null` on the form post),
  `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`.
- **Context:** embedded as JSON in a non-executable
  `<script type="application/json">` element with `<`, `>`, `&`, U+2028 and
  U+2029 escaped. `user.*_metadata.*`, `client.metadata.*`,
  `organization.metadata.*` and `untrusted_data.*` appear only when listed
  in `context_configuration`. `untrusted_data` is what the browser sent:
  never trust it as authenticated.
- **Form posts:** the SDK's form has no CSRF field. zeroauthy accepts it
  only for a transaction whose current screen it served with ACUL, from the
  browser holding that transaction's cookie (`SameSite=Lax`), with an
  `Origin` header equal to the transaction's own origin. A post without
  `Origin` is refused.

## Differences from Auth0

- Served on the canonical host as well as custom domains (Auth0 requires a
  custom domain; LR44-5).
- Screens zeroauthy does not have (Guardian push, `customized-consent`,
  Experiment Center, …) store and return their rendering but always show
  the standard flow (LR44-1); the console marks them "stored, not served".
- SDK actions zeroauthy maps: `deny` (consent), `resend-code`,
  `switch-to-voice`, `switch-to-sms`; others it does not implement
  (`google-one-tap`, `pick-country-code`, `pick-authenticator`,
  `switch-to-otp-auth`, `skip-password`, …) are treated as the screen's
  default submit.
- The reset-password screens keep the standard page's CSRF binding (they
  belong to a reset ticket, not a login transaction): advanced rendering of
  them is stored but not served yet.
- Classic Login is not available (D-0230 §11.1).
