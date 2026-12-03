# Connection provider icons

Built-in sign-in marks live in `internal/ui/assets/providers`. They are embedded
in the server and shared with the console; displaying them requires no request
to a provider. `manifest.json` is the provenance authority. Provider names and
logos identify sign-in options and do not imply affiliation or endorsement.
Trademark rights remain with their owners; these assets are not relicensed as
zeroauthy artwork. Follow each provider’s linked usage guidelines.

`providers.FileFor(strategy)` resolves built-in assets and sandbox aliases.
SAML uses `generic-saml.svg`, OIDC uses `generic-oidc.svg`, AD and ADFS use
`generic-directory.svg`, and OAuth 1, OAuth 2 and unknown strategies use
`generic-oauth2.svg`. These generic marks are original zeroauthy drawings.
`Manifest()` returns a copy; the embedded SVG filesystem excludes the manifest.

Official marks were retrieved on 2026-12-02 from provider-owned brand, press
or developer branding resources, including their linked asset CDNs. SVGs are
optimised and stripped of metadata and external references. PDF/Illustrator
conversion and any mark extraction are recorded below. Original lookalikes
are explicitly identified; they are not provider-supplied or approved artwork.
No assets come from Auth0, Wikipedia or third-party icon libraries.

The table describes this worker’s portion of the manifest. The separately
collected provider batch must be merged before the complete inventory tests
pass; its provenance belongs in this table when merged.

| Strategy / generic key | Kind | Source | Guidelines | Notes |
| --- | --- | --- | --- | --- |
| `amazon` | official | [asset](https://assets.aboutamazon.com/2e/d7/ac71f1f344c39f8949f48fc89e71/amazon-logo-squid-ink-smile-orange.png) | [guidelines](https://press.aboutamazon.com/logos) | Standalone Amazon logo from its official press library traced to SVG with potrace (alpha threshold 128), with separate ink and smile masks. Original supplied colours #161d26 and #ff6200 and proportions retained; no button artwork. |
| `apple` | official | [asset](https://devimages-cdn.apple.com/design/resources/download/Logo-Sign-in-with-Apple.dmg) | [guidelines](https://developer.apple.com/design/human-interface-guidelines/sign-in-with-apple) | Logo-only black PDF in the official design-resource DMG converted to SVG with pdftocairo; white paper background removed and clear space retained around the unchanged black mark. |
| `baidu` | lookalike | Original drawing | — | Original blue paw motif, not a trace. Official brand resource archive returned HTTP 403 on retrieval; no usable official vector could be obtained. Checked https://home.baidu.com/media_resource/show_detail/res_id/2/tab_id/1. |
| `bitbucket` | official | [asset](https://atlassian.design/assets/a78693273527/logos/bitbucket_app.zip) | [guidelines](https://atlassian.design/foundations/logos/) | Standalone icon from the official app-logo kit. |
| `bitly` | lookalike | Original drawing | — | Original orange rounded b; required legacy-provider lookalike, not copied logo artwork. |
| `box` | official | [asset](https://cdn01.boxcdn.net/_assets/img/favicons/safari-pinned-tab-jyt2W4.svg) | [guidelines](https://support.box.com/hc/en-us/articles/360052362674-Box-Branding-101-Guidelines-and-Assets) | Official monochrome Box wordmark vector linked from the corporate-logo download page https://cloud.app.box.com/v/BoxCorporateLogo; original black retained. |
| `daccount` | lookalike | Original drawing | — | Original crimson d account motif. Public DOCOMO brand guidance supplies logo data through a business contact rather than a public asset download; no official mark copied. See https://www.docomo.ne.jp/corporate/about/logo_requirement/. |
| `dropbox` | official | [asset](https://docs.dropboxapi.com/_fern-files/dropbox-api.docs.buildwithfern.com/1740eccc52a0493e2f2963db2d2144a9a58131726611c65e3b0f5400e53d34ac/docs/assets/dropbox-logo.svg) | [guidelines](https://brand.dropbox.com/logo) | Dropbox symbol from the SVG linked by the official developer branding guide; wordmark paths omitted, symbol geometry and colour unchanged. |
| `dwolla` | lookalike | Original drawing | — | Original orange layered transfer motif; required legacy-provider lookalike, not copied logo artwork. |
| `evernote` | lookalike | Original drawing | — | Original green elephant/notebook motif; required legacy-provider lookalike, not traced or copied from Evernote artwork. |
| `evernote-sandbox` | lookalike | Alias of `evernote` | — | Sandbox uses the same original drawing as evernote. |
| `exact` | official | [asset](https://www.exact.com/media/templates/site/exact/images/favicon/favicon.svg) | [guidelines](https://www.exact.com/us/news) | Official red e symbol linked from the Exact press page; nested SVG unwrapped and non-rendering adaptive style omitted. |
| `facebook` | official | [asset](https://scontent-mia3-3.xx.fbcdn.net/v/t39.8562-6/380701377_2250872795121673_2315381206050858273_n.zip/Facebook-Brand-Asset-Pack.zip?sdl=1&_nc_cat=109&_nc_map=urlgen_bucketless&ccb=1-7&_nc_sid=fcf380&_nc_ohc=VXP5oxWU71QQ7kNvwG739z8&_nc_oc=AdrsnV0Lxcl_rh2jU9lcWH373mYFtpN3qdy5fDLehe2F1wBCjcnx3ALZdbdXWhjfNt9CFPe8sl3Zu0WqisibEjvL&_nc_zt=14&_nc_ht=scontent-mia3-3.xx&_nc_gid=3cZLAvXtGsL2ghn_oYjefQ&_nc_ss=7f30f&oh=00_AQXiE-B8VMf5ywLEAokOCzcsziexBBJgPCEe0YlcaMSZrg&oe=6B16B0DD) | [guidelines](https://www.meta.com/brand/resources/facebook/logo/) | Primary Logo Illustrator PDF converted to SVG with pdftocairo; no geometry or colour changes. |
| `fitbit` | lookalike | Original drawing | — | Original teal activity-dot motif, deliberately distinct from the Fitbit mark. Public developer brand-guidelines paths returned HTTP 404; no usable published logo asset found. Checked https://dev.fitbit.com/legal/brand-guidelines/ and https://dev.fitbit.com/build/reference/web-api/developer-guide/brand-guidelines/. |
| `generic-directory` | generic | Original drawing | — | Original zeroauthy drawing; no provider trademark. |
| `generic-oauth2` | generic | Original drawing | — | Original zeroauthy drawing; no provider trademark. |
| `generic-oidc` | generic | Original drawing | — | Original zeroauthy drawing; no provider trademark. |
| `generic-saml` | generic | Original drawing | — | Original zeroauthy drawing; no provider trademark. |
| `github` | official | [asset](https://brand.github.com/GitHub_Logos.zip) | [guidelines](https://brand.github.com/foundations/logo) | Invertocat, black clear-space variant from the official SVG kit; clear space retained. |
| `google-apps` | official | [asset](https://developers.google.com/static/identity/images/branding_guideline_sample_lt_sq_sl.svg) | [guidelines](https://developers.google.com/identity/branding-guidelines) | Google G identifies the Google Workspace account provider; same official Google sign-in mark, not a separate Workspace product logo. |
| `google-oauth2` | official | [asset](https://developers.google.com/static/identity/images/branding_guideline_sample_lt_sq_sl.svg) | [guidelines](https://developers.google.com/identity/branding-guidelines) | Four-colour G from the SVG sample linked on the official branding page; button rectangles omitted, G paths and clear space retained. The newer downloadable kit contains foreignObject content and is not used. |
| `instagram` | official | [asset](https://scontent-mia5-2.xx.fbcdn.net/v/t39.8562-6/10000000_295565596234104_6752419821643487968_n.zip/IG_brand_asset_pack_2023.zip?sdl=1&_nc_cat=104&_nc_map=urlgen_bucketless&ccb=1-7&_nc_sid=fcf380&_nc_ohc=rgEQqKKYkIgQ7kNvwE6JWJR&_nc_oc=AdpLWEH0Gpwy-wivDUHeEFSfEfKP_bM6AGZmulfF124pPvBRZP1mhRTRN8X6eXJt8hdNezligDM6wtsZfL7Y2rFr&_nc_zt=14&_nc_ht=scontent-mia5-2.xx&_nc_gid=2Hr55oY9ieIoKucshWA3bA&_nc_ss=7f30f&oh=00_AQXMrmRrQjRGoaScOdvEN58_MSF3AJPXywkWBGdni-7-sA&oe=6B169E07) | [guidelines](https://www.meta.com/brand/resources/instagram/instagram-brand/) | Official black glyph; the gradient SVG contains a large embedded raster and is unsuitable for the inert, under-16-KiB bundle. |
| `line` | official | [asset](https://www.line.me/static/logo/ai/LINE_Brand_icon_RGB.ai) | [guidelines](https://www.line.me/en/logo) | Brand icon from the official RGB Illustrator PDF, converted with pdftocairo; surrounding sheet labels omitted and clear space included. Geometry and colour unchanged. |
| `linkedin` | official | [asset](https://content.linkedin.com/content/dam/me/business/en-us/amp/xbu/linkedin-revised-brand-guidelines/logos/in-logo.zip) | [guidelines](https://brand.linkedin.com/in-logo) | Official LI-In-Bug.png from the public in-logo kit traced to SVG with potrace (alpha threshold 128); flat brand blue retained, transparent counters preserved. No third-party artwork. |
| `okta` | official | [asset](https://www.okta.com/sites/default/files/2026-11/logos-11062026.zip) | [guidelines](https://www.okta.com/newsroom/) | Official Okta Aura black RGB PNG from the newsroom kit traced to SVG with potrace (alpha threshold 128), including the wordmark. Original black retained. No Auth0 artwork used. |
| `waad` | official | [asset](https://learn.microsoft.com/en-us/entra/identity-platform/media/howto-add-branding-in-apps/ms-symbollockup_mssymbol_19.svg) | [guidelines](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-branding-in-apps) | Official Microsoft four-square sign-in symbol; shared by personal and work or school accounts. |
| `windowslive` | official | [asset](https://learn.microsoft.com/en-us/entra/identity-platform/media/howto-add-branding-in-apps/ms-symbollockup_mssymbol_19.svg) | [guidelines](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-branding-in-apps) | Official Microsoft four-square sign-in symbol; shared by personal and work or school accounts. |

To update a mark, obtain it from the provider’s own brand or press resources,
retain its geometry and permitted colours, record the source and retrieval
date in the manifest, and update this table. Keep only the mark, not a full
button. Each SVG must have a viewBox and be smaller than 16 KiB. Scripts,
event handlers, foreign objects, external references, imports and network
paint URLs are forbidden. Run `go test ./internal/ui/assets/providers/` after
any update. New branded strategies need explicit manifest entries so generic
fallbacks cannot hide missing artwork.
