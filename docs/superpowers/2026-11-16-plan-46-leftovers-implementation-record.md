# Plan 46 leftovers implementation record

Plan: [Plan 46](plans/2026-11-16-zeroauthy-plan-46-release-leftovers.md); spec:
[release leftovers](specs/2026-11-16-zeroauthy-release-leftovers-design.md); decision D-0290.
Branch `plan-46-release-leftovers` (2026-11-29/30), started from Plan 45a before it merged.

## Who did what

- Controller: D-0290; on-demand locale loading, beta marking, the no-concatenation test (15
  sites rewritten as messages with placeholders); versioned docs links (`internal/buildinfo`,
  `<meta name="zeroauthy-version">`, `links.ts`, Home version and changelog link); the placeholder
  parity test; integration of every catalog; docs.
- Codex workers (three accounts): 29 catalogs — codex2: fr de es it pt nl pl sv; codex3: the
  Android TV sample, then ja zh ko tr, uk cs da fi nb ro hu id vi; codex (default): el bg hr sk sl
  ca th hi. Each is a machine-assisted translation, marked beta (LR46-3), reviewed by its worker
  for terminology (scopes, product names, placeholders kept).
- **External service use:** for its first batch (ja, zh, ko, tr) codex3 sent English console
  strings to Google Translate's public endpoint (`translate.googleapis.com`, `client=gtx`) before
  its own review pass. The repository is public and the strings are its UI text; no private data
  was involved. The brief was then changed to forbid external services; the later batches used
  none (checked in their logs).

## Rulings

D-0290 LR46-1…9. Delegated maintainer rulings: §5.1 as many languages as possible; §5.2 ship
them beta without a reviewer; §5.3 no CI for the TV sample. Right-to-left languages are not
shipped (the console has no RTL layout).

## Verification (2026-11-30)

| Command | Result |
|---|---|
| Console `lint`, `typecheck`, `npm test` | 111 files, 1152 tests passed (parity and placeholder parity for 29 locales, lazy loading, the concatenation test, docs-link existence) |
| `go test ./internal/server ./cmd/zeroauthy` (version meta) | ok |
| `examples/android-tv`: `./gradlew test assembleDebug` (JDK 17, SDK 35) | BUILD SUCCESSFUL, 8 JVM poller tests per variant |

Not verified: the TV sample's interactive sign-in on a device or emulator (no system image
installed).

## Follow-ups

- A fluent-speaker review per language, then drop `beta: true`.
- RTL layout support before shipping Arabic, Hebrew or Persian.
- The TV sample's interactive round trip on an emulator.
