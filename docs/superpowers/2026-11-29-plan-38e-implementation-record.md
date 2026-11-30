# Plan 38e implementation record

Plan: [Plan 38e](plans/2026-11-29-zeroauthy-plan-38e-forms-flows-phase2.md); spec:
[Forms and Flows Phase 2](specs/2026-11-29-zeroauthy-forms-flows-phase2-design.md) (brainstormed with the
maintainer 2026-11-29); decision D-0201. Branch `plan-38e-forms-flows-phase2` (2026-11-30), started from
Plan 44's branch (console build).

## Who did what

- Controller: Task 1 (D-0201), Task 2 (schema interpreter), Task 3 (document models), Task 4 (property
  panels, error location), Task 9 (vendor guide), Task 10 (docs, verification), integration.
- codex3: Task 5 (form builder: outline, picker, diagram, tabs) and Task 6 (flow builder, condition editor).
- codex2: Task 8 (Stripe customer template, console dialog, fake Stripe, `make e2e-stripe`, guide) and
  Task 7 (the builder strings in all 29 beta locales).

## Rulings

D-0201 LRFF2-1…8. LRFF2-7: the catalog is imported directly rather than generated. LRFF2-8: arrays in a
property panel are JSON-edited. The plan said jsdom; the console's test DOM is happy-dom (no dependency added).

## Verification

Recorded in the PR (console tests, `make e2e-forms`, `make e2e-a11y`, `make e2e-stripe`, fast tier).

The opt-in live Stripe check (`E2E_STRIPE_TEST_KEY=sk_test_… tests/e2e/run-m38e-stripe.sh`) passed on
2026-11-30 with the maintainer's sandbox key (customer created by the template in Stripe test mode, then
deleted). Its first run failed with `EAI_AGAIN`: the Plan 45a runner sandbox's seccomp filter refused
`sendmmsg`, which glibc's DNS client uses, so Actions could not resolve any hostname on Linux; fixed
alongside (TestSandboxProbes now checks it).

## Follow-ups

- Vendor steps and the `CUSTOM`, `FILE`, `SOCIAL`, `PAYMENT`, `GMAPS_ADDRESS` components, on request.
- Array editors in property panels (today JSON).
