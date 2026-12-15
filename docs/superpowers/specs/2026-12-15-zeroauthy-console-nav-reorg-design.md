# Console navigation and layout fixes — design

Date: 2026-12-15. Status: approved by the maintainer in conversation.

## Intent

The maintainer found several layout problems in the console while using
it. The providers belong with tenant-wide settings: they are part of the
authentication flow and are used to verify users. Related pages should
share a tab bar instead of a row of loose links. Form buttons should line
up with their inputs.

## Goals

1. **Providers move to Settings.** Email Provider becomes its own page,
   separate from the Emails page. Phone Providers is renamed Phone Provider.
   Both are separate sidebar entries in the Settings group, after
   Settings. They are not tabs on the Settings page (maintainer ruling).
   This deliberately differs from Auth0, which places them under Branding.
2. **Branding keeps the templates.** Branding holds Branding, Phone
   Templates, Email Templates and Custom Domains. The Emails page keeps
   only its Templates and Preview tabs.
3. **One Passwordless page.** It has Email and SMS tabs, and the selected
   tab is kept in `?tab=`. Each tab shows a text link to its provider page:
   Email links to Email Provider and SMS to Phone Provider. The sidebar has
   one "Passwordless" entry under Authentication.
4. **Actions tab bar.** Library, Triggers, Execution lookup, Token exchange
   profiles and Modules become a tab bar in the console's existing `.tabs`
   / `.tab` style. Each tab stays its own route, so the bar is made of
   router links marked `aria-current`. The Actions logs link is removed
   from the bar. The single-action links (Editor, Versions, Test) stay.
   The Action Logs page no longer shows the bar.
5. **Inline buttons line up.** A button placed in a row next to labelled
   fields lines up with the fields' input boxes, not their labels. The fix
   is one shared rule, applied everywhere this pattern appears:
   - action dependencies and secrets (DraftConfiguration)
   - the Execution lookup "Look up" button
   - the Triggers add-action row
   - organization member roles
   - the log-stream personal-data row
   - any other row found in a sweep
6. **MFA tabs.**
   - **Settings tab first.** It holds the MFA policy, "show factor list on
     enrollment", "customize MFA in a post-login Action", Security-key user
     verification, and "Refresh provider availability" styled as a normal
     button, not a ghost link.
   - **Then one tab per factor,** in this order: Security key, Device
     biometrics, One-time password, Phone, Email, Recovery codes, Push,
     Duo.
   - **What a factor tab holds:** its enable switch, its status line and
     that factor's own Guardian configuration forms. Phone holds the
     text/voice delivery choice, the SMS/phone Twilio forms, the templates,
     the selected provider and the phone settings. Push holds APNs, FCM,
     FCM v1, SNS and the selected provider. Duo holds the Duo settings.
   - **Spacing.** Where a tab holds several forms, they are separated by
     visible space.
   - The selected tab is kept in `?tab=`.
7. **Organizations pager.** The First page and Next buttons get space
   above them.

## Non-goals

- Old URLs are not kept working: there are no redirects for
  `/phone-providers` or `/passwordless/email|sms`. v1 has not been
  released (maintainer ruling).
- No API or server changes.
- No other pages are restyled beyond the inline-button sweep.

## Constraints

- Console UI loading rules (AGENTS.md): new pages show the shared
  `Spinner` while their requests are in flight.
- Every new label is translated in every console language.
- Rebuild `console/dist` and commit it. CI checks that a clean build
  matches.
- Land the change as one pull request from `fix-console-nav-reorg`. Run the
  console unit tests and the affected E2E specs locally.

## Approaches

**Sidebar placement.** Three options were considered:

- Separate pages in the Settings group (chosen).
- Tabs on the Settings page, rejected because the providers would be buried
  next to signing keys and domains.
- The Security group, rejected because the providers also send email that
  has nothing to do with security.

**Actions tab bar.** Two options were considered:

- Route links styled as tabs (chosen), because every section already has
  its own route and deep links.
- One page with reka-ui Tabs, rejected because it would merge five pages
  and their child routes.

## Left to the builder

- New route paths: `email-provider`, `phone-provider`, `passwordless`.
- Component file layout.
- Exact spacing utilities.
- The name of the shared inline-button rule.
