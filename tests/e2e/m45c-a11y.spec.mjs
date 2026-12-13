import { readFileSync, writeFileSync } from 'node:fs';
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { ADMIN, chooseOperatorPassword, consolePath, routes, signIn, unseededAllowed } from './console-routes.mjs';

// Accepted issues, if any: { route, ruleId, target: [selector, ...], reason }.
const allowlist = JSON.parse(readFileSync(new URL('./a11y-allowlist.json', import.meta.url)));

// Keep setup separate so a failing audit can restart its worker without reusing a ticket.
test('operator chooses console password', async ({ page }) => {
  expect(process.env.E2E_ADMIN_SETUP_URL, 'run via make e2e-a11y').toBeTruthy();
  await chooseOperatorPassword(page);
});

for (const theme of ['light', 'dark']) {
  test(`console routes meet WCAG 2.1 A/AA (${theme})`, async ({ page }, testInfo) => {
    test.setTimeout(600_000);
    expect(process.env.E2E_ADMIN_SETUP_URL, 'run via make e2e-a11y').toBeTruthy();
    await signIn(page);
    await page.evaluate(theme => localStorage.setItem('zeroauthy.console.theme', theme), theme);

    const failures = [], audited = [], unseeded = [];
    for (const route of [...routes, '/t/:tenant/a11y-not-found']) {
      if (!route.startsWith('/t/:tenant/')) continue; // root/callback are exercised by sign-in.
      const path = await consolePath(page, route);
      if (!path) { unseeded.push(route); continue; }
      await test.step(path, async () => {
        await page.goto(ADMIN + path);
        await page.waitForLoadState('networkidle');
        await expect(page.locator('main')).toBeVisible();
        const scan = async (panel = 'default') => {
          const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
          for (const violation of result.violations) for (const node of violation.nodes) {
            if (!allowlist.some(entry => entry.route === route && entry.ruleId === violation.id &&
              JSON.stringify(entry.target) === JSON.stringify(node.target) && entry.reason?.trim())) {
              failures.push({ route: path, panel, id: violation.id, target: node.target, summary: node.failureSummary });
            }
          }
        };
        await scan();
        const tabs = await page.getByRole('tab').evaluateAll(nodes => nodes.map(n => n.textContent.trim()));
        for (const name of tabs) {
          const tab = page.getByRole('tab', { name, exact: true });
          if (await tab.isEnabled()) {
            await tab.click();
            await page.waitForLoadState('networkidle');
            await scan(name);
          }
        }
        audited.push(path);
      });
    }
    const coverage = testInfo.outputPath('route-coverage.json'), violations = testInfo.outputPath('axe-violations.json');
    writeFileSync(coverage, JSON.stringify({ audited, unseeded }, null, 2));
    writeFileSync(violations, JSON.stringify(failures, null, 2));
    await testInfo.attach('route-coverage', { path: coverage, contentType: 'application/json' });
    await testInfo.attach('axe-violations', { path: violations, contentType: 'application/json' });
    expect(unseeded.filter(route => !unseededAllowed.includes(route)), 'seeded detail routes must be audited').toEqual([]);
    expect(failures).toEqual([]);
  });
}

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];
async function violations(page, include) {
  let builder = new AxeBuilder({ page }).withTags(WCAG);
  if (include) builder = builder.include(include);
  const result = await builder.analyze();
  return result.violations.flatMap(v => v.nodes.map(n => ({ url: page.url(), id: v.id, target: n.target, summary: n.failureSummary })));
}

// End users see the hosted pages: sign-in (with its error state), sign-up
// and the password reset request.
test('hosted pages meet WCAG 2.1 A/AA', async ({ page }) => {
  const q = new URLSearchParams({ client_id: 'e2e-spa', response_type: 'code', redirect_uri: 'https://localhost:3443/', scope: 'openid', state: 'a11y', code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256' });
  const failures = [];
  await page.goto('https://localhost:8443/authorize?' + q);
  await page.waitForURL(/\/u\/login/);
  await expect(page).toHaveTitle(/^Sign in · /);
  failures.push(...await violations(page));
  // An empty field is caught where it is, before anything is sent.
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  expect(await page.locator('#username').evaluate(el => el.validity.valueMissing)).toBe(true);
  await page.fill('#username', 'audit@e2e.local');
  await page.fill('#password', 'not-the-password');
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Incorrect email/username or password.');
  for (const field of ['#username', '#password']) {
    await expect(page.locator(field)).toHaveAttribute('aria-invalid', 'true');
    await expect(page.locator(field)).toHaveAccessibleDescription('Incorrect email/username or password.');
  }
  failures.push(...await violations(page));
  await page.getByRole('link', { name: 'Create an account' }).click();
  await page.waitForLoadState();
  failures.push(...await violations(page));
  await page.goto('https://localhost:8443/authorize?' + q);
  await page.getByRole('link', { name: 'Forgot password?' }).click();
  await page.waitForLoadState();
  failures.push(...await violations(page));
  expect(failures).toEqual([]);
});

// What the route audit cannot see: the tab title and focus after a
// navigation, and the typeahead's portaled option list.
test('console titles, focus and typeahead', async ({ page }) => {
  await signIn(page);
  await expect(page).toHaveTitle(/ · zeroauthy console$/);
  await page.locator('#sections-nav').getByRole('button', { name: 'User management' }).click();
  await page.locator('#sections-nav').getByRole('link', { name: 'Users', exact: true }).click();
  await expect(page).toHaveTitle('Users · e2e · zeroauthy console');
  await expect(page.locator('#main h1')).toBeFocused();
  await page.goto(`${ADMIN}/t/e2e/social/new`);
  const dialog = page.getByRole('dialog');
  await expect(page).toHaveTitle('New social connection · Social connections · e2e · zeroauthy console');
  await dialog.getByRole('combobox').first().click();
  await expect(page.getByRole('option').first()).toBeVisible();
  expect(await violations(page, '[role=listbox]')).toEqual([]);
  await expect(page.getByRole('option', { name: 'Continue with Google' })).toBeVisible();
});
