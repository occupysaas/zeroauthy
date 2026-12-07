import { readFileSync, writeFileSync } from 'node:fs';
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const ADMIN = 'https://system.localhost:8443/admin';
// Accepted issues, if any: { route, ruleId, target: [selector, ...], reason }.
const allowlist = JSON.parse(readFileSync(new URL('./a11y-allowlist.json', import.meta.url)));
// Read the route catalog so new list/create routes automatically enter the audit.
// Detail routes are discovered from real seeded objects on their list page.
const catalog = readFileSync(new URL('../../console/src/router.ts', import.meta.url), 'utf8')
  .split('export const routes: RouteRecordRaw[] = [')[1].split('...sections.filter')[0];
const routes = [];
let parent = '';
for (const [, path] of catalog.matchAll(/\bpath: '([^']*)'/g)) {
  if (path.startsWith('/')) parent = path;
  routes.push(path.startsWith('/') ? path : `${parent}/${path}`);
}

// Keep setup separate so a failing audit can restart its worker without reusing a ticket.
test('operator chooses console password', async ({ browser }) => {
  expect(process.env.E2E_ADMIN_SETUP_URL, 'run via make e2e-a11y').toBeTruthy();
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  try {
    await page.goto(process.env.E2E_ADMIN_SETUP_URL);
    await page.fill('#password', 'Operator-Password-2026');
    await page.fill('#password_confirm', 'Operator-Password-2026');
    await page.click('button[type=submit]');
    await expect(page.locator('h1')).toHaveText('Password changed');
  } finally {
    await page.close();
  }
});

for (const theme of ['light', 'dark']) {
  test(`console routes meet WCAG 2.1 A/AA (${theme})`, async ({ page }, testInfo) => {
    test.setTimeout(600_000);
    expect(process.env.E2E_ADMIN_SETUP_URL, 'run via make e2e-a11y').toBeTruthy();
    await page.goto(`${ADMIN}/`);
    await page.waitForURL(/\/u\/login/);
    await page.fill('#username', 'operator@e2e.local');
    await page.fill('#password', 'Operator-Password-2026');
    await page.click('button[type=submit]');
    await page.waitForURL(/\/admin\/t\/e2e\/$/);
    await page.evaluate(theme => localStorage.setItem('zeroauthy.console.theme', theme), theme);

    const failures = [], audited = [], unseeded = [];
    for (const route of [...routes, '/t/:tenant/a11y-not-found']) {
      if (!route.startsWith('/t/:tenant/')) continue; // root/callback are exercised by sign-in.
      let path = route.replace(':tenant', route.endsWith('/operators') ? 'system' : 'e2e').replace(':trigger?', 'post-login');
      if (path.includes(':id')) {
        const list = path.split('/:id')[0];
        // Flows and vault connections are tabs of the Forms page; only the open tab's links are on it.
        const source = list.endsWith('/flows/vault') ? '/t/e2e/forms?tab=vault' : list.endsWith('/flows') ? '/t/e2e/forms?tab=flows' : list.endsWith('/actions/executions') ? '/t/e2e/actions-logs' : list;
        await page.goto(ADMIN + source);
        await page.waitForLoadState('networkidle');
        const links = await page.locator('main a[href]').evaluateAll(nodes => nodes.map(n => n.getAttribute('href')));
        const prefix = '/admin' + list + '/';
        const staticPaths = routes.filter(r => !r.includes(':id')).map(r => '/admin' + r.replace(':tenant', 'e2e').replace(':trigger?', 'post-login'));
        const detail = links.find(href => href.startsWith(prefix) && !href.slice(prefix.length).includes('/') && !staticPaths.includes(href));
        if (!detail) { unseeded.push(route); continue; }
        path = path.replace(':id', detail.slice(('/admin' + list + '/').length).split('/')[0]);
      }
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
    expect(unseeded.filter(route => ![
      '/t/:tenant/groups/:id', // Groups are provisioned by SCIM, absent from this seed.
      '/t/:tenant/self-service/:id', // No seeded self-service profile.
      '/t/:tenant/custom-domains/:id', // No live domain provisioning in this lane.
      '/t/:tenant/logs/:id', // No tenant sign-in events in the inert seed.
      '/t/:tenant/actions/executions/:id', // No tenant Action execution in this lane.
    ].includes(route)), 'seeded detail routes must be audited').toEqual([]);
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
  await page.goto(`${ADMIN}/`);
  await page.waitForURL(/\/u\/login/);
  await page.fill('#username', 'operator@e2e.local');
  await page.fill('#password', 'Operator-Password-2026');
  await page.click('button[type=submit]');
  await page.waitForURL(/\/admin\/t\/e2e\/$/);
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
