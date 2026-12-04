// tests/e2e/m47-tenants.spec.mjs: tenant administration in the console.
// An operator (setup link E2E_ADMIN_SETUP_URL_M47, created by
// run-browser.sh) sees the Admin Tenant explained, creates a tenant with
// one domain per row, is refused another tenant's domain, sees each
// domain's status on Home (a working domain and one that does not
// resolve, with the CNAME tip), removes the broken domain without a
// warning, is warned before removing a working one, and deletes the tenant by typing its name.
// A hosting provider reads the tenant's domains with hosting.domains_token.
import { test, expect } from '@playwright/test';

const ADMIN = 'https://system.localhost:8443/admin/';
const EMAIL = 'operator-m47@e2e.local';
const PASSWORD = 'Operator-Password-2026';
const WORKING = 'm47.localhost:8443';
const BROKEN = 'm47-nowhere.invalid';

test('an operator creates, checks, edits and deletes a tenant', async ({ page }) => {
  const setup = process.env.E2E_ADMIN_SETUP_URL_M47;
  test.skip(!setup, 'E2E_ADMIN_SETUP_URL_M47 is set by run-browser.sh');
  test.setTimeout(120_000);

  await page.goto(setup);
  await page.fill('#password', PASSWORD);
  await page.fill('#password_confirm', PASSWORD);
  await page.click('button[type=submit]');
  await expect(page.locator('h1')).toHaveText('Password changed');
  await page.goto(ADMIN);
  await page.waitForURL(/\/u\/login/);
  await page.fill('#username', EMAIL);
  await page.fill('#password', PASSWORD);
  await page.click('button[type=submit]');
  await page.waitForURL(/\/admin\/t\/e2e\/$/);

  // 1. The seeded tenant's domain works.
  const homeDomains = page.getByTestId('home-domains');
  await expect(homeDomains.getByRole('img', { name: 'localhost:8443 works' })).toBeVisible();

  // 2. The Admin Tenant is named and explained, and cannot be deleted.
  await page.goto(ADMIN + 't/system/');
  await expect(page.locator('h1')).toHaveText('Admin Tenant');
  await expect(page.getByTestId('admin-banner')).toContainText('cannot be deleted');
  await page.goto(ADMIN + 't/system/settings');
  await expect(page.getByRole('tab', { name: 'General' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Domains' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Delete tenant' })).toHaveCount(0);

  // 3. Create a tenant with one domain per row; another tenant's domain is
  // refused inline.
  await page.getByRole('button', { name: /^Switch tenant/ }).click();
  await page.getByRole('menuitem', { name: /Create tenant/ }).click();
  const dialog = page.getByRole('dialog', { name: 'Create tenant' });
  await dialog.locator('#tenant-name').fill('m47');
  await expect(dialog.locator('#tenant-domain-0')).toHaveAttribute('placeholder', /^m47\./);
  await dialog.locator('#tenant-domain-0').fill(WORKING);
  await dialog.getByRole('button', { name: 'Add domain' }).click();
  await dialog.locator('#tenant-domain-1').fill('localhost:8443');
  await expect(dialog).toContainText('localhost:8443 is already used by tenant e2e.');
  await expect(dialog.getByRole('button', { name: 'Create', exact: true })).toBeDisabled();
  await dialog.locator('#tenant-domain-1').fill(BROKEN);
  await dialog.getByRole('button', { name: 'Create', exact: true }).click();
  await page.waitForURL(/\/admin\/t\/m47\/$/);

  // 4. Home shows a check for the working domain and an X with the CNAME
  // tip for the one that does not resolve.
  await expect(homeDomains.getByRole('img', { name: `${WORKING} works` })).toBeVisible();
  const broken = homeDomains.getByRole('button', { name: `${BROKEN} is not set up: the name does not resolve` });
  await expect(broken).toBeVisible();
  await broken.hover();
  await expect(page.getByTestId('domain-tip')).toContainText(`Add a CNAME record for ${BROKEN} pointing to system.localhost.`);

  // 4b. A hosting provider reads every tenant domain with its token,
  // normalized and without ports; without the token it gets nothing.
  const HOSTING = 'https://system.localhost:8443/api/system/hosting/domains';
  const listed = await page.request.get(HOSTING, { headers: { Authorization: 'Bearer e2e-hosting-domains-token-not-for-production' } });
  expect(listed.status()).toBe(200);
  const { domains } = await listed.json();
  expect(domains).toContainEqual({ domain: BROKEN, tenant: 'm47' });
  expect(domains).toContainEqual({ domain: 'm47.localhost', tenant: 'm47' });
  expect(domains.some((d) => d.domain.includes(':'))).toBe(false);
  expect((await page.request.get(HOSTING)).status()).toBe(401);

  // 5. Remove the broken domain in Settings > Domains: it does not work, so
  // saving asks nothing.
  await page.goto(ADMIN + 't/m47/settings');
  await page.getByRole('tab', { name: 'Domains' }).click();
  await expect(page.getByRole('img', { name: `${WORKING} works` })).toBeVisible();
  await page.getByRole('button', { name: `Remove ${BROKEN}` }).click();
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'Saved' })).toBeVisible();
  await page.goto(ADMIN + 't/m47/');
  await expect(homeDomains.getByRole('img', { name: `${WORKING} works` })).toBeVisible();
  await expect(homeDomains).not.toContainText(BROKEN);

  // 6. Add a second working domain; removing it warns first, and cancel
  // keeps it. (The canonical host cannot be removed at all.)
  const SECOND = 'm47b.localhost:8443';
  await page.goto(ADMIN + 't/m47/settings');
  await page.getByRole('tab', { name: 'Domains' }).click();
  await expect(page.getByRole('button', { name: `Remove ${WORKING}` })).toBeDisabled();
  await page.getByRole('button', { name: 'Add domain' }).click();
  await page.locator('#settings-domain-1').fill(SECOND);
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'Saved' })).toBeVisible();
  await expect(page.getByRole('img', { name: `${SECOND} works` })).toBeVisible();
  await page.getByRole('button', { name: `Remove ${SECOND}` }).click();
  await page.getByRole('button', { name: 'Save changes' }).click();
  const warn = page.getByRole('alertdialog').or(page.getByRole('dialog'));
  await expect(warn).toContainText(`${SECOND} works now`);
  await warn.getByRole('button', { name: 'Cancel' }).click();
  await expect(warn).toHaveCount(0);

  // 7. Delete the tenant by typing its name.
  await page.goto(ADMIN + 't/m47/settings');
  await page.getByRole('button', { name: 'Delete tenant' }).click();
  const confirm = page.getByRole('dialog', { name: 'Delete tenant' });
  const submit = confirm.getByRole('button', { name: 'Delete tenant' });
  await confirm.locator('#delete-tenant-name').fill('m4');
  await expect(submit).toBeDisabled();
  await confirm.locator('#delete-tenant-name').fill('m47');
  await submit.click();
  await page.waitForURL(/\/admin\/t\/system\/$/);
  await page.getByRole('button', { name: /^Switch tenant/ }).click();
  await expect(page.getByRole('menuitem', { name: /^m47/ })).toHaveCount(0);
});
