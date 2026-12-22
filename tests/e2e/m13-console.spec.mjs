// tests/e2e/m13-console.spec.mjs: the admin console in Chromium (Plan 13,
// Review Focus 5). An operator created with `zeroauthy admin create` (run
// by run-browser.sh, E2E_ADMIN_SETUP_URL) opens the setup link in a fresh
// browser, chooses a password, signs in at /admin, manages an application,
// reloads a deep link, switches tenant and signs out. Without a base domain
// the system host comes from server.system_host (system.localhost:8443).
import { test, expect } from '@playwright/test';
import { openSection } from './console-nav.mjs';

const ADMIN = 'https://system.localhost:8443/admin/';
const EMAIL = 'operator@e2e.local';
const PASSWORD = 'Operator-Password-2026';

test('an operator manages applications in the console', async ({ page }) => {
  const setup = process.env.E2E_ADMIN_SETUP_URL;
  test.skip(!setup, 'E2E_ADMIN_SETUP_URL is set by run-browser.sh');
  // One long walk through the console; the provider button steps add to it.
  test.setTimeout(120_000);

  const cspViolations = [];
  page.on('console', (m) => {
    if (/Content Security Policy|Refused to (load|execute|apply)/i.test(m.text())) cspViolations.push(m.text());
  });

  // 1. The one-time setup link: choose a password.
  await page.goto(setup);
  await page.fill('#password', PASSWORD);
  await page.fill('#password_confirm', PASSWORD);
  await page.click('button[type=submit]');
  await expect(page.locator('h1')).toHaveText('Password changed');

  // 2. Sign in at /admin: the silent attempt fails, then the login page.
  await page.goto(ADMIN);
  await page.waitForURL(/\/u\/login/);
  await page.fill('#username', EMAIL);
  await page.fill('#password', PASSWORD);
  await page.click('button[type=submit]');
  await page.waitForURL(/\/admin\/t\/e2e\/$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('E2E');
  await expect(page.getByRole('button', { name: 'Account' })).toContainText(EMAIL);
  await expect(page.getByText('The seed file defines this tenant')).toBeVisible();

  // Resource details open in a named route dialog over the section list.
  const detail = page.getByRole('dialog', { name: 'Console app', exact: true });

  // 3. Create an application.
  await openSection(page, 'Applications');
  await page.waitForURL(/\/admin\/t\/e2e\/applications$/);
  await expect(page.getByRole('link', { name: 'E2E SPA' })).toBeVisible();
  await page.getByRole('link', { name: 'Create application' }).click();
  await page.fill('#app-name', 'Console app');
  await page.getByRole('radio', { name: /Regular web app/ }).check();
  await page.getByRole('button', { name: 'Create application' }).click();
  await page.waitForURL(/\/admin\/t\/e2e\/applications\/[A-Za-z0-9]{32}$/);
  await expect(detail).toBeVisible();
  await expect(detail.getByRole('heading', { level: 2, name: 'Console app', exact: true })).toHaveText('Console app');
  const detailURL = page.url();
  // A new application opens on its Quick start; the settings are a tab.
  await page.getByRole('tab', { name: 'Settings' }).click();

  // 4. Edit its callbacks; a bad one is reported on the field.
  await page.fill('#app-callbacks', 'not a url');
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.locator('#app-callbacks-error')).toContainText('not a url');
  await page.fill('#app-callbacks', 'https://console-app.e2e.test/callback');
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'Saved' })).toBeVisible();

  // 5. Reveal the secret, then rotate it.
  await page.getByRole('button', { name: 'Reveal' }).click();
  const secret = page.getByTestId('secret');
  await expect(secret).toHaveText(/^[A-Za-z0-9]{64}$/);
  const before = await secret.textContent();
  await page.getByRole('tab', { name: 'Danger zone' }).click();
  await page.getByRole('button', { name: 'Rotate secret' }).click();
  await page.getByRole('dialog', { name: 'Rotate the secret?', exact: true }).getByRole('button', { name: 'Rotate secret' }).click();
  await expect(page.getByRole('tab', { name: 'Settings' })).toHaveAttribute('data-state', 'active');
  await page.getByRole('button', { name: 'Reveal' }).click();
  await expect(secret).toHaveText(/^[A-Za-z0-9]{64}$/);
  expect(await secret.textContent()).not.toBe(before);

  // 6. A hard refresh on the deep link loads through the history fallback
  //    and signs in again silently.
  await page.reload();
  await page.waitForURL(detailURL);
  await expect(detail).toBeVisible();
  await expect(detail.getByRole('heading', { level: 2, name: 'Console app', exact: true })).toHaveText('Console app');
  await page.getByRole('tab', { name: 'Settings' }).click();
  await expect(page.locator('#app-callbacks')).toHaveValue('https://console-app.e2e.test/callback');

  // 7. Delete it by typing its name.
  await page.getByRole('tab', { name: 'Danger zone' }).click();
  await page.getByRole('button', { name: 'Delete application' }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete this application?', exact: true });
  await expect(dialog.getByRole('button', { name: 'Delete application' })).toBeDisabled();
  await dialog.locator('#delete-confirm').fill('Console app');
  await dialog.getByRole('button', { name: 'Delete application' }).click();
  await page.waitForURL(/\/admin\/t\/e2e\/applications$/);
  await expect(page.getByRole('link', { name: 'E2E SPA' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Console app' })).toHaveCount(0);

  // 7b. The sidebar: groups expand one at a time and stay
  //     expanded across a reload; the sidebar closes and the header's ☰
  //     reopens it.
  const sections = page.getByRole('navigation', { name: 'Sections' });
  const security = sections.getByRole('button', { name: 'Security', exact: true });
  await expect(security).toHaveAttribute('aria-expanded', 'false');
  await expect(sections.getByRole('link', { name: 'Network ACLs' })).toBeHidden();
  await security.click();
  await expect(security).toHaveAttribute('aria-expanded', 'true');
  await expect(sections.getByRole('link', { name: 'Network ACLs' })).toBeVisible();
  await expect(sections.getByRole('button', { name: 'Monitoring', exact: true })).toHaveAttribute('aria-expanded', 'false');
  await page.reload();
  await expect(security).toHaveAttribute('aria-expanded', 'true');
  await sections.getByRole('button', { name: 'Close sidebar' }).click();
  await expect(sections).toBeHidden();
  await page.reload();
  await expect(sections).toBeHidden();
  const originalSize = page.viewportSize();
  await page.setViewportSize({ width: 1680, height: 900 });
  const main = page.locator('#main');
  await expect.poll(() => main.evaluate(el => el.clientWidth === document.documentElement.clientWidth)).toBe(true);

  // The mobile drawer overlays the page even with a collapsed desktop sidebar.
  await page.setViewportSize({ width: 390, height: 640 });
  const menu = page.getByRole('button', { name: 'Menu', exact: true });
  const drawer = page.getByRole('dialog', { name: 'Menu', exact: true });
  const top = await main.evaluate(el => el.getBoundingClientRect().top);
  await menu.click();
  await expect(drawer).toBeVisible();
  expect(await drawer.evaluate(el => el.matches(':modal'))).toBe(true);
  expect(await main.evaluate(el => el.getBoundingClientRect().top)).toBe(top);
  await expect(sections.getByRole('link', { name: 'Home' })).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  expect(await drawer.evaluate(el => el.contains(document.activeElement))).toBe(true);
  await page.keyboard.press('Escape');
  await expect(menu).toBeFocused();
  await menu.click();
  await page.mouse.click(380, 200);
  await expect(drawer).toBeHidden();
  await menu.click();
  const monitoring = sections.getByRole('button', { name: 'Monitoring', exact: true });
  await monitoring.click();
  await expect(security).toHaveAttribute('aria-expanded', 'false');
  await security.click();
  await expect(monitoring).toHaveAttribute('aria-expanded', 'false');
  await page.setViewportSize(originalSize);
  await expect(drawer).toBeHidden();
  await expect(sections).toBeHidden();
  await page.getByRole('button', { name: 'Open sidebar' }).click();
  await expect(sections).toBeVisible();

  // 7c. Create actions are standard buttons that open modals over the list,
  //     and tabbed pages keep the tab in the URL.
  await sections.getByRole('link', { name: 'Network ACLs' }).click();
  await page.getByRole('link', { name: 'Create ACL' }).click();
  await page.waitForURL(/\/admin\/t\/e2e\/network-acls\/new$/);
  const aclDialog = page.getByRole('dialog', { name: 'Create ACL', exact: true });
  await expect(aclDialog).toBeVisible();
  // The open modal hides the page behind it from the accessibility tree, so
  // the list heading is checked in the DOM.
  await expect(page.locator('main h1')).toHaveText('Network ACLs');
  await aclDialog.getByRole('button', { name: 'Cancel' }).click();
  await page.waitForURL(/\/admin\/t\/e2e\/network-acls$/);
  await openSection(page, 'Forms');
  await page.getByRole('tab', { name: 'Flows', exact: true }).click();
  await page.waitForURL(/\/admin\/t\/e2e\/forms\?tab=flows$/);
  await openSection(page, 'Applications');
  await page.waitForURL(/\/admin\/t\/e2e\/applications$/);

  // 7d. Provider buttons: the social type typeahead previews each provider's
  //     login button with its logo; the edit view shows the type read-only
  //     and takes an uploaded icon, served from the tenant's own host.
  await openSection(page, 'Social', { exact: true });
  await page.getByRole('link', { name: 'Create social connection' }).click();
  await page.waitForURL(/\/admin\/t\/e2e\/social\/new$/);
  const socialDialog = page.getByRole('dialog');
  await expect(socialDialog.locator('#social-name')).toHaveCount(0);
  await socialDialog.locator('#social-type').fill('Google');
  // The option list is portaled above the dialog, so it is not inside it.
  const googleOption = page.getByRole('listbox').locator('[data-strategy="google-oauth2"]');
  await expect(googleOption).toContainText('Continue with Google');
  // Google and Google Workspace share one mark, so the build may name the file
  // after either; check the logo loads rather than its file name.
  await expect.poll(() => googleOption.locator('img').evaluate((el) => el.complete && el.naturalWidth > 0)).toBe(true);
  await expect(page.getByRole('listbox').locator('[data-strategy="oauth2"]')).toBeVisible(); // Custom stays pinned
  await googleOption.click();
  await socialDialog.locator('#social-name').fill('m13-google');
  await socialDialog.locator('#social-client-id').fill('m13-client');
  await socialDialog.locator('#social-client-secret').fill('m13-throwaway-secret');
  await socialDialog.getByRole('button', { name: 'Create connection' }).click();
  await page.waitForURL(/\/admin\/t\/e2e\/social\/con_[A-Za-z0-9]+$/);
  await expect(page.locator('[data-testid="connection-type"]')).toContainText('Continue with Google');
  // A 1×1 PNG generated for this test.
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
  await page.locator('#connection-icon-file').setInputFiles({ name: 'icon.png', mimeType: 'image/png', buffer: png });
  await expect(page.locator('#connection-icon')).toHaveValue(/^https:\/\/[^/]+\/u\/icons\/[0-9a-f]{64}\.png$/);
  const iconURL = await page.locator('#connection-icon').inputValue();
  await expect(page.locator('[data-testid="icon-preview"] img')).toHaveAttribute('src', iconURL);
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByText('Saved.')).toBeVisible();
  const icon = await page.request.get(iconURL);
  expect(icon.status()).toBe(200);
  expect(icon.headers()['content-type']).toBe('image/png');
  expect(icon.headers()['x-content-type-options']).toBe('nosniff');
  expect(icon.headers()['content-security-policy']).toBe("default-src 'none'; sandbox");
  expect(Buffer.compare(await icon.body(), png)).toBe(0);
  const builtIn = await page.request.get(new URL('/u/assets/providers/google-oauth2.svg', iconURL).toString());
  expect(builtIn.status()).toBe(200);
  expect(builtIn.headers()['content-type']).toBe('image/svg+xml');
  // The settings are a modal over the list; close it before using the header.
  await page.keyboard.press('Escape');
  await page.waitForURL(/\/admin\/t\/e2e\/social$/);
  await openSection(page, 'Applications');
  await page.waitForURL(/\/admin\/t\/e2e\/applications$/);

  // 8. Switch tenant, keeping the section: the system tenant answers on
  //    the console's own host (cli.e2e.test is not resolvable here).
  await page.getByRole('button', { name: 'Switch tenant' }).click();
  await page.getByRole('menuitem', { name: /^system/ }).click();
  await page.waitForURL(/\/admin\/t\/system\/applications$/);
  await expect(page.getByRole('link', { name: 'zeroauthy console' })).toBeVisible();

  // 9. Sign out: the session ends, so /admin asks for a login again.
  await page.getByRole('button', { name: 'Account' }).click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();
  await page.waitForURL(/\/u\/login/);

  expect(cspViolations).toEqual([]);
});
