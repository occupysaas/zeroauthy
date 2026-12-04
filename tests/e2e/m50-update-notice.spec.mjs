// tests/e2e/m50-update-notice.spec.mjs: the console's new-version notice
// (run-upgrade.sh only, E2E_M50=1). The server is built as release 1.0.0
// and reads a local releases feed listing 1.0.1 and the prerelease
// 1.1.0-rc.1; an operator signs in and Home names 1.0.1 (stable builds
// ignore prereleases) with links to its release page and upgrade guide.
import { test, expect } from '@playwright/test';

const ADMIN = 'https://system.localhost:8543/admin/';
const EMAIL = 'operator-m50@e2e.local';
const PASSWORD = 'Operator-Password-2026';

test('Home tells an operator that a newer release is available', async ({ page }) => {
  const setup = process.env.E2E_ADMIN_SETUP_URL_M50;
  test.skip(!setup, 'E2E_ADMIN_SETUP_URL_M50 is set by run-upgrade.sh');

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
  await page.waitForURL(/\/admin\/t\/[^/]+\/$/);

  const banner = page.getByTestId('update-available');
  await expect(banner).toContainText('zeroauthy 1.0.1 is available. You are running 1.0.0.');
  await expect(banner.getByRole('link', { name: 'Release notes' })).toHaveAttribute('href', 'https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.1');
  await expect(banner.getByRole('link', { name: 'How to upgrade' })).toHaveAttribute('href', 'https://github.com/occupysaas/zeroauthy/blob/v1.0.1/docs/upgrading.md');
});
