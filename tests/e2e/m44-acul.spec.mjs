// Black-box test (CLEAN_ROOM.md): an operator's ACUL bundle built with
// Auth0's @auth0/auth0-acul-js 1.11.0 against zeroauthy's advanced rendering,
// configured through node-auth0's prompts.rendering calls.
import { test, expect } from '@playwright/test';
import { ManagementClient } from 'auth0';
import { createHash, randomBytes } from 'node:crypto';

const IDP = 'https://localhost:8443';
const m = new ManagementClient({ domain: 'localhost:8443', clientId: 'e2e-m17-admin', clientSecret: 'e2e-m17-admin-secret-not-for-production' });
const advanced = {
  rendering_mode: 'advanced',
  context_configuration: ['screen.texts', 'untrusted_data.submitted_form_data'],
  head_tags: [{ tag: 'script', attributes: { src: process.env.E2E_ACUL_SRC, integrity: process.env.E2E_ACUL_SRI, defer: true } }],
};

function authorizeURL() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return `${IDP}/authorize?` + new URLSearchParams({ client_id: 'e2e-spa', redirect_uri: 'https://localhost:3443/', response_type: 'code', scope: 'openid', state: 'acul', code_challenge: challenge, code_challenge_method: 'S256' });
}

test.afterEach(async () => {
  await m.prompts.rendering.update('login', 'login', { rendering_mode: 'standard' });
});

test('the SDK bundle renders the login screen and signs in through the SDK post', async ({ page }) => {
  await m.prompts.rendering.update('login', 'login', advanced);
  const stored = await m.prompts.rendering.get('login', 'login');
  expect(stored.rendering_mode).toBe('advanced');

  const callback = page.waitForRequest((r) => r.url().startsWith('https://localhost:3443/'));
  await page.goto(authorizeURL());
  await expect(page.locator('#acul-screen')).toHaveText('ACUL login');
  const ctx = await page.evaluate(() => window.universal_login_context);
  expect(ctx.screen.name).toBe('login');
  expect(ctx.transaction.state).toBeTruthy();
  expect(JSON.stringify(ctx)).not.toContain('csrf');

  // A wrong password comes back as the ACUL page with the error code.
  await page.fill('#acul-username', 'alice@e2e.local');
  await page.fill('#acul-password', 'wrong-password-1');
  await page.click('#acul-submit');
  await expect(page.locator('#acul-errors')).not.toHaveText('');

  await page.fill('#acul-username', 'alice@e2e.local');
  await page.fill('#acul-password', 'Correct-Horse-Battery-9');
  await page.click('#acul-submit');
  const url = new URL((await callback).url());
  expect(url.searchParams.get('code')).toBeTruthy();
  expect(url.searchParams.get('state')).toBe('acul');
});

test('a script without SRI is refused and standard screens stay standard', async ({ page }) => {
  const noSRI = { ...advanced, head_tags: [{ tag: 'script', attributes: { src: process.env.E2E_ACUL_SRC } }] };
  await expect(m.prompts.rendering.update('login', 'login', noSRI)).rejects.toMatchObject({ statusCode: 400 });
  await page.goto(authorizeURL());
  await expect(page.locator('#username')).toBeVisible(); // the standard page
  expect(await page.evaluate(() => window.universal_login_context)).toBeUndefined();
});
