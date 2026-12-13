// tests/e2e/playwright.config.mjs
import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  testMatch: /m\d+[a-z]?-.*\.spec\.mjs/,
  // Apple needs its own cross-site upstream and native-code fixture, GitHub
  // its own upstream fixture and tenants. Keep them out of general discovery;
  // run-m39a-apple.sh and run-m39c-github.sh enable their complete lanes.
  testIgnore: [
    ...(process.env.E2E_M38E === '1' ? [] : ['m38e-stripe.spec.mjs']),
    ...(process.env.E2E_A11Y === '1' ? [] : ['m45c-a11y.spec.mjs']),
    ...(process.env.E2E_LOADING === '1' ? [] : ['m51-loading.spec.mjs']),
    ...(process.env.E2E_M41A === '1' ? [] : ['m41a-logout.spec.mjs']),
    ...(process.env.E2E_M37A === '1' ? [] : ['m37a-saml.spec.mjs', 'm39e-github-saml.spec.mjs']),
    ...(process.env.E2E_M37B === '1' ? [] : ['m37b-wsfed.spec.mjs']),
    ...(process.env.E2E_M38A === '1' ? [] : ['m38a-ad.spec.mjs']),
    ...(process.env.E2E_M42A === '1' ? [] : ['m42a-my-account.spec.mjs']),
    ...(process.env.E2E_M42B === '1' ? [] : ['m42b-my-org.spec.mjs']),
    ...(process.env.E2E_M41C === '1' ? [] : ['m41c-ciba.spec.mjs']),
    ...(process.env.E2E_M41B === '1' ? [] : ['m41b-dcr.spec.mjs']),
    ...(process.env.E2E_M39A === '1' ? [] : ['m39a-apple.spec.mjs']),
    ...(process.env.E2E_M39C === '1' ? [] : ['m39c-github.spec.mjs', 'm39e-github-enterprise.spec.mjs']),
    ...(process.env.E2E_M39B === '1' ? [] : ['m39b-social.spec.mjs']),
    ...(process.env.E2E_M44 === '1' ? [] : ['m44-acul.spec.mjs']),
    ...(process.env.E2E_M50 === '1' ? [] : ['m50-update-notice.spec.mjs']),
  ],
  timeout: 60_000,
  workers: 1,
  reporter: [['list']],
  use: { browserName: 'chromium', headless: true, ignoreHTTPSErrors: true, trace: 'retain-on-failure',
    // E2E_CHROMIUM: a Chromium already on the host, when Playwright's own
    // download is not available (offline containers).
    launchOptions: process.env.E2E_CHROMIUM ? { executablePath: process.env.E2E_CHROMIUM } : {} },
});
