// Loading states: every console route that reads data shows a spinner while
// the read is in flight and none once it has finished, under held requests,
// throttled "Slow 3G" network and reduced motion.
import { test, expect } from '@playwright/test';
import { ADMIN, chooseOperatorPassword, consolePath, routes, signIn, unseededAllowed } from './console-routes.mjs';

const API = /\/api\/(v2|system)\//;
// Background-poll spinners (data-background) stay up between polls by design.
const spinner = page => page.locator('.spinner[role="status"]:not([data-background]):visible');

// navigate moves the already-loaded console to path through the router, so
// only the route's own reads are made.
async function navigate(page, path) {
  await page.evaluate(p => { history.pushState(null, '', p); dispatchEvent(new PopStateEvent('popstate', { state: null })); }, '/admin' + path);
}

// Routes whose opening reads fill an area that appears only later, so no
// area is waiting on them when the route opens.
const prefetch = {
  '/t/e2e/social/new': 'the applications list sits in the callbacks section, shown once a type is picked',
  '/t/e2e/enterprise/new': 'the applications list sits in the callbacks section, shown once a type is picked',
};

async function paths(page) {
  const out = [], unseeded = [];
  for (const route of routes) {
    if (!route.startsWith('/t/:tenant/')) continue; // root/callback are exercised by sign-in.
    const path = await consolePath(page, route);
    if (path) out.push(path); else unseeded.push(route);
  }
  expect(unseeded.filter(route => !unseededAllowed.includes(route)), 'seeded detail routes must be covered').toEqual([]);
  return out;
}

// hold queues every API GET while hold.on is set; drain releases them one at
// a time, waiting for each response, until no new read arrives.
function holder(page) {
  const queue = [];
  const hold = { on: false, queue };
  hold.install = () => page.route(API, route => {
    if (hold.on && route.request().method() === 'GET') queue.push(route);
    else return route.continue();
  });
  hold.waitForRead = async (ms) => {
    const end = Date.now() + ms;
    while (!queue.length && Date.now() < end) await page.waitForTimeout(50);
    return queue.length > 0;
  };
  hold.drain = async () => {
    for (;;) {
      while (queue.length) {
        const route = queue.shift();
        const done = page.waitForResponse(r => r.request() === route.request(), { timeout: 15_000 }).catch(() => {});
        await route.continue().catch(() => {});
        await done;
      }
      await page.waitForTimeout(400);
      if (!queue.length) return;
    }
  };
  return hold;
}

async function tabs(page) {
  return page.getByRole('tab').evaluateAll(nodes => nodes.filter(n => n.getAttribute('aria-selected') !== 'true' && !n.disabled && n.offsetParent).map(n => n.textContent.trim()));
}

test('operator chooses console password', async ({ page }) => {
  expect(process.env.E2E_ADMIN_SETUP_URL, 'run via make e2e-loading').toBeTruthy();
  await chooseOperatorPassword(page);
});

test('held reads show a spinner until they finish', async ({ page }) => {
  test.setTimeout(900_000);
  await signIn(page);
  const all = await paths(page);
  await page.goto(`${ADMIN}/t/e2e/`);
  await expect(spinner(page)).toHaveCount(0, { timeout: 15_000 });
  const hold = holder(page);
  await hold.install();
  const settle = async (label) => {
    hold.on = false;
    await hold.drain();
    await expect(spinner(page), `no spinner after ${label} finished`).toHaveCount(0, { timeout: 10_000 });
  };
  for (const path of all) {
    await test.step(path, async () => {
      hold.on = true;
      await navigate(page, path);
      if (await hold.waitForRead(1500) && !prefetch[path]) await expect(spinner(page).first(), `spinner while ${path} loads`).toBeVisible({ timeout: 3000 });
      await hold.drain();
      await settle(path);
      await expect(page.locator('main')).not.toBeEmpty();
      for (const name of await tabs(page)) {
        hold.on = true;
        await page.getByRole('tab', { name, exact: true }).click();
        if (await hold.waitForRead(800)) await expect(spinner(page).first(), `spinner while ${path} tab ${name} loads`).toBeVisible({ timeout: 3000 });
        await settle(`${path} tab ${name}`);
      }
    });
  }
});

test('Slow 3G shows a spinner within a second', async ({ page }, testInfo) => {
  test.setTimeout(1_800_000);
  await signIn(page);
  const all = await paths(page);
  await page.goto(`${ADMIN}/t/e2e/`);
  await expect(spinner(page)).toHaveCount(0, { timeout: 15_000 });
  let reads = 0;
  page.on('request', r => { if (API.test(r.url()) && r.method() === 'GET') reads++; });
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('Network.enable');
  // Chrome DevTools "Slow 3G": 2 s latency, 400 kbit/s each way.
  await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 2000, downloadThroughput: 50_000, uploadThroughput: 50_000 });
  try {
    for (const path of all) {
      await test.step(path, async () => {
        const before = reads;
        await navigate(page, path);
        let shown = false;
        for (const end = Date.now() + 1000; !shown && Date.now() < end; await page.waitForTimeout(50)) shown = await spinner(page).count() > 0;
        if (!shown && !prefetch[path]) {
          // A route without reads has nothing to wait for.
          expect(reads, `spinner within 1 s at ${path}`).toBe(before);
          return;
        }
        if (!shown) return;
        await testInfo.attach(`loading ${path}`, { body: await page.screenshot(), contentType: 'image/png' });
        await expect(spinner(page), `no spinner once ${path} has loaded`).toHaveCount(0, { timeout: 60_000 });
      });
    }
  } finally {
    await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
  }
});

test('reduced motion stops the spinner and shows its label', async ({ page }) => {
  await signIn(page);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const hold = holder(page);
  await hold.install();
  hold.on = true;
  await navigate(page, '/t/e2e/users');
  expect(await hold.waitForRead(2000)).toBe(true);
  const status = spinner(page).first();
  await expect(status).toBeVisible();
  await expect(status).toContainText('Loading…');
  await expect(status.locator('.spinner-label')).toBeVisible();
  expect(await status.locator('.spinner-ring').evaluate(ring => getComputedStyle(ring).animationName)).toBe('none');
  hold.on = false;
  await hold.drain();
  await expect(spinner(page)).toHaveCount(0);
});
