// Console route discovery shared by the accessibility and loading suites.
import { readFileSync } from 'node:fs';
import { expect } from '@playwright/test';

export const ADMIN = 'https://system.localhost:8443/admin';

// Read the route catalog so new list/create routes automatically enter the
// suites. Detail routes are discovered from real seeded objects on their list page.
const catalog = readFileSync(new URL('../../console/src/router.ts', import.meta.url), 'utf8')
  .split('export const routes: RouteRecordRaw[] = [')[1].split('...sections.filter')[0];
export const routes = [];
let parent = '';
for (const [, path] of catalog.matchAll(/\bpath: '([^']*)'/g)) {
  if (path.startsWith('/')) parent = path;
  routes.push(path.startsWith('/') ? path : `${parent}/${path}`);
}

// Detail routes with nothing seeded to open in the shared console seed.
export const unseededAllowed = [
  '/t/:tenant/groups/:id', // Groups are provisioned by SCIM, absent from this seed.
  '/t/:tenant/self-service/:id', // No seeded self-service profile.
  '/t/:tenant/custom-domains/:id', // No live domain provisioning in this lane.
  '/t/:tenant/logs/:id', // No tenant sign-in events in the inert seed.
  '/t/:tenant/actions/executions/:id', // No tenant Action execution in this lane.
];

export async function signIn(page) {
  await page.goto(`${ADMIN}/`);
  await page.waitForURL(/\/u\/login/);
  await page.fill('#username', 'operator@e2e.local');
  await page.fill('#password', 'Operator-Password-2026');
  await page.click('button[type=submit]');
  await page.waitForURL(/\/admin\/t\/e2e\/$/);
}

export async function chooseOperatorPassword(page) {
  await page.goto(process.env.E2E_ADMIN_SETUP_URL);
  await page.fill('#password', 'Operator-Password-2026');
  await page.fill('#password_confirm', 'Operator-Password-2026');
  await page.click('button[type=submit]');
  await expect(page.locator('h1')).toHaveText('Password changed');
}

// consolePath turns a route pattern into a concrete console path, opening its
// list page to find a seeded object for :id routes. It returns undefined when
// nothing is seeded.
export async function consolePath(page, route) {
  let path = route.replace(':tenant', route.endsWith('/operators') ? 'system' : 'e2e').replace(':trigger?', 'post-login');
  if (!path.includes(':id')) return path;
  const list = path.split('/:id')[0];
  // Flows and vault connections are tabs of the Forms page; only the open tab's links are on it.
  const source = list.endsWith('/flows/vault') ? '/t/e2e/forms?tab=vault' : list.endsWith('/flows') ? '/t/e2e/forms?tab=flows' : list.endsWith('/actions/executions') ? '/t/e2e/actions-logs' : list;
  await page.goto(ADMIN + source);
  await page.waitForLoadState('networkidle');
  const links = await page.locator('main a[href]').evaluateAll(nodes => nodes.map(n => n.getAttribute('href')));
  const prefix = '/admin' + list + '/';
  const staticPaths = routes.filter(r => !r.includes(':id')).map(r => '/admin' + r.replace(':tenant', 'e2e').replace(':trigger?', 'post-login'));
  const detail = links.find(href => href.startsWith(prefix) && !href.slice(prefix.length).includes('/') && !staticPaths.includes(href));
  if (!detail) return undefined;
  return path.replace(':id', detail.slice(prefix.length).split('/')[0]);
}
