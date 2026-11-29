// Plan 43: Token Vault. A browser application signs in with
// @auth0/auth0-spa-js 2.28.3 for the My Account API, connects an account of
// the mock OpenID provider, then a Node backend exchanges the application's
// refresh token for the provider token and calls the provider's API.
import {test, expect} from '@playwright/test';
import {fileURLToPath} from 'node:url';
import {ProxyAgent} from 'undici';

test.skip(!process.env.E2E_M43, 'Run make e2e-token-vault');
test.use({trace: 'off'});

const origin = 'https://sdk.e2e.test', app = 'https://callback.e2e.test', ME = origin + '/me/';
const GRANT = 'urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token';
const bundle = fileURLToPath(new URL('./node_modules/@auth0/auth0-spa-js/dist/auth0-spa-js.production.js', import.meta.url));
const dispatcher = new ProxyAgent('http://127.0.0.1:9198');
const audit = async () => (await fetch('http://127.0.0.1:9173/oidc/vault-audit')).json();

// exchange is the backend: refresh token → provider access token.
async function exchange(refreshToken, extra = {}) {
  const r = await fetch(origin + '/oauth/token', {dispatcher, method: 'POST', headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({grant_type: GRANT, client_id: 'm43-spa', subject_token: refreshToken, subject_token_type: 'urn:ietf:params:oauth:token-type:refresh_token',
      requested_token_type: 'http://auth0.com/oauth/token-type/federated-connection-access-token', connection: 'corp-vault', ...extra})});
  return {status: r.status, body: await r.json()};
}

test('connect an account, exchange for the provider token, call the provider, disconnect', async ({browser}) => {
  const ctx = await browser.newContext({proxy: {server: 'http://127.0.0.1:9198'}, ignoreHTTPSErrors: true});
  await ctx.route(app + '/**', r => r.fulfill({status: 200, contentType: 'text/html', body: '<!doctype html><title>Token Vault agent</title>'}));
  const page = await ctx.newPage();
  const init = async () => {
    await page.addScriptTag({path: bundle});
    await page.evaluate(o => { window.client = new auth0.Auth0Client(o); }, {
      domain: 'sdk.e2e.test', clientId: 'm43-spa', cacheLocation: 'localstorage', useRefreshTokens: true,
      authorizationParams: {redirect_uri: app + '/', audience: ME, scope: 'openid offline_access create:me:connected_accounts read:me:connected_accounts delete:me:connected_accounts'},
    });
  };
  await page.goto(app + '/');
  await init();
  await page.evaluate(() => window.client.loginWithRedirect());
  await page.waitForURL(u => u.origin === origin);
  await page.fill('#username', 'vault-user@e2e.local');
  await page.getByRole('button', {name: 'Continue', exact: true}).click();
  await page.fill('#password', 'Plan43-Vault-Password-2026');
  await page.locator('button[type=submit]').first().click();
  await page.waitForURL(u => u.href.startsWith(app + '/?'));
  await init();
  await page.evaluate(() => window.client.handleRedirectCallback());
  const token = await page.evaluate(() => window.client.getTokenSilently());
  const call = (method, path, body) => page.evaluate(async ([m, p, b, t, base]) => {
    const r = await fetch(base + '/me/v1' + p, {method: m, headers: {authorization: 'Bearer ' + t, ...(b ? {'content-type': 'application/json'} : {})}, body: b ? JSON.stringify(b) : undefined});
    const text = await r.text();
    return {status: r.status, body: text ? JSON.parse(text) : null};
  }, [method, path, body, token, origin]);

  // Connected Accounts flow: connect → provider → callback → complete.
  const conns = await call('GET', '/connected-accounts/connections');
  expect(conns.status).toBe(200);
  expect(conns.body.connections.map(c => c.name)).toEqual(['corp-vault']);
  const started = await call('POST', '/connected-accounts/connect', {connection: 'corp-vault', redirect_uri: app + '/', state: 'agent-state', scopes: ['calendar.read', 'offline_access']});
  expect(started.status).toBe(201);
  expect(started.body.connect_uri).toBe(origin + '/connect');
  await page.goto(started.body.connect_uri + '?ticket=' + encodeURIComponent(started.body.connect_params.ticket));
  await expect(page).toHaveTitle('Mock oidc sign-in');
  await page.fill('#subject', 'vault-agent');
  await page.getByRole('button', {name: 'Allow'}).click();
  await page.waitForURL(u => u.href.startsWith(app + '/?'));
  const back = new URL(page.url());
  expect(back.searchParams.get('state')).toBe('agent-state');
  const completed = await call('POST', '/connected-accounts/complete', {auth_session: started.body.auth_session, connect_code: back.searchParams.get('connect_code'), redirect_uri: app + '/'});
  expect(completed.status, JSON.stringify(completed.body) + ' ' + back.search).toBe(201);
  expect(completed.body).toMatchObject({connection: 'corp-vault', access_type: 'offline'});
  expect(JSON.stringify(completed.body)).not.toContain('refresh-vault-agent');
  const replay = await call('POST', '/connected-accounts/complete', {auth_session: started.body.auth_session, connect_code: back.searchParams.get('connect_code'), redirect_uri: app + '/'});
  expect(replay.status).toBe(400);

  // The backend exchanges the application's refresh token. The stored
  // provider token expires in 30 s, so the first exchange refreshes it once.
  const cached = await page.evaluate(() => Object.keys(localStorage).filter(k => k.startsWith('@@auth0spajs@@')).map(k => JSON.parse(localStorage.getItem(k))));
  const refreshToken = cached.map(c => c.body?.refresh_token).find(Boolean);
  expect(refreshToken).toBeTruthy();
  const first = await exchange(refreshToken);
  expect(first.status, JSON.stringify(first.body)).toBe(200);
  expect(first.body).toMatchObject({token_type: 'Bearer', issued_token_type: 'http://auth0.com/oauth/token-type/federated-connection-access-token'});
  expect(first.body.refresh_token).toBeUndefined();
  expect(first.body.expires_in).toBeGreaterThan(60);
  const second = await exchange(refreshToken);
  expect(second.body.access_token).toBe(first.body.access_token);
  expect((await audit()).refreshes).toBe(1);
  // The backend calls the provider's API with the provider token.
  const api = await fetch('https://idp.e2e.test/oidc/userinfo', {dispatcher, headers: {authorization: 'Bearer ' + first.body.access_token}});
  expect(api.status).toBe(200);
  expect((await api.json()).sub).toBe('vault-agent');
  // A scope outside the granted ones and an unknown connection are refused.
  expect((await exchange(refreshToken, {scope: 'admin'})).body.error).toBe('invalid_scope');
  const missing = await exchange(refreshToken, {connection: 'nope'});
  expect(missing.status).toBe(401);
  expect(missing.body.error).toBe('unauthorized');

  // Disconnecting deletes the account and revokes the provider token.
  const listed = await call('GET', '/connected-accounts/accounts');
  expect(listed.body.accounts).toHaveLength(1);
  expect((await call('DELETE', '/connected-accounts/accounts/' + listed.body.accounts[0].id)).status).toBe(204);
  expect((await audit()).revoked).toEqual(['refresh-vault-agent']);
  expect((await exchange(refreshToken)).status).toBe(401);
  await ctx.close();
});
