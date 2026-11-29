// Plan 38d black-box acceptance through the pinned node-auth0 7.4.0 SDK.
import assert from 'node:assert/strict';
import { ManagementClient } from 'auth0';
import { AuthenticationClient } from 'auth0/legacy';

const domain = 'localhost:8443';
const connection = 'Username-Password-Authentication';
const audience = 'https://api.e2e.local';
const m = new ManagementClient({ domain, clientId: 'e2e-m38d-admin',
  clientSecret: 'e2e-m38d-admin-secret-not-for-production', maxRetries: 0 });
const auth = new AuthenticationClient({ domain, clientId: 'e2e-node',
  clientSecret: 'e2e-node-secret-not-for-production' });
const stamp = Date.now();
const password = 'Node-Password-123';
const email = `m38d-${stamp}@e2e.local`;
const ids = items => items.map(item => item.id).sort();
async function all(page) {
  const items = [...page.data];
  while (page.hasNextPage()) {
    page = await page.getNextPage();
    items.push(...page.data);
  }
  return items;
}
async function status(call, expected) {
  const { rawResponse } = await call.withRawResponse();
  assert.equal(rawResponse.status, expected);
}
async function login() {
  const result = await auth.oauth.passwordGrant({ username: email, password, realm: connection,
    audience, scope: 'openid offline_access read:things' });
  const tokens = result.data ?? result;
  assert.ok(tokens.refresh_token);
  return tokens;
}
async function revoked(tokens) {
  await assert.rejects(auth.oauth.refreshTokenGrant({ refresh_token: tokens.refresh_token }),
    e => (e.statusCode ?? e.status) === 400);
}

const user = await m.users.create({ connection, email, password, email_verified: true });
const role = await m.roles.create({ name: `m38d-direct-${stamp}` });
const groupRole = await m.roles.create({ name: `m38d-group-${stamp}` });
const permission = { resource_server_identifier: audience, permission_name: 'read:things' };
await m.roles.permissions.add(role.id, { permissions: [permission] });
await m.roles.permissions.add(groupRole.id, { permissions: [permission] });
await m.users.roles.assign(user.user_id, { roles: [role.id, groupRole.id] });
// Checkpoint paging uses the SDK's opaque next cursor, including explicit from.
const first = await m.users.effectiveRoles.list(user.user_id, { take: 1 });
assert.equal(first.data.length, 1);
assert.ok(first.response.next);
const second = await m.users.effectiveRoles.list(user.user_id, { take: 1, from: first.response.next });
assert.deepEqual(ids([...first.data, ...second.data]), [role.id, groupRole.id].sort());
assert.deepEqual(first.data[0].sources, ['direct']);
const permissions = await m.users.effectivePermissions.list(user.user_id, { resource_server_identifier: audience });
assert.equal(permissions.data.length, 1);
assert.equal(permissions.data[0].permission_name, 'read:things');
assert.equal(permissions.data[0].resource_server_identifier, audience);
assert.deepEqual(permissions.data[0].sources, ['roles']);
const sources = await m.users.effectivePermissions.sources.roles.list(user.user_id,
  { ...permission, take: 1 }).then(all);
assert.deepEqual(ids(sources), [role.id, groupRole.id].sort());
assert.deepEqual((await m.users.effectivePermissions.list(user.user_id,
  { resource_server_identifier: 'https://absent.e2e.local' })).data, []);

// Provision a directory user and group using the existing SCIM surface.
const corp = await m.connections.create({ name: `m38d-okta-${stamp}`, strategy: 'okta',
  enabled_clients: ['e2e-node'], options: { domain: 'example.okta.com', client_id: 'e2e-throwaway',
    client_secret: 'e2e-okta-secret-not-for-production', scopes: 'openid' } });
await m.connections.scimConfiguration.create(corp.id, {});
const scimToken = await m.connections.scimConfiguration.tokens.create(corp.id,
  { scopes: ['post:users', 'post:groups'] });
async function provision(path, body) {
  const response = await fetch(`https://${domain}/scim/v2/connections/${corp.id}/${path}`, {
    method: 'POST', headers: { authorization: `Bearer ${scimToken.token}`,
      'content-type': 'application/scim+json' }, body: JSON.stringify(body) });
  assert.equal(response.status, 201, `SCIM ${path}`);
  return response.json();
}
const directoryUser = await provision('Users', {
  schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'], externalId: 'm38d-directory-user',
  userName: `m38d-directory-${stamp}@e2e.local`, active: true,
  emails: [{ primary: true, value: `m38d-directory-${stamp}@e2e.local` }] });
const group = await provision('Groups', { schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'],
  displayName: 'M38d group', externalId: 'm38d-group', members: [{ value: directoryUser.id }] });
await m.groups.roles.create(group.id, { roles: [groupRole.id] });
await m.users.roles.assign(directoryUser.id, { roles: [role.id] });
const grouped = await m.users.effectiveRoles.list(directoryUser.id).then(all);
assert.deepEqual(ids(grouped), [role.id, groupRole.id].sort());
assert.deepEqual(grouped.find(r => r.id === groupRole.id).sources, ['groups']);
assert.deepEqual(ids(await m.users.effectivePermissions.sources.roles.list(directoryUser.id, permission).then(all)),
  [role.id, groupRole.id].sort());

// Enabled auth0 connections prove strategy filtering and checkpoint continuation.
const extra = await m.connections.create({ name: `m38d-db-${stamp}`, strategy: 'auth0', enabled_clients: ['e2e-node'] });
const connections = await m.clients.connections.get('e2e-node', { strategy: ['auth0'], take: 1 });
assert.equal(connections.data.length, 1);
assert.ok(connections.response.next);
const moreConnections = await m.clients.connections.get('e2e-node',
  { strategy: ['auth0'], take: 1, from: connections.response.next });
assert.equal(moreConnections.data.length, 1);
assert.notEqual(connections.data[0].id, moreConnections.data[0].id);
const databaseConnections = await all(connections);
assert.deepEqual(databaseConnections.map(c => c.name).sort(),
  [connection, 'legacy-users', 'import-users', extra.name].sort());
assert.equal(new Set(ids(databaseConnections)).size, databaseConnections.length);
assert.ok(databaseConnections.some(c => c.id === extra.id));
assert.ok(databaseConnections.every(c => c.strategy === 'auth0'));
assert.deepEqual(ids(await m.clients.connections.get('e2e-node', { strategy: ['okta'] }).then(all)), [corp.id]);

// This lane has password grants but no simple user-scoped Management token or
// browser-session helper: cover refresh-token credentials and revoke all access.
const initial = await login();
const devices = await m.deviceCredentials.list({ user_id: user.user_id, type: 'refresh_token' }).then(all);
assert.equal(devices.length, 1);
assert.equal(devices[0].user_id, user.user_id);
assert.equal(devices[0].client_id, 'e2e-node');
assert.equal(devices[0].type, 'refresh_token');
assert.deepEqual(await m.deviceCredentials.list({ user_id: user.user_id, type: 'public_key' }).then(all), []);
await status(m.deviceCredentials.delete(devices[0].id), 204);
assert.deepEqual(await m.deviceCredentials.list({ user_id: user.user_id, type: 'refresh_token' }).then(all), []);
await revoked(initial);
const nextTokens = await login();
await status(m.users.revokeAccess(user.user_id, {}), 202);
assert.deepEqual(await m.deviceCredentials.list({ user_id: user.user_id, type: 'refresh_token' }).then(all), []);
await revoked(nextTokens);
await status(m.users.riskAssessments.clear(user.user_id, { connection, assessors: ['new-device'] }), 204);

const risk = await m.riskAssessments.settings.get();
const newDevice = await m.riskAssessments.settings.newDevice.get();
assert.deepEqual(risk, { enabled: false });
assert.deepEqual(newDevice, { remember_for: 30 });
try {
  assert.deepEqual(await m.riskAssessments.settings.update({ enabled: true }), { enabled: true });
  assert.equal((await m.riskAssessments.settings.get()).enabled, true);
  assert.deepEqual(await m.riskAssessments.settings.newDevice.update({ remember_for: 7 }), { remember_for: 7 });
  assert.equal((await m.riskAssessments.settings.newDevice.get()).remember_for, 7);
} finally {
  await m.riskAssessments.settings.update(risk);
  await m.riskAssessments.settings.newDevice.update(newDevice);
}
assert.deepEqual(await m.riskAssessments.settings.get(), risk);
assert.deepEqual(await m.riskAssessments.settings.newDevice.get(), newDevice);
await assert.rejects(m.rules.create({ name: 'retired', script: 'function (user, context, callback) { callback(null, user, context); }' }),
  e => e.statusCode === 403);
await assert.rejects(m.hooks.get('m38d-missing'), e => e.statusCode === 404);
await status(m.rules.delete('m38d-missing'), 204);

// The SDK's clients/roles list methods only expose offset pagination and
// ignore take/from, so exercise the checkpoint contract through raw HTTPS.
assert.ok((await m.clients.list({ per_page: 1 })).data.length === 1);
assert.ok((await m.roles.list({ per_page: 1 })).data.length === 1);
const tokenResponse = await fetch(`https://${domain}/oauth/token`, {
  method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ grant_type: 'client_credentials', client_id: 'e2e-m38d-admin',
    client_secret: 'e2e-m38d-admin-secret-not-for-production', audience: `https://${domain}/api/v2/` }) });
assert.equal(tokenResponse.status, 200);
const { access_token: managementToken } = await tokenResponse.json();
async function checkpoint(path, params) {
  const response = await fetch(`https://${domain}/api/v2/${path}?${new URLSearchParams(params)}`,
    { headers: { authorization: `Bearer ${managementToken}` } });
  assert.equal(response.status, 200, `${path} checkpoint`);
  return response.json();
}
const clients = await checkpoint('clients', { q: 'client_id:e2e*', take: 1 });
assert.equal(clients.clients.length, 1);
assert.ok(clients.next);
const clientsNext = await checkpoint('clients', { q: 'client_id:e2e*', take: 1, from: clients.next });
assert.equal(clientsNext.clients.length, 1);
assert.notEqual(clients.clients[0].client_id, clientsNext.clients[0].client_id);
assert.ok([...clients.clients, ...clientsNext.clients].every(c => c.client_id.startsWith('e2e-')));
assert.deepEqual((await checkpoint('clients', { q: 'client_id:"e2e-m38d-admin"', take: 1 }))
  .clients.map(c => c.client_id), ['e2e-m38d-admin']);
const roles = await checkpoint('roles', { take: 1 });
assert.equal(roles.roles.length, 1);
assert.ok(roles.next);
const rolesNext = await checkpoint('roles', { take: 1, from: roles.next });
assert.equal(rolesNext.roles.length, 1);
assert.notEqual(roles.roles[0].id, rolesNext.roles[0].id);
const logs = await m.logs.list({ sort: 'type:1', per_page: 100 });
assert.ok(logs.data.length > 1);
const types = logs.data.map(log => log.type);
assert.deepEqual(types, [...types].sort());

await m.users.delete(user.user_id);
await m.users.delete(directoryUser.id);
await m.connections.delete(extra.id);
await m.connections.delete(corp.id);
await m.roles.delete(role.id);
await m.roles.delete(groupRole.id);
console.log('m38d-node-auth0: effective roles/permissions with group sources, client connections, device credentials, revoke-access, risk settings, retired routes and list parameters passed');
