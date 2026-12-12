// Exercise the public API across transitions of a real database reader.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

const { ORIGIN: origin, SERVER_LOG, READER, DB, RT, SEED_SECRET } = process.env;
const callback = 'https://callback.example.test/login';
const username = 'replica-user@example.test';
const password = 'Aa1!' + randomBytes(24).toString('hex');

function event(reason) {
  const lines = readFileSync(SERVER_LOG, 'utf8').split('\n');
  return lines.filter(line => {
    try {
      const row = JSON.parse(line);
      return reason === 'healthy'
        ? row.level === 'INFO' && row.msg === 'storage: read replica healthy; serving replica reads'
        : row.level === 'WARN' && row.msg === 'storage: read replica skipped; reads use the primary' && row.reason === reason;
    } catch { return false; } // An in-flight write may end in a partial line.
  }).length;
}

async function transition(reason, timeout, action) {
  const before = event(reason);
  const start = performance.now();
  action();
  while (performance.now() - start <= timeout) {
    if (event(reason) > before) return;
    await delay(25);
  }
  throw new Error(`${DB}: missing new ${reason} log within ${timeout} ms`);
}

function replay(pause) {
  const command = DB === 'postgres'
    ? ['psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-c',
       `SELECT pg_wal_replay_${pause ? 'pause' : 'resume'}()`]
    : ['sh', '-ec', `MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -h127.0.0.1 -uroot -e "${pause ? 'STOP' : 'START'} REPLICA SQL_THREAD"`];
  execFileSync(RT, ['exec', READER, ...command], {stdio: ['ignore', 'ignore', 'inherit']});
}

async function request(path, options, expected) {
  const response = await fetch(origin + path, {...options, redirect: 'manual', signal: AbortSignal.timeout(10000)});
  assert.equal(response.status, expected, `${options.method ?? 'GET'} ${path.split('?')[0]} returned ${response.status}`);
  return response;
}
async function post(path, data, status, token) {
  const headers = {'Content-Type': 'application/json'};
  if (token) headers.Authorization = 'Bearer ' + token;
  return (await request(path, {method: 'POST', headers, body: JSON.stringify(data)}, status)).json();
}
const tokenPath = '/oauth/token';
const admin = (await post(tokenPath, {client_id: 'seeder', client_secret: SEED_SECRET,
  grant_type: 'client_credentials', audience: origin + '/api/v2/'}, 200)).access_token;

function client(name) {
  return post('/api/v2/clients', {name, app_type: 'regular_web', is_first_party: true,
    token_endpoint_auth_method: 'client_secret_post', callbacks: [callback], grant_types: ['authorization_code']}, 201, admin);
}

async function login(app) {
  // A new jar per login forces the password form even after an earlier success.
  const cookies = new Map();
  async function browser(path, options, status) {
    const cookie = [...cookies].map(([k,v]) => k + '=' + v).join('; ');
    const res = await request(path, {...options, headers: {cookie}}, status);
    for (const header of res.headers.getSetCookie()) {
      const pair = header.split(';')[0], i = pair.indexOf('=');
      cookies.set(pair.slice(0,i), pair.slice(i+1));
    }
    return res;
  }
  const state = randomBytes(16).toString('hex');
  const query = new URLSearchParams({client_id: app.client_id, redirect_uri: callback, response_type: 'code', scope: 'openid', state});
  const auth = await browser('/authorize?' + query, {}, 302);
  const form = new URL(auth.headers.get('location'), origin);
  assert.ok(form.origin === origin && form.pathname === '/u/login', 'expected local login page');
  const html = await (await browser(form.pathname + form.search, {}, 200)).text();
  const fields = new URLSearchParams({username, password});
  for (const name of ['state','csrf','hosted_revision']) {
    const value = html.match(new RegExp(`name="${name}" value="([^"]+)"`))?.[1];
    assert.ok(value, 'missing login field ' + name);
    fields.set(name, value);
  }
  const result = await browser('/u/login', {method: 'POST', body: fields}, 302);
  const target = new URL(result.headers.get('location'), origin);
  assert.ok(target.origin + target.pathname === callback && target.searchParams.get('state') === state, 'invalid callback');
  const code = target.searchParams.get('code');
  assert.ok(code, 'missing authorization code');
  const tokens = await post(tokenPath, {grant_type: 'authorization_code', client_id: app.client_id,
    client_secret: app.client_secret, redirect_uri: callback, code}, 200);
  assert.ok(tokens.access_token, 'missing access token');
}

for (let n = 0; !event('healthy') && n < 300; n++) await delay(100);
assert.ok(event('healthy'), 'reader never became healthy');
const first = await client('First web app');
const conn = await post('/api/v2/connections', {name: 'Replica-DB', strategy: 'auth0',
  enabled_clients: [first.client_id, 'seeder']}, 201, admin);
await post('/api/v2/users', {connection: conn.name, email: username, password, email_verified: true}, 201, admin);
await login(first);
await transition('lag', 3000, () => replay(true));
await login(first);
const second = await client('Created while paused');
// enabled_clients is create-only, as in Auth0; later changes use /clients.
await request('/api/v2/connections/' + conn.id + '/clients', {method:'PATCH', headers:{Authorization:'Bearer ' + admin,
  'Content-Type':'application/json'}, body:JSON.stringify([{client_id: second.client_id, status: true}])}, 204);
await login(second);
await transition('healthy', 5000, () => replay(false));
await login(second);
// On CI, SIGKILL from `podman stop` has left mysqld running ("given PID did
// not die within timeout"), so MySQL is shut down from inside first, which
// closes its listeners. Either way, what matters is that the replica is down.
function stopReader() {
  if (DB === 'mysql') {
    try {
      execFileSync(RT, ['exec', READER, 'sh', '-ec', 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -h127.0.0.1 -uroot -e SHUTDOWN'],
        {stdio: ['ignore', 'ignore', 'inherit']});
      execFileSync('timeout', ['30', RT, 'wait', READER], {stdio: ['ignore', 'ignore', 'inherit']});
      return;
    } catch { /* fall back to stopping the container */ }
  }
  try {
    execFileSync(RT, ['stop', '-t', '0', READER], {stdio: ['ignore', 'ignore', 'inherit']});
  } catch (err) {
    const running = execFileSync(RT, ['inspect', '-f', '{{.State.Running}}', READER], {encoding: 'utf8'}).trim();
    if (running !== 'false') throw err;
  }
}
await transition('unreachable', 15000, stopReader);
await login(second);
console.log(DB + ': hosted login and token exchange passed on fresh data, during lag, after recovery, and with the replica stopped');
