// tests/e2e/release-feed.mjs: a stand-in for GitHub's releases API on
// https://localhost:3444/releases (run-upgrade.sh), serving
// fixtures/releases.json with the test certificate.
import { createServer } from 'node:https';
import { readFile } from 'node:fs/promises';

const body = await readFile(new URL('./fixtures/releases.json', import.meta.url));
createServer({ cert: await readFile(process.env.E2E_CERT), key: await readFile(process.env.E2E_KEY) }, (req, res) => {
  if (new URL(req.url, 'https://localhost').pathname !== '/releases') {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(body);
  console.log(`served ${req.headers['user-agent']}`);
}).listen(3444, '127.0.0.1', () => console.log('release feed on https://localhost:3444/releases'));
