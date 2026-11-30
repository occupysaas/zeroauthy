// A local HTTPS "CDN" for the ACUL lane: serves the built operator bundle.
import { createServer } from 'node:https';
import { readFileSync } from 'node:fs';
import { join, normalize } from 'node:path';

const [dir, cert, key, port] = process.argv.slice(2);
createServer({ cert: readFileSync(cert), key: readFileSync(key) }, (req, res) => {
  const path = normalize(new URL(req.url, 'https://x').pathname).replace(/^\/+/, '');
  if (!/^[\w.-]+\.js$/.test(path)) { res.writeHead(404).end(); return; }
  try {
    const body = readFileSync(join(dir, path));
    res.writeHead(200, { 'Content-Type': 'text/javascript', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
    res.end(body);
  } catch { res.writeHead(404).end(); }
}).listen(Number(port), '127.0.0.1');
