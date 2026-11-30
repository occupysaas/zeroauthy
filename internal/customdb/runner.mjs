// zeroauthy custom database script runner. One process serves one tenant.
// Protocol: one JSON request per stdin line, one JSON response per stdout line;
// script console output goes to stderr as JSON lines.
//
// The host starts this file with an empty environment and Node's permission
// model (--permission, read access only to this directory and the optional
// modules directory). The vm context below is a convenience, not a security
// boundary: the process boundary is.
import './guard.mjs'; // first: refuses unix-domain sockets before any tenant code (D-0053)
import vm from 'node:vm';
import readline from 'node:readline';
import { createHash } from 'node:crypto';
import { captured, captureLog, requireFor, str } from './prelude.mjs';

const modulesDir = process.argv[2] || '';
const sandboxRequire = requireFor(modulesDir, true);

class WrongUsernameOrPasswordError extends Error {
  constructor(identifier, message) { super(message || 'Wrong email or password.'); this.name = 'WrongUsernameOrPasswordError'; this.identifier = identifier ?? null; }
}
class ValidationError extends Error {
  constructor(code, message) { super(message || code); this.name = 'ValidationError'; this.code = code; }
}
class UnauthorizedError extends Error {
  constructor(message) { super(message); this.name = 'UnauthorizedError'; }
}

const contexts = new Map(); // conn + config hash → vm context
const compiled = new Map(); // conn + config hash + source hash → function

function contextFor(conn, config) {
  const key = conn + ':' + createHash('sha256').update(JSON.stringify(config ?? {})).digest('hex');
  let ctx = contexts.get(key);
  if (!ctx) {
    const logger = (level) => (...a) => log(conn, level, a);
    const sandbox = {
      global: {},
      WrongUsernameOrPasswordError, ValidationError, UnauthorizedError,
      require: sandboxRequire,
      console: { log: logger('info'), info: logger('info'), warn: logger('warn'), error: logger('error'), debug: logger('debug') },
      setTimeout, clearTimeout, setInterval, clearInterval, setImmediate, clearImmediate,
      Buffer, URL, URLSearchParams, TextEncoder, TextDecoder, AbortController, AbortSignal,
      fetch, Headers, Request, Response, crypto: globalThis.crypto,
      // The real process: its env is empty and --permission guards the rest.
      process,
    };
    // Non-writable so `configuration = …` cannot replace it for later calls.
    Object.defineProperty(sandbox, 'configuration', {
      value: Object.freeze({ ...(config ?? {}) }), writable: false, enumerable: true, configurable: false,
    });
    ctx = vm.createContext(sandbox, { name: 'customdb:' + conn });
    contexts.set(key, ctx);
  }
  return { key, ctx };
}

const aliases = {
  login: ['login'], get_user: ['getUser', 'getByEmail', 'get_user'], create: ['create'],
  verify: ['verify'], change_password: ['changePassword', 'change_password'],
  delete: ['remove', 'deleteUser', 'del'], change_email: ['changeEmail', 'change_email'],
};

function compile(req) {
  const { key, ctx } = contextFor(req.conn, req.config);
  const ckey = key + ':' + req.hash;
  let fn = compiled.get(ckey);
  if (fn) return fn;
  const filename = `${req.name}.js`;
  try {
    // Auth0 scripts are one function; read as an expression it evaluates to that function.
    fn = new vm.Script('(' + req.source.trim().replace(/;\s*$/, '') + '\n)', { filename }).runInContext(ctx, { timeout: 1000 });
  } catch {
    new vm.Script(req.source, { filename }).runInContext(ctx, { timeout: 1000 });
    fn = (aliases[req.name] || []).map((n) => ctx[n]).find((f) => typeof f === 'function');
  }
  if (typeof fn !== 'function') throw new Error(`the ${req.name} script does not define a function`);
  compiled.set(ckey, fn);
  return fn;
}

function toWireError(err) {
  try { return wireError(err); } catch { return { kind: 'error', code: '', message: 'the script failed with an unprintable error' }; }
}

function wireError(err) {
  const name = err && err.name;
  if (name === 'WrongUsernameOrPasswordError') return { kind: 'wrong_credentials', code: err.identifier == null ? '' : String(err.identifier), message: String(err.message ?? '') };
  if (name === 'ValidationError') return { kind: 'validation', code: String(err.code ?? ''), message: String(err.message ?? '') };
  if (name === 'UnauthorizedError') return { kind: 'unauthorized', code: '', message: String(err.message ?? '') };
  return { kind: 'error', code: '', message: String((err && err.message) ?? err ?? 'error').slice(0, 1024) };
}

function respond(obj) { process.stdout.write(JSON.stringify(obj) + '\n'); }

// Console output of a request that asked for it (capture), returned in its
// response. The store follows the script's asynchronous calls.
const maxCaptured = 50;

function run(req) {
  captured.run(req.capture ? [] : null, () => runIn(req, captured.getStore()));
}

function runIn(req, logs) {
  let done = false;
  const finish = (err, value) => {
    if (done) { log(req.conn, 'warn', [`${req.name}: callback called more than once; ignored`]); return; }
    done = true;
    // Nothing below may throw: done is set, so a throw would leave the request unanswered.
    if (err) { respond({ id: req.id, ok: false, error: toWireError(err), logs }); return; }
    let line;
    try {
      line = JSON.stringify({ id: req.id, ok: true, result: value === undefined ? null : value, logs });
    } catch (e) {
      respond({ id: req.id, ok: false, error: { kind: 'error', code: '', message: `${req.name}: the callback value is not JSON` }, logs });
      return;
    }
    process.stdout.write(line + '\n');
  };
  try {
    const fn = compile(req);
    const args = Array.isArray(req.args) ? [...req.args] : [];
    if (req.context !== null && req.context !== undefined && fn.length > args.length + 1) {
      const freeze = (v) => { if (v && typeof v === 'object') {for (const x of Object.values(v)) freeze(x);Object.freeze(v);}return v; };
      // Parse inside the script realm: host Object constructors never enter it.
      const parse = vm.runInContext('JSON.parse', contextFor(req.conn, req.config).ctx);
      args.push(freeze(parse(JSON.stringify(req.context))));
    }
    const out = fn(...args, finish);
    if (out && typeof out.then === 'function') out.then(undefined, (e) => finish(e));
  } catch (e) { finish(e); }
}

function log(conn, level, args) {
 const msg = captureLog(level, args, maxCaptured);
 process.stderr.write(JSON.stringify({ conn, level, msg }) + '\n');
}
function errText(e) { try { return str(e && e.message); } catch { return '[unprintable]'; } }

process.on('uncaughtException', (e) => log('', 'error', ['uncaught: ' + errText(e)]));
process.on('unhandledRejection', (e) => log('', 'error', ['unhandled rejection: ' + errText(e)]));
readline.createInterface({ input: process.stdin }).on('line', (line) => {
  let req;
  try { req = JSON.parse(line); } catch { return; }
  run(req);
}).on('close', () => process.exit(0));
