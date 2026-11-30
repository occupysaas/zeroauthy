// zeroauthy runner guard, shared by the Actions and custom database runners.
// Each runner imports it first, before any tenant code exists.
//
// Node's permission model does not cover connect() to a unix-domain socket
// path (Node 22/24 have no network permission; --allow-net on 25+ allows
// pipes too), so tenant code running as the server's uid could reach
// peer-auth databases or container-runtime sockets. TCP stays open (spec §2).
//
// net, tls, http(s) (socketPath, Agent), http2 and undici all connect through
// net.Socket.prototype.connect. The wrapper reads the caller's arguments once
// into fresh data, checks that snapshot and passes only the snapshot on, so an
// accessor or Proxy cannot answer the check differently from Node's own read.
// The native Pipe handle's connect is locked too: tenant code can reach the
// Pipe class through process.stdin._handle and call it directly.
//
// This is in-process hardening, not a sandbox boundary (D-0053).
import net from 'node:net';

const message = 'unix-domain sockets are not available to tenant code';
const refuse = () => { throw new Error(message); };

// Node's isPipeName: a string that is not a non-negative number.
const isPipeName = (s) => typeof s === 'string' && !(Number(s) >= 0);

// copyOptions reads each enumerable property (own or inherited) once, then
// path exactly once, into a null-prototype object Node reads from instead.
function copyOptions(src) {
  const out = { __proto__: null };
  for (const key in src) {
    if (key !== 'path') out[key] = src[key];
  }
  out.path = src.path;
  return out;
}

// snapshot mirrors Node's normalizeArgs on a copy: [options, cb].
function snapshot(args) {
  let a = args; // rest parameters: already a fresh array
  // Node's own callers pass one internally normalized [options, cb] array.
  if (a.length > 0 && Array.isArray(a[0])) { const inner = a[0]; a = [inner[0], inner[1]]; }
  const last = a.length > 0 ? a[a.length - 1] : undefined;
  const cb = typeof last === 'function' ? last : null;
  const a0 = a[0];
  let options;
  if (a0 !== null && typeof a0 === 'object') {
    options = copyOptions(a0);
  } else if (isPipeName(a0)) {
    refuse();
  } else {
    options = { __proto__: null, path: undefined, port: a0 };
    if (a.length > 1 && typeof a[1] === 'string') options.host = a[1];
  }
  if (options.path != null) refuse();
  return [options, cb];
}

const connect = net.Socket.prototype.connect;
Object.defineProperty(net.Socket.prototype, 'connect', {
  value: function connect_(...args) {
    const [options, cb] = snapshot(args);
    return cb ? connect.call(this, options, cb) : connect.call(this, options);
  },
  writable: false, enumerable: false, configurable: false,
});

// The runners talk over stdio pipes, so one of these handles is a Pipe. Fail
// closed if none is: without the class its connect cannot be locked.
let Pipe;
for (const stream of [process.stdin, process.stdout, process.stderr]) {
  const handle = stream && stream._handle;
  if (handle && handle.constructor && handle.constructor.name === 'Pipe') { Pipe = handle.constructor; break; }
}
if (!Pipe) throw new Error('zeroauthy runner guard: stdio is not a pipe; refusing to start');
Object.defineProperty(Pipe.prototype, 'connect', {
  value: refuse, writable: false, enumerable: false, configurable: false,
});

import os from 'node:os';
import path from 'node:path';
import { createRequire, builtinModules } from 'node:module';
import { AsyncLocalStorage } from 'node:async_hooks';

// Never expose inherited environment entries, even to escaped VM code.
for (const key of Object.keys(process.env)) delete process.env[key];
function lockOut(obj, name, what) {
  Object.defineProperty(obj, name, {
    value: () => { throw new Error(`${what} is not available to tenant scripts`); },
    writable: false, enumerable: false, configurable: false,
  });
}
lockOut(process, 'kill', 'process.kill');
lockOut(process, '_kill', 'process.kill');
lockOut(process, '_debugProcess', 'process._debugProcess');
lockOut(process, '_debugEnd', 'process._debugEnd');
lockOut(os, 'setPriority', 'os.setPriority');

const denied = new Set(['child_process', 'cluster', 'worker_threads', 'inspector', 'vm', 'v8', 'module', 'repl', 'wasi', 'trace_events']);
const builtinRequire = createRequire(import.meta.url);

// requireFor confines require to Node built-ins and the packages installed
// in depsRoot/node_modules for one version.
export function requireFor(depsRoot, direct = false) {
  const modules = depsRoot ? (direct ? path.resolve(depsRoot) : path.join(path.resolve(depsRoot), 'node_modules')) : '';
  const resolver = modules ? createRequire(path.join(modules, 'noop.js')) : null;
  return function require(name) {
    const spec = String(name);
    if (spec.startsWith('actions:')) throw new Error('Actions Modules cannot require actions:*');
    const bare = spec.replace(/^node:/, '');
    if (denied.has(bare)) throw new Error(`module "${bare}" is not available to Actions`);
    if (spec.startsWith('node:') || builtinModules.includes(bare)) return builtinRequire('node:' + bare);
    const missing = () => new Error(`module "${spec}" is not a dependency of this Action`);
    if (!resolver || spec.startsWith('.') || path.isAbsolute(spec)) throw missing();
    let file;
    try { file = resolver.resolve(spec); } catch { throw missing(); }
    if (!file.startsWith(modules + path.sep)) throw missing();
    return resolver(file);
  };
}

export function str(v) { try { return String(v); } catch { return '[unprintable]'; } }
export function safeJSON(v) { try { const s = JSON.stringify(v); return s === undefined ? str(v) : s; } catch { return redacted; } }
// Match logscrub.SensitiveKey before formatting can hide the JSON structure.
// This operates on an independent diagnostic tree, never the script's values.
export const redacted = '[REDACTED]';
function sensitiveKey(key) {
  // Go uses simple Unicode lowercasing; JS expands capital dotted I.
  return /password|passwd|pwd|secret|token|authorization|apikey|privatekey|credential|otp|recoverycode/.test(key.replace(/\u0130/g, 'i').toLowerCase().replace(/[_\-.]/g, ''));
}
export function consoleArgs(args) {
  const path = new WeakSet();
  let remaining = 8192;
  function scrub(value, depth) {
    if (depth > 64 || --remaining < 0) return redacted;
    if (typeof value === 'string') {
      const trimmed = value.trim();
      if (!/^[{["]/.test(trimmed)) return value;
      // Parsing a diagnostic is bounded too; oversize structured text fails closed.
      if (trimmed.length > 64 * 1024) return redacted;
      let decoded;
      try { decoded = JSON.parse(trimmed); } catch { return value; }
      const encoded = JSON.stringify(scrub(decoded, depth + 1));
      // Preserve unchanged strings for Go's original-credential matching. If
      // a JSON string needs key scrubbing, hide the entire argument: it might
      // itself be a credential, whose other members must not become visible
      // after rewriting its original spelling before the Go mask can match.
      return encoded === JSON.stringify(decoded) ? value : redacted;
    }
    if (value === null || typeof value !== 'object') {
      return typeof value === 'function' || typeof value === 'symbol' ? redacted : value;
    }
    if (path.has(value)) return redacted;
    path.add(value);
    try {
      const array = Array.isArray(value);
      if (array && value.length > remaining) return redacted;
      const keys = Object.keys(value);
      if (keys.length > remaining) return redacted;
      const out = array ? [] : Object.create(null);
      for (const key of keys) {
        if (--remaining < 0) return redacted;
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        // Do not invoke user accessors or toJSON while preparing diagnostics.
        out[key] = sensitiveKey(key) || !descriptor || !('value' in descriptor)
          ? redacted : scrub(descriptor.value, depth + 1);
      }
      return out;
    } catch { return redacted; }
    finally { path.delete(value); }
  }
  return args.map((value) => {
    try { return scrub(value, 0); } catch { return redacted; }
  });
}


export const captured = new AsyncLocalStorage();
export function captureLog(level, args, limit, chars = 2048) {
 const msg = consoleArgs(args).map(a => typeof a === 'string' ? a : safeJSON(a)).join(' ').slice(0, chars);
 const sink = captured.getStore();
 if (sink && sink.length < limit) sink.push(level === 'info' ? msg : level + ': ' + msg);
 return msg;
}

// The host appends this non-secret argument after the runner's own arguments.
const tempArg = process.argv.find(a => a.startsWith('--zeroauthy-runner-temp='));
if (tempArg) Object.defineProperty(os, 'tmpdir', {
 value: () => tempArg.slice('--zeroauthy-runner-temp='.length), writable: false, configurable: false,
});
