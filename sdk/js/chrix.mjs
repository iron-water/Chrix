// SPDX-License-Identifier: GPL-2.0-or-later
// Zero-dependency Node SDK for Chrix. The primary client speaks Machine API v1
// to the chrixd named pipe (no child process, npm package or remote service);
// Runtime/Session are the legacy facade migrated onto the same client. The
// Wasm portable backend lives in portable.mjs and is never a fallback here.
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readdir, readFile, realpath } from 'node:fs/promises';
import net from 'node:net';
import { join, resolve } from 'node:path';

export const MACHINE_PROTOCOL_MAJOR = 1;
const MAX_FRAME_BYTES = 262144;
const MIN_FRAME_BYTES = 1;
const PIPE_NAME = /^[^/\\\u0000-\u001f\u007f]{1,256}(?![\s\S])/;

const check = (ok, why) => { if (!ok) throw new Error(why); };
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const hash = x => createHash('sha256').update(x).digest('hex');
const abortError = () => Object.assign(new Error('Chrix operation cancelled'), { name: 'AbortError' });
export const isAbortError = e => e?.name === 'AbortError';

const toBuffer = (data, what = 'data') => {
  if (typeof data === 'string') return Buffer.from(data, 'utf8');
  if (data instanceof Uint8Array) return Buffer.from(data);
  throw new TypeError(`${what} must be a string, Buffer or Uint8Array`);
};
const pick = (source, keys) => {
  const out = {};
  for (const key of keys) if (source[key] !== undefined) out[key] = source[key];
  return out;
};
const withExpected = (params, expectedId) => {
  if (expectedId !== undefined && expectedId !== null) params.expectedId = expectedId;
  return params;
};
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** JSON-RPC 2.0 error reported by chrixd (code is one of the Machine API error codes). */
export class MachineError extends Error {
  constructor(code, message, data, method) {
    super(message || `Chrix Machine API error ${code}`);
    this.name = 'MachineError';
    this.code = code;
    this.data = data;
    this.method = method;
  }
}
export const isMachineError = (e, code) => e instanceof MachineError && (code === undefined || e.code === code);

// ---------------------------------------------------------------------------
// Named-pipe naming (board ruling: default chrix-<SID>; CHRIX_PIPE override;
// non-empty CHRIX_HOME appends -<sha256(uppercase absolute root, no trailing
// slash, UTF-8) first 16 lowercase hex>; CLI and SDK must derive it the same).
// ---------------------------------------------------------------------------

let sidCache = '';
export function currentUserSid() {
  if (process.platform !== 'win32') throw new Error('the chrixd named-pipe SDK requires Windows');
  if (sidCache) return sidCache;
  let out;
  try {
    out = execFileSync('whoami', ['/user', '/fo', 'csv', '/nh'], {
      encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch (e) {
    throw new Error('cannot resolve the current user SID (whoami failed); pass pipeName or set CHRIX_PIPE');
  }
  const row = out.trim().split(/\r?\n/)[0] ?? '';
  const match = /"(S-1-[0-9-]+)"/.exec(row) ?? /(S-1-[0-9-]+)/.exec(row);
  check(match && /^S-1-[0-9-]+$/.test(match[1]), 'whoami returned no valid user SID');
  sidCache = match[1];
  return sidCache;
}

export function homePipeSuffix(home) {
  if (home === undefined || home === null || String(home).trim() === '') return '';
  const root = resolve(String(home)).replace(/[\\/]+$/, '').toUpperCase();
  return '-' + hash(Buffer.from(root, 'utf8')).slice(0, 16);
}

export function resolvePipeName({ pipeName, env = process.env, home } = {}) {
  let explicit = pipeName;
  if (explicit === undefined || explicit === null) {
    const envPipe = env?.CHRIX_PIPE;
    if (envPipe !== undefined && envPipe !== null && String(envPipe).trim() !== '') explicit = envPipe;
  }
  if (explicit !== undefined && explicit !== null) {
    const name = String(explicit).replace(/^\\\\[?.]\\pipe\\/i, '');
    check(PIPE_NAME.test(name), 'pipeName must be a bare local pipe name (1..256 chars, no path prefix or control characters)');
    return name;
  }
  const root = home ?? env?.CHRIX_HOME ?? '';
  return `chrix-${currentUserSid()}${homePipeSuffix(root)}`;
}

function pipePath(pipeName) { return `\\\\.\\pipe\\${pipeName}`; }

async function connectSocket(pipeName, timeoutMs, signal) {
  const path = pipePath(pipeName);
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (signal?.aborted) throw abortError();
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw Object.assign(new Error(`timed out connecting to ${path}`), { code: 'ETIMEDOUT' });
    try {
      return await new Promise((resolveSocket, reject) => {
        const socket = net.connect(path);
        const timer = setTimeout(() => { socket.destroy(); reject(Object.assign(new Error(`timed out connecting to ${path}`), { code: 'ETIMEDOUT' })); }, remaining);
        const onAbort = () => { clearTimeout(timer); socket.destroy(); reject(abortError()); };
        socket.once('connect', () => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); resolveSocket(socket); });
        socket.once('error', err => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); reject(err); });
        signal?.addEventListener('abort', onAbort, { once: true });
      });
    } catch (e) {
      if (isAbortError(e)) throw e;
      if (!['ENOENT', 'EBUSY', 'EAGAIN'].includes(e.code) || Date.now() >= deadline) {
        throw Object.assign(new Error(`cannot connect to Chrix pipe ${path}: ${e.message}`), { code: e.code, cause: e });
      }
      await sleep(20);
    }
  }
}

function encodeFrame(message) {
  const payload = Buffer.from(JSON.stringify(message), 'utf8');
  check(payload.length >= MIN_FRAME_BYTES && payload.length <= MAX_FRAME_BYTES,
    `control frame must be 1..${MAX_FRAME_BYTES} UTF-8 bytes (got ${payload.length})`);
  const frame = Buffer.allocUnsafe(4 + payload.length);
  frame.writeUInt32LE(payload.length, 0);
  payload.copy(frame, 4);
  return frame;
}

// ---------------------------------------------------------------------------
// Raw single-use stream (stream.open -> {streamId, pipeName} -> connect first)
// ---------------------------------------------------------------------------

export class MachineStream {
  #socket; #chunks = []; #waiters = []; #ended = false; #error = null; #reading = false;

  constructor(client, streamId, pipeName, direction, socket) {
    this.client = client;
    this.streamId = streamId;
    this.pipeName = pipeName;
    this.direction = direction;
    this.destroyed = false;
    this.#socket = socket;
    socket.on('error', err => { this.#error ??= err; this.#wake(); });
    socket.on('close', () => { this.#ended = true; this.#wake(); });
    if (direction === 'download') {
      socket.on('data', chunk => { this.#chunks.push(chunk); this.#wake(); });
      socket.on('end', () => { this.#ended = true; this.#wake(); });
    }
  }

  #wake() { const waiters = this.#waiters; this.#waiters = []; for (const fn of waiters) fn(); }

  /** Upload: write raw bytes. Download: TypeError. */
  write(chunk) {
    if (this.direction !== 'upload') return Promise.reject(new TypeError('only an upload stream accepts writes'));
    if (this.destroyed) return Promise.reject(this.#error ?? new Error('upload stream is closed'));
    const bytes = toBuffer(chunk);
    if (bytes.length === 0) return Promise.resolve();
    return new Promise((resolveWrite, reject) => {
      this.#socket.write(bytes, err => err ? reject(err) : resolveWrite());
    });
  }

  /** Upload: close the write side (client EOF ends the upload, even for empty input). */
  end() {
    if (this.direction !== 'upload') return Promise.reject(new TypeError('only an upload stream can be ended'));
    if (this.destroyed || this.#ended || this.#socket.destroyed) return Promise.resolve();
    return new Promise(resolveEnd => {
      let done = false;
      const finish = () => { if (!done) { done = true; resolveEnd(); } };
      this.#socket.once('finish', finish);
      this.#socket.once('close', finish);
      this.#socket.once('error', finish);
      this.#socket.end();
    });
  }

  /** Download: iterate raw chunks until server EOF. */
  async *chunks() {
    if (this.direction !== 'download') throw new TypeError('only a download stream can be read');
    if (this.#reading) throw new Error('download stream already has a consumer');
    this.#reading = true;
    try {
      for (;;) {
        if (this.#chunks.length > 0) { yield this.#chunks.shift(); continue; }
        if (this.#error) throw this.#error;
        if (this.#ended || this.destroyed) return;
        await new Promise(resolveWait => this.#waiters.push(resolveWait));
      }
    } finally { this.#reading = false; }
  }

  /** Download: collect everything until server EOF into one Buffer. */
  async readAll() {
    const parts = [];
    for await (const chunk of this.chunks()) parts.push(chunk);
    return Buffer.concat(parts);
  }

  destroy() {
    if (this.destroyed) return;
    this.destroyed = true;
    if (!this.#ended) this.#error ??= new Error('stream destroyed');
    try { this.#socket.destroy(); } catch {}
    this.#wake();
  }
}

// ---------------------------------------------------------------------------
// Machine API v1 client
// ---------------------------------------------------------------------------

export class MachineClient {
  #socket; #buffer = Buffer.alloc(0); #pending = new Map(); #seq = 0; #closed = false;
  #notifications = new Set(); #closeHandlers = new Set();
  #capabilities = Object.freeze([]); #major = null;

  /**
   * Connect to chrixd and perform the version/capability handshake.
   * options: {pipeName?, env?, home?, timeout?, signal?, initialize?}
   */
  static async connect(options = {}) {
    const { pipeName, env = process.env, home, timeout = 15000, signal, initialize = true } = options;
    const name = resolvePipeName({ pipeName, env, home });
    const socket = await connectSocket(name, timeout, signal);
    const client = new MachineClient(name, socket);
    if (initialize) {
      try { await client.initialize({ major: MACHINE_PROTOCOL_MAJOR }, { timeout, signal }); }
      catch (e) { await client.close(); throw e; }
    }
    return client;
  }

  constructor(pipeName, socket) {
    this.pipeName = pipeName;
    this.#socket = socket;
    socket.on('data', chunk => this.#onData(chunk));
    socket.on('error', err => this.#fail(err));
    socket.on('close', () => this.#fail(new Error('chrix control connection closed')));
  }

  #onData(chunk) {
    this.#buffer = this.#buffer.length === 0 ? chunk : Buffer.concat([this.#buffer, chunk]);
    for (;;) {
      if (this.#buffer.length < 4) return;
      const length = this.#buffer.readUInt32LE(0);
      if (length < MIN_FRAME_BYTES || length > MAX_FRAME_BYTES) {
        this.#fail(new Error(`invalid control frame length ${length}`));
        return;
      }
      if (this.#buffer.length < 4 + length) return;
      const payload = this.#buffer.subarray(4, 4 + length);
      this.#buffer = this.#buffer.subarray(4 + length);
      let message;
      try { message = JSON.parse(payload.toString('utf8')); }
      catch { this.#fail(new Error('chrix control pipe delivered invalid JSON')); return; }
      this.#dispatch(message);
    }
  }

  #dispatch(message) {
    if (!isObject(message)) return;
    if (message.id !== undefined && ('result' in message || 'error' in message)) {
      const pending = this.#pending.get(message.id);
      if (!pending) return; // reply to a call that was already settled or locally abandoned
      this.#pending.delete(message.id);
      if (message.error) {
        const { code, message: text, data } = message.error;
        pending.reject(new MachineError(code, text, data, pending.method));
      } else pending.resolve(message.result);
      return;
    }
    if (message.id === undefined && typeof message.method === 'string') {
      for (const handler of [...this.#notifications]) {
        try { handler(message.method, message.params); } catch {}
      }
    }
  }

  #fail(error) {
    if (this.#closed) return;
    this.#closed = true;
    const pending = [...this.#pending.values()];
    this.#pending.clear();
    for (const entry of pending) entry.reject(error);
    try { this.#socket.destroy(); } catch {}
    for (const handler of [...this.#closeHandlers]) {
      try { handler(error); } catch {}
    }
  }

  get closed() { return this.#closed; }
  get major() { return this.#major; }
  get capabilities() { return this.#capabilities; }
  supports(capability) { return this.#capabilities.includes(capability); }
  require(capability) {
    if (!this.supports(capability)) {
      throw new MachineError(-32003, `capability ${capability} is not declared by this chrixd`, { missing: [capability] });
    }
  }

  /** Handshake: initialize {major:1} -> {major:1, capabilities}. */
  async initialize(params = { major: MACHINE_PROTOCOL_MAJOR }, options = {}) {
    if (!isObject(params) || !Number.isInteger(params.major)) throw new TypeError('initialize params must be {major:int}');
    const result = await this.call('initialize', { major: params.major }, options);
    if (!isObject(result) || !Number.isInteger(result.major) || !Array.isArray(result.capabilities)
      || result.capabilities.some(c => typeof c !== 'string' || c.length === 0)) {
      throw new MachineError(-32603, 'invalid initialize result from chrixd', undefined, 'initialize');
    }
    if (result.major !== MACHINE_PROTOCOL_MAJOR) {
      throw new MachineError(-32002, `unsupported Machine API major ${result.major}`, { supported: [MACHINE_PROTOCOL_MAJOR] }, 'initialize');
    }
    this.#major = result.major;
    this.#capabilities = Object.freeze([...new Set(result.capabilities)]);
    return { major: result.major, capabilities: [...this.#capabilities] };
  }

  /** Raw JSON-RPC call. Params must be a by-name object; batch is not accepted. */
  call(method, params, { signal, timeout, id } = {}) {
    if (typeof method !== 'string' || method.length === 0) return Promise.reject(new TypeError('method must be a non-empty string'));
    if (this.#closed) return Promise.reject(new Error('chrix control connection is closed'));
    if (signal?.aborted) return Promise.reject(abortError());
    if (params !== undefined && !isObject(params)) return Promise.reject(new TypeError('params must be a by-name object'));
    const requestId = id ?? ++this.#seq;
    if (this.#pending.has(requestId)) return Promise.reject(new Error(`request id ${requestId} is already in flight`));
    const message = { jsonrpc: '2.0', id: requestId, method };
    if (params !== undefined) message.params = params;
    let frame;
    try { frame = encodeFrame(message); } catch (e) { return Promise.reject(e); }
    return new Promise((resolveCall, rejectCall) => {
      let timer = null, onAbort = null;
      const settle = () => {
        if (timer) clearTimeout(timer);
        if (onAbort) signal.removeEventListener('abort', onAbort);
      };
      const entry = {
        method,
        resolve: value => { settle(); resolveCall(value); },
        reject: error => { settle(); rejectCall(error); },
      };
      if (timeout) {
        timer = setTimeout(() => {
          if (this.#pending.get(requestId) !== entry) return;
          this.#pending.delete(requestId);
          entry.reject(Object.assign(new Error(`chrix ${method} timed out after ${timeout} ms`), { name: 'TimeoutError', code: 'ETIMEDOUT' }));
        }, timeout);
      }
      if (signal) {
        onAbort = () => {
          if (this.#pending.get(requestId) !== entry) return;
          this.#pending.delete(requestId);
          entry.reject(abortError());
        };
        signal.addEventListener('abort', onAbort, { once: true });
      }
      this.#pending.set(requestId, entry);
      try {
        this.#socket.write(frame, err => {
          if (!err) return;
          const current = this.#pending.get(requestId);
          if (current === entry) { this.#pending.delete(requestId); entry.reject(err); }
        });
      } catch (e) {
        this.#pending.delete(requestId);
        entry.reject(e);
      }
    });
  }

  onNotification(handler) {
    if (typeof handler !== 'function') throw new TypeError('notification handler must be a function');
    this.#notifications.add(handler);
    return () => this.#notifications.delete(handler);
  }

  /** Subscribe to events.item notifications: handler(subscriptionId, item). */
  onEvent(handler) {
    if (typeof handler !== 'function') throw new TypeError('event handler must be a function');
    return this.onNotification((method, params) => {
      if (method === 'events.item' && isObject(params)) handler(params.subscriptionId, params.item);
    });
  }

  onClose(handler) {
    if (typeof handler !== 'function') throw new TypeError('close handler must be a function');
    this.#closeHandlers.add(handler);
    return () => this.#closeHandlers.delete(handler);
  }

  async close() { this.#fail(new Error('chrix control connection closed by client')); }
  [Symbol.asyncDispose]() { return this.close(); }

  // -- raw streams ----------------------------------------------------------

  async openStream(direction, { signal, connectTimeout = 15000 } = {}) {
    if (direction !== 'upload' && direction !== 'download') throw new TypeError("stream direction must be 'upload' or 'download'");
    if (signal?.aborted) throw abortError();
    const opened = await this.call('stream.open', { direction }, { signal });
    if (!isObject(opened) || typeof opened.streamId !== 'string' || opened.streamId.length === 0
      || typeof opened.pipeName !== 'string' || !PIPE_NAME.test(opened.pipeName)) {
      throw new MachineError(-32603, 'invalid stream.open result from chrixd', undefined, 'stream.open');
    }
    try {
      const socket = await connectSocket(opened.pipeName, connectTimeout, signal);
      return new MachineStream(this, opened.streamId, opened.pipeName, direction, socket);
    } catch (e) {
      // The reservation exists but was never connected: release it best-effort.
      await this.call('stream.close', { streamId: opened.streamId }).catch(() => {});
      throw e;
    }
  }

  get stream() {
    const client = this;
    return {
      open: (direction, options) => client.openStream(direction, options),
      close: streamId => client.call('stream.close', { streamId }),
    };
  }

  // -- machine.* ------------------------------------------------------------

  get machine() {
    const client = this;
    return {
      create: params => {
        check(isObject(params) && typeof params.name === 'string', 'machine.create requires a {name} object');
        if (params.arch === 'arm64') client.require('arch.arm64');
        if (params.live === true) client.require('liveFork');
        return client.call('machine.create', pick(params, ['name', 'arch', 'cpus', 'ramMiB', 'image', 'live']));
      },
      list: () => client.call('machine.list', {}),
      get: (name, { expectedId, signal } = {}) => client.call('machine.get', withExpected({ name }, expectedId), { signal }),
      configure: params => {
        check(isObject(params) && typeof params.name === 'string', 'machine.configure requires a {name} object');
        if (params.live === true) client.require('liveFork');
        if (params.expectedRevision !== undefined) client.require('machineRevision');
        return client.call('machine.configure', pick(params, ['name', 'cpus', 'ramMiB', 'live', 'expectedRevision', 'expectedId']));
      },
      start: (name, { expectedId, signal } = {}) => client.call('machine.start', withExpected({ name }, expectedId), { signal }),
      stop: (name, { expectedId, signal } = {}) => client.call('machine.stop', withExpected({ name }, expectedId), { signal }),
      delete: (name, { expectedId, signal } = {}) => client.call('machine.delete', withExpected({ name }, expectedId), { signal }),
    };
  }

  // -- exec.* ---------------------------------------------------------------

  get exec() {
    const client = this;
    return {
      run: (name, argv, options = {}) => client.#runWithStreams('exec.run', name, argv, options, {}),
      shell: async (name, command, options = {}) => {
        check(typeof command === 'string' && command.length > 0, 'command must be a non-empty string');
        const result = await client.#runWithStreams('exec.run', name, ['/bin/sh', '-c', command], options, {});
        return { exit: result.exit, output: Buffer.concat([result.stdout, result.stderr]).toString('utf8'), stdout: result.stdout, stderr: result.stderr };
      },
      spawn: (name, argv, options = {}) => client.#spawnExec(name, argv, options),
      wait: (name, executionId, { timeoutMs, expectedId, signal } = {}) => {
        client.require('execAsync');
        const params = { name, executionId };
        if (timeoutMs !== undefined) params.timeoutMs = timeoutMs;
        return client.call('exec.wait', withExpected(params, expectedId), { signal });
      },
      cancel: (name, executionId, { expectedId, signal } = {}) =>
        client.call('exec.cancel', withExpected({ name, executionId }, expectedId), { signal }),
      signal: (name, executionId, signum, { expectedId, signal } = {}) => {
        client.require('execAsync');
        return client.call('exec.signal', withExpected({ name, executionId, signal: signum }, expectedId), { signal });
      },
    };
  }

  #baseExecParams(name, argv, opts, extra) {
    check(typeof name === 'string' && name.length > 0, 'machine name is required');
    let params;
    if (argv !== null) {
      check(Array.isArray(argv) && argv.length >= 1, 'argv must contain at least the program');
      check(argv.every(a => typeof a === 'string' && !a.includes('\0')), 'argv entries must be strings without NUL');
      check(argv[0].length > 0, 'argv[0] must be nonempty');
      params = { name, argv: argv.slice() };
    } else {
      params = { name };
    }
    if (opts.cwd !== undefined) params.cwd = opts.cwd;
    if (opts.timeoutMs !== undefined) params.timeoutMs = opts.timeoutMs;
    if (opts.taskId !== undefined) params.taskId = opts.taskId;
    if (opts.expectedId !== undefined) params.expectedId = opts.expectedId;
    if (extra.sessionId !== undefined) params.sessionId = extra.sessionId;
    if (extra.command !== undefined) params.command = extra.command;
    if (extra.persistentShell !== undefined) params.persistentShell = extra.persistentShell;
    if (extra.abi !== undefined) params.abi = extra.abi;
    return params;
  }

  async #runWithStreams(method, name, argv, opts, extra, streamOptions = {}) {
    const { stdin, signal } = opts;
    const captureStderr = streamOptions.captureStderr !== false;
    if (signal?.aborted) throw abortError();
    const executionId = opts.executionId ?? `x-${randomBytes(12).toString('hex')}`;
    const params = this.#baseExecParams(name, argv, opts, extra);
    params.executionId = executionId;
    const stdinBytes = stdin === undefined ? null : toBuffer(stdin, 'stdin');
    const opened = [];
    let aborted = false, settled = false, graceTimer = null, auxTimer = null, resolveGrace;
    const grace = new Promise(r => { resolveGrace = r; });
    const triggerCancel = () => {
      const cancelParams = { name, executionId };
      if (opts.expectedId !== undefined) cancelParams.expectedId = opts.expectedId;
      // Same control connection first; a single-threaded control loop cannot
      // read it while it is blocked inside the run, so a second connection is
      // opened shortly after as a fallback (executionId is instance-scoped).
      this.call('exec.cancel', cancelParams, { timeout: 5000 }).catch(() => {});
      auxTimer = setTimeout(() => {
        if (settled) return;
        (async () => {
          let aux;
          try {
            aux = await MachineClient.connect({ pipeName: this.pipeName, timeout: 5000 });
            await aux.call('exec.cancel', cancelParams, { timeout: 5000 });
          } catch {} finally { await aux?.close().catch(() => {}); }
        })();
      }, 300);
      auxTimer.unref?.();
      graceTimer = setTimeout(() => resolveGrace({ __cancelTimeout: true }), 12000);
      graceTimer.unref?.();
    };
    const onAbort = () => { if (settled) return; aborted = true; triggerCancel(); };
    const cleanup = () => {
      settled = true;
      if (graceTimer) clearTimeout(graceTimer);
      if (auxTimer) clearTimeout(auxTimer);
      signal?.removeEventListener('abort', onAbort);
    };
    try {
      const stdinStream = stdinBytes === null ? null : await this.openStream('upload', { signal });
      if (stdinStream) opened.push(stdinStream);
      const stdoutStream = await this.openStream('download', { signal });
      opened.push(stdoutStream);
      const stderrStream = captureStderr ? await this.openStream('download', { signal }) : null;
      if (stderrStream) opened.push(stderrStream);
      if (signal?.aborted) throw abortError();
      const outTask = stdoutStream.readAll(); outTask.catch(() => {});
      const errTask = stderrStream ? stderrStream.readAll() : Promise.resolve(Buffer.alloc(0));
      errTask.catch(() => {});
      if (stdinStream) {
        params.stdin = stdinStream.streamId;
        const writeTask = (async () => { await stdinStream.write(stdinBytes); await stdinStream.end(); })();
        writeTask.catch(() => {});
      }
      params.stdout = stdoutStream.streamId;
      if (stderrStream) params.stderr = stderrStream.streamId;
      if (signal) signal.addEventListener('abort', onAbort, { once: true });
      const runPromise = this.call(method, params);
      runPromise.catch(() => {});
      const outcome = await Promise.race([runPromise, grace]);
      cleanup();
      if (outcome && outcome.__cancelTimeout) {
        for (const stream of opened) stream.destroy();
        throw abortError();
      }
      const [stdout, stderr] = await Promise.all([outTask, errTask]);
      if (aborted) {
        const error = abortError();
        error.exitCode = outcome.exit;
        throw error;
      }
      const result = { exit: outcome.exit, stdout, stderr, executionId };
      if (outcome.elapsedMs !== undefined) result.elapsedMs = outcome.elapsedMs;
      return result;
    } catch (e) {
      cleanup();
      for (const stream of opened) stream.destroy();
      throw e;
    }
  }

  async #spawnExec(name, argv, { cwd, timeoutMs, executionId, stdin, expectedId, taskId, signal } = {}) {
    this.require('execAsync');
    if (signal?.aborted) throw abortError();
    const params = this.#baseExecParams(name, argv, { cwd, timeoutMs, expectedId, taskId }, {});
    const execId = executionId ?? `x-${randomBytes(12).toString('hex')}`;
    params.executionId = execId;
    const stdinBytes = stdin === undefined ? null : toBuffer(stdin, 'stdin');
    let stdinStream = null, stdoutStream = null, stderrStream = null;
    const destroy = () => { stdinStream?.destroy(); stdoutStream?.destroy(); stderrStream?.destroy(); };
    try {
      if (stdinBytes !== null) stdinStream = await this.openStream('upload', { signal });
      stdoutStream = await this.openStream('download', { signal });
      stderrStream = await this.openStream('download', { signal });
      if (signal?.aborted) throw abortError();
      if (stdinStream) params.stdin = stdinStream.streamId;
      params.stdout = stdoutStream.streamId;
      params.stderr = stderrStream.streamId;
      const outTask = stdoutStream.readAll(); outTask.catch(() => {});
      const errTask = stderrStream.readAll(); errTask.catch(() => {});
      if (stdinStream) {
        const writeTask = (async () => { await stdinStream.write(stdinBytes); await stdinStream.end(); })();
        writeTask.catch(() => {});
      }
      const cancelParams = withExpected({ name, executionId: execId }, expectedId);
      const onAbort = () => { this.call('exec.cancel', cancelParams, { timeout: 5000 }).catch(() => {}); };
      if (signal) signal.addEventListener('abort', onAbort, { once: true });
      let started;
      try { started = await this.call('exec.spawn', params, { signal }); }
      catch (e) { signal?.removeEventListener('abort', onAbort); throw e; }
      if (!isObject(started) || typeof started.executionId !== 'string') {
        signal?.removeEventListener('abort', onAbort);
        throw new MachineError(-32603, 'invalid exec.spawn result from chrixd', undefined, 'exec.spawn');
      }
      return {
        name,
        executionId: started.executionId,
        stdin: stdinStream,
        stdout: stdoutStream,
        stderr: stderrStream,
        wait: ({ timeoutMs: waitMs, signal: waitSignal } = {}) => {
          this.require('execAsync');
          const waitParams = { name, executionId: started.executionId };
          if (waitMs !== undefined) waitParams.timeoutMs = waitMs;
          return this.call('exec.wait', withExpected(waitParams, expectedId), { signal: waitSignal });
        },
        signal: signum => { this.require('execAsync'); return this.call('exec.signal', withExpected({ name, executionId: started.executionId, signal: signum }, expectedId)); },
        cancel: () => this.call('exec.cancel', cancelParams),
        output: async () => ({ stdout: await outTask, stderr: await errTask }),
        close: destroy,
      };
    } catch (e) { destroy(); throw e; }
  }

  // -- fs.* -----------------------------------------------------------------

  get fs() {
    const client = this;
    return {
      stat: (name, path, { expectedId, signal } = {}) => {
        client.require('guestFs');
        return client.call('fs.stat', withExpected({ name, path }, expectedId), { signal });
      },
      list: (name, path, { cursor, limit, expectedId, signal } = {}) => {
        client.require('guestFs');
        return client.call('fs.list', withExpected(pick({ name, path, cursor, limit }, ['name', 'path', 'cursor', 'limit']), expectedId), { signal });
      },
      read: async (name, path, { offsetBytes, lengthBytes, expectedId, signal } = {}) => {
        client.require('guestFs');
        if (signal?.aborted) throw abortError();
        const stream = await client.openStream('download', { signal });
        try {
          const params = withExpected(pick({ name, path, offsetBytes, lengthBytes }, ['name', 'path', 'offsetBytes', 'lengthBytes']), expectedId);
          params.streamId = stream.streamId;
          const dataTask = stream.readAll(); dataTask.catch(() => {});
          const result = await client.call('fs.read', params, { signal });
          const data = await dataTask;
          if (data.length !== result.bytesRead) {
            throw new MachineError(-32603, `fs.read reported ${result.bytesRead} bytes but the stream delivered ${data.length}`, undefined, 'fs.read');
          }
          return data;
        } catch (e) { stream.destroy(); throw e; }
        finally { stream.destroy(); }
      },
      write: async (name, path, data, { overwrite, expectedBytes, expectedId, signal } = {}) => {
        client.require('guestFs');
        if (signal?.aborted) throw abortError();
        const bytes = toBuffer(data);
        const stream = await client.openStream('upload', { signal });
        try {
          const params = withExpected(pick({ name, path, overwrite, expectedBytes }, ['name', 'path', 'overwrite', 'expectedBytes']), expectedId);
          params.streamId = stream.streamId;
          const writeTask = (async () => { await stream.write(bytes); await stream.end(); })();
          writeTask.catch(() => {});
          const result = await client.call('fs.write', params, { signal });
          await writeTask.catch(() => {});
          if (result.bytesWritten !== bytes.length) {
            throw new MachineError(-32603, `fs.write reported ${result.bytesWritten} bytes but ${bytes.length} were sent`, undefined, 'fs.write');
          }
          return result;
        } catch (e) { stream.destroy(); throw e; }
        finally { stream.destroy(); }
      },
    };
  }

  // -- guest.fetch ----------------------------------------------------------

  get guest() {
    const client = this;
    return {
      fetch: async (name, { port, path = '/', method = 'GET', body, timeoutMs, expectedId, signal } = {}) => {
        client.require('guestFetch');
        check(Number.isInteger(port) && port >= 1 && port <= 65535, 'port must be 1..65535');
        const verb = String(method).toUpperCase();
        check(['GET', 'HEAD', 'POST', 'PUT', 'DELETE'].includes(verb), 'method must be GET, HEAD, POST, PUT or DELETE');
        if (signal?.aborted) throw abortError();
        const hasBody = body !== undefined && body !== null;
        if (hasBody && !['POST', 'PUT', 'DELETE'].includes(verb)) throw new TypeError('a request body requires POST, PUT or DELETE');
        const bytes = hasBody ? toBuffer(body, 'body') : null;
        const opened = [];
        try {
          const stdinStream = bytes === null ? null : await client.openStream('upload', { signal });
          if (stdinStream) opened.push(stdinStream);
          const stdoutStream = await client.openStream('download', { signal });
          opened.push(stdoutStream);
          if (signal?.aborted) throw abortError();
          const params = pick({ name, port, path, timeoutMs }, ['name', 'port', 'path', 'timeoutMs']);
          params.method = verb;
          if (stdinStream) {
            params.stdin = stdinStream.streamId;
            const writeTask = (async () => { await stdinStream.write(bytes); await stdinStream.end(); })();
            writeTask.catch(() => {});
          }
          params.stdout = stdoutStream.streamId;
          withExpected(params, expectedId);
          const bodyTask = stdoutStream.readAll(); bodyTask.catch(() => {});
          const result = await client.call('guest.fetch', params, { signal });
          const responseBody = await bodyTask;
          if (responseBody.length !== result.bodyBytes) {
            throw new MachineError(-32603, `guest.fetch reported ${result.bodyBytes} body bytes but the stream delivered ${responseBody.length}`, undefined, 'guest.fetch');
          }
          return {
            status: result.status, statusText: result.statusText, headers: result.headers,
            body: responseBody, bytes: result.bodyBytes,
            text: () => responseBody.toString('utf8'),
            json: () => JSON.parse(responseBody.toString('utf8')),
          };
        } catch (e) { for (const stream of opened) stream.destroy(); throw e; }
        finally { for (const stream of opened) stream.destroy(); }
      },
    };
  }

  // -- snapshot.* -----------------------------------------------------------

  get snapshot() {
    const client = this;
    return {
      checkpoint: (name, tag, { kind, expectedId, signal } = {}) => {
        client.require('snapshots');
        if (kind === 'live') client.require('liveFork');
        return client.call('snapshot.checkpoint', withExpected(pick({ name, tag, kind }, ['name', 'tag', 'kind']), expectedId), { signal });
      },
      list: (name, { cursor, limit, expectedId, signal } = {}) => {
        client.require('snapshots');
        return client.call('snapshot.list', withExpected(pick({ name, cursor, limit }, ['name', 'cursor', 'limit']), expectedId), { signal });
      },
      fork: (name, target, { tag, kind, expectedId, signal } = {}) => {
        client.require('snapshots');
        if (kind === 'live') client.require('liveFork');
        return client.call('snapshot.fork', withExpected(pick({ name, target, tag, kind }, ['name', 'target', 'tag', 'kind']), expectedId), { signal });
      },
      restore: (name, tag, target, { onPortConflict, expectedId, signal } = {}) => {
        client.require('snapshots');
        return client.call('snapshot.restore', withExpected(pick({ name, tag, target, onPortConflict }, ['name', 'tag', 'target', 'onPortConflict']), expectedId), { signal });
      },
      drop: (name, tag, { expectedId, signal } = {}) => {
        client.require('snapshots');
        return client.call('snapshot.drop', withExpected({ name, tag }, expectedId), { signal });
      },
      tree: (name, { cursor, limit, expectedId, signal } = {}) => {
        client.require('snapshots');
        return client.call('snapshot.tree', withExpected(pick({ name, cursor, limit }, ['name', 'cursor', 'limit']), expectedId), { signal });
      },
    };
  }

  // -- shm.* ----------------------------------------------------------------

  get shm() {
    const client = this;
    return {
      list: (name, { expectedId, signal } = {}) => {
        client.require('shm');
        return client.call('shm.list', withExpected({ name }, expectedId), { signal });
      },
      create: (name, region, sizeBytes, { writable, expectedId, signal } = {}) => {
        client.require('shm');
        return client.call('shm.create', withExpected(pick({ name, region, sizeBytes, writable }, ['name', 'region', 'sizeBytes', 'writable']), expectedId), { signal });
      },
      stat: (name, region, { expectedId, signal } = {}) => {
        client.require('shm');
        return client.call('shm.stat', withExpected({ name, region }, expectedId), { signal });
      },
      close: (name, region, { expectedId, signal } = {}) => {
        client.require('shm');
        return client.call('shm.close', withExpected({ name, region }, expectedId), { signal });
      },
      read: async (name, region, offsetBytes, lengthBytes, { expectedId, signal } = {}) => {
        client.require('shm');
        if (signal?.aborted) throw abortError();
        const stream = await client.openStream('download', { signal });
        try {
          const params = withExpected({ name, region, offsetBytes, lengthBytes }, expectedId);
          params.streamId = stream.streamId;
          const dataTask = stream.readAll(); dataTask.catch(() => {});
          const result = await client.call('shm.read', params, { signal });
          const data = await dataTask;
          if (data.length !== result.bytesRead) {
            throw new MachineError(-32603, `shm.read reported ${result.bytesRead} bytes but the stream delivered ${data.length}`, undefined, 'shm.read');
          }
          return { data, bytesRead: result.bytesRead, generation: result.generation };
        } catch (e) { stream.destroy(); throw e; }
        finally { stream.destroy(); }
      },
      write: async (name, region, offsetBytes, data, { expectedId, signal } = {}) => {
        client.require('shm');
        if (signal?.aborted) throw abortError();
        const bytes = toBuffer(data);
        const stream = await client.openStream('upload', { signal });
        try {
          const params = withExpected({ name, region, offsetBytes, lengthBytes: bytes.length }, expectedId);
          params.streamId = stream.streamId;
          const writeTask = (async () => { await stream.write(bytes); await stream.end(); })();
          writeTask.catch(() => {});
          const result = await client.call('shm.write', params, { signal });
          await writeTask.catch(() => {});
          if (result.bytesWritten !== bytes.length) {
            throw new MachineError(-32603, `shm.write reported ${result.bytesWritten} bytes but ${bytes.length} were sent`, undefined, 'shm.write');
          }
          return { bytesWritten: result.bytesWritten, generation: result.generation };
        } catch (e) { stream.destroy(); throw e; }
        finally { stream.destroy(); }
      },
    };
  }

  // -- session.* ------------------------------------------------------------

  get session() {
    const client = this;
    return {
      open: (name, { persistentShell, expectedId, signal } = {}) => {
        client.require('execSessions');
        return client.call('session.open', withExpected(pick({ name, persistentShell }, ['name', 'persistentShell']), expectedId), { signal });
      },
      status: (name, sessionId, { expectedId, signal, timeout } = {}) => {
        client.require('execSessions');
        return client.call('session.status', withExpected({ name, sessionId }, expectedId), { signal, timeout });
      },
      close: (name, sessionId, { expectedId, signal } = {}) => {
        client.require('execSessions');
        return client.call('session.close', withExpected({ name, sessionId }, expectedId), { signal });
      },
      exec: (name, sessionId, command, options = {}) => {
        client.require('execSessions');
        check(typeof command === 'string' && command.length > 0 && !command.includes('\0'), 'command must be a non-empty string without NUL');
        // session.exec is guest shell text: a persistent shell returns one combined
        // stdout text channel, so stderr is only requested when the caller opts in
        // (one-shot execution, e.g. persistentShell:false, keeps separate stderr).
        return client.#runWithStreams('session.exec', name, null, options, {
          sessionId, command, persistentShell: options.persistentShell,
        }, { captureStderr: options.stderr === true });
      },
      run: (name, sessionId, argv, options = {}) => {
        client.require('execSessions');
        return client.#runWithStreams('session.run', name, argv, options, { sessionId, abi: options.abi });
      },
    };
  }

  // -- pty.* ----------------------------------------------------------------

  get pty() {
    const client = this;
    return {
      open: (name, options = {}) => client.#openPty(name, options),
      resize: (name, ptyId, cols, rows, { expectedId, signal } = {}) => {
        client.require('pty');
        return client.call('pty.resize', withExpected({ name, ptyId, cols, rows }, expectedId), { signal });
      },
      close: (name, ptyId, { expectedId, signal } = {}) => {
        client.require('pty');
        return client.call('pty.close', withExpected({ name, ptyId }, expectedId), { signal });
      },
    };
  }

  async #openPty(name, { argv, cwd, timeoutMs, taskId, cols = 80, rows = 24, expectedId, signal } = {}) {
    this.require('pty');
    if (signal?.aborted) throw abortError();
    const stdinStream = await this.openStream('upload', { signal });
    let stdoutStream;
    try { stdoutStream = await this.openStream('download', { signal }); }
    catch (e) { stdinStream.destroy(); throw e; }
    const params = pick({ name, argv, cwd, timeoutMs, taskId, cols, rows }, ['name', 'argv', 'cwd', 'timeoutMs', 'taskId', 'cols', 'rows']);
    if (argv !== undefined) {
      check(Array.isArray(argv) && argv.length >= 1 && argv.every(a => typeof a === 'string' && !a.includes('\0')) && argv[0].length > 0, 'argv must contain a program');
    }
    params.stdin = stdinStream.streamId;
    params.stdout = stdoutStream.streamId;
    withExpected(params, expectedId);
    let opened;
    try { opened = await this.call('pty.open', params); }
    catch (e) { stdinStream.destroy(); stdoutStream.destroy(); throw e; }
    if (signal?.aborted) {
      await this.call('pty.close', withExpected({ name, ptyId: opened.ptyId }, expectedId)).catch(() => {});
      stdinStream.destroy(); stdoutStream.destroy();
      throw abortError();
    }
    const outTask = stdoutStream.readAll(); outTask.catch(() => {});
    const ptyId = opened.ptyId;
    const closeParams = withExpected({ name, ptyId }, expectedId);
    const handle = {
      name, ptyId, executionId: opened.executionId, stdin: stdinStream, stdout: stdoutStream,
      write: data => stdinStream.write(data),
      endInput: () => stdinStream.end(),
      output: () => outTask,
      resize: (nextCols, nextRows) => this.call('pty.resize', withExpected({ name, ptyId, cols: nextCols, rows: nextRows }, expectedId)),
      close: () => this.call('pty.close', closeParams),
      wait: ({ timeoutMs: waitMs, signal: waitSignal } = {}) => {
        this.require('execAsync');
        const waitParams = { name, executionId: opened.executionId };
        if (waitMs !== undefined) waitParams.timeoutMs = waitMs;
        return this.call('exec.wait', withExpected(waitParams, expectedId), { signal: waitSignal });
      },
    };
    if (signal) {
      const onAbort = () => { this.call('pty.close', closeParams).catch(() => {}); };
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
    }
    return handle;
  }

  // -- events.* / permissions.* --------------------------------------------

  get events() {
    const client = this;
    return {
      subscribe: (params = {}, { signal } = {}) => {
        client.require('events');
        return client.call('events.subscribe', pick(params, ['name', 'kinds', 'after']), { signal });
      },
      unsubscribe: (subscriptionId, { signal } = {}) => {
        client.require('events');
        return client.call('events.unsubscribe', { subscriptionId }, { signal });
      },
      query: (params = {}, { signal } = {}) => {
        client.require('events');
        return client.call('events.query', pick(params, ['name', 'kinds', 'after', 'limit']), { signal });
      },
      configure: (params, { signal } = {}) => {
        client.require('kernelEvents');
        return client.call('events.configure', pick(params, ['name', 'enabled', 'writePrefixes', 'retentionSeconds', 'expectedId']), { signal });
      },
    };
  }

  get permissions() {
    const client = this;
    return {
      get: (name, { expectedId, signal } = {}) => {
        client.require('hostPermissions');
        return client.call('permissions.get', withExpected({ name }, expectedId), { signal });
      },
      configure: (name, grants, { expectedId, signal } = {}) => {
        client.require('hostPermissions');
        return client.call('permissions.configure', withExpected({ name, grants }, expectedId), { signal });
      },
    };
  }
}

// ---------------------------------------------------------------------------
// Legacy Runtime / Session facade, migrated onto MachineClient (no child process launch)
// ---------------------------------------------------------------------------

async function verifyBundle(dir, pin) {
  check(typeof pin === 'string' && /^[0-9a-f]{64}$/i.test(pin), 'independent bundle digest required');
  const bytes = await readFile(join(dir, 'inventory.json'));
  check(hash(bytes) === pin.toLowerCase(), 'inventory digest mismatch');
  const entries = JSON.parse(bytes), seen = new Set();
  async function walk(sub = '') {
    for (const f of await readdir(join(dir, sub), { withFileTypes: true })) {
      const n = sub ? `${sub}/${f.name}` : f.name, path = join(dir, n);
      check(!f.isSymbolicLink(), 'links are not bundle inputs');
      if (f.isDirectory()) { if (n !== 'sdk/python/__pycache__') await walk(n); }
      else if (n !== 'inventory.json' && n !== 'inventory.sha256') {
        check(f.isFile() && Object.hasOwn(entries, n), `unexpected bundle entry: ${n}`);
        const h = createHash('sha256');
        for await (const buf of createReadStream(path)) h.update(buf);
        check(h.digest('hex') === entries[n], `bundle digest mismatch: ${n}`);
        seen.add(n);
      }
    }
  }
  await walk();
  check(Object.keys(entries).length === seen.size, 'incomplete bundle');
}

const legacyRemoved = name => new MachineError(-32003,
  `${name} is not available through the chrixd Machine API v1 client; use the chrix CLI or the matching client namespace`);

export class Runtime {
  /** Connect configuration for chrixd. No process is launched; the bundle is only verified when both bundle and inventorySha256 are given. */
  static async open({ bundle, home, inventorySha256, pipeName, env = process.env } = {}) {
    check(process.platform === 'win32', 'the chrixd named-pipe SDK requires Windows');
    if (bundle !== undefined || inventorySha256 !== undefined) {
      check(typeof bundle === 'string' && typeof inventorySha256 === 'string', 'bundle verification requires both bundle and inventorySha256');
      await verifyBundle(await realpath(bundle), inventorySha256);
    }
    return new Runtime(resolvePipeName({ pipeName, env, home }), env);
  }

  static async discover(options = {}) { return Runtime.open(options); }

  constructor(pipeName, env) {
    this.pipeName = pipeName;
    this.env = env;
  }

  #connect() { return MachineClient.connect({ pipeName: this.pipeName, env: this.env }); }

  async create(name, { distro = 'default', arch, ram, ramMiB, cpus, image, live } = {}) {
    const client = await this.#connect();
    try {
      const params = { name };
      if (arch) params.arch = arch;
      if (cpus != null) params.cpus = cpus;
      const mib = ramMiB ?? ram;
      if (mib != null) params.ramMiB = mib;
      const img = image ?? (distro !== 'default' ? distro : undefined);
      if (img) params.image = img;
      if (live !== undefined) params.live = live;
      await client.machine.create(params);
      return name;
    } finally { await client.close(); }
  }

  async start(name, opts = {}) {
    check(!opts?.hostCommands, 'hostCommands callbacks are not part of Machine API v1; bind an existing hostCommands grant instead');
    const client = await this.#connect();
    try {
      const machine = await client.machine.start(name);
      return makeLegacyVm(this, client, machine);
    } catch (e) { await client.close(); throw e; }
  }

  async connect(name) {
    const client = await this.#connect();
    try {
      const machine = await client.machine.get(name);
      return new Session(client, machine, { close: () => client.close() });
    } catch (e) { await client.close(); throw e; }
  }

  async list() {
    const client = await this.#connect();
    try { return (await client.machine.list()).machines; } finally { await client.close(); }
  }

  async close() {}
}

function makeLegacyVm(runtime, client, machine) {
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    try { await client.machine.stop(machine.name, { expectedId: machine.instanceId }).catch(e => { if (e?.code !== -32004) throw e; }); }
    finally { await client.close(); }
  };
  const session = new Session(client, machine, { close });
  const closeVm = async () => { session.closed = true; await close(); };
  return {
    name: machine.name,
    runtime,
    session,
    exec: (...args) => session.exec(...args),
    run: (...args) => session.run(...args),
    openSession: (...args) => session.openExecSession(...args),
    read: path => session.read(path),
    createFile: (path, data) => session.createFile(path, data),
    fetch: (...args) => session.fetch(...args),
    shm: session.shm,
    close: closeVm,
  };
}

export class Session {
  #close;
  constructor(client, machine, { close } = {}) {
    this.client = client;
    this.name = machine.name;
    this.instanceId = machine.instanceId;
    this.closed = false;
    this.#close = close ?? (() => client.close());
    const expectedId = this.instanceId;
    this.shm = {
      list: () => client.shm.list(this.name, { expectedId }),
      create: (region, size, { writable = true } = {}) => client.shm.create(this.name, region, size, { writable, expectedId }),
      stat: region => client.shm.stat(this.name, region, { expectedId }),
      read: (region, offset, length) => client.shm.read(this.name, region, offset, length, { expectedId }),
      write: (region, offset, data) => {
        const bytes = toBuffer(data);
        check(bytes.length <= 65536, 'one shm write is at most 64 KiB');
        return client.shm.write(this.name, region, offset, bytes, { expectedId });
      },
      close: region => client.shm.close(this.name, region, { expectedId }),
    };
  }

  #check() { check(!this.closed, 'session closed'); }

  async exec(command, { signal, timeout = 120 } = {}) {
    this.#check();
    check(typeof command === 'string' && command.length > 0, 'command must be a non-empty string');
    check(Number.isInteger(timeout) && timeout > 0 && timeout <= 2147483, 'timeout must be a positive number of seconds');
    const result = await this.client.exec.run(this.name, ['/bin/sh', '-c', command], {
      timeoutMs: timeout * 1000, signal, expectedId: this.instanceId,
    });
    return { code: result.exit, output: Buffer.concat([result.stdout, result.stderr]).toString('utf8') };
  }

  async run(path, args = [], { cwd = '/', stdin = Buffer.alloc(0), timeout = 120, signal, abi = 'native' } = {}) {
    this.#check();
    check(typeof path === 'string' && path.startsWith('/') && cwd.startsWith('/') && Array.isArray(args) && args.length <= 64
      && args.every(a => typeof a === 'string' && !a.includes('\0')) && stdin instanceof Uint8Array && stdin.byteLength <= 49152
      && Number.isInteger(timeout) && timeout > 0 && timeout <= 120, 'invalid program request');
    check(['native', 'amd64', 'i386'].includes(abi), 'unknown guest ABI');
    const timeoutMs = timeout * 1000;
    if (abi === 'native') {
      const result = await this.client.exec.run(this.name, [path, ...args], {
        cwd, stdin, timeoutMs, signal, expectedId: this.instanceId,
      });
      return { code: result.exit, stdout: result.stdout, stderr: result.stderr };
    }
    const opened = await this.client.session.open(this.name, { persistentShell: false, expectedId: this.instanceId });
    try {
      const result = await this.client.session.run(this.name, opened.sessionId, [path, ...args], {
        cwd, stdin, timeoutMs, abi, signal, expectedId: this.instanceId,
      });
      return { code: result.exit, stdout: result.stdout, stderr: result.stderr };
    } finally {
      await this.client.session.close(this.name, opened.sessionId, { expectedId: this.instanceId }).catch(() => {});
    }
  }

  async read(path) {
    this.#check();
    return this.client.fs.read(this.name, path, { expectedId: this.instanceId });
  }

  async createFile(path, data) {
    this.#check();
    check(data instanceof Uint8Array && data.byteLength <= 65536, 'one file frame is at most 64 KiB');
    await this.client.fs.write(this.name, path, Buffer.from(data), { overwrite: false, expectedId: this.instanceId });
  }

  async fetch(port, path = '/', { method = 'GET', body, timeout = 15, signal } = {}) {
    this.#check();
    check(Number.isInteger(port) && port >= 1 && port <= 65535, 'port must be 1..65535');
    check(Number.isInteger(timeout) && timeout >= 1 && timeout <= 30, 'timeout must be 1..30 seconds');
    const response = await this.client.guest.fetch(this.name, {
      port, path, method, body, timeoutMs: timeout * 1000, expectedId: this.instanceId, signal,
    });
    return {
      status: response.status, statusText: response.statusText, headers: response.headers, body: response.body,
      text: () => response.body.toString('utf8'),
      json: () => JSON.parse(response.body.toString('utf8')),
    };
  }

  async openExecSession({ persistentShell = true } = {}) {
    this.#check();
    this.client.require('execSessions');
    const opened = await this.client.session.open(this.name, {
      persistentShell: Boolean(persistentShell), expectedId: this.instanceId,
    });
    const sessionId = opened.sessionId;
    let closed = false;
    const close = async () => {
      if (closed) return;
      closed = true;
      await this.client.session.close(this.name, sessionId, { expectedId: this.instanceId }).catch(() => {});
    };
    return {
      sessionId,
      status: async ({ signal, timeout = 15000 } = {}) => {
        check(!closed, 'exec session closed');
        return this.client.session.status(this.name, sessionId, { expectedId: this.instanceId, signal, timeout });
      },
      exec: async (command, { cwd, timeout = 60, persistentShell: psh, signal } = {}) => {
        check(!closed, 'exec session closed');
        const result = await this.client.session.exec(this.name, sessionId, command, {
          cwd, timeoutMs: timeout * 1000, persistentShell: psh, signal, expectedId: this.instanceId,
        });
        return { code: result.exit, output: Buffer.concat([result.stdout, result.stderr]).toString('utf8'), elapsedMs: result.elapsedMs };
      },
      run: async (path, args = [], { cwd = '/', stdin = Buffer.alloc(0), timeout = 120, abi = 'native', signal } = {}) => {
        check(!closed, 'exec session closed');
        const result = await this.client.session.run(this.name, sessionId, [path, ...args], {
          cwd, stdin, timeoutMs: timeout * 1000, abi, signal, expectedId: this.instanceId,
        });
        return { code: result.exit, stdout: result.stdout, stderr: result.stderr, elapsedMs: result.elapsedMs };
      },
      close,
      [Symbol.asyncDispose]: close,
    };
  }

  async hostCapabilities() { throw legacyRemoved('hostCapabilities'); }
  async branch() { throw legacyRemoved('branch'); }
  async call() { throw legacyRemoved('Session.call'); }
  async rpc() { throw legacyRemoved('Session.rpc'); }

  async close() {
    if (this.closed) return;
    this.closed = true;
    await this.#close();
  }
}

/** Legacy one-call helper: connect to chrixd, create and start a machine, return its VM handle. */
export async function createVm({
  name = `vm-${Date.now().toString(36)}`, pipeName, env = process.env, home, bundle, inventorySha256,
  arch, image, distro, ram, ramMiB, cpus, live, hostCommands,
} = {}) {
  check(!hostCommands, 'hostCommands callbacks are not part of Machine API v1; bind an existing hostCommands grant instead');
  const runtime = await Runtime.open({ pipeName, env, home, bundle, inventorySha256 });
  await runtime.create(name, { arch, image, distro, ram, ramMiB, cpus, live });
  return runtime.start(name);
}

export default { MachineClient, MachineError, MachineStream, Runtime, Session, createVm };
