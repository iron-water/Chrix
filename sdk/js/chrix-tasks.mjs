// SPDX-License-Identifier: GPL-2.0-or-later
// Zero-dependency Node client for the Chrix task RPC (`chrix task rpc`).
//
// Transport: one child process per call. The caller supplies an argv prefix
// (for example ["dotnet", "C:/Chrix/chrix.dll"]); the client appends
// "task rpc", writes one UTF-8 JSON object {method, params} to stdin and
// closes it, then reads one JSON response from stdout:
//   {ok: true, result: {...}} or {ok: false, error: {code, message}}.
//
// Enforced rules:
//   * malformed, truncated, non-UTF-8, non-JSON or oversized stdout is
//     rejected and never retried;
//   * the whole call is bounded by a timeout: on expiry the child is killed
//     and TaskTimeoutError is raised, never a retry;
//   * parameter names are passed through verbatim (camelCase as given);
//   * authorization travels only through the caller-provided CHRIX_TASK_TOKEN
//     environment variable (inherited or set with token:); CHRIX_HOME carries
//     the state directory;
//   * the token never appears in argv, stdin JSON, JSON.stringify(client) or
//     error messages (diagnostic text is redacted).

import { spawn } from 'node:child_process';
import { TextDecoder } from 'node:util';

export const TASK_METHODS = Object.freeze([
  'task.run',
  'task.observe',
  'case.capture',
  'case.try',
  'case.compare',
  'artifact.take',
  'task.handover',
  'task.release',
  'task.cancel',
  'task.exec',
  'task.output',
  'effect.request',
  'effect.status',
  'effect.decide',
  'effect.send',
]);
const METHOD_SET = new Set(TASK_METHODS);

export const DEFAULT_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;
const STDERR_LIMIT = 64 * 1024;
const SNIPPET_CHARS = 512;
const MAX_TIMER_MS = 2_147_483_647;
const REDACTED = '[redacted]';

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/** Base class for every task RPC client failure. */
export class TaskClientError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = this.constructor.name;
  }
}

/** The task service answered {ok: false, error: {code, message}}. */
export class TaskRpcError extends TaskClientError {
  constructor(code, message, method) {
    super(message);
    this.code = code;
    this.message = message;
    this.method = method;
  }
}

/** Malformed, truncated, oversized or otherwise invalid stdout/envelope. */
export class TaskProtocolError extends TaskClientError {}

/** The task RPC process did not finish within the call timeout. */
export class TaskTimeoutError extends TaskClientError {}

/** The child could not be started or exited without a usable response. */
export class TaskTransportError extends TaskClientError {
  constructor(message, exitCode = null) {
    super(message);
    this.exitCode = exitCode;
  }
}

/** The caller aborted the call while the task RPC was running. */
export class TaskCancelledError extends TaskClientError {}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

const isPlainObject = value => {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

const redact = (text, token) =>
  token && text.includes(token) ? text.split(token).join(REDACTED) : text;

const stderrSnippet = (bytes, token) => {
  if (!bytes || bytes.length === 0) return '';
  let text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  text = redact(text, token).replace(/\s+/g, ' ').trim();
  if (text.length > SNIPPET_CHARS) text = text.slice(0, SNIPPET_CHARS) + '…';
  return text;
};

const checkTimeoutMs = (value, name = 'timeoutMs') => {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new TypeError(`${name} must be a finite number of milliseconds`);
  }
  if (value <= 0) throw new RangeError(`${name} must be positive`);
  if (value > MAX_TIMER_MS) throw new RangeError(`${name} must not exceed ${MAX_TIMER_MS} ms`);
  return value;
};

const checkPositiveInt = (value, name) => {
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    throw new TypeError(`${name} must be an integer`);
  }
  if (value <= 0) throw new RangeError(`${name} must be positive`);
  return value;
};

const checkEnvText = (value, name, allowEmpty) => {
  if (typeof value !== 'string') throw new TypeError(`${name} must be a string`);
  if (value.includes('\0')) throw new RangeError(`${name} must not contain NUL`);
  if (!allowEmpty && value.trim() === '') throw new RangeError(`${name} must be non-empty`);
  return value;
};

// ---------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------

/**
 * Stateless one-shot client for `chrix task rpc`. Every call launches a fresh
 * process from the argv prefix plus `task rpc`; a client can be shared safely.
 */
export class TaskClient {
  #prefix;
  #token;
  #home;
  #env;
  #timeoutMs;
  #maxOutputBytes;
  #cwd;

  constructor(commandPrefix, options = {}) {
    if (!Array.isArray(commandPrefix)) {
      throw new TypeError('commandPrefix must be an array of strings');
    }
    if (commandPrefix.length === 0) throw new RangeError('commandPrefix must not be empty');
    commandPrefix.forEach((part, index) => {
      if (typeof part !== 'string') throw new TypeError(`commandPrefix[${index}] must be a string`);
      if (part.includes('\0')) throw new RangeError(`commandPrefix[${index}] must not contain NUL`);
    });
    if (commandPrefix[0].trim() === '') {
      throw new RangeError('commandPrefix[0] must be a non-empty executable');
    }
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const {
      token,
      home,
      env,
      timeoutMs = DEFAULT_TIMEOUT_MS,
      maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES,
      cwd,
    } = options;

    this.#prefix = Object.freeze([...commandPrefix]);
    this.#token = token === undefined || token === null ? null : checkEnvText(token, 'token', false);
    this.#home = home === undefined || home === null ? null : checkEnvText(home, 'home', true);
    if (env === undefined || env === null) {
      this.#env = null;
    } else {
      if (!isPlainObject(env)) throw new TypeError('env must be a plain object of strings');
      const copy = Object.create(null);
      for (const [key, value] of Object.entries(env)) {
        if (key.length === 0 || key.includes('\0') || key.includes('=')) {
          throw new RangeError("env keys must be non-empty strings without NUL or '='");
        }
        if (typeof value !== 'string') throw new TypeError('env values must be strings');
        if (value.includes('\0')) throw new RangeError('env values must not contain NUL');
        copy[key] = value;
      }
      this.#env = Object.freeze(copy);
    }
    this.#timeoutMs = checkTimeoutMs(timeoutMs);
    this.#maxOutputBytes = checkPositiveInt(maxOutputBytes, 'maxOutputBytes');
    if (cwd === undefined || cwd === null) {
      this.#cwd = null;
    } else {
      if (typeof cwd !== 'string' || cwd.length === 0 || cwd.includes('\0')) {
        throw new TypeError('cwd must be a non-empty string path');
      }
      this.#cwd = cwd;
    }
  }

  get commandPrefix() {
    return [...this.#prefix];
  }

  get timeoutMs() {
    return this.#timeoutMs;
  }

  get maxOutputBytes() {
    return this.#maxOutputBytes;
  }

  toString() {
    return `TaskClient(commandPrefix=${JSON.stringify(this.#prefix)}, timeoutMs=${this.#timeoutMs}, maxOutputBytes=${this.#maxOutputBytes})`;
  }

  /**
   * Run one task RPC request and resolve with its `result` object.
   * @param {string} method one of TASK_METHODS
   * @param {object} [params] JSON object passed through verbatim
   * @param {{timeoutMs?: number, signal?: AbortSignal}} [options]
   */
  async call(method, params = {}, options = {}) {
    if (typeof method !== 'string') throw new TypeError('method must be a string');
    if (!METHOD_SET.has(method)) throw new RangeError(`unsupported task method: ${method}`);
    if (!isPlainObject(params)) throw new TypeError('params must be a plain JSON object');
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const timeoutMs = options.timeoutMs === undefined ? this.#timeoutMs : checkTimeoutMs(options.timeoutMs);
    const signal = options.signal;
    if (signal !== undefined && signal !== null) {
      if (typeof signal.aborted !== 'boolean' || typeof signal.addEventListener !== 'function') {
        throw new TypeError('signal must be an AbortSignal');
      }
    }

    let requestText;
    try {
      requestText = JSON.stringify({ method, params }, (_key, value) => {
        if (typeof value === 'number' && !Number.isFinite(value)) {
          throw new TypeError('non-finite numbers are not valid JSON');
        }
        return value;
      });
    } catch (e) {
      if (e instanceof TypeError && /non-finite/.test(e.message)) throw e;
      throw new TypeError('params must be JSON-serializable');
    }
    const requestBytes = Buffer.from(requestText, 'utf8');

    const childEnv = this.#env ? { ...this.#env } : { ...process.env };
    if (this.#token !== null) childEnv.CHRIX_TASK_TOKEN = this.#token;
    if (this.#home !== null) childEnv.CHRIX_HOME = this.#home;
    const inheritedToken = childEnv.CHRIX_TASK_TOKEN;
    const effectiveToken = typeof inheritedToken === 'string' && inheritedToken.length > 0 ? inheritedToken : '';

    if (signal?.aborted) throw new TaskCancelledError('task RPC was cancelled');

    let child;
    try {
      child = spawn(this.#prefix[0], [...this.#prefix.slice(1), 'task', 'rpc'], {
        cwd: this.#cwd ?? undefined,
        env: childEnv,
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: false,
        windowsHide: true,
      });
    } catch (e) {
      throw new TaskTransportError(`could not start task RPC command: ${e?.code ?? e?.message ?? 'spawn failed'}`);
    }

    const maxOutputBytes = this.#maxOutputBytes;
    return await new Promise((resolve, reject) => {
      let settled = false;
      let stdoutBytes = 0;
      const stdoutChunks = [];
      let stderrBytes = 0;
      const stderrChunks = [];
      let timer = null;
      let abortListener = null;

      const cleanup = () => {
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        if (abortListener !== null && signal) {
          signal.removeEventListener('abort', abortListener);
          abortListener = null;
        }
      };
      const killChild = () => {
        try { child.kill(); } catch {}
        try { child.stdout?.destroy(); } catch {}
        try { child.stderr?.destroy(); } catch {}
        try { child.stdin?.destroy(); } catch {}
        try { child.unref(); } catch {}
      };
      const fail = (error, kill = false) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (kill) killChild();
        reject(error);
      };
      const succeed = value => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(value);
      };

      child.stdout?.on('data', chunk => {
        if (settled) return;
        if (stdoutBytes + chunk.length > maxOutputBytes) {
          fail(new TaskProtocolError(`task RPC output exceeded ${maxOutputBytes} bytes`), true);
          return;
        }
        stdoutBytes += chunk.length;
        stdoutChunks.push(chunk);
      });
      child.stderr?.on('data', chunk => {
        if (settled || stderrBytes >= STDERR_LIMIT) return;
        const room = STDERR_LIMIT - stderrBytes;
        const piece = chunk.length > room ? chunk.subarray(0, room) : chunk;
        stderrChunks.push(piece);
        stderrBytes += piece.length;
      });
      child.stdout?.on('error', () => {});
      child.stderr?.on('error', () => {});
      child.stdin?.on('error', () => {});
      child.on('error', error => {
        fail(new TaskTransportError(`could not start task RPC command: ${error?.code ?? error?.message ?? 'spawn failed'}`), true);
      });
      child.on('close', (code, signalName) => {
        if (settled) return;
        const stdout = stdoutChunks.length ? Buffer.concat(stdoutChunks, stdoutBytes) : Buffer.alloc(0);
        const stderr = stderrChunks.length ? Buffer.concat(stderrChunks, stderrBytes) : Buffer.alloc(0);
        const exitCode = typeof code === 'number' ? code : null;
        try {
          succeed(parseResponse(stdout, stderr, exitCode, signalName, method, effectiveToken));
        } catch (e) {
          fail(e);
        }
      });

      if (signal) {
        abortListener = () => fail(new TaskCancelledError('task RPC was cancelled'), true);
        signal.addEventListener('abort', abortListener, { once: true });
      }
      timer = setTimeout(() => {
        fail(new TaskTimeoutError(`task RPC timed out after ${timeoutMs}ms`), true);
      }, timeoutMs);

      try {
        child.stdin?.end(requestBytes);
      } catch {
        // The close/error events report the failure (normally an empty stdout).
      }
    });
  }

  taskRun(params = {}, options = {}) { return this.call('task.run', params, options); }
  taskObserve(params = {}, options = {}) { return this.call('task.observe', params, options); }
  caseCapture(params = {}, options = {}) { return this.call('case.capture', params, options); }
  caseTry(params = {}, options = {}) { return this.call('case.try', params, options); }
  caseCompare(params = {}, options = {}) { return this.call('case.compare', params, options); }
  artifactTake(params = {}, options = {}) { return this.call('artifact.take', params, options); }
  taskHandover(params = {}, options = {}) { return this.call('task.handover', params, options); }
  taskRelease(params = {}, options = {}) { return this.call('task.release', params, options); }
  taskCancel(params = {}, options = {}) { return this.call('task.cancel', params, options); }
  taskExec(params = {}, options = {}) { return this.call('task.exec', params, options); }
  taskOutput(params = {}, options = {}) { return this.call('task.output', params, options); }
  effectRequest(params = {}, options = {}) { return this.call('effect.request', params, options); }
  effectStatus(params = {}, options = {}) { return this.call('effect.status', params, options); }
  effectDecide(params = {}, options = {}) { return this.call('effect.decide', params, options); }
  effectSend(params = {}, options = {}) { return this.call('effect.send', params, options); }
}

function parseResponse(stdout, stderr, exitCode, signalName, method, token) {
  if (stdout.length === 0) {
    const snippet = stderrSnippet(stderr, token);
    let message = exitCode === null
      ? `task RPC process terminated by signal ${signalName ?? 'unknown'} without a response`
      : `task RPC process exited with code ${exitCode} without a response`;
    if (snippet) message += `: ${snippet}`;
    throw new TaskTransportError(message, exitCode);
  }

  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(stdout);
  } catch {
    throw new TaskProtocolError('task RPC stdout is not valid UTF-8');
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);

  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch {
    throw new TaskProtocolError('task RPC stdout is not a single valid JSON value');
  }

  if (!isPlainObject(envelope)) {
    throw new TaskProtocolError('task RPC response must be a JSON object');
  }
  if (typeof envelope.ok !== 'boolean') {
    throw new TaskProtocolError("task RPC response must contain a boolean 'ok'");
  }
  if (envelope.ok) {
    if (envelope.error !== undefined && envelope.error !== null) {
      throw new TaskProtocolError("task RPC success response must not contain 'error'");
    }
    if (!isPlainObject(envelope.result)) {
      throw new TaskProtocolError("task RPC success response must contain an object 'result'");
    }
    return envelope.result;
  }
  if (envelope.result !== undefined && envelope.result !== null) {
    throw new TaskProtocolError("task RPC error response must not contain 'result'");
  }
  if (!isPlainObject(envelope.error)) {
    throw new TaskProtocolError("task RPC error response must contain an object 'error'");
  }
  const { code, message } = envelope.error;
  if (typeof code !== 'string' || code.length === 0) {
    throw new TaskProtocolError('task RPC error.code must be a non-empty string');
  }
  if (typeof message !== 'string' || message.length === 0) {
    throw new TaskProtocolError('task RPC error.message must be a non-empty string');
  }
  throw new TaskRpcError(code, redact(message, token), method);
}
