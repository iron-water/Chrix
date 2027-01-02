#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Contract and interoperability tests for sdk/js/chrix-tasks.mjs.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS, TASK_METHODS, TaskCancelledError, TaskClient,
  TaskClientError, TaskProtocolError, TaskRpcError, TaskTimeoutError, TaskTransportError,
} from '../../sdk/js/chrix-tasks.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const MOCK = join(HERE, 'mock_task_rpc.py');
const VECTORS = JSON.parse(readFileSync(join(HERE, 'vectors.json'), 'utf8'));
const TOKEN = VECTORS.token;
const HOME = VECTORS.home;
const PYTHON = process.env.CHRIX_PYTHON || 'python';
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sha256 = text => createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');

function baseEnv(extra = {}) {
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (key.startsWith('MOCK_TASK_') || key === 'CHRIX_TASK_TOKEN' || key === 'CHRIX_HOME') continue;
    env[key] = value;
  }
  for (const [key, value] of Object.entries(extra)) env[key] = value;
  return env;
}

function makeClient(scenario, { extraEnv = {}, token, home, timeoutMs, maxOutputBytes, cwd, base } = {}) {
  const env = { ...(base ?? baseEnv()) };
  if (env.MOCK_TASK_SCENARIO === undefined) env.MOCK_TASK_SCENARIO = scenario;
  for (const [key, value] of Object.entries(extraEnv)) env[key] = value;
  const options = { env };
  if (token !== undefined) options.token = token;
  if (home !== undefined) options.home = home;
  if (timeoutMs !== undefined) options.timeoutMs = timeoutMs;
  if (maxOutputBytes !== undefined) options.maxOutputBytes = maxOutputBytes;
  if (cwd !== undefined) options.cwd = cwd;
  return new TaskClient([PYTHON, MOCK], options);
}

async function rejects(fn, ErrorType, why) {
  try {
    await fn();
  } catch (error) {
    if (ErrorType && !(error instanceof ErrorType)) {
      throw new Error(`${why}: expected ${ErrorType.name}, got ${error?.name}: ${error?.message}`);
    }
    return error;
  }
  throw new Error(`${why}: expected rejection${ErrorType ? ` with ${ErrorType.name}` : ''}`);
}

function throwsSync(fn, ErrorType, why) {
  try {
    fn();
  } catch (error) {
    if (!(error instanceof ErrorType)) {
      throw new Error(`${why}: expected ${ErrorType.name}, got ${error?.name}: ${error?.message}`);
    }
    return error;
  }
  throw new Error(`${why}: expected ${ErrorType.name}`);
}

async function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'chrix-task-js-'));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function callCount(path) {
  if (!existsSync(path)) return 0;
  return readFileSync(path, 'utf8').split(/\r?\n/).filter(Boolean).length;
}

function processAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code === 'EPERM';
  }
}

async function waitDead(pid, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!processAlive(pid)) return;
    await sleep(50);
  }
  throw new Error(`process ${pid} is still alive after ${timeoutMs}ms`);
}

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('constants_and_constructor_validation', () => {
  assert.deepEqual([...TASK_METHODS], [
    'task.run', 'task.observe', 'case.capture', 'case.try',
    'case.compare', 'artifact.take', 'task.handover', 'task.release',
    'task.cancel', 'task.exec', 'task.output', 'effect.request', 'effect.status', 'effect.decide', 'effect.send',
  ]);
  assert.equal(Object.isFrozen(TASK_METHODS), true);
  assert.equal(DEFAULT_MAX_OUTPUT_BYTES, 1024 * 1024);
  assert.ok(DEFAULT_TIMEOUT_MS > 0);
  assert.equal(TaskClient.prototype instanceof Object, true);
  throwsSync(() => new TaskClient('python'), TypeError, 'bare string prefix');
  throwsSync(() => new TaskClient([]), RangeError, 'empty prefix');
  throwsSync(() => new TaskClient([1]), TypeError, 'non-string prefix');
  throwsSync(() => new TaskClient(['   ']), RangeError, 'blank executable');
  throwsSync(() => new TaskClient(['python'], { token: '' }), RangeError, 'empty token');
  throwsSync(() => new TaskClient(['python'], { token: '   ' }), RangeError, 'blank token');
  throwsSync(() => new TaskClient(['python'], { token: 1 }), TypeError, 'non-string token');
  throwsSync(() => new TaskClient(['python'], { timeoutMs: 0 }), RangeError, 'zero timeout');
  throwsSync(() => new TaskClient(['python'], { timeoutMs: -1 }), RangeError, 'negative timeout');
  throwsSync(() => new TaskClient(['python'], { timeoutMs: Number.POSITIVE_INFINITY }), TypeError, 'infinite timeout');
  throwsSync(() => new TaskClient(['python'], { maxOutputBytes: 0 }), RangeError, 'zero output cap');
  throwsSync(() => new TaskClient(['python'], { maxOutputBytes: 1.5 }), TypeError, 'fractional output cap');
  throwsSync(() => new TaskClient(['python'], { env: { A: 1 } }), TypeError, 'non-string env value');
  throwsSync(() => new TaskClient(['python'], { env: { 'A=B': 'x' } }), RangeError, 'invalid env key');
});

test('invalid_call_arguments_do_not_spawn', async () => {
  await withTempDir(async dir => {
    const calls = join(dir, 'calls.txt');
    const client = makeClient('echo', { extraEnv: { MOCK_TASK_CALLS_FILE: calls } });
    await rejects(() => client.call('unknown.method', {}), RangeError, 'unknown method');
    await rejects(() => client.call(42, {}), TypeError, 'non-string method');
    await rejects(() => client.call('task.observe', []), TypeError, 'array params');
    await rejects(() => client.call('task.observe', null), TypeError, 'null params');
    await rejects(() => client.call('task.observe', { x: Number.NaN }), TypeError, 'NaN param');
    const circular = {};
    circular.self = circular;
    await rejects(() => client.call('task.observe', circular), TypeError, 'circular params');
    await rejects(() => client.call('task.observe', {}, { timeoutMs: 0 }), RangeError, 'zero timeout');
    await rejects(() => client.call('task.observe', {}, { signal: {} }), TypeError, 'bad signal');
    assert.equal(existsSync(calls), false, 'local validation must not launch the RPC process');
  });
});

test('all_methods_echo_verbatim_params', async () => {
  const client = makeClient('echo', { token: TOKEN, home: HOME });
  const wrappers = {
    'task.run': client.taskRun.bind(client),
    'task.observe': client.taskObserve.bind(client),
    'case.capture': client.caseCapture.bind(client),
    'case.try': client.caseTry.bind(client),
    'case.compare': client.caseCompare.bind(client),
    'artifact.take': client.artifactTake.bind(client),
    'task.handover': client.taskHandover.bind(client),
    'task.release': client.taskRelease.bind(client),
    'task.cancel': client.taskCancel.bind(client),
    'task.exec': client.taskExec.bind(client),
    'task.output': client.taskOutput.bind(client),
    'effect.request': client.effectRequest.bind(client),
    'effect.status': client.effectStatus.bind(client),
    'effect.decide': client.effectDecide.bind(client),
    'effect.send': client.effectSend.bind(client),
  };
  assert.deepEqual(Object.keys(wrappers).sort(), [...TASK_METHODS].sort());
  for (const vector of VECTORS.requests) {
    const result = await wrappers[vector.method](vector.params);
    assert.equal(result.method, vector.method);
    assert.deepEqual(result.params, vector.params);
    assert.deepEqual(result.paramsKeys, Object.keys(vector.params));
    assert.deepEqual(result.requestTopKeys, ['method', 'params']);
    assert.deepEqual(result.argv, ['task', 'rpc']);
    assert.equal(result.tokenSha256, sha256(TOKEN));
    assert.equal(result.tokenLength, TOKEN.length);
    assert.equal(result.home, HOME);
    assert.equal(result.requestContainsToken, false);
    assert.equal(result.argvContainsToken, false);
  }
});

test('empty_and_rich_params', async () => {
  const client = makeClient('echo');
  let result = await client.call('task.observe');
  assert.deepEqual(result.params, {});
  assert.deepEqual(result.paramsKeys, []);
  result = await client.taskObserve();
  assert.deepEqual(result.params, {});
  const params = {
    taskId: 't-1',
    note: null,
    options: { cwd: '/tmp', text: '中文🙂', line: 'a\nb' },
    flags: [true, false, null, 3, 4.5],
  };
  result = await client.call('case.capture', params);
  assert.deepEqual(result.params, params);
  assert.deepEqual(result.paramsKeys, ['taskId', 'note', 'options', 'flags']);
});

test('token_and_home_forwarding_and_redaction', async () => {
  const client = makeClient('echo', { token: TOKEN, home: HOME });
  assert.equal(String(client).includes(TOKEN), false);
  assert.equal(JSON.stringify(client).includes(TOKEN), false);

  let error = await rejects(() => makeClient('error-token', { token: TOKEN }).taskObserve({}), TaskRpcError, 'error-token');
  assert.equal(error.code, 'denied');
  assert.equal(error.message, 'rejected token [redacted]');
  assert.equal(error.method, 'task.observe');
  assert.ok(error instanceof TaskClientError);
  assert.equal(String(error).includes(TOKEN), false);
  assert.ok(error.message.includes('[redacted]'));

  error = await rejects(() => makeClient('stderr-token', { token: TOKEN }).taskObserve({}), TaskTransportError, 'stderr-token');
  assert.equal(error.exitCode, 7);
  assert.ok(error.message.includes('7'));
  assert.ok(error.message.includes('was rejected'));
  assert.ok(error.message.includes('[redacted]'));
  assert.equal(String(error).includes(TOKEN), false);

  const inherited = baseEnv({ CHRIX_TASK_TOKEN: TOKEN, CHRIX_HOME: HOME });
  let result = await makeClient('echo', { base: inherited }).taskObserve({});
  assert.equal(result.tokenSha256, sha256(TOKEN));
  assert.equal(result.home, HOME);
  error = await rejects(() => makeClient('error-token', { base: inherited }).taskObserve({}), TaskRpcError, 'inherited error-token');
  assert.equal(error.message, 'rejected token [redacted]');

  const overridden = baseEnv({ CHRIX_TASK_TOKEN: 'old-token', CHRIX_HOME: 'C:/old' });
  result = await makeClient('echo', { token: TOKEN, home: HOME, base: overridden }).taskObserve({});
  assert.equal(result.tokenSha256, sha256(TOKEN));
  assert.equal(result.home, HOME);

  const savedToken = process.env.CHRIX_TASK_TOKEN;
  const savedHome = process.env.CHRIX_HOME;
  try {
    process.env.CHRIX_TASK_TOKEN = 'outer-secret-token';
    process.env.CHRIX_HOME = 'C:/outer-home';
    const minimal = { MOCK_TASK_SCENARIO: 'echo' };
    if (process.env.SystemRoot) minimal.SystemRoot = process.env.SystemRoot;
    result = await makeClient('echo', { base: minimal }).taskObserve({});
    assert.equal(result.tokenSha256, null);
    assert.equal(result.tokenLength, 0);
    assert.equal(result.home, null);
  } finally {
    if (savedToken === undefined) delete process.env.CHRIX_TASK_TOKEN;
    else process.env.CHRIX_TASK_TOKEN = savedToken;
    if (savedHome === undefined) delete process.env.CHRIX_HOME;
    else process.env.CHRIX_HOME = savedHome;
  }
});

test('remote_errors_and_tolerant_envelopes', async () => {
  let error = await rejects(() => makeClient('error').taskObserve({}), TaskRpcError, 'error');
  assert.equal(error.code, 'conflict');
  assert.equal(error.message, 'task is already released');
  assert.equal(error.method, 'task.observe');
  assert.equal(error.message, 'task is already released');
  assert.ok(String(error).includes('task is already released'));

  error = await rejects(() => makeClient('error-result-null').taskObserve({}), TaskRpcError, 'error-result-null');
  assert.equal(error.code, 'busy');
  assert.equal(error.message, 'try later');

  assert.deepEqual(await makeClient('ok-nonzero-exit').taskObserve({}), { exit: 3 });
  assert.deepEqual(await makeClient('ok-extra').taskObserve({}), { x: 1 });
  assert.deepEqual(await makeClient('bom-ok').taskObserve({}), { bom: true });
  assert.deepEqual(await makeClient('padded-ok').taskObserve({}), { padded: true });
});

test('malformed_and_truncated_stdout_rejected', async () => {
  for (const scenario of VECTORS.malformed) {
    const error = await rejects(
      () => makeClient(scenario, { token: TOKEN }).taskObserve({}), TaskProtocolError, scenario);
    assert.ok(error.message.length > 0, scenario);
    assert.equal(String(error).includes(TOKEN), false, scenario);
  }
});

test('output_limit', async () => {
  let error = await rejects(
    () => makeClient('size', { extraEnv: { MOCK_TASK_SIZE: '8192' }, maxOutputBytes: 1024 }).taskObserve({}),
    TaskProtocolError, 'over cap');
  assert.ok(error.message.includes('1024') || error.message.includes('exceeded'));
  let result = await makeClient('size', { extraEnv: { MOCK_TASK_SIZE: '512' }, maxOutputBytes: 1024 }).taskObserve({});
  assert.equal(result.size, 512);
  assert.equal(result.blob.length, 512);
  result = await makeClient('size', { extraEnv: { MOCK_TASK_SIZE: '64' } }).taskObserve({});
  assert.deepEqual(result, VECTORS.outcomes.size.result);
});

test('timeout_kills_and_never_retries', async () => {
  await withTempDir(async dir => {
    const calls = join(dir, 'calls.txt');
    const pidfile = join(dir, 'pid.txt');
    const client = makeClient('slow', {
      extraEnv: { MOCK_TASK_SLEEP: '30', MOCK_TASK_CALLS_FILE: calls, MOCK_TASK_PID_FILE: pidfile },
      timeoutMs: 300,
    });
    const started = Date.now();
    const error = await rejects(() => client.taskObserve({}), TaskTimeoutError, 'timeout');
    const elapsed = Date.now() - started;
    assert.ok(error.message.includes('timed out'));
    assert.ok(elapsed < 5000, `timeout took ${elapsed}ms`);
    assert.equal(callCount(calls), 1, 'timeout must not retry');
    assert.equal(existsSync(pidfile), true, 'mock did not record its pid');
    const pid = Number(readFileSync(pidfile, 'utf8').trim());
    await waitDead(pid);
  });
});

test('cancel_kills_and_never_retries', async () => {
  await withTempDir(async dir => {
    const calls = join(dir, 'calls.txt');
    const pidfile = join(dir, 'pid.txt');
    const client = makeClient('slow', {
      extraEnv: { MOCK_TASK_SLEEP: '30', MOCK_TASK_CALLS_FILE: calls, MOCK_TASK_PID_FILE: pidfile },
      timeoutMs: 10000,
    });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 200);
    const started = Date.now();
    try {
      await rejects(() => client.taskObserve({}, { signal: controller.signal }), TaskCancelledError, 'abort');
    } finally {
      clearTimeout(timer);
    }
    assert.ok(Date.now() - started < 5000);
    assert.equal(callCount(calls), 1, 'cancel must not retry');
    assert.equal(existsSync(pidfile), true);
    await waitDead(Number(readFileSync(pidfile, 'utf8').trim()));
  });
});

test('transport_failures', async () => {
  let error = await rejects(() => makeClient('empty').taskObserve({}), TaskTransportError, 'empty');
  assert.equal(error.exitCode, 0);
  assert.ok(error.message.includes('without a response'));

  error = await rejects(() => makeClient('empty-exit-3').taskObserve({}), TaskTransportError, 'empty-exit-3');
  assert.equal(error.exitCode, 3);
  assert.ok(error.message.includes('3') && error.message.includes('boom'));

  error = await rejects(() => makeClient('no-read').taskObserve({}), TaskTransportError, 'no-read');
  assert.equal(error.exitCode, 3);

  const missing = new TaskClient(['definitely-not-a-real-executable-xyz-123'], { env: baseEnv() });
  error = await rejects(() => missing.taskObserve({}), TaskTransportError, 'missing executable');
  assert.equal(error.exitCode, null);
  assert.ok(error.message.includes('could not start'));
});

test('cwd_and_split_utf8_and_unicode_params', async () => {
  await withTempDir(async dir => {
    const result = await makeClient('echo', { cwd: dir }).taskObserve({});
    assert.equal(await import('node:fs').then(fs => fs.realpathSync(result.cwd)), await import('node:fs').then(fs => fs.realpathSync(dir)));
  });
  let result = await makeClient('split-utf8').taskObserve({});
  assert.deepEqual(result, VECTORS.outcomes['split-utf8'].result);
  const params = { text: '中文🙂\nline', nested: { escaped: 'é', space: 'a b' } };
  result = await makeClient('echo').taskObserve(params);
  assert.deepEqual(result.params, params);
});

test('concurrent_calls_on_shared_client', async () => {
  const client = makeClient('echo');
  const results = await Promise.all(Array.from({ length: 8 }, async (_, index) => {
    const params = { index, label: `并发-${index}` };
    const result = await client.taskObserve(params);
    assert.deepEqual(result.params, params);
    return index;
  }));
  assert.deepEqual(results, [0, 1, 2, 3, 4, 5, 6, 7]);
});

async function normalizeOutcome(scenario, { extraEnv = {}, token } = {}) {
  const client = makeClient(scenario, { extraEnv, token });
  try {
    return { kind: 'ok', result: await client.taskObserve({}) };
  } catch (error) {
    if (error instanceof TaskRpcError) return { kind: 'rpc', code: error.code, message: error.message };
    if (error instanceof TaskProtocolError) return { kind: 'protocol' };
    if (error instanceof TaskTransportError) return { kind: 'transport', exitCode: error.exitCode };
    if (error instanceof TaskTimeoutError) return { kind: 'timeout' };
    if (error instanceof TaskCancelledError) return { kind: 'cancelled' };
    throw error;
  }
}

async function writeDump(path) {
  const requests = [];
  const client = makeClient('echo', { token: TOKEN, home: HOME });
  for (const vector of VECTORS.requests) {
    const result = await client.call(vector.method, vector.params);
    requests.push({
      method: result.method,
      params: result.params,
      paramsKeys: result.paramsKeys,
      requestTopKeys: result.requestTopKeys,
      argv: result.argv,
      requestContainsToken: result.requestContainsToken,
      argvContainsToken: result.argvContainsToken,
    });
  }
  const outcomes = {};
  for (const scenario of Object.keys(VECTORS.outcomes)) {
    const options = {};
    if (scenario === 'size') options.extraEnv = { MOCK_TASK_SIZE: '64' };
    if (scenario === 'error-token') options.token = TOKEN;
    outcomes[scenario] = await normalizeOutcome(scenario, options);
  }
  for (const scenario of VECTORS.malformed) {
    outcomes[scenario] = await normalizeOutcome(scenario, { token: TOKEN });
  }
  writeFileSync(path, JSON.stringify({ language: 'node', requests, outcomes }, null, 2) + '\n', 'utf8');
}

function parseCliPrefix(value) {
  try {
    const parsed = JSON.parse(value);
    if (Array.isArray(parsed) && parsed.length && parsed.every(item => typeof item === 'string')) return parsed;
    if (typeof parsed === 'string' && parsed.trim() !== '') return [parsed];
  } catch {}
  const parts = value.match(/"[^"]*"|'[^']*'|\S+/g) ?? [];
  const out = parts.map(part => part.replace(/^["']|["']$/g, ''));
  if (!out.length) throw new Error('--cli must not be empty');
  return out;
}

function realCliQuery() {
  const raw = process.env.CHRIX_TASK_QUERY;
  if (!raw) return { method: 'task.observe', params: {} };
  const query = JSON.parse(raw);
  if (!query || typeof query !== 'object' || Array.isArray(query) || !TASK_METHODS.includes(query.method)) {
    throw new Error('CHRIX_TASK_QUERY must be {"method": <task method>, "params": {...}}');
  }
  const params = query.params ?? {};
  if (params === null || typeof params !== 'object' || Array.isArray(params)) {
    throw new Error('CHRIX_TASK_QUERY params must be an object');
  }
  return { method: query.method, params };
}

async function runRealCli(prefix) {
  const { method, params } = realCliQuery();
  const client = new TaskClient(prefix);
  try {
    const result = await client.call(method, params);
    console.log(`real CLI: ${method} -> ok (${Object.keys(result).length} result keys)`);
  } catch (error) {
    if (error instanceof TaskRpcError) {
      console.log(`real CLI: ${method} -> error ${error.code}: ${error.message}`);
      return;
    }
    throw error;
  }
}

async function main() {
  const args = process.argv.slice(2);
  let cli = null;
  let dumpPath = null;
  let filter = '';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--cli') cli = args[++i];
    else if (args[i] === '--dump') dumpPath = args[++i];
    else if (args[i] === '--filter') filter = args[++i];
    else {
      console.error(`unknown argument: ${args[i]}`);
      return 2;
    }
  }
  if ((cli === null && args.includes('--cli')) || (dumpPath === null && args.includes('--dump'))) {
    console.error('missing value for --cli/--dump');
    return 2;
  }

  let passed = 0;
  let failed = 0;
  for (const [name, fn] of tests) {
    if (filter && !name.includes(filter)) continue;
    try {
      await fn();
      passed++;
      console.log(`PASS ${name}`);
    } catch (error) {
      failed++;
      console.log(`FAIL ${name}: ${error?.name ?? 'Error'}: ${error?.message ?? error}`);
    }
  }

  if (cli !== null) {
    try {
      await runRealCli(parseCliPrefix(cli));
      passed++;
      console.log('PASS real-cli');
    } catch (error) {
      failed++;
      console.log(`FAIL real-cli: ${error?.name ?? 'Error'}: ${error?.message ?? error}`);
    }
  } else {
    console.log('SKIP real-cli (pass --cli to query a real task RPC CLI)');
  }

  if (dumpPath !== null) {
    try {
      await writeDump(dumpPath);
      passed++;
      console.log('PASS dump');
    } catch (error) {
      failed++;
      console.log(`FAIL dump: ${error?.name ?? 'Error'}: ${error?.message ?? error}`);
    }
  }

  console.log(`node task SDK: ${passed} passed, ${failed} failed`);
  return failed ? 1 : 0;
}

process.exitCode = await main();
