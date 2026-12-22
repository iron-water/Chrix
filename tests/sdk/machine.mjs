#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Node SDK Machine API v1 contract script — one script, two targets:
//   * fake mode (default): spawns tests/machine-v1/fake_server.py on an isolated
//     pipe name and runs the whole suite against it (plus a zero-capability fake
//     for the capability-gating branch);
//   * real mode (--pipe NAME): runs the exact same suite against a live chrixd
//     named pipe (NAME may be "default" for the current user's chrix-<SID>).
// Capability-dependent cases skip in real mode when chrixd does not declare the
// capability (never silently pass); the fake:all target has no skips.
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, unlinkSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  MACHINE_PROTOCOL_MAJOR, MachineClient, Runtime, createVm,
  currentUserSid, homePipeSuffix, isAbortError, isMachineError, resolvePipeName,
} from '../../sdk/js/chrix.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const FAKE_SERVER = join(ROOT, 'tests', 'machine-v1', 'fake_server.py');

const sleep = ms => new Promise(r => setTimeout(r, ms));
const check = (ok, why) => { if (!ok) throw new Error(why); };
const eq = (actual, expected, why) => {
  if (actual !== expected) throw new Error(`${why}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
};
class Skip extends Error {}
async function rejects(fn, code, why) {
  try { await fn(); } catch (e) {
    if (code !== undefined && e?.code !== code) {
      throw new Error(`${why}: expected error code ${code}, got ${e?.code} (${e?.message})`);
    }
    return e;
  }
  throw new Error(`${why}: expected rejection${code === undefined ? '' : ` with code ${code}`}`);
}

// A real chrixd cold-boots the guest inside machine.start; under host load it can
// report its own readiness timeout (-32005 "Guest did not become ready.").
// Retrying that conflict keeps the assertion ("the machine becomes running") intact:
// a persistent failure still fails the test.
const isReadinessTimeout = e => isMachineError(e, -32005) && /did not become ready/i.test(e?.message ?? '');
async function startMachine(client, name, options = {}) {
  for (let attempt = 1; ; attempt++) {
    try { return await client.machine.start(name, options); }
    catch (e) {
      if (!isReadinessTimeout(e) || attempt >= 3) throw e;
      await sleep(500);
    }
  }
}

// Guest loopback HTTP server for the real-guest fetch tests. The fake fixture
// answers guest.fetch itself (no guest process runs), so this is real-only.
const GUEST_HTTP_SERVER = [
  'import socket,sys',
  'port=int(sys.argv[1])',
  's=socket.socket()',
  's.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)',
  "s.bind(('127.0.0.1',port))",
  's.listen(8)',
  'while True:',
  '    c,_=s.accept()',
  '    try:',
  "        data=b''",
  "        while b'\\r\\n\\r\\n' not in data:",
  '            chunk=c.recv(4096)',
  '            if not chunk: break',
  '            data+=chunk',
  "        head=data.split(b'\\r\\n\\r\\n',1)[0].split(b'\\r\\n')",
  "        method,path=head[0].split(b' ')[:2]",
  '        clen=0',
  '        for line in head[1:]:',
  "            if line.lower().startswith(b'content-length:'):",
  "                clen=int(line.split(b':',1)[1])",
  "        body=data.split(b'\\r\\n\\r\\n',1)[1] if b'\\r\\n\\r\\n' in data else b''",
  '        while len(body)<clen:',
  '            chunk=c.recv(4096)',
  '            if not chunk: break',
  '            body+=chunk',
  "        if path==b'/health':",
  "            status,out=b'200 OK',b'{\"ok\":true}'",
  '        else:',
  "            status,out=b'404 Not Found',b'not found'",
  "        headers=b'HTTP/1.1 '+status+b'\\r\\nContent-Length: '+str(len(out)).encode()+b'\\r\\nContent-Type: application/json\\r\\nConnection: close\\r\\n\\r\\n'",
  '        c.sendall(headers if method==b\'HEAD\' else headers+out)',
  '    except Exception:',
  '        pass',
  '    finally:',
  '        c.close()',
  '',
].join('\n');
async function startGuestHttp(ctx, client, name, port = 18080) {
  if (ctx.mode !== 'real') return null;
  ctx.requireCapability('guestFs');
  ctx.requireCapability('execAsync');
  await client.fs.write(name, '/tmp/guest-http.py', Buffer.from(GUEST_HTTP_SERVER));
  const server = await client.exec.spawn(name, ['python3', '/tmp/guest-http.py', String(port)]);
  const deadline = Date.now() + 30000;
  for (;;) {
    try {
      const response = await client.guest.fetch(name, { port, path: '/health' });
      if (response.status === 200) return server;
    } catch (e) {
      if (e?.code !== -32004) { server.close(); throw e; }
    }
    if (Date.now() >= deadline) { server.close(); throw new Error('guest loopback HTTP server did not become ready'); }
    await sleep(250);
  }
}
async function stopGuestHttp(server) {
  if (!server) return;
  try { await server.signal(9); await server.wait({ timeoutMs: 5000 }); } catch {}
  server.close();
}
async function startLegacy(runtime, name) {
  for (let attempt = 1; ; attempt++) {
    try { return await runtime.start(name); }
    catch (e) {
      if (!isReadinessTimeout(e) || attempt >= 3) throw e;
      await sleep(500);
    }
  }
}

// ---------------------------------------------------------------------------
// fake server process management (same fixture as tests/machine-v1)
// ---------------------------------------------------------------------------

async function pipeConnectable(pipeName) {
  return new Promise(resolveProbe => {
    const socket = net.connect(`\\\\.\\pipe\\${pipeName}`);
    socket.once('connect', () => { socket.destroy(); resolveProbe(true); });
    socket.once('error', () => { socket.destroy(); resolveProbe(false); });
  });
}

function startFake({ capabilities = 'all' } = {}) {
  const pipe = `chrix-sdk-${process.pid}-${randomBytes(5).toString('hex')}`;
  const log = join(tmpdir(), `${pipe}.log`);
  try { unlinkSync(log); } catch {}
  const args = [FAKE_SERVER, '--pipe', pipe, '--capabilities', capabilities, '--log', log];
  const child = spawn(process.env.PYTHON || 'python', ['-B', '-u', ...args], {
    cwd: join(ROOT, 'tests', 'machine-v1'), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
  });
  let stderr = '';
  child.stdout.on('data', () => {});
  child.stderr.on('data', d => { stderr += d; });
  let exited = null;
  child.once('exit', (code, signal) => { exited = { code, signal }; });
  return {
    pipe, log, child,
    async ready() {
      const deadline = Date.now() + 20000;
      while (Date.now() < deadline) {
        if (exited) throw new Error(`fake_server exited early (${JSON.stringify(exited)}): ${stderr}`);
        if (await pipeConnectable(pipe)) return;
        await sleep(50);
      }
      throw new Error('fake_server did not start listening within 20s');
    },
    async stop() {
      if (!exited) {
        child.kill();
        const deadline = Date.now() + 5000;
        while (!exited && Date.now() < deadline) await sleep(20);
        if (!exited) child.kill('SIGKILL');
      }
      let violations = [];
      try { violations = readFileSync(log, 'utf8').split(/\r?\n/).filter(l => l.includes('VIOLATION')); } catch {}
      try { unlinkSync(log); } catch {}
      if (violations.length) console.error('FAKE SCHEMA VIOLATION LOG:\n  ' + violations.slice(0, 10).join('\n  '));
      if (exited && exited.code && exited.code !== 0 && !exited.signal) {
        console.error(`fake_server exit code ${exited.code}: ${stderr.slice(-400)}`);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// context + test registry
// ---------------------------------------------------------------------------

let nameCounter = 0;
class Context {
  constructor(target) {
    this.target = target;
    this.clients = [];
    this.machines = new Set();
  }
  get mode() { return this.target.mode; }
  supports(capability) { return this.target.capabilities.has(capability); }
  skip(reason) { throw new Skip(reason); }
  requireCapability(capability) {
    if (!this.supports(capability)) this.skip(`server does not declare capability ${capability}`);
  }
  name(prefix = 'm') {
    nameCounter += 1;
    const base = String(prefix).toLowerCase().replace(/[^a-z0-9-]/g, '').slice(0, 18) || 't';
    return `${base}-${process.pid % 10000}-${nameCounter}`.slice(0, 40);
  }
  machine(name) { this.machines.add(name); return name; }
  async connect(options = {}) {
    const client = await MachineClient.connect({ pipeName: this.target.pipeName, ...options });
    this.clients.push(client);
    return client;
  }
  async closeAll() {
    const clients = this.clients;
    this.clients = [];
    for (const client of clients) await client.close().catch(() => {});
  }
  async cleanup() {
    if (this.machines.size === 0) return;
    let client;
    try {
      client = await MachineClient.connect({ pipeName: this.target.pipeName, timeout: 5000 });
      for (const name of this.machines) {
        await client.machine.stop(name).catch(() => {});
        await client.machine.delete(name).catch(() => {});
      }
    } catch {} finally { await client?.close().catch(() => {}); }
    this.machines.clear();
  }
}

const tests = [];
const test = (group, name, fn) => tests.push({ group, name, fn });

// ---------------------------------------------------------------------------
// protocol
// ---------------------------------------------------------------------------

test('protocol', 'handshake_initialize_version_capabilities', async ctx => {
  const client = await ctx.connect();
  eq(client.major, 1, 'handshake major');
  check(Array.isArray(client.capabilities), 'capabilities must be an array');
  eq(new Set(client.capabilities).size, client.capabilities.length, 'capabilities must be unique');
  check(client.capabilities.every(c => typeof c === 'string' && c.length > 0), 'capabilities must be non-empty strings');
  // repeating initialize {major:1} returns the same handshake
  const again = await client.initialize({ major: 1 });
  eq(again.major, 1, 'repeat major');
  eq(JSON.stringify(again.capabilities), JSON.stringify(client.capabilities), 'repeat capabilities');
  // unsupported major -> -32002
  await rejects(() => client.call('initialize', { major: 2 }), -32002, 'unsupported major');
  // before the handshake, a known non-initialize call is -32001
  const raw = await ctx.connect({ initialize: false });
  await rejects(() => raw.call('machine.list', {}), -32001, 'call before initialize');
  eq((await raw.initialize({ major: MACHINE_PROTOCOL_MAJOR })).major, 1, 'late handshake');
  check(Array.isArray((await raw.machine.list()).machines), 'machine.list after late handshake');
  // unknown method -> -32601
  await rejects(() => client.call('no.such.method', {}), -32601, 'unknown method');
  // params are by-name objects only
  const bad = await rejects(() => client.call('machine.list', [1]), undefined, 'array params');
  check(bad instanceof TypeError, 'array params must be a client TypeError');
  // a closed client rejects new calls
  await raw.close();
  await rejects(() => raw.call('machine.list', {}), undefined, 'call on closed client');
});

test('protocol', 'pipe_name_resolution', async ctx => {
  eq(resolvePipeName({ pipeName: 'chrix-explicit-1' }), 'chrix-explicit-1', 'explicit pipe name');
  eq(resolvePipeName({ pipeName: '\\\\.\\pipe\\chrix-explicit-2' }), 'chrix-explicit-2', 'full pipe path normalized');
  eq(resolvePipeName({ env: { CHRIX_PIPE: 'chrix-env-pipe', CHRIX_HOME: 'C:\\ignored' } }), 'chrix-env-pipe', 'CHRIX_PIPE override');
  eq(resolvePipeName({ pipeName: 'chrix-explicit-3', env: { CHRIX_PIPE: 'chrix-env-pipe' } }), 'chrix-explicit-3', 'explicit beats CHRIX_PIPE');
  const home = join(tmpdir(), 'Chrix Home Test') + '\\';
  const root = resolve(home).replace(/[\\/]+$/, '').toUpperCase();
  const expected = createHash('sha256').update(Buffer.from(root, 'utf8')).digest('hex').slice(0, 16);
  eq(homePipeSuffix(home), '-' + expected, 'CHRIX_HOME suffix');
  const sid = currentUserSid();
  check(/^S-1-[0-9-]+$/.test(sid), 'current user SID shape');
  eq(resolvePipeName({ env: { CHRIX_HOME: home } }), `chrix-${sid}-${expected}`, 'default pipe with CHRIX_HOME');
  eq(resolvePipeName({ env: { CHRIX_PIPE: '   ', CHRIX_HOME: home } }), `chrix-${sid}-${expected}`, 'blank CHRIX_PIPE falls back to default');
  eq(homePipeSuffix('   '), '', 'blank home has no suffix');
  eq(resolvePipeName({ env: {} }), `chrix-${sid}`, 'default pipe');
  for (const invalid of ['a/b', 'a\\b', 'x'.repeat(257), 'bad\u0001name', 'bad\nname']) {
    let threw = false;
    try { resolvePipeName({ pipeName: invalid }); } catch { threw = true; }
    check(threw, `invalid pipe name accepted: ${JSON.stringify(invalid)}`);
  }
});

// ---------------------------------------------------------------------------
// machine lifecycle
// ---------------------------------------------------------------------------

test('machine', 'machine_lifecycle_expected_id', async ctx => {
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('life'));
  const created = await client.machine.create({ name });
  eq(created.name, name, 'created name');
  check(/^[0-9a-f]{32}$/.test(created.instanceId) && created.instanceId !== '0'.repeat(32), 'instanceId shape');
  // The contract fixes arch=amd64 and live=false defaults; cpus/ramMiB/image are
  // server-resolved effective values, so assert their shape rather than fake literals.
  eq(created.arch, 'amd64', 'default arch (contract)');
  eq(created.live, false, 'default live (contract)');
  eq(created.state, 'stopped', 'default state');
  check(Number.isInteger(created.cpus) && created.cpus >= 1, 'server-resolved cpus must be a positive integer');
  check(Number.isInteger(created.ramMiB) && created.ramMiB >= 1, 'server-resolved ramMiB must be a positive integer');
  check(typeof created.image === 'string' && created.image.length > 0, 'server-resolved image must be a non-empty string');
  if (ctx.supports('machineRevision')) check(/^[0-9a-f]{64}$/.test(created.revision), 'revision must be 64 lowercase hex');
  await rejects(() => client.machine.create({ name }), -32005, 'duplicate create');
  const got = await client.machine.get(name);
  eq(got.instanceId, created.instanceId, 'get instanceId');
  const listed = await client.machine.list();
  check(listed.machines.some(m => m.name === name && m.instanceId === created.instanceId), 'machine.list contains the machine');
  // A value different from both the fake (2/1024) and real (1/512) defaults.
  const nextCpus = created.cpus === 2 ? 3 : 2;
  const nextRam = created.ramMiB === 1024 ? 1536 : 1024;
  const configured = await client.machine.configure({ name, cpus: nextCpus, ramMiB: nextRam });
  eq(configured.cpus, nextCpus, 'configured cpus');
  eq(configured.ramMiB, nextRam, 'configured ramMiB');
  eq(configured.instanceId, created.instanceId, 'configure keeps instanceId');
  let current = configured;
  if (ctx.supports('machineRevision')) {
    check(/^[0-9a-f]{64}$/.test(configured.revision), 'configured revision');
    check(configured.revision !== created.revision, 'a real configuration change must change revision');
    // compare-and-set: stale expectedRevision -> -32005 and no change
    await rejects(() => client.machine.configure({ name, cpus: created.cpus, expectedRevision: created.revision }), -32005, 'stale expectedRevision');
    const afterStale = await client.machine.get(name);
    eq(afterStale.cpus, nextCpus, 'stale expectedRevision must not change configuration');
    eq(afterStale.revision, configured.revision, 'stale expectedRevision must not change revision');
    // matching expectedRevision applies and advances the revision
    const cas = await client.machine.configure({ name, cpus: created.cpus, ramMiB: created.ramMiB, expectedRevision: configured.revision });
    eq(cas.cpus, created.cpus, 'compare-and-set cpus');
    eq(cas.ramMiB, created.ramMiB, 'compare-and-set ramMiB');
    check(cas.revision !== configured.revision, 'compare-and-set change advances revision');
    // a no-op configure keeps the revision
    const noop = await client.machine.configure({ name, cpus: created.cpus, expectedRevision: cas.revision });
    eq(noop.revision, cas.revision, 'no-op configure preserves revision');
    // malformed revision is rejected by the schema
    await rejects(() => client.machine.configure({ name, cpus: created.cpus, expectedRevision: 'not-a-revision' }), -32602, 'malformed expectedRevision');
    current = noop;
  }
  const wrong = created.instanceId === '1'.repeat(32) ? '2'.repeat(32) : '1'.repeat(32);
  await rejects(() => client.machine.start(name, { expectedId: wrong }), -32005, 'start with stale expectedId');
  eq((await client.machine.get(name)).state, 'stopped', 'stale expectedId must not start the machine');
  const started = await startMachine(client, name, { expectedId: created.instanceId });
  eq(started.state, 'running', 'started state');
  eq(started.instanceId, created.instanceId, 'start keeps instanceId');
  await rejects(() => client.machine.configure({ name, cpus: created.cpus }), -32005, 'configure while running');
  const stopped = await client.machine.stop(name, { expectedId: created.instanceId });
  eq(stopped.state, 'stopped', 'stopped state');
  eq(stopped.instanceId, created.instanceId, 'stop keeps instanceId');
  eq((await client.machine.stop(name)).state, 'stopped', 'stop is idempotent');
  eq((await client.machine.delete(name, { expectedId: created.instanceId })).deleted, true, 'delete result');
  await rejects(() => client.machine.get(name), -32004, 'get after delete');
  const recreated = await client.machine.create({ name });
  check(recreated.instanceId !== created.instanceId, 'recreated machine must get a new instanceId');
  if (ctx.supports('machineRevision')) check(recreated.revision !== current.revision, 'recreated machine gets a fresh revision');
  await rejects(() => client.machine.get(ctx.name('missing')), -32004, 'unknown machine');
  // capability conditions on create: arm64 / live are declared per implementation
  const armName = ctx.machine(ctx.name('arm'));
  if (ctx.supports('arch.arm64')) eq((await client.machine.create({ name: armName, arch: 'arm64' })).arch, 'arm64', 'arm64 create');
  else await rejects(() => client.machine.create({ name: armName, arch: 'arm64' }), -32003, 'arm64 without arch.arm64');
  const liveName = ctx.machine(ctx.name('live'));
  if (ctx.supports('liveFork')) eq((await client.machine.create({ name: liveName, live: true })).live, true, 'live create');
  else await rejects(() => client.machine.create({ name: liveName, live: true }), -32003, 'live without liveFork');
});

// ---------------------------------------------------------------------------
// raw streams + files
// ---------------------------------------------------------------------------

test('stream', 'raw_pipe_large_roundtrip', async ctx => {
  ctx.requireCapability('guestFs');
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('raw'));
  await client.machine.create({ name });
  await startMachine(client, name);
  const size = 1024 * 1024 + 7;
  const data = Buffer.alloc(size);
  for (let i = 0; i < size; i++) data[i] = (i * 31 + (i >> 7)) & 255;
  const written = await client.fs.write(name, '/root/raw.bin', data, { expectedBytes: size });
  eq(written.bytesWritten, size, 'fs.write bytesWritten');
  const read = await client.fs.read(name, '/root/raw.bin');
  check(read.equals(data), '1 MiB binary roundtrip through raw pipes');
  // stream direction is enforced by the client
  const up = await client.openStream('upload');
  check(typeof up.streamId === 'string' && up.streamId.length > 0, 'upload streamId');
  check(!up.pipeName.startsWith('\\\\'), 'stream pipeName must be bare');
  const e1 = await rejects(() => up.readAll(), undefined, 'read on upload stream');
  check(e1 instanceof TypeError, 'upload read must be TypeError');
  up.destroy();
  const down = await client.openStream('download');
  const e2 = await rejects(() => down.write('x'), undefined, 'write on download stream');
  check(e2 instanceof TypeError, 'download write must be TypeError');
  down.destroy();
  // stream.close releases an unconnected reservation; a second close is -32004
  const reserved = await client.call('stream.open', { direction: 'upload' });
  eq((await client.call('stream.close', { streamId: reserved.streamId })).closed, true, 'stream.close');
  await rejects(() => client.call('stream.close', { streamId: reserved.streamId }), -32004, 'double stream.close');
  // unknown stream id in an operation -> -32004
  await rejects(() => client.call('fs.read', { name, path: '/root/raw.bin', streamId: 'st-missing' }), -32004, 'unknown streamId');
  // wrong direction in an operation -> -32602
  const wrong = await client.call('stream.open', { direction: 'download' });
  const wrongSocket = net.connect(`\\\\.\\pipe\\${wrong.pipeName}`);
  await new Promise((res, rej) => { wrongSocket.once('connect', res); wrongSocket.once('error', rej); });
  await rejects(() => client.call('fs.write', { name, path: '/root/wrong.bin', streamId: wrong.streamId }), -32602, 'download stream used for upload');
  wrongSocket.destroy();
});

test('fs', 'fs_operations', async ctx => {
  ctx.requireCapability('guestFs');
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('fs'));
  await client.machine.create({ name });
  await rejects(() => client.fs.stat(name, '/'), -32005, 'fs.stat on stopped machine');
  await startMachine(client, name);
  const small = Buffer.from('hello fs\n');
  eq((await client.fs.write(name, '/root/a.txt', small)).bytesWritten, small.length, 'write bytes');
  await rejects(() => client.fs.write(name, '/root/a.txt', Buffer.from('changed')), -32005, 'write without overwrite');
  eq((await client.fs.read(name, '/root/a.txt')).toString(), 'hello fs\n', 'refused overwrite must not change the file');
  eq((await client.fs.write(name, '/root/a.txt', Buffer.from('changed!'), { overwrite: true })).bytesWritten, 8, 'overwrite');
  await rejects(() => client.fs.write(name, '/root/b.bin', Buffer.from('abc'), { expectedBytes: 4 }), -32005, 'expectedBytes mismatch');
  await rejects(() => client.fs.stat(name, '/root/b.bin'), -32004, 'mismatched write must not publish the file');
  const info = await client.fs.stat(name, '/root/a.txt');
  eq(info.kind, 'file', 'stat kind');
  eq(info.sizeBytes, 8, 'stat sizeBytes');
  eq((await client.fs.stat(name, '/root')).kind, 'directory', 'directory stat');
  for (const f of ['c1', 'c2', 'c3']) await client.fs.write(name, `/root/${f}`, Buffer.from(f));
  const first = await client.fs.list(name, '/root', { limit: 2 });
  check(first.entries.length > 0 && first.entries.length <= 2, 'first page size');
  check(typeof first.cursor === 'string', 'first page cursor');
  const seen = first.entries.map(e => e.path);
  let cursor = first.cursor;
  while (cursor) {
    const page = await client.fs.list(name, '/root', { cursor, limit: 2 });
    seen.push(...page.entries.map(e => e.path));
    cursor = page.cursor;
  }
  for (const expected of ['/root/a.txt', '/root/c1', '/root/c2', '/root/c3']) check(seen.includes(expected), `fs.list missing ${expected}`);
  eq(new Set(seen).size, seen.length, 'fs.list pagination must not duplicate entries');
  eq((await client.fs.read(name, '/root/a.txt', { offsetBytes: 1, lengthBytes: 4 })).toString(), 'hang', 'offset/length window');
  await rejects(() => client.fs.stat(name, '/root/missing'), -32004, 'unknown path');
  await rejects(() => client.fs.stat(name, 'relative/path'), -32602, 'relative path');
});

// ---------------------------------------------------------------------------
// exec / pty / session
// ---------------------------------------------------------------------------

test('exec', 'exec_run_streams_timeout', async ctx => {
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('exec'));
  await client.machine.create({ name });
  await rejects(() => client.exec.run(name, ['/bin/echo', 'x']), -32005, 'exec on stopped machine');
  await startMachine(client, name);
  const echo = await client.exec.run(name, ['/bin/echo', 'hello', 'world']);
  eq(echo.exit, 0, 'echo exit');
  eq(echo.stdout.toString(), 'hello world\n', 'echo stdout');
  eq(echo.stderr.length, 0, 'echo stderr');
  const shell = await client.exec.shell(name, 'printf out; printf err >&2; exit 7');
  eq(shell.exit, 7, 'shell exit');
  eq(shell.stdout.toString(), 'out', 'shell stdout');
  eq(shell.stderr.toString(), 'err', 'shell stderr');
  const binary = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
  const cat = await client.exec.run(name, ['/bin/cat'], { stdin: binary });
  eq(cat.exit, 0, 'cat exit');
  check(cat.stdout.equals(binary), 'binary stdin/stdout roundtrip');
  const empty = await client.exec.run(name, ['/bin/cat'], { stdin: Buffer.alloc(0) });
  eq(empty.exit, 0, 'cat empty exit');
  eq(empty.stdout.length, 0, 'cat empty stdout');
  eq((await client.exec.run(name, ['/bin/pwd'], { cwd: '/tmp' })).stdout.toString(), '/tmp\n', 'cwd');
  eq((await client.exec.run(name, ['/bin/sleep', '5'], { timeoutMs: 150 })).exit, 124, 'timeoutMs -> exit 124');
  eq((await client.exec.run(name, ['/no/such/program'])).exit, 127, 'unknown program -> 127');
  await rejects(() => client.exec.run(name, []), undefined, 'empty argv');
  await rejects(() => client.exec.run(name, ['/bin/echo', 'bad\u0000arg']), undefined, 'NUL in argv');
});

test('exec', 'exec_cancel_abort_signal', async ctx => {
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('cancel'));
  await client.machine.create({ name });
  await startMachine(client, name);
  const executionId = 'sdk-cancel-' + randomBytes(4).toString('hex');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 300);
  const startedAt = Date.now();
  let error;
  try { await client.exec.run(name, ['/bin/sleep', '30'], { executionId, signal: controller.signal }); }
  catch (e) { error = e; } finally { clearTimeout(timer); }
  check(error && isAbortError(error), `expected AbortError, got ${error?.name}: ${error?.message}`);
  check(Date.now() - startedAt < 10000, 'cancellation took too long');
  eq((await client.exec.cancel(name, executionId)).cancelled, false, 'cancel after completion');
  eq((await client.exec.run(name, ['/bin/true'])).exit, 0, 'machine usable after cancel');
  const pre = new AbortController();
  pre.abort();
  const preError = await rejects(() => client.exec.run(name, ['/bin/sleep', '5'], { signal: pre.signal }), undefined, 'pre-aborted signal');
  check(isAbortError(preError), 'pre-aborted must be AbortError');
  await rejects(() => client.exec.cancel(name, 'zz-no-such-exec'), -32004, 'cancel unknown executionId');
});

test('exec', 'exec_spawn_wait_signal', async ctx => {
  ctx.requireCapability('execAsync');
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('spawn'));
  await client.machine.create({ name });
  await startMachine(client, name);
  const spawned = await client.exec.spawn(name, ['/bin/cat'], { stdin: Buffer.from('spawned\n') });
  check(typeof spawned.executionId === 'string' && spawned.executionId.length > 0, 'spawn executionId');
  eq((await spawned.wait({ timeoutMs: 10000 })).exit, 0, 'spawn exit');
  eq((await spawned.output()).stdout.toString(), 'spawned\n', 'spawn stdout stream');
  spawned.close();
  const sleeping = await client.exec.spawn(name, ['/bin/sleep', '30'], { executionId: 'sdk-spawn-' + randomBytes(4).toString('hex') });
  await rejects(() => sleeping.wait({ timeoutMs: 50 }), -32005, 'exec.wait timeout');
  eq((await sleeping.signal(9)).sent, true, 'exec.signal result');
  eq((await sleeping.wait({ timeoutMs: 10000 })).exit, 137, 'SIGKILL exit 137');
  eq((await sleeping.wait()).exit, 137, 'exec.wait after completion');
  sleeping.close();
  await rejects(() => client.exec.wait(name, 'zz-no-such-exec'), -32004, 'wait unknown executionId');
  await rejects(() => client.exec.signal(name, 'zz-no-such-exec', 9), -32004, 'signal unknown executionId');
});

test('pty', 'pty_open_resize_close', async ctx => {
  ctx.requireCapability('pty');
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('pty'));
  await client.machine.create({ name });
  await startMachine(client, name);
  const pty = await client.pty.open(name, { argv: ['/bin/cat'], cols: 80, rows: 24 });
  check(typeof pty.ptyId === 'string' && pty.ptyId.length > 0, 'ptyId');
  check(typeof pty.executionId === 'string', 'pty executionId');
  const resized = await pty.resize(100, 32);
  eq(resized.cols, 100, 'resize cols');
  eq(resized.rows, 32, 'resize rows');
  await pty.write('terminal\n');
  await pty.endInput();
  eq((await pty.output()).toString(), 'terminal\n', 'pty stdout stream');
  eq((await pty.wait({ timeoutMs: 10000 })).exit, 0, 'pty exit');
  eq((await pty.close()).closed, true, 'pty.close');
  await rejects(() => client.pty.resize(name, pty.ptyId, 80, 24), -32004, 'resize unknown pty');
  await rejects(() => client.pty.close(name, pty.ptyId), -32004, 'close unknown pty');
});

test('session', 'session_lifecycle', async ctx => {
  ctx.requireCapability('execSessions');
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('sess'));
  await client.machine.create({ name });
  await rejects(() => client.session.open(name), -32005, 'session.open on stopped machine');
  await startMachine(client, name);
  const opened = await client.session.open(name, { persistentShell: true });
  check(typeof opened.sessionId === 'string' && opened.sessionId.length > 0, 'sessionId');
  eq(opened.instanceId, (await client.machine.get(name)).instanceId, 'session instanceId');
  eq(opened.persistentShell, true, 'persistentShell');
  eq((await client.session.status(name, opened.sessionId)).sessionId, opened.sessionId, 'session.status');
  // persistent shell: one combined text stdout channel (guest PTY), no exit-killing command
  const exec = await client.session.exec(name, opened.sessionId, 'printf hi');
  eq(exec.exit, 0, 'session.exec exit');
  eq(exec.stdout.toString(), 'hi', 'session.exec combined stdout');
  check(typeof exec.elapsedMs === 'number', 'session.exec elapsedMs');
  const failed = await client.session.exec(name, opened.sessionId, 'printf x; false');
  eq(failed.exit, 1, 'persistent shell exit status');
  eq(failed.stdout.toString(), 'x', 'persistent shell output before the failing command');
  // one-shot guest shell execution supports stdin and separate stderr streams
  const oneshot = await client.session.exec(name, opened.sessionId, 'cat; printf two >&2; exit 4', {
    persistentShell: false, stdin: Buffer.from('payload'), stderr: true,
  });
  eq(oneshot.exit, 4, 'one-shot session.exec exit');
  eq(oneshot.stdout.toString(), 'payload', 'one-shot session.exec stdout');
  eq(oneshot.stderr.toString(), 'two', 'one-shot session.exec stderr');
  // session.run is one-shot argv (never shell) with stdin/stdout/stderr
  const run = await client.session.run(name, opened.sessionId, ['/bin/cat'], { stdin: Buffer.from('via-session') });
  eq(run.exit, 0, 'session.run exit');
  eq(run.stdout.toString(), 'via-session', 'session.run stdout');
  eq(run.stderr.length, 0, 'session.run stderr');
  // the persistent shell is still alive after the one-shot operations
  eq((await client.session.exec(name, opened.sessionId, 'printf alive')).stdout.toString(), 'alive', 'persistent shell survives one-shot calls');
  const other = await ctx.connect();
  await rejects(() => other.session.status(name, opened.sessionId), -32004, 'session lease bound to opening connection');
  eq((await client.session.close(name, opened.sessionId)).closed, true, 'session.close');
  await rejects(() => client.session.status(name, opened.sessionId), -32004, 'status after close');
});

// ---------------------------------------------------------------------------
// snapshot / guest.fetch / shm
// ---------------------------------------------------------------------------

test('snapshot', 'snapshot_lifecycle', async ctx => {
  ctx.requireCapability('snapshots');
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('snap'));
  await client.machine.create({ name });
  const snap = await client.snapshot.checkpoint(name, 'base');
  eq(snap.name, name, 'snapshot name');
  eq(snap.tag, 'base', 'snapshot tag');
  eq(snap.kind, 'cold', 'stopped machine default kind');
  await rejects(() => client.snapshot.checkpoint(name, 'base'), -32005, 'duplicate tag');
  check((await client.snapshot.list(name)).snapshots.some(s => s.tag === 'base'), 'snapshot.list contains base');
  const childName = ctx.machine(ctx.name('fork'));
  const child = await client.snapshot.fork(name, childName, { tag: 'child-tag' });
  eq(child.name, childName, 'fork target');
  eq(child.state, 'stopped', 'cold fork is stopped');
  check(child.instanceId !== (await client.machine.get(name)).instanceId, 'fork child has its own instanceId');
  const restoredName = ctx.machine(ctx.name('rest'));
  const restored = await client.snapshot.restore(name, 'base', restoredName);
  eq(restored.name, restoredName, 'restore target');
  check(restored.instanceId !== child.instanceId, 'restore gets a new instanceId');
  const tree = await client.snapshot.tree(name);
  check(tree.nodes.some(n => n.name === name), 'tree has the source machine');
  check(tree.nodes.some(n => n.name === childName && n.parent === name), 'tree links child to parent');
  eq((await client.snapshot.drop(name, 'base')).removed, true, 'snapshot.drop');
  await rejects(() => client.snapshot.drop(name, 'base'), -32004, 'drop missing tag');
  await rejects(() => client.snapshot.restore(name, 'base', ctx.machine(ctx.name('rest2'))), -32004, 'restore missing tag');
  if (ctx.supports('liveFork')) {
    await rejects(() => client.snapshot.checkpoint(name, 'live-tag', { kind: 'live' }), -32003, 'live checkpoint on a non-live machine');
  }
});

test('guest', 'guest_fetch_streams', async ctx => {
  ctx.requireCapability('guestFetch');
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('fetch'));
  await client.machine.create({ name });
  await rejects(() => client.guest.fetch(name, { port: 18080, path: '/health' }), -32005, 'guest.fetch on stopped machine');
  await startMachine(client, name);
  const port = 18080;
  const server = await startGuestHttp(ctx, client, name, port);
  try {
    const health = await client.guest.fetch(name, { port, path: '/health' });
    eq(health.status, 200, 'health status');
    eq(health.statusText, 'OK', 'health statusText');
    eq(JSON.parse(health.text()).ok, true, 'health json body');
    eq(health.body.length, health.bytes, 'bodyBytes equals streamed bytes');
    const missing = await client.guest.fetch(name, { port, path: '/missing' });
    eq(missing.status, 404, 'missing status');
    eq(missing.body.length, missing.bytes, 'missing bodyBytes equals streamed bytes');
    const head = await client.guest.fetch(name, { port, path: '/health', method: 'HEAD' });
    eq(head.status, 200, 'HEAD status');
    eq(head.bytes, 0, 'HEAD bodyBytes');
    eq(head.body.length, 0, 'HEAD body');
    const posted = await client.guest.fetch(name, { port, path: '/submit', method: 'POST', body: Buffer.from('payload') });
    check(posted.status >= 400 && posted.status <= 599, `POST status must be a 4xx/5xx from the server, got ${posted.status}`);
    eq(posted.body.length, posted.bytes, 'POST bodyBytes equals streamed bytes');
    if (ctx.mode === 'real') {
      // A real guest has no listener on an unserved port; the fake fixture always answers.
      await rejects(() => client.guest.fetch(name, { port: 18099, path: '/health' }), -32004, 'no listener on guest loopback port');
    }
    await rejects(() => client.guest.fetch(name, { port: 0, path: '/health' }), undefined, 'invalid port');
    await rejects(() => client.guest.fetch(name, { port, path: '/health', method: 'GET', body: 'x' }), undefined, 'GET with body');
  } finally { await stopGuestHttp(server); }
});

test('shm', 'shm_lifecycle', async ctx => {
  ctx.requireCapability('shm');
  ctx.requireCapability('hostPermissions');
  const client = await ctx.connect();
  const name = ctx.machine(ctx.name('shm'));
  await client.machine.create({ name });
  // Permission references are checked on the stopped machine, where no broker lease can
  // hide an authorization decision behind a busy conflict.
  eq((await client.permissions.get(name)).grants.length, 0, 'permissions.get without grants');
  eq((await client.permissions.configure(name, [])).grants.length, 0, 'revoking an empty grant set');
  await rejects(() => client.permissions.configure(name, [{ kind: 'sharedMemory', grantRef: 'not-a-ref' }]), -32602, 'malformed grantRef');
  await rejects(() => client.permissions.configure(name, [{ kind: 'nope', grantRef: '0'.repeat(31) + '1' }]), -32602, 'unknown grant kind');
  if (ctx.mode === 'real') {
    // A real daemon resolves references against current host policy and cannot create
    // authority: issuing a sharedMemory allocation needs a local interactive operator
    // (`chrix grants approve NAME sharedMemory`). This non-interactive suite must not
    // fabricate one, so an unauthorized reference is refused and binds nothing.
    await rejects(() => client.permissions.configure(name, [{ kind: 'sharedMemory', grantRef: randomBytes(16).toString('hex') }]), -32005, 'unauthorized grant reference');
    eq((await client.permissions.get(name)).grants.length, 0, 'unauthorized configure must not bind grants');
  }
  await startMachine(client, name);
  // Without a bound sharedMemory authorization the region list is empty and mutations are refused.
  eq((await client.shm.list(name)).regions.length, 0, 'shm.list without authorization');
  await rejects(() => client.shm.create(name, 'sdkbuf', 1024), -32004, 'shm.create without authorization');
  await rejects(() => client.shm.stat(name, 'sdkbuf'), -32004, 'shm.stat without authorization');
  await rejects(() => client.shm.close(name, 'sdkbuf'), -32004, 'shm.close without authorization');
  if (ctx.mode === 'real') {
    // The broker owns the machine lease while running, so authorization cannot be hot-attached.
    await rejects(() => client.permissions.configure(name, []), -32005, 'permissions.configure while the broker owns the lease');
    await rejects(() => client.permissions.configure(name, [{ kind: 'sharedMemory', grantRef: randomBytes(16).toString('hex') }]), -32005, 'permissions.configure hot attach');
    eq((await client.permissions.get(name)).grants.length, 0, 'permissions stay empty');
    return;
  }
  const grantRef = randomBytes(16).toString('hex');
  const configured = await client.permissions.configure(name, [{ kind: 'sharedMemory', grantRef }]);
  eq(configured.grants.length, 1, 'grant configured');
  eq((await client.permissions.get(name)).grants[0].kind, 'sharedMemory', 'grant read back');
  const region = await client.shm.create(name, 'sdkbuf', 1024);
  eq(region.region, 'sdkbuf', 'region name');
  eq(region.sizeBytes, 1024, 'region size');
  eq(region.generation, 1, 'initial generation');
  eq((await client.shm.list(name)).regions.length, 1, 'shm.list');
  eq((await client.shm.stat(name, 'sdkbuf')).region, 'sdkbuf', 'shm.stat');
  const payload = Buffer.from('HELLO-SHM-NODE');
  const written = await client.shm.write(name, 'sdkbuf', 16, payload);
  eq(written.bytesWritten, payload.length, 'shm write bytes');
  eq(written.generation, 2, 'generation after write');
  const read = await client.shm.read(name, 'sdkbuf', 16, payload.length);
  check(read.data.equals(payload), 'shm read roundtrip');
  eq(read.generation, 2, 'read generation');
  await rejects(() => client.call('shm.write', { name, region: 'sdkbuf', offsetBytes: 0, lengthBytes: 5, streamId: 'st-missing' }), -32004, 'shm.write unknown stream');
  eq((await client.shm.close(name, 'sdkbuf')).closed, true, 'shm.close');
  await rejects(() => client.shm.stat(name, 'sdkbuf'), -32004, 'stat after close');
});

// ---------------------------------------------------------------------------
// events
// ---------------------------------------------------------------------------

test('events', 'events_subscribe_query_notifications', async ctx => {
  ctx.requireCapability('events');
  const client = await ctx.connect();
  const notifications = [];
  client.onEvent((subscriptionId, item) => notifications.push({ subscriptionId, item }));
  const sub = await client.events.subscribe({});
  check(/^[0-9a-f]{32}$/.test(sub.subscriptionId), 'subscriptionId shape');
  eq(typeof sub.head.seq, 'string', 'head seq is a decimal string');
  const name = ctx.machine(ctx.name('ev'));
  await client.machine.create({ name });
  const deadline = Date.now() + 5000;
  while (!notifications.some(n => n.item?.kind === 'machine.created' && n.item?.name === name) && Date.now() < deadline) await sleep(20);
  const found = notifications.find(n => n.item?.kind === 'machine.created' && n.item?.name === name);
  check(found, 'events.item notification for machine.created');
  eq(found.subscriptionId, sub.subscriptionId, 'notification subscriptionId');
  check(BigInt(found.item.cursor.seq) > BigInt(sub.head.seq), 'notification cursor must advance');
  const query = await client.events.query({ name, limit: 10 });
  check(query.items.some(i => i.kind === 'machine.created'), 'events.query item');
  check(typeof query.next.seq === 'string' && typeof query.head.seq === 'string' && typeof query.hasMore === 'boolean', 'query paging shape');
  const other = await ctx.connect();
  const otherNotifications = [];
  other.onEvent(() => otherNotifications.push(1));
  await startMachine(other, name);
  await sleep(250);
  eq(otherNotifications.length, 0, 'notifications are scoped to the subscribed control connection');
  await client.events.unsubscribe(sub.subscriptionId);
  const before = notifications.length;
  await client.machine.stop(name);
  await sleep(250);
  eq(notifications.length, before, 'no notifications after unsubscribe');
  await rejects(() => client.events.unsubscribe(sub.subscriptionId), -32004, 'unsubscribe twice');
  if (ctx.supports('kernelEvents')) {
    const cfg = await client.events.configure({ name, enabled: false, writePrefixes: ['/var/log'], retentionSeconds: 600 });
    eq(cfg.name, name, 'events.configure name');
    eq(cfg.enabled, false, 'events.configure enabled');
    eq(cfg.retentionSeconds, 600, 'events.configure retention');
  } else {
    await rejects(() => client.events.configure({ name, enabled: false }), -32003, 'events.configure without kernelEvents');
  }
});

// ---------------------------------------------------------------------------
// capability gating (also the only group run against the zero-capability fake)
// ---------------------------------------------------------------------------

const GATES = [
  ['exec.spawn', { name: 'zz-no-such', argv: ['/bin/true'] }, 'execAsync'],
  ['pty.open', { name: 'zz-no-such', cols: 80, rows: 24, stdin: 'zz', stdout: 'zz' }, 'pty'],
  ['fs.stat', { name: 'zz-no-such', path: '/' }, 'guestFs'],
  ['snapshot.list', { name: 'zz-no-such' }, 'snapshots'],
  ['guest.fetch', { name: 'zz-no-such', port: 8080, path: '/' }, 'guestFetch'],
  ['shm.list', { name: 'zz-no-such' }, 'shm'],
  ['session.open', { name: 'zz-no-such' }, 'execSessions'],
  ['events.subscribe', {}, 'events'],
  ['events.configure', { name: 'zz-no-such', enabled: false }, 'kernelEvents'],
  ['share.list', { name: 'zz-no-such' }, 'hostShares'],
  ['port.list', { name: 'zz-no-such' }, 'portForward'],
  ['wayland.status', { name: 'zz-no-such' }, 'wayland'],
  ['image.list', {}, 'imageCatalog'],
  ['metrics.get', { name: 'zz-no-such' }, 'resourceBudgets'],
  ['replay.list', { name: 'zz-no-such' }, 'replay'],
  ['cli.invoke', { argv: ['version'], cwd: '/', stdout: 'zz', stderr: 'zz' }, 'cliCompat'],
];

test('capability', 'capability_gating', async ctx => {
  const client = await ctx.connect();
  eq(new Set(client.capabilities).size, client.capabilities.length, 'capability uniqueness');
  for (const [method, params, capability] of GATES) {
    if (!ctx.supports(capability)) {
      const error = await rejects(() => client.call(method, params), -32003, `${method} without ${capability}`);
      check(isMachineError(error, -32003), `${method} must fail with MachineError -32003`);
    } else {
      try { await client.call(method, params); }
      catch (e) {
        check(e.code !== -32003 && e.code !== -32602, `${method} with ${capability} must not be unsupported/invalid: ${e.code} ${e.message}`);
      }
    }
  }
  // the high-level client refuses undeclared capabilities locally with -32003
  if (!ctx.supports('execAsync')) {
    await rejects(() => client.exec.spawn('zz-no-such', ['/bin/true']), -32003, 'client spawn pre-check');
    await rejects(() => client.exec.wait('zz-no-such', 'x'), -32003, 'client wait pre-check');
    await rejects(() => client.exec.signal('zz-no-such', 'x', 9), -32003, 'client signal pre-check');
  }
  if (!ctx.supports('guestFs')) {
    await rejects(() => client.fs.stat('zz-no-such', '/'), -32003, 'client fs pre-check');
  }
  if (!ctx.supports('pty')) await rejects(() => client.pty.open('zz-no-such'), -32003, 'client pty pre-check');
  if (!ctx.supports('snapshots')) await rejects(() => client.snapshot.list('zz-no-such'), -32003, 'client snapshot pre-check');
  if (!ctx.supports('guestFetch')) await rejects(() => client.guest.fetch('zz-no-such', { port: 1, path: '/' }), -32003, 'client fetch pre-check');
  if (!ctx.supports('shm')) await rejects(() => client.shm.list('zz-no-such'), -32003, 'client shm pre-check');
  if (!ctx.supports('execSessions')) await rejects(() => client.session.open('zz-no-such'), -32003, 'client session pre-check');
  if (!ctx.supports('events')) await rejects(() => client.events.subscribe({}), -32003, 'client events pre-check');
  if (!ctx.supports('kernelEvents')) await rejects(() => client.events.configure({ name: 'zz-no-such', enabled: false }), -32003, 'client events.configure pre-check');
  if (!ctx.supports('hostPermissions')) await rejects(() => client.permissions.get('zz-no-such'), -32003, 'client permissions pre-check');
  if (!ctx.supports('arch.arm64')) await rejects(() => client.machine.create({ name: 'zz-no-such', arch: 'arm64' }), -32003, 'client arm64 pre-check');
  if (!ctx.supports('liveFork')) await rejects(() => client.machine.create({ name: 'zz-no-such', live: true }), -32003, 'client live pre-check');
  if (!ctx.supports('machineRevision')) {
    // expectedRevision is accepted only with machineRevision: the server refuses it with
    // -32003 even on an existing stopped machine, and the client refuses it locally.
    const name = ctx.machine(ctx.name('rev'));
    await client.machine.create({ name });
    await rejects(() => client.call('machine.configure', { name, cpus: 1, expectedRevision: '0'.repeat(64) }), -32003, 'server expectedRevision without machineRevision');
    await rejects(() => client.machine.configure({ name, cpus: 1, expectedRevision: '0'.repeat(64) }), -32003, 'client expectedRevision pre-check');
  }
});

// ---------------------------------------------------------------------------
// legacy SDK migration
// ---------------------------------------------------------------------------

test('legacy', 'runtime_session_migration', async ctx => {
  ctx.requireCapability('guestFs');
  const runtime = await Runtime.open({ pipeName: ctx.target.pipeName, env: {} });
  check(runtime.cli === undefined, 'legacy CLI wrapper must be gone (no chrix.exe launch)');
  const name = ctx.machine(ctx.name('legacy'));
  eq(await runtime.create(name), name, 'runtime.create');
  const vm = await startLegacy(runtime, name);
  try {
    const exec = await vm.exec('printf FROM-NODE; exit 7');
    eq(exec.code, 7, 'legacy exec exit');
    eq(exec.output, 'FROM-NODE', 'legacy exec output');
    const payload = Buffer.from([0, 255, 128, 10]);
    const run = await vm.run('/bin/cat', [], { stdin: payload });
    eq(run.code, 0, 'legacy run exit');
    check(run.stdout.equals(payload), 'legacy run stdout');
    eq(run.stderr.length, 0, 'legacy run stderr');
    const file = Buffer.from('legacy-file-bytes');
    await vm.createFile('/root/legacy.bin', file);
    check((await vm.read('/root/legacy.bin')).equals(file), 'legacy file roundtrip');
    await rejects(() => vm.createFile('/root/legacy.bin', Buffer.from('x')), -32005, 'legacy createFile refuses overwrite');
    if (ctx.supports('guestFetch')) {
      const server = await startGuestHttp(ctx, vm.session.client, name, 18080);
      try {
        const fetched = await vm.fetch(18080, '/health');
        eq(fetched.status, 200, 'legacy fetch status');
        eq(fetched.json().ok, true, 'legacy fetch json');
      } finally { await stopGuestHttp(server); }
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 300);
    let aborted;
    try { await vm.run('/bin/sleep', ['30'], { signal: controller.signal }); }
    catch (e) { aborted = e; } finally { clearTimeout(timer); }
    check(aborted && isAbortError(aborted), 'legacy run AbortSignal cancellation');
    const attached = await runtime.connect(name);
    const pwd = await attached.run('/bin/pwd', [], { cwd: '/tmp' });
    eq(pwd.stdout.toString(), '/tmp\n', 'runtime.connect run');
    const removed = await rejects(() => attached.hostCapabilities(), -32003, 'removed legacy MCP tool');
    check(isMachineError(removed, -32003), 'removed legacy method must be MachineError -32003');
    await attached.close();
    const state = (await (await ctx.connect()).machine.get(name)).state;
    eq(state, 'running', 'closing a connected session leaves the machine running');
  } finally { await vm.close(); }
  const listed = await runtime.list();
  check(Array.isArray(listed), 'runtime.list returns an array');
  check(listed.some(m => m.name === name && m.state === 'stopped'), 'vm.close stops the machine');
  // createVm is the same daemon path; hostCommands callbacks are refused, not faked
  await rejects(() => createVm({ name: ctx.name('cv'), pipeName: ctx.target.pipeName, hostCommands: { x: () => '' } }), undefined, 'createVm hostCommands refused');
  const cvName = ctx.name('cv');
  let cv;
  try { cv = await createVm({ name: cvName, pipeName: ctx.target.pipeName }); }
  catch (e) {
    if (!isReadinessTimeout(e)) throw e;
    // createVm created the machine before start failed; start it through the legacy facade.
    cv = await startLegacy(runtime, cvName);
  }
  try {
    eq((await cv.run('/bin/true')).code, 0, 'createVm started machine');
  } finally {
    await cv.close();
  }
  const cleanup = await ctx.connect();
  eq((await cleanup.machine.get(cvName)).state, 'stopped', 'createVm close stops the machine');
  await cleanup.machine.delete(cvName);
});

test('legacy', 'sdk_has_no_chrix_process_launch', async () => {
  const source = readFileSync(join(ROOT, 'sdk', 'js', 'chrix.mjs'), 'utf8');
  check(!/chrix\.exe/i.test(source), 'sdk/js/chrix.mjs must not reference the chrix executable');
  check(!/\bspawn\s*\(/.test(source), 'sdk/js/chrix.mjs must not spawn child processes');
  check(!/\b(execFile|execSync|spawnSync)\s*\(/.test(source), 'sdk/js/chrix.mjs must not launch child processes');
  const imports = source.split(/\r?\n/).filter(l => l.includes('child_process'));
  eq(imports.length, 1, 'child_process is imported once');
  check(/import \{ execFileSync \} from 'node:child_process'/.test(imports[0]), 'child_process is only imported for the whoami SID lookup');
  eq((source.match(/execFileSync\(/g) ?? []).length, 1, 'exactly one child process call');
  check(source.includes("execFileSync('whoami', ['/user', '/fo', 'csv', '/nh']"), 'the only child process is whoami for the SID');
  check(!/from\s+['"][^'"]*portable\.mjs['"]/.test(source), 'native client must not import the Wasm portable backend');
});

// ---------------------------------------------------------------------------
// Wasm browser / portable subset handshake
// ---------------------------------------------------------------------------

test('wasm', 'wasm_subset_handshake_preserves_backends', async () => {
  const browser = await import('../../sdk/browser/chrix.mjs');
  const portable = await import('../../sdk/js/portable.mjs');
  const daemonOnly = ['liveFork', 'guestFs', 'snapshots', 'pty', 'execAsync', 'guestFetch', 'shm',
    'events', 'kernelEvents', 'dockerEngine', 'dockerIsolated', 'wayland', 'hostShares',
    'portForward', 'execSessions', 'hostPermissions', 'cliCompat', 'mcpCompat', 'replay', 'resourceBudgets'];
  for (const [backend, caps] of [['browser', browser.WASM_BROWSER_CAPABILITIES], ['portable', browser.WASM_PORTABLE_CAPABILITIES]]) {
    check(caps.includes('arch.arm64'), `${backend} declares arch.arm64`);
    check(caps.includes(`wasm.${backend}`), `${backend} declares its backend marker`);
    for (const capability of daemonOnly) check(!caps.includes(capability), `${backend} must not claim daemon capability ${capability}`);
    const handshake = browser.wasmHandshake(backend, { major: 1 });
    eq(handshake.major, 1, `${backend} handshake major`);
    eq(handshake.capabilities.join(','), [...caps].join(','), `${backend} handshake capabilities`);
    const unsupported = await rejects(() => browser.wasmHandshake(backend, { major: 2 }), -32002, `${backend} major 2`);
    eq(unsupported.code, -32002, `${backend} version error code`);
  }
  // prototypes answer the handshake without constructing a Worker or booting Wasm
  const browserInit = await browser.BrowserMachine.prototype.initialize.call({}, { major: 1 });
  eq(browserInit.major, 1, 'BrowserMachine.initialize');
  check(browserInit.capabilities.includes('wasm.browser'), 'BrowserMachine handshake marker');
  const portableInit = await portable.PortableMachine.prototype.initialize.call({}, { major: 1 });
  eq(portableInit.major, 1, 'PortableMachine.initialize');
  check(portableInit.capabilities.includes('wasm.portable'), 'PortableMachine handshake marker');
  eq(browser.BrowserMachine.prototype.supports.call({}, 'wasm.console'), true, 'browser supports console');
  eq(portable.PortableMachine.prototype.supports.call({}, 'wasm.console'), false, 'portable does not claim browser console');
  eq(browser.BrowserMachine.prototype.supports.call({}, 'guestFs'), false, 'browser does not claim guestFs');
  // original capabilities are untouched
  for (const m of ['boot', 'run', 'readFile', 'createFile', 'uploadFile', 'downloadFile', 'snapshot', 'stop', 'close', 'openHttp', 'write', 'resize', 'proof']) {
    eq(typeof browser.BrowserMachine.prototype[m], 'function', `BrowserMachine.${m}`);
  }
  for (const m of ['run', 'readFile', 'createFile', 'uploadFile', 'downloadFile', 'snapshot', 'shutdown', 'abort', 'proof', 'openHttp', 'write']) {
    eq(typeof portable.PortableMachine.prototype[m], 'function', `PortableMachine.${m}`);
  }
  eq(typeof portable.PortableMachine.boot, 'function', 'PortableMachine.boot');
});

// ---------------------------------------------------------------------------
// runner
// ---------------------------------------------------------------------------

async function runTarget(target, selected, emit) {
  const results = [];
  for (const entry of selected) {
    if (target.group && entry.group !== target.group) continue;
    const ctx = new Context(target);
    const startedAt = Date.now();
    let status = 'pass', detail = '';
    try { await entry.fn(ctx); }
    catch (e) {
      if (e instanceof Skip) { status = 'skip'; detail = e.message; }
      else { status = 'fail'; detail = e && e.stack ? e.stack : String(e); }
    } finally {
      await ctx.closeAll();
      await ctx.cleanup();
    }
    const result = { target: target.label, group: entry.group, name: entry.name, status, detail, seconds: Math.round((Date.now() - startedAt)) / 1000 };
    results.push(result);
    emit(result);
  }
  return results;
}

function parseArgs(argv) {
  const options = { pipe: null, filter: null, json: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') options.json = true;
    else if (arg === '--pipe' && i + 1 < argv.length) options.pipe = argv[++i];
    else if (arg === '--filter' && i + 1 < argv.length) options.filter = argv[++i];
    else if (arg === '--help' || arg === '-h') options.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  return options;
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    console.log('usage: node tests/sdk/machine.mjs [--pipe NAME] [--filter SUBSTR] [--json]\n'
      + '  (no --pipe) spawn tests/machine-v1/fake_server.py on an isolated pipe\n'
      + '  --pipe NAME  run the same suite against a live chrixd named pipe (default = chrix-<SID>)');
    return 0;
  }
  const selected = tests.filter(t => !options.filter || t.name.includes(options.filter));
  check(selected.length > 0, `no tests match filter ${JSON.stringify(options.filter)}`);
  const results = [];
  const fakes = [];
  const emit = result => {
    results.push(result);
    if (options.json) return;
    let line = `[${result.status.toUpperCase().padEnd(4)}] ${result.target} :: ${result.group}/${result.name} (${result.seconds}s)`;
    if (result.detail) line += ' — ' + result.detail.split(/\r?\n/)[0];
    console.log(line);
  };
  let mode = 'fake', pipeName = null;
  try {
    if (options.pipe) {
      mode = 'real';
      pipeName = options.pipe === 'default' ? resolvePipeName({}) : options.pipe;
      const probe = await MachineClient.connect({ pipeName });
      const capabilities = new Set(probe.capabilities);
      await probe.close();
      await runTarget({ label: `real:${pipeName}`, mode, pipeName, capabilities, group: null }, selected, emit);
    } else {
      const all = startFake({ capabilities: 'all' });
      fakes.push(all);
      await all.ready();
      const probe = await MachineClient.connect({ pipeName: all.pipe });
      const allCaps = new Set(probe.capabilities);
      await probe.close();
      check(allCaps.size >= 20, 'fake:all must declare the full capability set');
      await runTarget({ label: 'fake:all', mode, pipeName: all.pipe, capabilities: allCaps, group: null }, selected, emit);
      if (!options.filter || 'capability'.includes(options.filter)) {
        const none = startFake({ capabilities: 'none' });
        fakes.push(none);
        await none.ready();
        await runTarget({ label: 'fake:none', mode, pipeName: none.pipe, capabilities: new Set(), group: 'capability' }, selected, emit);
      }
    }
  } finally {
    for (const fake of fakes) await fake.stop();
  }
  const passed = results.filter(r => r.status === 'pass').length;
  const failed = results.filter(r => r.status === 'fail').length;
  const skipped = results.filter(r => r.status === 'skip').length;
  if (options.json) {
    console.log(JSON.stringify({ mode, pipe: pipeName, passed, failed, skipped, results }, null, 2));
  } else {
    console.log(`\n${mode}: ${passed} passed, ${failed} failed, ${skipped} skipped`);
  }
  return failed === 0 && passed > 0 ? 0 : 1;
}

main().then(code => { process.exitCode = code; }, error => {
  console.error(error && error.stack ? error.stack : String(error));
  process.exitCode = 1;
});
