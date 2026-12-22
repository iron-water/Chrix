#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Node SDK driver for the unified Machine API v1 SDK parity acceptance.
//
// Executes the shared seed/operations/assertions in tests/machine-sdk/scenario.json
// through sdk/js/chrix.mjs and prints one normalized observation JSON object on
// stdout. Target selection (fake/real pipe), assertion checking, cross-SDK parity
// and the shared-machine cross-SDK phase live in tests/machine-sdk/run.py.
//
// Roles:
//   full      own machine msdk-<label>-<run-id>, two control connections, all steps
//   owner     create/start/populate the shared machine --name and leave it running
//   observer  observe the shared machine --name (optionally --cleanup)

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { MachineClient, MachineError, isAbortError, isMachineError } from '../../sdk/js/chrix.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const DEFAULT_SCENARIO = resolve(HERE, 'scenario.json');

const sleep = ms => new Promise(r => setTimeout(r, ms));
const HEX32 = /^[0-9a-f]{32}$/;
const DECIMAL = /^[0-9]+$/;

const isHex32 = value => typeof value === 'string' && HEX32.test(value) && value !== '0'.repeat(32);
const isDecimal = value => typeof value === 'string' && DECIMAL.test(value);
const sha256hex = data => createHash('sha256').update(data).digest('hex');
const isPlainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function payloadBytes(seed) {
  const n = seed.payloadBytes;
  const blocks = [];
  for (let k = 0; k < Math.ceil(n / 32); k += 1) {
    blocks.push(createHash('sha256').update(`${seed.payloadSeed}:${k}`, 'utf8').digest());
  }
  return Buffer.concat(blocks).subarray(0, n);
}

function substituteParams(params, machine) {
  const out = {};
  for (const [key, value] of Object.entries(params)) {
    if (key === 'name' && typeof value === 'string' && value.startsWith('$machine')) {
      out[key] = machine + value.slice('$machine'.length);
    } else {
      out[key] = value;
    }
  }
  return out;
}

function parseArgs(argv) {
  const args = {
    pipe: null, role: 'full', label: 'node', runId: 'local', name: null,
    expectInstance: null, cleanup: false, scenario: DEFAULT_SCENARIO,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`${arg} requires a value`);
      return argv[++i];
    };
    if (arg === '--pipe') args.pipe = next();
    else if (arg === '--role') args.role = next();
    else if (arg === '--label') args.label = next();
    else if (arg === '--run-id') args.runId = next();
    else if (arg === '--name') args.name = next();
    else if (arg === '--expect-instance') args.expectInstance = next();
    else if (arg === '--cleanup') args.cleanup = true;
    else if (arg === '--scenario') args.scenario = next();
    else throw new Error(`unknown argument: ${arg}`);
  }
  if (!args.pipe) throw new Error('--pipe is required');
  if (!['full', 'owner', 'observer'].includes(args.role)) throw new Error(`invalid role: ${args.role}`);
  return args;
}

class Driver {
  constructor(args, scenario) {
    this.args = args;
    this.scenario = scenario;
    this.seed = scenario.seed;
    this.payload = payloadBytes(this.seed);
    this.payloadSha = sha256hex(this.payload);
    this.pipe = args.pipe;
    this.label = args.label;
    this.runId = args.runId;
    this.machine = args.name || `${this.seed.machinePrefix}-${this.label}-${this.runId}`;
    this.clientA = null;
    this.clientB = null;
    this.instanceId = null;
    this.capabilities = new Set();
    this.aNotifications = 0;
    this.steps = {};
  }

  async connect() {
    return MachineClient.connect({ pipeName: this.pipe, timeout: 15000 });
  }

  async open(client, direction) {
    return client.openStream(direction, { connectTimeout: 15000 });
  }

  async captureCode(fn) {
    try { await fn(); return 0; } catch (e) {
      if (e instanceof MachineError) return e.code;
      return null;
    }
  }

  async execEcho(client) {
    const stream = await this.open(client, 'download');
    try {
      const readPromise = stream.readAll();
      readPromise.catch(() => {});
      const result = await client.call('exec.run', {
        name: this.machine,
        argv: ['/bin/echo', this.seed.echoText],
        stdout: stream.streamId,
      });
      const data = await readPromise;
      if (!isPlainObject(result)) throw new Error('exec.run result must be an object');
      return { result, data };
    } finally {
      stream.destroy();
    }
  }

  async fsWrite(client) {
    const stream = await this.open(client, 'upload');
    try {
      const writePromise = (async () => { await stream.write(this.payload); await stream.end(); })();
      writePromise.catch(() => {});
      const written = await client.call('fs.write', {
        name: this.machine,
        path: this.seed.filePath,
        streamId: stream.streamId,
        overwrite: true,
        expectedBytes: this.payload.length,
      });
      await writePromise;
      if (!isPlainObject(written)) throw new Error('fs.write result must be an object');
      return written;
    } finally {
      stream.destroy();
    }
  }

  async fsRead(client) {
    const stream = await this.open(client, 'download');
    try {
      const readPromise = stream.readAll();
      readPromise.catch(() => {});
      const readResult = await client.call('fs.read', {
        name: this.machine, path: this.seed.filePath, streamId: stream.streamId,
      });
      const data = await readPromise;
      if (!isPlainObject(readResult)) throw new Error('fs.read result must be an object');
      return { readResult, data };
    } finally {
      stream.destroy();
    }
  }

  // -- full-scenario steps -------------------------------------------------

  async stepHandshake() {
    this.clientA = await this.connect();
    this.clientA.onNotification(method => { if (method === 'events.item') this.aNotifications += 1; });
    const caps = [...this.clientA.capabilities].sort();
    this.capabilities = new Set(this.clientA.capabilities);
    const repeat = await this.clientA.call('initialize', { major: 1 });
    const repeatCaps = Array.isArray(repeat?.capabilities) ? [...repeat.capabilities].sort() : null;
    return {
      major: repeat?.major ?? null,
      capabilities: caps,
      capabilitiesUnique: caps.length === new Set(caps).size,
      capabilitiesStrings: caps.every(c => typeof c === 'string' && c.length > 0),
      repeatInitializeSame: repeatCaps !== null && JSON.stringify(repeatCaps) === JSON.stringify(caps),
      pipeMatch: this.clientA.pipeName === this.pipe,
    };
  }

  async stepCreate() {
    const m = await this.clientA.call('machine.create', { name: this.machine });
    this.instanceId = m.instanceId;
    return {
      nameMatch: m.name === this.machine,
      state: m.state,
      instanceIdShape: isHex32(m.instanceId),
      arch: m.arch,
      archValid: m.arch === 'amd64' || m.arch === 'arm64',
      cpus: m.cpus,
      cpusPositive: Number.isInteger(m.cpus) && m.cpus >= 1,
      ramMiB: m.ramMiB,
      ramPositive: Number.isInteger(m.ramMiB) && m.ramMiB >= 1,
      image: m.image,
      imageNonEmpty: typeof m.image === 'string' && m.image.length > 0,
      live: m.live,
      liveBool: typeof m.live === 'boolean',
    };
  }

  async stepCreateDuplicate() {
    return { errorCode: await this.captureCode(() => this.clientA.call('machine.create', { name: this.machine })) };
  }

  async stepObserveSecondClient() {
    this.clientB = await this.connect();
    const got = await this.clientB.call('machine.get', { name: this.machine });
    const listed = await this.clientB.call('machine.list', {});
    const machines = Array.isArray(listed?.machines) ? listed.machines : null;
    return {
      state: got.state,
      instanceIdMatch: got.instanceId === this.instanceId,
      listed: machines !== null && machines.some(m => m?.name === this.machine),
      listIsArray: machines !== null,
    };
  }

  async stepExpectedIdStale() {
    const stale = this.instanceId === 'f'.repeat(32) ? 'e'.repeat(32) : 'f'.repeat(32);
    const staleCode = await this.captureCode(
      () => this.clientA.call('machine.start', { name: this.machine, expectedId: stale }),
    );
    const after = await this.clientB.call('machine.get', { name: this.machine });
    const started = await this.clientA.call('machine.start', { name: this.machine, expectedId: this.instanceId });
    return {
      staleErrorCode: staleCode,
      stateAfterStale: after.state,
      startedState: started.state,
      instanceIdMatch: started.instanceId === this.instanceId,
    };
  }

  async stepExecEchoStream() {
    const stream = await this.open(this.clientA, 'download');
    try {
      const readPromise = stream.readAll();
      readPromise.catch(() => {});
      const result = await this.clientA.call('exec.run', {
        name: this.machine,
        argv: ['/bin/echo', this.seed.echoText],
        stdout: stream.streamId,
      });
      const data = await readPromise;
      return {
        exit: result?.exit ?? null,
        stdoutText: data.toString('utf8'),
        stdoutBytes: data.length,
        streamEof: true,
      };
    } finally {
      stream.destroy();
    }
  }

  async stepExecCatStream() {
    const up = await this.open(this.clientA, 'upload');
    const down = await this.open(this.clientA, 'download');
    try {
      const writePromise = (async () => { await up.write(this.payload); await up.end(); })();
      writePromise.catch(() => {});
      const readPromise = down.readAll();
      readPromise.catch(() => {});
      const result = await this.clientA.call('exec.run', {
        name: this.machine,
        argv: ['/bin/cat'],
        stdin: up.streamId,
        stdout: down.streamId,
      });
      const data = await readPromise;
      await writePromise;
      return {
        exit: result?.exit ?? null,
        bytesIn: this.payload.length,
        bytesOut: data.length,
        sha256: sha256hex(data),
        streamEof: true,
      };
    } finally {
      up.destroy();
      down.destroy();
    }
  }

  async stepExecStderrStream() {
    const out = await this.open(this.clientA, 'download');
    const err = await this.open(this.clientA, 'download');
    try {
      const outPromise = out.readAll();
      outPromise.catch(() => {});
      const errPromise = err.readAll();
      errPromise.catch(() => {});
      const result = await this.clientA.call('exec.run', {
        name: this.machine,
        argv: ['/bin/sh', '-c', 'printf out; printf err >&2'],
        stdout: out.streamId,
        stderr: err.streamId,
      });
      const outData = await outPromise;
      const errData = await errPromise;
      return {
        exit: result?.exit ?? null,
        stdoutText: outData.toString('utf8'),
        stderrText: errData.toString('utf8'),
        stdoutEof: true,
        stderrEof: true,
      };
    } finally {
      out.destroy();
      err.destroy();
    }
  }

  async stepFsRoundtrip() {
    const written = await this.fsWrite(this.clientA);
    const stat = await this.clientA.call('fs.stat', { name: this.machine, path: this.seed.filePath });
    const { readResult, data } = await this.fsRead(this.clientA);
    return {
      bytesWritten: written.bytesWritten,
      statKind: stat.kind,
      statSizeBytes: stat.sizeBytes,
      bytesRead: readResult.bytesRead,
      bytesOut: data.length,
      sha256: sha256hex(data),
      streamEof: true,
    };
  }

  async stepErrorsSurface() {
    const a = this.clientA;
    return {
      unknownMethod: await this.captureCode(() => a.call('zz.noSuchMethod', {})),
      unknownMachine: await this.captureCode(() => a.call('machine.get', { name: 'zz-no-such-machine' })),
      missingRequired: await this.captureCode(() => a.call('machine.create', {})),
      extraParam: await this.captureCode(() => a.call('machine.get', { name: this.machine, zzUnknown: 1 })),
    };
  }

  async stepEventsObserve() {
    const b = this.clientB;
    const notifications = [];
    const off = b.onNotification((method, params) => {
      if (method === 'events.item' && isPlainObject(params)) notifications.push(params);
    });
    try {
      const sub = await b.call('events.subscribe', { name: this.machine });
      const subId = sub?.subscriptionId;
      const head = isPlainObject(sub?.head) ? sub.head : {};
      const stopped = await this.clientA.call('machine.stop', { name: this.machine });
      let found = null;
      const deadline = Date.now() + this.seed.eventWaitSeconds * 1000;
      while (Date.now() < deadline && found === null) {
        found = notifications.find(
          p => isPlainObject(p.item) && p.item.kind === 'machine.stopped' && p.item.name === this.machine,
        ) || null;
        if (found === null) await sleep(20);
      }
      await sleep(150);
      const other = this.aNotifications;
      const unsubscribe = await b.call('events.unsubscribe', { subscriptionId: subId });
      const againCode = await this.captureCode(
        () => b.call('events.unsubscribe', { subscriptionId: subId }),
      );
      const item = found?.item ?? {};
      return {
        subscriptionShape: isHex32(subId),
        headSeqDecimal: isDecimal(head.seq),
        headEpochShape: isHex32(head.epoch),
        notified: found !== null,
        notifiedKind: item.kind ?? null,
        notifiedNameMatch: item.name === this.machine,
        subscriptionMatch: found !== null && found.subscriptionId === subId,
        otherClientNotifications: other,
        unsubscribeEmpty: isPlainObject(unsubscribe) && Object.keys(unsubscribe).length === 0,
        unsubscribeAgainCode: againCode,
        stopState: stopped?.state ?? null,
      };
    } finally {
      off();
    }
  }

  async stepStartAgain() {
    const started = await this.clientA.call('machine.start', { name: this.machine });
    return {
      state: started.state,
      instanceIdMatch: started.instanceId === this.instanceId,
    };
  }

  async stepCancelCross() {
    const a = this.clientA;
    const b = this.clientB;
    const execId = `msdk-xcan-${this.runId}`;
    const runPromise = a.call('exec.run', {
      name: this.machine,
      argv: ['/bin/sleep', String(this.seed.cancelSleepSeconds)],
      executionId: execId,
    });
    runPromise.catch(() => {});
    let cancelled = null;
    const deadline = Date.now() + this.seed.cancelPollSeconds * 1000;
    while (Date.now() < deadline) {
      try {
        const ack = await b.call('exec.cancel', { name: this.machine, executionId: execId });
        cancelled = ack?.cancelled === true;
        break;
      } catch (e) {
        if (isMachineError(e, -32004)) { await sleep(20); continue; }
        throw e;
      }
    }
    let exitCode = null;
    let runFailed = false;
    try {
      const result = await runPromise;
      exitCode = result?.exit ?? null;
    } catch {
      runFailed = true;
    }
    const after = await b.call('exec.cancel', { name: this.machine, executionId: execId });
    const unknownCode = await this.captureCode(
      () => b.call('exec.cancel', { name: this.machine, executionId: 'zz-no-such-exec' }),
    );
    const got = await a.call('machine.get', { name: this.machine });
    return {
      cancelAck: cancelled,
      exit: exitCode,
      exitSignalRange: Number.isInteger(exitCode) && exitCode > 128 && exitCode <= 255,
      runFailed,
      cancelAfterCompletion: typeof after?.cancelled === 'boolean' ? after.cancelled : null,
      cancelUnknownCode: unknownCode,
      usableAfter: got.state,
    };
  }

  async stepCancelLocal() {
    const a = this.clientA;
    const ac = new AbortController();
    const pending = a.call('exec.run', {
      name: this.machine,
      argv: ['/bin/sleep', String(this.seed.cancelSleepSeconds)],
      timeoutMs: this.seed.cancelLocalTimeoutMs,
      executionId: `msdk-lcan-${this.runId}`,
    }, { signal: ac.signal });
    pending.catch(() => {});
    const timer = setTimeout(() => ac.abort(), this.seed.cancelLocalDelayMs);
    let localCancelled = false;
    try { await pending; } catch (e) { localCancelled = isAbortError(e); }
    clearTimeout(timer);
    const listed = await a.call('machine.list', {});
    return {
      localCancelled,
      usableAfter: Array.isArray(listed?.machines),
    };
  }

  async stepCapabilityGates() {
    const gates = {};
    let allOk = true;
    const expected = this.scenario.gateExpectation.missingErrorCode;
    for (const gate of this.scenario.gates) {
      if (this.capabilities.has(gate.requires)) {
        gates[gate.id] = { declared: true };
      } else {
        const params = substituteParams(gate.params, this.machine);
        const code = await this.captureCode(() => this.clientA.call(gate.method, params));
        gates[gate.id] = { declared: false, errorCode: code };
        if (code !== expected) allOk = false;
      }
    }
    return { gates, allGatesMatchCapabilities: allOk };
  }

  async stepCleanup() {
    const a = this.clientA;
    const b = this.clientB;
    let stopState = null;
    try { stopState = (await a.call('machine.stop', { name: this.machine }))?.state ?? null; } catch {}
    let deleted = false;
    try {
      const res = await a.call('machine.delete', { name: this.machine, expectedId: this.instanceId });
      deleted = res?.deleted === true;
    } catch {}
    const getCode = await this.captureCode(() => a.call('machine.get', { name: this.machine }));
    let listedAfter = null;
    let listOk = false;
    if (b) {
      try {
        const listed = await b.call('machine.list', {});
        const machines = Array.isArray(listed?.machines) ? listed.machines : null;
        listOk = machines !== null;
        listedAfter = machines ? machines.some(m => m?.name === this.machine) : null;
      } catch {}
    }
    for (const client of [b, a]) { try { await client?.close(); } catch {} }
    return {
      stopState,
      deleted,
      getAfterDeleteCode: getCode,
      listedAfterDelete: listedAfter,
      listOk,
      closed: true,
    };
  }

  // -- roles ---------------------------------------------------------------

  async runFull() {
    for (const step of this.scenario.steps) {
      const sid = step.id;
      const requires = step.requires;
      if (sid !== 'handshake' && requires && !this.capabilities.has(requires)) {
        this.steps[sid] = { status: 'skip', missing: requires };
        continue;
      }
      const fn = STEP_HANDLERS[sid];
      if (typeof fn !== 'function') throw new Error(`no handler for scenario step ${JSON.stringify(sid)}`);
      let obs;
      try {
        obs = await fn.call(this);
        if (!isPlainObject(obs)) throw new Error(`step ${sid} did not return an observation object`);
        if (obs.status === undefined) obs.status = 'ok';
      } catch (e) {
        obs = {
          status: 'error',
          error: {
            type: e?.constructor?.name ?? 'Error',
            code: e instanceof MachineError ? e.code : null,
            message: String(e?.message ?? e).slice(0, 500),
          },
        };
      }
      this.steps[sid] = obs;
    }
    for (const client of [this.clientB, this.clientA]) { try { await client?.close(); } catch {} }
    return {
      sdk: 'node',
      role: 'full',
      label: this.label,
      pipe: this.pipe,
      runId: this.runId,
      machine: this.machine,
      capabilities: [...this.capabilities].sort(),
      steps: this.steps,
    };
  }

  async runOwner() {
    const client = await this.connect();
    try {
      const caps = [...client.capabilities].sort();
      const created = await client.call('machine.create', { name: this.machine });
      const started = await client.call('machine.start', { name: this.machine });
      const { data } = await this.execEcho(client);
      let fsWritten = false;
      let payloadSha = null;
      if (caps.includes('guestFs')) {
        const written = await this.fsWrite(client);
        fsWritten = written.bytesWritten === this.payload.length;
        payloadSha = this.payloadSha;
      }
      return {
        sdk: 'node',
        role: 'owner',
        name: this.machine,
        capabilities: caps,
        instanceId: created.instanceId,
        state: started.state,
        echoText: data.toString('utf8'),
        fsWritten,
        payloadSha256: payloadSha,
        filePath: this.seed.filePath,
      };
    } finally {
      await client.close().catch(() => {});
    }
  }

  async runObserver() {
    const client = await this.connect();
    try {
      const caps = [...client.capabilities].sort();
      const got = await client.call('machine.get', { name: this.machine });
      const listed = await client.call('machine.list', {});
      const machines = Array.isArray(listed?.machines) ? listed.machines : null;
      const names = machines ? machines.map(m => m?.name) : [];
      const { data: echoData } = await this.execEcho(client);
      let fsStatus = 'skip';
      let fsSha = null;
      let fsMatch = null;
      if (caps.includes('guestFs')) {
        const { data } = await this.fsRead(client);
        fsStatus = 'ok';
        fsSha = sha256hex(data);
        fsMatch = fsSha === this.seed.payloadSha256;
      }
      const obs = {
        sdk: 'node',
        role: 'observer',
        name: this.machine,
        capabilities: caps,
        state: got.state,
        instanceId: got.instanceId,
        instanceIdMatch: this.args.expectInstance ? got.instanceId === this.args.expectInstance : null,
        listed: names.includes(this.machine),
        echoText: echoData.toString('utf8'),
        fsStatus,
        fsSha256: fsSha,
        fsShaMatches: fsMatch,
        cleanup: null,
      };
      if (this.args.cleanup) {
        const stopState = (await client.call('machine.stop', { name: this.machine }))?.state ?? null;
        const deleted = await client.call('machine.delete', {
          name: this.machine, expectedId: got.instanceId,
        });
        const getCode = await this.captureCode(() => client.call('machine.get', { name: this.machine }));
        const listed2 = await client.call('machine.list', {});
        const machines2 = Array.isArray(listed2?.machines) ? listed2.machines : [];
        obs.cleanup = {
          stopState,
          deleted: deleted?.deleted === true,
          getAfterDeleteCode: getCode,
          listedAfterDelete: machines2.some(m => m?.name === this.machine),
        };
      }
      return obs;
    } finally {
      await client.close().catch(() => {});
    }
  }
}

const STEP_HANDLERS = {
  handshake: Driver.prototype.stepHandshake,
  create: Driver.prototype.stepCreate,
  create_duplicate: Driver.prototype.stepCreateDuplicate,
  observe_second_client: Driver.prototype.stepObserveSecondClient,
  expected_id_stale: Driver.prototype.stepExpectedIdStale,
  exec_echo_stream: Driver.prototype.stepExecEchoStream,
  exec_cat_stream: Driver.prototype.stepExecCatStream,
  exec_stderr_stream: Driver.prototype.stepExecStderrStream,
  fs_roundtrip: Driver.prototype.stepFsRoundtrip,
  errors_surface: Driver.prototype.stepErrorsSurface,
  events_observe: Driver.prototype.stepEventsObserve,
  start_again: Driver.prototype.stepStartAgain,
  cancel_cross: Driver.prototype.stepCancelCross,
  cancel_local: Driver.prototype.stepCancelLocal,
  capability_gates: Driver.prototype.stepCapabilityGates,
  cleanup: Driver.prototype.stepCleanup,
};

async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(String(e?.message ?? e));
    return 2;
  }
  let scenario;
  try {
    scenario = JSON.parse(readFileSync(args.scenario, 'utf8'));
  } catch (e) {
    console.log(JSON.stringify({ sdk: 'node', role: args.role, fatal: `scenario: ${e?.message ?? e}` }));
    return 1;
  }
  try {
    const driver = new Driver(args, scenario);
    let out;
    if (args.role === 'full') out = await driver.runFull();
    else if (args.role === 'owner') out = await driver.runOwner();
    else out = await driver.runObserver();
    process.stdout.write(`${JSON.stringify(out)}\n`);
    return 0;
  } catch (e) {
    process.stdout.write(`${JSON.stringify({
      sdk: 'node', role: args.role, fatal: `${e?.name ?? 'Error'}: ${e?.message ?? e}`,
      stack: String(e?.stack ?? '').slice(-2000),
    })}\n`);
    return 1;
  }
}

main().then(code => { process.exitCode = code; }, error => {
  console.error(error && error.stack ? error.stack : String(error));
  process.exitCode = 1;
});
