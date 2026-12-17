// SPDX-License-Identifier: GPL-2.0-or-later
// Zero-dependency Windows Node SDK for Chrix portable bundles.
// No subprocess shell, npm install, implicit binary download, browser or remote VM.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, existsSync } from 'node:fs';
import { mkdir, open, readdir, readFile, realpath } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const hash = x => createHash('sha256').update(x).digest('hex');
const check = (ok, why) => { if (!ok) throw new Error(why); };
const abortError = () => Object.assign(new Error('Chrix operation cancelled'), { name: 'AbortError' });
const decode = s => { check(typeof s === 'string' && s.length <= 92000, 'invalid binary reply'); const b = Buffer.from(s, 'base64'); check(b.toString('base64') === s, 'invalid base64'); return b; };

async function verify(dir, pin) {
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

function locateBundle(explicit) {
  const candidates = [];
  if (explicit) candidates.push(resolve(explicit));
  if (process.env.CHRIX_BUNDLE) candidates.push(resolve(process.env.CHRIX_BUNDLE));
  const here = dirname(fileURLToPath(import.meta.url));
  candidates.push(resolve(here, '..', '..'), resolve(here, '..'), here);
  for (const dir of candidates) {
    if (existsSync(join(dir, 'chrix.exe')) && existsSync(join(dir, 'worker', 'Chrix.Worker.exe'))) return dir;
  }
  throw new Error('unable to locate Chrix portable bundle (set bundle option or CHRIX_BUNDLE)');
}

function finished(child) {
  return new Promise((accept, reject) => {
    child.once('error', reject);
    child.once('close', (code, signal) => accept({ code, signal }));
  });
}

async function within(done, ms, message) {
  let timer;
  try {
    return await Promise.race([done, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); })]);
  } finally {
    clearTimeout(timer);
  }
}

export class Runtime {
  static #verified = Symbol('verified bundle');

  static async open({ bundle, home, inventorySha256 }) {
    check(process.platform === 'win32', 'this adapter requires a local Windows runtime');
    const dir = await realpath(bundle), data = resolve(home), rel = relative(dir, data);
    check(rel && (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)), 'home overlaps the read-only bundle');
    await verify(dir, inventorySha256);
    return new Runtime(dir, data, Runtime.#verified);
  }

  /** Out-of-the-box discovery: locates sibling portable bundle, verifies bundled inventory if present, and picks a safe home outside the bundle. */
  static async discover({ bundle, home, inventorySha256, verifyBundle = true, arch } = {}) {
    check(process.platform === 'win32', 'this adapter requires a local Windows runtime');
    const dir = await realpath(locateBundle(bundle));
    const data = resolve(home ?? process.env.CHRIX_HOME ?? join(tmpdir(), 'chrix-sdk-home'));
    const rel = relative(dir, data);
    check(rel && (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)), 'home overlaps the read-only bundle');
    await mkdir(data, { recursive: true });
    if (verifyBundle && existsSync(join(dir, 'inventory.json'))) {
      let pin = inventorySha256;
      if (!pin && existsSync(join(dir, 'inventory.sha256'))) {
        pin = (await readFile(join(dir, 'inventory.sha256'), 'utf8')).trim();
      }
      if (pin) await verify(dir, pin);
    }
    return new Runtime(dir, data, Runtime.#verified, arch);
  }

  constructor(dir, home, verified, defaultArch) {
    check(verified === Runtime.#verified, 'use Runtime.open() or Runtime.discover()');
    this.bundle = dir;
    this.home = home;
    this.exe = join(dir, 'chrix.exe');
    const amd64Manifest = join(dir, 'assets', 'amd64', 'manifest.json');
    const arm64Manifest = join(dir, 'assets', 'manifest.json');
    this.arch = defaultArch ?? (existsSync(amd64Manifest) ? 'amd64' : 'arm64');
    const assetsPath = process.env.CHRIX_ASSETS ?? (this.arch === 'amd64' && existsSync(amd64Manifest) ? amd64Manifest : arm64Manifest);
    this.env = {
      ...process.env,
      CHRIX_HOME: home,
      CHRIX_ASSETS: assetsPath,
      CHRIX_RUNTIME: join(dir, 'worker'),
    };
  }

  child(args, stdio) {
    return spawn(this.exe, args, { stdio, env: this.env, shell: false, windowsHide: true });
  }

  async cli(args, { allowFailure = false, timeout = 160000 } = {}) {
    const child = this.child(args, ['ignore', 'pipe', 'pipe']), done = finished(child), out = [], err = [];
    let size = 0;
    for (const [s, buf] of [[child.stdout, out], [child.stderr, err]]) {
      s.on('data', b => { size += b.length; if (size <= 262144) buf.push(b); else child.kill(); });
    }
    let result;
    try { result = await within(done, timeout, 'CLI deadline'); }
    finally { if (child.exitCode === null && child.signalCode === null) { child.kill(); await done.catch(() => {}); } }
    check(size <= 262144, 'CLI reply too large');
    if (!allowFailure) check(result.code === 0, Buffer.concat(err).toString().trim() || `CLI failed: ${result.code}`);
    return { code: result.code, stdout: Buffer.concat(out), stderr: Buffer.concat(err) };
  }

  async create(name, { distro = 'default', profile = 'restricted', arch, ram, cpus, lightweight = false, offline = true, cache } = {}) {
    const useArch = arch ?? (distro !== 'default' ? 'arm64' : undefined);
    const args = ['create', name, lightweight ? 'lightweight' : profile];
    if (offline && !lightweight) args.push('--offline');
    if (useArch) args.push('--arch', useArch);
    if (distro !== 'default') args.push('--distro', distro);
    if (ram != null) args.push('--ram', String(ram));
    if (cpus != null) args.push('--cpus', String(cpus));
    if (cache) args.push('--cache', resolve(cache));
    await this.cli(args);
    return name;
  }

  async hostInfo() {
    return JSON.parse((await this.cli(['host-info'])).stdout.toString('utf8'));
  }

  async list() {
    return JSON.parse((await this.cli(['list'])).stdout.toString('utf8'));
  }

  async recommendResources({ workload = 'default' } = {}) {
    check(['lightweight', 'default', 'build'].includes(workload), "workload must be 'lightweight', 'default', or 'build'");
    const info = await this.hostInfo();
    const topo = info.CpuTopology ?? {};
    const mc = info.MulticoreGuidance;
    if (mc) {
      const recommendedCpus = workload === 'lightweight' ? mc.RecommendedLightweightCpus : (workload === 'build' ? mc.RecommendedBuildCpus : mc.RecommendedDefaultCpus);
      const recommendedRamMiB = workload === 'lightweight' ? mc.RecommendedLightweightRamMiB : (workload === 'build' ? mc.RecommendedBuildRamMiB : mc.RecommendedDefaultRamMiB);
      return {
        workload,
        recommendedCpus,
        recommendedRamMiB,
        safeMaxCpus: mc.SafeMaxGuestCpus,
        maxCpus: mc.MaxGuestCpus,
        recommendedAffinity: mc.RecommendedAffinity,
        recommendedPriority: mc.RecommendedPriority,
        recommendedCpuCapPct: mc.RecommendedCpuCapPct,
        defaultCreatePolicy: mc.DefaultCreatePolicy ?? '',
        flowControl: mc.FlowControl ?? {},
        cpuTopology: topo,
      };
    }
    const safeMaxCpus = Math.max(1, Number(topo.SafeMaxHighPriorityCpus ?? 1));
    const recommendedCpus = workload === 'lightweight' ? 1 : (workload === 'build' ? safeMaxCpus : Math.max(1, Math.min(safeMaxCpus, Math.floor((topo.PerformanceCores ?? 1) / 2) || 1)));
    const recommendedRamMiB = workload === 'lightweight' ? 64 : (workload === 'build' ? 1024 : 512);
    return {
      workload,
      recommendedCpus,
      recommendedRamMiB,
      safeMaxCpus,
      maxCpus: safeMaxCpus,
      recommendedAffinity: topo.IsHybrid ? 'pcores' : 'auto',
      recommendedPriority: 'normal',
      recommendedCpuCapPct: 85,
      defaultCreatePolicy: 'backward-compatible-1c-default',
      flowControl: {},
      cpuTopology: topo,
    };
  }

  async flowControl() {
    return (await this.recommendResources()).flowControl;
  }

  async adminCacheStatus({ pipe, root } = {}) {
    const args = ['admin-cache', 'status'];
    if (pipe) args.push('--pipe', pipe);
    if (root) args.push('--root', resolve(root));
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async kernelStatus(name) {
    return JSON.parse((await this.cli(['kernel', 'status', name])).stdout.toString('utf8'));
  }

  async kernelStage(name, kernelPath, { label, cpus, attempts } = {}) {
    const args = ['kernel', 'stage', name, resolve(kernelPath)];
    if (label) args.push('--label', label);
    if (cpus != null) args.push('--cpus', String(cpus));
    if (attempts != null) args.push('--attempts', String(attempts));
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async kernelSwap(name, kernelPath, { rebuild = false, cpus, mode = 'jit', verifyCmd, timeout = 60, label } = {}) {
    const args = ['kernel', 'swap', name];
    if (kernelPath) args.push(resolve(kernelPath));
    if (rebuild) args.push('--rebuild');
    if (cpus != null) args.push('--cpus', String(cpus));
    if (mode) args.push('--mode', mode);
    if (verifyCmd) args.push('--verify-cmd', verifyCmd);
    if (timeout != null) args.push('--timeout', String(timeout));
    if (label) args.push('--label', label);
    const r = await this.cli(args, { allowFailure: true, timeout: (timeout + 60) * 1000 });
    return { code: r.code, ...JSON.parse(r.stdout.toString('utf8')) };
  }

  async kernelCommit(name) {
    return JSON.parse((await this.cli(['kernel', 'commit', name])).stdout.toString('utf8'));
  }

  async kernelRollback(name, reason) {
    const args = ['kernel', 'rollback', name];
    if (reason) args.push('--reason', reason);
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async kernelVerify(kernelPath, { arch, configPath } = {}) {
    const args = ['kernel', 'verify', resolve(kernelPath)];
    if (arch) args.push('--arch', arch);
    if (configPath) args.push('--config', resolve(configPath));
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async kernelExperiment(name, kernelPath, {
    rebuild = false, profile = 'standard', ioUring = 'auto', xfp4 = true, smp = true,
    configEntries = [], configFrag, patchPath, buildSlot, cmdlineExtra, cpus, mode = 'jit',
    verifyCmd, timeout = 60, label, commit = false,
  } = {}) {
    const args = ['kernel', 'experiment', name];
    if (kernelPath) args.push(resolve(kernelPath));
    if (rebuild) args.push('--rebuild');
    args.push('--profile', profile, '--io-uring', ioUring, '--xfp4', xfp4 ? '1' : '0', '--smp', smp ? '1' : '0');
    for (const c of configEntries) args.push('--config', c);
    if (configFrag) args.push('--config-frag', resolve(configFrag));
    if (patchPath) args.push('--patch', resolve(patchPath));
    if (buildSlot) args.push('--slot', buildSlot);
    if (cmdlineExtra) args.push('--cmdline', cmdlineExtra);
    if (cpus != null) args.push('--cpus', String(cpus));
    if (mode) args.push('--mode', mode);
    if (verifyCmd) args.push('--verify-cmd', verifyCmd);
    if (timeout != null) args.push('--timeout', String(timeout));
    if (label) args.push('--label', label);
    args.push(commit ? '--commit' : '--no-commit');
    const r = await this.cli(args, { allowFailure: true, timeout: (timeout + 240) * 1000 });
    return { code: r.code, ...JSON.parse(r.stdout.toString('utf8')) };
  }

  async kernelDiagnostics(name, bundleId) {
    const args = ['kernel', 'diagnostics', name];
    if (bundleId) args.push(bundleId);
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async auditElf(elfPath, { targetArgs = [], timeout = 25, guestTimeout, ram = 256, mode = 'jit', kernelPath, outJson } = {}) {
    const args = ['audit', 'elf', resolve(elfPath), '--timeout', String(timeout), '--ram', String(ram), '--mode', mode];
    if (guestTimeout != null) args.push('--guest-timeout', String(guestTimeout));
    if (kernelPath) args.push('--kernel', resolve(kernelPath));
    if (outJson) args.push('--out', resolve(outJson));
    for (const a of targetArgs) args.push('--arg', String(a));
    const r = await this.cli(args, { allowFailure: true, timeout: (timeout + 60) * 1000 });
    return { code: r.code, ...JSON.parse(r.stdout.toString('utf8')) };
  }

  async auditImage(imagePath, { fsType = 'auto', timeout = 30, ram = 256, mode = 'jit', kernelPath, outJson } = {}) {
    const args = ['audit', 'image', resolve(imagePath), '--fstype', fsType, '--timeout', String(timeout), '--ram', String(ram), '--mode', mode];
    if (kernelPath) args.push('--kernel', resolve(kernelPath));
    if (outJson) args.push('--out', resolve(outJson));
    const r = await this.cli(args, { allowFailure: true, timeout: (timeout + 60) * 1000 });
    return { code: r.code, ...JSON.parse(r.stdout.toString('utf8')) };
  }

  async saveTemplate(sourceEnv, templateName, { label } = {}) {
    const args = ['template', 'save', sourceEnv, templateName];
    if (label) args.push('--label', label);
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async listTemplates() {
    return JSON.parse((await this.cli(['template', 'list'])).stdout.toString('utf8'));
  }

  async forkTemplate(templateName, newEnv, { profile = 'restricted', cache } = {}) {
    const args = ['template', 'fork', templateName, newEnv, profile];
    if (cache) args.push('--cache', resolve(cache));
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async deleteTemplate(templateName) {
    return JSON.parse((await this.cli(['template', 'delete', templateName])).stdout.toString('utf8'));
  }

  async checkpoint(name, label) {
    return JSON.parse((await this.cli(['branch', 'checkpoint', name, label])).stdout.toString('utf8'));
  }

  async listCheckpoints(name) {
    return JSON.parse((await this.cli(['branch', 'checkpoints', name])).stdout.toString('utf8'));
  }

  async rollback(name, label, { keepBackup = false } = {}) {
    const args = ['rollback', name, label];
    if (keepBackup) args.push('--keep-backup');
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async branchCreate(source, branch, {
    fromSnapshot,
    fromTemplate,
    group,
    profile = 'restricted',
    offline = true,
    lightweight = false,
    ram,
    cpus,
    cache,
    verifyHash = false,
  } = {}) {
    const args = ['branch', 'create', source, branch, '--profile', profile];
    if (fromSnapshot != null) args.push('--from-snapshot', fromSnapshot);
    if (fromTemplate != null) args.push('--from-template', fromTemplate);
    if (group != null) args.push('--group', group);
    args.push(offline ? '--offline' : '--network');
    if (lightweight) args.push('--lightweight');
    if (ram != null) args.push('--ram', String(ram));
    if (cpus != null) args.push('--cpus', String(cpus));
    if (cache) args.push('--cache', resolve(cache));
    if (verifyHash) args.push('--verify-hash');
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async branchFanout(source, countOrOpts = {}, maybeOpts = {}) {
    const opts = typeof countOrOpts === 'number' ? { ...maybeOpts, count: countOrOpts } : (countOrOpts ?? {});
    const {
      count,
      names,
      prefix,
      fromSnapshot,
      fromTemplate,
      group,
      profile = 'restricted',
      offline = true,
      lightweight = false,
      ram,
      cpus,
      cache,
      verifyHash = false,
    } = opts;
    const args = ['branch', 'fanout', source];
    if (count != null) args.push(String(count));
    if (Array.isArray(names) && names.length > 0) args.push('--names', names.join(','));
    if (prefix != null) args.push('--prefix', prefix);
    if (fromSnapshot != null) args.push('--from-snapshot', fromSnapshot);
    if (fromTemplate != null) args.push('--from-template', fromTemplate);
    if (group != null) args.push('--group', group);
    args.push('--profile', profile, offline ? '--offline' : '--network');
    if (lightweight) args.push('--lightweight');
    if (ram != null) args.push('--ram', String(ram));
    if (cpus != null) args.push('--cpus', String(cpus));
    if (cache) args.push('--cache', resolve(cache));
    if (verifyHash) args.push('--verify-hash');
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async branchList({ parent, group } = {}) {
    const args = ['branch', 'list'];
    if (parent != null) args.push(parent);
    if (group != null) args.push('--group', group);
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async branchPromote(branch, { target, backupLabel, discardSiblings = false, keepBranch = false } = {}) {
    const args = ['branch', 'promote', branch];
    if (target != null) args.push('--target', target);
    if (backupLabel != null) args.push('--backup-label', backupLabel);
    if (discardSiblings) args.push('--discard-siblings');
    if (keepBranch) args.push('--keep-branch');
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async branchDiscard(branch, { forceStop = false } = {}) {
    const args = ['branch', 'discard', branch];
    if (forceStop) args.push('--force-stop');
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async branchPrune({ parent, group, forceStop = false } = {}) {
    const args = ['branch', 'prune'];
    if (parent != null) args.push(parent);
    if (group != null) args.push('--group', group);
    if (forceStop) args.push('--force-stop');
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async buildRangeIndex(imagePath, { name = 'custom', arch = 'arm64', format = 'erofs', chunkSize = 262144, outPath }) {
    const args = ['distro', 'index', imagePath, '--name', name, '--arch', arch, '--format', format, '--chunk-size', String(chunkSize)];
    if (outPath) args.push('--out', outPath);
    return JSON.parse((await this.cli(args)).stdout.toString('utf8'));
  }

  async registerRangeImage(manifestPath, url) {
    return JSON.parse((await this.cli(['distro', 'add-range', manifestPath, '--url', url])).stdout.toString('utf8'));
  }

  async rangeStatus(sha256) {
    return JSON.parse((await this.cli(sha256 ? ['distro', 'range-status', sha256] : ['distro', 'range-status'])).stdout.toString('utf8'));
  }

  async connect(name) { return Session.open(this, name); }

  async start(name, { logPath, mode = 'interp', timeout = 330000, ram, cpus, safeMode = false, discardUpper = false, shm = false, hostCommands, cpuAffinity, priority, cpuCapPct, largePages = false, netFast = false, adminOptIn = false, sharedAot } = {}) {
    check(['jit', 'interp'].includes(mode), 'mode must be jit or interp');
    const resolvedLog = logPath ?? join(this.home, `${name}-${Date.now()}.boot.log`);
    const log = await open(resolvedLog, 'wx');
    const startArgs = ['start', name, mode];
    if (ram != null) startArgs.push('--ram', String(ram));
    if (cpus != null) startArgs.push('--cpus', String(cpus));
    if (safeMode) startArgs.push('--safe');
    if (discardUpper) startArgs.push('--discard-upper');
    if (shm) startArgs.push('--shm');
    if (cpuAffinity) startArgs.push('--cpu-affinity', String(cpuAffinity));
    if (priority) startArgs.push('--priority', String(priority));
    if (cpuCapPct != null) startArgs.push('--cpu-cap-pct', String(cpuCapPct));
    if (largePages) startArgs.push('--large-pages');
    if (netFast) startArgs.push('--net-fast');
    if (adminOptIn) startArgs.push('--admin-opt-in');
    if (sharedAot) startArgs.push('--shared-aot', String(sharedAot));
    const cbMap = new Map();
    if (hostCommands && Object.keys(hostCommands).length > 0) {
      startArgs.push('--enable-host-cmds');
      for (const [cmdName, handler] of Object.entries(hostCommands)) {
        if (typeof handler === 'function') {
          startArgs.push('--allow-host-cmd', `${cmdName}=callback`);
          cbMap.set(cmdName, handler);
        } else if (typeof handler === 'string') {
          startArgs.push('--allow-host-cmd', `${cmdName}=${handler}`);
        } else {
          throw new Error(`hostCommands.${cmdName} must be a function or spec string`);
        }
      }
    }
    let child, done, channel, pollerStop = false, pollerTask = null;
    try {
      child = this.child(startArgs, ['ignore', log.fd, log.fd]);
      done = finished(child);
      done.catch(() => {});
      const deadline = Date.now() + timeout;
      let ready = false;
      while (Date.now() < deadline && child.exitCode === null && child.signalCode === null) {
        const r = await this.cli(['exec', name, 'printf READY', '--timeout', '4'], { allowFailure: true, timeout: 20000 });
        if (r.code === 0 && r.stdout.equals(Buffer.from('READY'))) { ready = true; break; }
        await pause(300);
      }
      check(ready, `guest did not become ready; inspect ${resolvedLog}`);
      channel = await this.connect(name);
      if (cbMap.size > 0) {
        pollerTask = (async () => {
          while (!pollerStop && child.exitCode === null) {
            try {
              const pr = await this.cli(['hostcmd', name, 'poll', '--timeout', '1'], { allowFailure: true, timeout: 10000 });
              if (pr.code !== 0 || !pr.stdout.length) continue;
              const req = JSON.parse(pr.stdout.toString('utf8'));
              if (!req.pending) continue;
              const fn = cbMap.get(req.name);
              let reply;
              if (!fn) {
                reply = { exit: 126, stdoutBase64: '', stderrBase64: Buffer.from(`unregistered callback: ${req.name}\n`).toString('base64') };
              } else {
                try {
                  const res = await fn({
                    name: req.name,
                    args: req.args ?? [],
                    cwd: req.cwd ?? '/',
                    stdin: Buffer.from(req.stdinBase64 ?? '', 'base64'),
                  });
                  if (typeof res === 'string') reply = { exit: 0, stdoutBase64: Buffer.from(res).toString('base64'), stderrBase64: '' };
                  else if (res instanceof Uint8Array) reply = { exit: 0, stdoutBase64: Buffer.from(res).toString('base64'), stderrBase64: '' };
                  else if (typeof res === 'number') reply = { exit: res, stdoutBase64: '', stderrBase64: '' };
                  else if (res && typeof res === 'object') reply = {
                    exit: res.exit ?? 0,
                    stdoutBase64: Buffer.from(res.stdout ?? '').toString('base64'),
                    stderrBase64: Buffer.from(res.stderr ?? '').toString('base64'),
                  };
                  else reply = { exit: 0, stdoutBase64: '', stderrBase64: '' };
                } catch (err) {
                  reply = { exit: 1, stdoutBase64: '', stderrBase64: Buffer.from(String(err?.message ?? err) + '\n').toString('base64') };
                }
              }
              await this.cli(['hostcmd', name, 'reply', String(req.id), JSON.stringify(reply)], { allowFailure: true, timeout: 10000 });
            } catch {
              await pause(100);
            }
          }
        })();
      }
    } catch (e) {
      pollerStop = true;
      if (child && child.exitCode === null && child.signalCode === null) {
        try { await this.cli(['stop', name], { allowFailure: true, timeout: 230000 }); await within(done, 20000, 'startup recovery timeout'); }
        catch { if (child.exitCode === null && child.signalCode === null) child.kill(); await done?.catch(() => {}); }
      }
      throw e;
    } finally {
      await log.close();
    }

    let stop;
    const rt = this;
    const close = () => stop ??= (async () => {
      pollerStop = true;
      try {
        await channel.close();
        if (child.exitCode === null && child.signalCode === null) await rt.cli(['stop', name], { timeout: 230000 });
        check((await within(done, 25000, 'broker did not stop')).code === 0, 'abnormal broker exit');
      } finally {
        if (child.exitCode === null && child.signalCode === null) { child.kill(); await done.catch(() => {}); }
        await pollerTask?.catch(() => {});
      }
    })();

    return {
      name,
      runtime: this,
      session: channel,
      logPath: resolvedLog,
      exec: (cmd, opts) => channel.exec(cmd, opts),
      run: (path, args, opts) => channel.run(path, args, opts),
      openSession: opts => channel.openExecSession(opts),
      read: path => channel.read(path),
      createFile: (path, data) => channel.createFile(path, data),
      fetch: (port, path, opts) => channel.fetch(port, path, opts),
      shm: channel.shm,
      branch: (action, params, opts) => channel.branch(action, params, opts),
      revoke: cap => rt.cli(['revoke', name, cap]).then(() => {}),
      slots: {
        status: async () => JSON.parse((await rt.cli(['slot', 'status', name])).stdout.toString('utf8')),
        commit: async () => JSON.parse((await rt.cli(['slot', 'commit', name])).stdout.toString('utf8')),
        rollback: async reason => JSON.parse((await rt.cli(reason ? ['slot', 'rollback', name, '--reason', reason] : ['slot', 'rollback', name])).stdout.toString('utf8')),
      },
      overlay: {
        status: async () => JSON.parse((await rt.cli(['overlay', 'status', name])).stdout.toString('utf8')),
      },
      close,
    };
  }
}

/** One-call out-of-the-box VM helper: discovers sibling portable bundle, creates environment, boots, and returns ready VM handle. */
export async function createVm({
  name = `vm-${Date.now().toString(36)}`,
  bundle,
  home,
  inventorySha256,
  verifyBundle = true,
  profile = 'lightweight',
  arch,
  distro = 'default',
  ram,
  cpus,
  mode = 'jit',
  safeMode = false,
  shm = false,
  hostCommands,
  logPath,
  timeout = 180000,
} = {}) {
  const rt = await Runtime.discover({ bundle, home, inventorySha256, verifyBundle, arch });
  const targetArch = arch ?? rt.arch;
  await rt.create(name, { distro, profile, arch: targetArch, ram, cpus, lightweight: profile === 'lightweight' });
  return rt.start(name, { logPath, mode, timeout, ram, cpus, safeMode, shm, hostCommands });
}

export class Session {
  static MAX_IN_FLIGHT = 8;

  static async open(runtime, name) {
    const s = new Session(runtime, name);
    try {
      await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'chrix-node', version: '0.2' } }, { timeout: 10000 });
      return s;
    } catch (e) { await s.close(); throw e; }
  }

  constructor(runtime, name) {
    this.runtime = runtime;
    this.name = name;
    this.seq = 0;
    this.maxInFlight = Session.MAX_IN_FLIGHT;
    this.pending = new Map();
    this.buf = Buffer.alloc(0);
    this.closed = false;
    this.proc = runtime.child(['mcp', name], ['pipe', 'pipe', 'ignore']);
    this.done = finished(this.proc);
    this.done.then(() => this.fail(new Error('MCP ended')), e => this.fail(e));
    this.proc.stdin.on('error', e => this.fail(e));
    this.proc.stdout.on('data', chunk => {
      try {
        this.buf = Buffer.concat([this.buf, chunk]);
        let i;
        while ((i = this.buf.indexOf(10)) >= 0) {
          check(i <= 131072, 'MCP reply too large');
          const r = JSON.parse(this.buf.subarray(0, i));
          this.buf = this.buf.subarray(i + 1);
          const p = this.pending.get(r.id);
          check(p, 'unknown MCP reply id');
          p.finish(r);
        }
        check(this.buf.length <= 131072, 'unterminated MCP reply');
      } catch (e) { this.fail(e); this.proc.kill(); }
    });
    this.shm = {
      list: () => this.#shmOp({ op: 'list' }),
      create: (region, size, { writable = true } = {}) => this.#shmOp({ op: 'create', name: region, size, writable }),
      stat: region => this.#shmOp({ op: 'stat', name: region }),
      read: async (region, offset, length) => {
        const r = await this.#shmOp({ op: 'read', name: region, offset, length });
        return { ...r, data: decode(r.dataBase64) };
      },
      write: (region, offset, data) => {
        const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
        return this.#shmOp({ op: 'write', name: region, offset, dataBase64: buf.toString('base64') });
      },
      close: region => this.#shmOp({ op: 'close', name: region }),
    };
  }

  fail(e) { this.closed = true; for (const p of [...this.pending.values()]) p.reject(e); }
  send(obj) { check(!this.closed, 'MCP closed'); const data = Buffer.from(JSON.stringify({ jsonrpc: '2.0', ...obj }) + '\n'); check(data.length <= 131072, 'MCP frame too large'); this.proc.stdin.write(data); }

  get inFlight() { return this.pending.size; }

  rpc(method, params, { signal, timeout = 135000 } = {}) {
    if (signal?.aborted) return Promise.reject(abortError());
    check(!this.closed, 'MCP closed');
    if (this.pending.size >= this.maxInFlight) {
      return Promise.reject(Object.assign(new Error(`MCP concurrency limit reached (${this.pending.size}/${this.maxInFlight} in-flight)`), { code: 'CHRIX_FLOW_CONTROL' }));
    }
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      let timer, cancelled = false;
      const clear = () => { clearTimeout(timer); signal?.removeEventListener('abort', cancel); this.pending.delete(id); };
      const fail = e => { clear(); reject(e); };
      const cancel = () => {
        if (cancelled) return;
        cancelled = true;
        clearTimeout(timer);
        try { this.send({ method: 'notifications/cancelled', params: { requestId: id, reason: 'cancelled' } }); }
        catch (e) { fail(e); return; }
        timer = setTimeout(() => { this.fail(abortError()); this.proc.kill(); }, 6000);
      };
      this.pending.set(id, { reject: fail, finish: r => { clear(); if (cancelled || r.error?.code === -32800) reject(abortError()); else if (r.error) reject(Object.assign(new Error(r.error.message), r.error.code === -32029 ? { code: 'CHRIX_FLOW_CONTROL' } : {})); else resolve(r.result); } });
      signal?.addEventListener('abort', cancel, { once: true });
      timer = setTimeout(cancel, timeout);
      try { this.send({ id, method, params }); } catch (e) { fail(e); }
    });
  }

  async call(tool, args, options) {
    const reply = await this.rpc('tools/call', { name: tool, arguments: { ...args, environment: this.name } }, options);
    return { error: reply.isError, value: JSON.parse(reply.content[0].text) };
  }

  async hostCapabilities(options) {
    const reply = await this.rpc('tools/call', { name: 'host_capabilities', arguments: {} }, options);
    return JSON.parse(reply.content[0].text);
  }

  async exec(command, { signal, timeout = 120 } = {}) {
    const { value } = await this.call('guest_exec', { command }, { signal, timeout: (timeout + 5) * 1000 });
    return { code: value.exit, output: value.output };
  }

  async run(path, args = [], { cwd = '/', stdin = Buffer.alloc(0), timeout = 120, signal, abi = 'native' } = {}) {
    check(path.startsWith('/') && cwd.startsWith('/') && Array.isArray(args) && args.length <= 64 && args.every(a => typeof a === 'string' && !a.includes('\0')) && stdin instanceof Uint8Array && stdin.byteLength <= 49152 && Number.isInteger(timeout) && timeout > 0 && timeout <= 120, 'invalid program request');
    check(['native', 'amd64', 'i386'].includes(abi), 'unknown guest ABI');
    const route = abi === 'native' ? {} : { abi };
    const { value } = await this.call('guest_run', { path, args, cwd, stdinBase64: Buffer.from(stdin).toString('base64'), timeout, ...route }, { signal, timeout: (timeout + 5) * 1000 });
    return { code: value.exit, stdout: decode(value.stdoutBase64), stderr: decode(value.stderrBase64) };
  }

  async fetch(port, path = '/', { method = 'GET', body, timeout = 15, signal } = {}) {
    check(Number.isInteger(port) && port >= 1 && port <= 65535, 'port must be 1..65535');
    const args = { port, path, method: method.toUpperCase(), timeout };
    if (body !== undefined) {
      const buf = typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.from(body);
      args.bodyBase64 = buf.toString('base64');
    }
    const { error, value } = await this.call('guest_fetch', args, { signal, timeout: (timeout + 5) * 1000 });
    check(!error, value?.error || 'guest_fetch failed');
    const rawBody = decode(value.bodyBase64);
    return { status: value.status, statusText: value.statusText, headers: value.headers, body: rawBody, text: () => rawBody.toString('utf8'), json: () => JSON.parse(rawBody.toString('utf8')) };
  }

  async #shmOp(params) {
    const { error, value } = await this.call('guest_shm', params);
    check(!error && value?.ok !== false, value?.error || 'guest_shm refused');
    return value;
  }

  async read(path) { const { error, value } = await this.call('guest_read', { path }); check(!error, 'guest file read refused'); return decode(value.Base64); }
  async createFile(path, data) { check(data instanceof Uint8Array && data.byteLength <= 65536, 'one file frame is at most 64 KiB'); const { error } = await this.call('guest_create_file', { path, base64: Buffer.from(data).toString('base64') }); check(!error, 'guest file creation refused'); }
  async branch(action, params = {}, options) {
    const { error, value } = await this.call('guest_branch', { action, ...params }, options);
    check(!error, value?.error || 'guest_branch refused');
    return value;
  }

  async openExecSession({ persistentShell = true } = {}) {
    await this.call('guest_session', { action: 'open', persistentShell: Boolean(persistentShell) });
    let closed = false;
    const close = async () => {
      if (closed) return;
      closed = true;
      try { await this.call('guest_session', { action: 'close' }); } catch {}
    };
    return {
      status: async ({ signal, timeout = 15000 } = {}) => {
        check(!closed, 'exec session closed');
        const { value } = await this.call('guest_session', { action: 'status' }, { signal, timeout });
        return value;
      },
      exec: async (command, { cwd, timeout = 60, persistentShell: psh, signal } = {}) => {
        check(!closed, 'exec session closed');
        const args = { action: 'exec', command, timeout };
        if (cwd !== undefined) args.cwd = cwd;
        if (psh !== undefined) args.persistentShell = Boolean(psh);
        const { value } = await this.call('guest_session', args, { signal, timeout: (timeout + 10) * 1000 });
        return { code: value.exit, output: value.output, elapsedMs: value.elapsedMs };
      },
      run: async (path, args = [], { cwd = '/', stdin = Buffer.alloc(0), timeout = 120, abi = 'native', signal } = {}) => {
        check(!closed, 'exec session closed');
        const params = { action: 'run', path, args, cwd, stdinBase64: Buffer.from(stdin).toString('base64'), timeout };
        if (abi !== 'native') params.abi = abi;
        const { value } = await this.call('guest_session', params, { signal, timeout: (timeout + 10) * 1000 });
        return { code: value.exit, stdout: decode(value.stdoutBase64), stderr: decode(value.stderrBase64), elapsedMs: value.elapsedMs };
      },
      close,
      [Symbol.asyncDispose]: close,
    };
  }

  async close() {
    if (!this.closed) { this.fail(new Error('session closed')); this.proc.stdin.end(); }
    try { await within(this.done, 8000, 'MCP shutdown deadline'); }
    catch (e) { this.proc.kill(); await this.done.catch(() => {}); throw e; }
  }
}
