# SPDX-License-Identifier: GPL-2.0-or-later
"""Zero-dependency local Chrix Python SDK. No remote execution, implicit networking, binary download or admin setup."""
import base64
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import tempfile
import threading
import time


class ChrixError(RuntimeError):
    pass


class Cancelled(ChrixError):
    pass


class RateLimited(ChrixError):
    pass


def _locate_bundle(explicit=None) -> Path:
    candidates = []
    if explicit is not None:
        candidates.append(Path(explicit).resolve())
    if os.environ.get('CHRIX_BUNDLE'):
        candidates.append(Path(os.environ['CHRIX_BUNDLE']).resolve())
    here = Path(__file__).resolve().parent
    candidates.extend([here.parent.parent, here.parent, here])
    for d in candidates:
        if (d / 'chrix.exe').is_file() and (d / 'worker' / 'Chrix.Worker.exe').is_file():
            return d
    raise ChrixError('unable to locate Chrix portable bundle (pass bundle= or set CHRIX_BUNDLE)')


def _verify_bundle(bundle: Path, pin: str) -> None:
    raw = (bundle / 'inventory.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != pin.lower():
        raise ChrixError('unexpected package inventory SHA-256')
    files = json.loads(raw)
    found = {
        p.relative_to(bundle).as_posix()
        for p in bundle.rglob('*')
        if p.is_file()
        and p not in (bundle / 'inventory.json', bundle / 'inventory.sha256')
        and not (p.parent == bundle / 'sdk' / 'python' / '__pycache__' and p.suffix == '.pyc')
    }
    if files.keys() != found:
        raise ChrixError('package file set mismatch')
    for n, h in files.items():
        with (bundle / n).open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != h:
                raise ChrixError('package digest mismatch: ' + n)


class _Channel:
    """One instance-bound local MCP process; exactly one outstanding operation per channel."""
    def __init__(self, runtime, name):
        self.process = runtime.popen(['mcp', name], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.seq = 0
        self.lines = queue.Queue(maxsize=8)
        self.lock = threading.Lock()
        self.closed = False

        def receive():
            try:
                for line in self.process.stdout:
                    self.lines.put(line)
            finally:
                self.lines.put(None)

        self.reader = threading.Thread(target=receive, daemon=True)
        self.reader.start()
        try:
            self.rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'chrix-python', 'version': '0.2'}}, 10)
        except BaseException:
            self.close()
            raise

    def write(self, obj):
        frame = json.dumps(dict(jsonrpc='2.0', **obj), separators=(',', ':'), ensure_ascii=False).encode('utf-8') + b'\n'
        if len(frame) > 131072:
            raise ValueError('local MCP frame exceeds limit')
        self.process.stdin.write(frame)
        self.process.stdin.flush()

    def rpc(self, method, params, seconds, cancel=None):
        with self.lock:
            if self.closed:
                raise ChrixError('channel is closed')
            self.seq += 1
            ident = self.seq
            self.write({'id': ident, 'method': method, 'params': params})
            end = time.monotonic() + seconds
            reason = None
            while True:
                if reason is None and ((cancel is not None and cancel.is_set()) or time.monotonic() >= end):
                    reason = 'cancelled' if cancel is not None and cancel.is_set() else 'deadline expired'
                    self.write({'method': 'notifications/cancelled', 'params': {'requestId': ident, 'reason': reason}})
                    end = time.monotonic() + 5
                elif reason is not None and time.monotonic() >= end:
                    self.close()
                    raise Cancelled(reason + '; cancellation acknowledgement unavailable')
                try:
                    line = self.lines.get(timeout=.1)
                except queue.Empty:
                    continue
                if line is None:
                    raise ChrixError('MCP channel ended')
                r = json.loads(line)
                if r.get('id') != ident:
                    raise ChrixError('unexpected MCP response id')
                if reason is not None or r.get('error', {}).get('code') == -32800:
                    raise Cancelled(reason or 'cancelled')
                if 'error' in r:
                    if r['error'].get('code') == -32029:
                        raise RateLimited(r['error']['message'])
                    raise ChrixError(r['error']['message'])
                return r['result']

    def tool(self, name, environment, args, seconds=130, cancel=None):
        result = self.rpc('tools/call', {'name': name, 'arguments': {'environment': environment, **args}}, seconds, cancel)
        val = json.loads(result['content'][0]['text'])
        if result.get('isError') and name not in ('guest_exec', 'guest_run', 'guest_session'):
            raise ChrixError('guest operation failed: ' + str(val.get('error', val.get('Exit', 'unknown'))))
        return val

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            if self.process.stdin:
                self.process.stdin.close()
            self.process.wait(8)
        except (OSError, subprocess.TimeoutExpired):
            if self.process.poll() is None:
                self.process.terminate()
                self.process.wait(8)
        finally:
            if self.process.stdout:
                self.process.stdout.close()


class Runtime:
    def __init__(self, bundle, home, expected_inventory_sha256=None, *, verify=True, arch=None):
        self.bundle = Path(bundle).resolve(strict=True)
        self.home = Path(home).resolve()
        if self.home.is_relative_to(self.bundle):
            raise ValueError('environment home must be outside the read-only bundle')
        if verify:
            pin = expected_inventory_sha256
            if pin is None and (self.bundle / 'inventory.sha256').is_file():
                pin = (self.bundle / 'inventory.sha256').read_text(encoding='ascii').strip()
            if pin is not None:
                _verify_bundle(self.bundle, pin)
        self.exe = self.bundle / 'chrix.exe'
        amd64_m = self.bundle / 'assets' / 'amd64' / 'manifest.json'
        arm64_m = self.bundle / 'assets' / 'manifest.json'
        self.arch = arch or ('amd64' if amd64_m.is_file() else 'arm64')
        assets_path = os.environ.get('CHRIX_ASSETS') or str(amd64_m if (self.arch == 'amd64' and amd64_m.is_file()) else arm64_m)
        self.env = {**os.environ, 'CHRIX_HOME': str(self.home), 'CHRIX_ASSETS': assets_path, 'CHRIX_RUNTIME': str(self.bundle / 'worker')}

    @classmethod
    def discover(cls, bundle=None, home=None, expected_inventory_sha256=None, *, verify=True, arch=None):
        b = _locate_bundle(bundle)
        h = Path(home) if home is not None else Path(os.environ.get('CHRIX_HOME') or (Path(tempfile.gettempdir()) / 'chrix-sdk-home'))
        h.mkdir(parents=True, exist_ok=True)
        return cls(b, h, expected_inventory_sha256, verify=verify, arch=arch)

    def popen(self, args, **kwargs):
        return subprocess.Popen([self.exe, *args], env=self.env, creationflags=subprocess.CREATE_NO_WINDOW, **kwargs)

    def cli(self, *args, timeout=60, check=True):
        r = subprocess.run([self.exe, *args], env=self.env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW)
        if check and r.returncode:
            raise ChrixError(r.stderr.decode(errors='replace').strip() or 'CLI refused')
        return r

    def create(self, name, *, distro='default', profile='restricted', arch=None, ram=None, cpus=None, lightweight=False, offline=True, cache=None):
        opts = ['create', name, 'lightweight' if lightweight else profile]
        if offline and not lightweight:
            opts.append('--offline')
        use_arch = arch if arch is not None else ('arm64' if distro != 'default' else None)
        if use_arch:
            opts.extend(['--arch', use_arch])
        if distro != 'default':
            opts.extend(['--distro', distro])
        if ram is not None:
            opts.extend(['--ram', str(ram)])
        if cpus is not None:
            opts.extend(['--cpus', str(cpus)])
        if cache is not None:
            opts.extend(['--cache', str(Path(cache).resolve())])
        self.cli(*opts)
        return Environment(self, name)

    def host_info(self):
        return json.loads(self.cli('host-info').stdout)

    def list_environments(self):
        return json.loads(self.cli('list').stdout)

    def recommend_resources(self, *, workload='default'):
        """Return topology- and memory-based CPU/RAM recommendations and flow-control bounds."""
        if workload not in ('lightweight', 'default', 'build'):
            raise ValueError("workload must be 'lightweight', 'default', or 'build'")
        info = self.host_info()
        topo = info.get('CpuTopology') or {}
        mc = info.get('MulticoreGuidance')
        if mc:
            if workload == 'lightweight':
                cpus = mc['RecommendedLightweightCpus']
                ram = mc['RecommendedLightweightRamMiB']
            elif workload == 'build':
                cpus = mc['RecommendedBuildCpus']
                ram = mc['RecommendedBuildRamMiB']
            else:
                cpus = mc['RecommendedDefaultCpus']
                ram = mc['RecommendedDefaultRamMiB']
            return {
                'workload': workload,
                'recommended_cpus': cpus,
                'recommended_ram_mib': ram,
                'safe_max_cpus': mc['SafeMaxGuestCpus'],
                'max_cpus': mc['MaxGuestCpus'],
                'recommended_affinity': mc['RecommendedAffinity'],
                'recommended_priority': mc['RecommendedPriority'],
                'recommended_cpu_cap_pct': mc['RecommendedCpuCapPct'],
                'default_create_policy': mc.get('DefaultCreatePolicy', ''),
                'flow_control': mc.get('FlowControl') or {},
                'cpu_topology': topo,
            }
        safe_max = max(1, int(topo.get('SafeMaxHighPriorityCpus') or 1))
        cpus = 1 if workload == 'lightweight' else (safe_max if workload == 'build' else max(1, min(safe_max, max(1, topo.get('PerformanceCores', 1) // 2))))
        ram = 64 if workload == 'lightweight' else (1024 if workload == 'build' else 512)
        return {
            'workload': workload,
            'recommended_cpus': cpus,
            'recommended_ram_mib': ram,
            'safe_max_cpus': safe_max,
            'max_cpus': max(safe_max, 1),
            'recommended_affinity': 'pcores' if topo.get('IsHybrid') else 'auto',
            'recommended_priority': 'normal',
            'recommended_cpu_cap_pct': 85,
            'default_create_policy': 'backward-compatible-1c-default',
            'flow_control': {},
            'cpu_topology': topo,
        }

    def flow_control(self):
        return self.recommend_resources()['flow_control']

    def admin_cache_status(self, *, pipe=None, root=None):
        args = ['admin-cache', 'status']
        if pipe:
            args.extend(['--pipe', pipe])
        if root:
            args.extend(['--root', str(Path(root).resolve())])
        return json.loads(self.cli(*args).stdout)

    def kernel_status(self, name):
        return json.loads(self.cli('kernel', 'status', name).stdout)

    def kernel_stage(self, name, kernel_path, *, label=None, cpus=None, attempts=None):
        args = ['kernel', 'stage', name, str(Path(kernel_path).resolve())]
        if label:
            args.extend(['--label', label])
        if cpus is not None:
            args.extend(['--cpus', str(cpus)])
        if attempts is not None:
            args.extend(['--attempts', str(attempts)])
        return json.loads(self.cli(*args).stdout)

    def kernel_swap(self, name, kernel_path=None, *, rebuild=False, cpus=None, mode='jit', verify_cmd=None, timeout=60, label=None):
        args = ['kernel', 'swap', name]
        if kernel_path is not None:
            args.append(str(Path(kernel_path).resolve()))
        if rebuild:
            args.append('--rebuild')
        if cpus is not None:
            args.extend(['--cpus', str(cpus)])
        if mode:
            args.extend(['--mode', mode])
        if verify_cmd:
            args.extend(['--verify-cmd', verify_cmd])
        if timeout is not None:
            args.extend(['--timeout', str(timeout)])
        if label:
            args.extend(['--label', label])
        r = self.cli(*args, timeout=timeout + 120, check=False)
        return {'code': r.returncode, **json.loads(r.stdout)}

    def kernel_commit(self, name):
        return json.loads(self.cli('kernel', 'commit', name).stdout)

    def kernel_rollback(self, name, reason=None):
        args = ['kernel', 'rollback', name]
        if reason:
            args.extend(['--reason', reason])
        return json.loads(self.cli(*args).stdout)

    def kernel_verify(self, kernel_path, *, arch=None, config_path=None):
        args = ['kernel', 'verify', str(Path(kernel_path).resolve())]
        if arch:
            args.extend(['--arch', arch])
        if config_path is not None:
            args.extend(['--config', str(Path(config_path).resolve())])
        return json.loads(self.cli(*args).stdout)

    def kernel_experiment(self, name, kernel_path=None, *, rebuild=False, profile='standard', io_uring='auto',
                          xfp4=True, smp=True, config_entries=None, config_frag=None, patch_path=None,
                          build_slot=None, cmdline_extra=None, cpus=None, mode='jit', verify_cmd=None,
                          timeout=60, label=None, commit=False):
        args = ['kernel', 'experiment', name]
        if kernel_path is not None:
            args.append(str(Path(kernel_path).resolve()))
        if rebuild:
            args.append('--rebuild')
        args.extend(['--profile', profile, '--io-uring', io_uring, '--xfp4', '1' if xfp4 else '0', '--smp', '1' if smp else '0'])
        for entry in (config_entries or ()):
            args.extend(['--config', entry])
        if config_frag is not None:
            args.extend(['--config-frag', str(Path(config_frag).resolve())])
        if patch_path is not None:
            args.extend(['--patch', str(Path(patch_path).resolve())])
        if build_slot:
            args.extend(['--slot', build_slot])
        if cmdline_extra:
            args.extend(['--cmdline', cmdline_extra])
        if cpus is not None:
            args.extend(['--cpus', str(cpus)])
        if mode:
            args.extend(['--mode', mode])
        if verify_cmd:
            args.extend(['--verify-cmd', verify_cmd])
        if timeout is not None:
            args.extend(['--timeout', str(timeout)])
        if label:
            args.extend(['--label', label])
        args.append('--commit' if commit else '--no-commit')
        r = self.cli(*args, timeout=timeout + 240, check=False)
        return {'code': r.returncode, **json.loads(r.stdout)}

    def kernel_diagnostics(self, name, bundle_id=None):
        args = ['kernel', 'diagnostics', name]
        if bundle_id:
            args.append(bundle_id)
        return json.loads(self.cli(*args).stdout)

    def audit_elf(self, elf_path, *, target_args=None, timeout=25, guest_timeout=None, ram=256, mode='jit', kernel_path=None, out_json=None):
        args = ['audit', 'elf', str(Path(elf_path).resolve()), '--timeout', str(int(timeout)), '--ram', str(int(ram)), '--mode', mode]
        if guest_timeout is not None:
            args.extend(['--guest-timeout', str(int(guest_timeout))])
        if kernel_path is not None:
            args.extend(['--kernel', str(Path(kernel_path).resolve())])
        if out_json is not None:
            args.extend(['--out', str(Path(out_json).resolve())])
        for a in (target_args or ()):
            args.extend(['--arg', str(a)])
        r = self.cli(*args, timeout=int(timeout) + 60, check=False)
        return {'code': r.returncode, **json.loads(r.stdout)}

    def audit_image(self, image_path, *, fs_type='auto', timeout=30, ram=256, mode='jit', kernel_path=None, out_json=None):
        args = ['audit', 'image', str(Path(image_path).resolve()), '--fstype', fs_type, '--timeout', str(int(timeout)), '--ram', str(int(ram)), '--mode', mode]
        if kernel_path is not None:
            args.extend(['--kernel', str(Path(kernel_path).resolve())])
        if out_json is not None:
            args.extend(['--out', str(Path(out_json).resolve())])
        r = self.cli(*args, timeout=int(timeout) + 60, check=False)
        return {'code': r.returncode, **json.loads(r.stdout)}

    def save_template(self, source_env, template_name, *, label=None):
        args = ['template', 'save', source_env, template_name]
        if label:
            args.extend(['--label', label])
        return json.loads(self.cli(*args).stdout)

    def list_templates(self):
        return json.loads(self.cli('template', 'list').stdout)

    def fork_template(self, template_name, new_env, *, profile='restricted', cache=None):
        args = ['template', 'fork', template_name, new_env, profile]
        if cache is not None:
            args.extend(['--cache', str(Path(cache).resolve())])
        return json.loads(self.cli(*args).stdout)

    def delete_template(self, template_name):
        return json.loads(self.cli('template', 'delete', template_name).stdout)

    def environment(self, name):
        """Return a stopped/attachable Environment handle for an existing environment or branch."""
        return Environment(self, name)

    def checkpoint(self, name, label):
        return json.loads(self.cli('branch', 'checkpoint', name, label).stdout)

    def list_checkpoints(self, name):
        return json.loads(self.cli('branch', 'checkpoints', name).stdout)

    def rollback(self, name, label, *, keep_backup=False):
        args = ['rollback', name, label]
        if keep_backup:
            args.append('--keep-backup')
        return json.loads(self.cli(*args).stdout)

    def branch_create(self, source, branch, *, from_snapshot=None, from_template=None, group=None,
                      profile='restricted', offline=True, lightweight=False, ram=None, cpus=None,
                      cache=None, verify_hash=False):
        args = ['branch', 'create', source, branch, '--profile', profile]
        if from_snapshot is not None:
            args.extend(['--from-snapshot', from_snapshot])
        if from_template is not None:
            args.extend(['--from-template', from_template])
        if group is not None:
            args.extend(['--group', group])
        args.append('--offline' if offline else '--network')
        if lightweight:
            args.append('--lightweight')
        if ram is not None:
            args.extend(['--ram', str(ram)])
        if cpus is not None:
            args.extend(['--cpus', str(cpus)])
        if cache is not None:
            args.extend(['--cache', str(Path(cache).resolve())])
        if verify_hash:
            args.append('--verify-hash')
        return json.loads(self.cli(*args).stdout)

    def branch_fanout(self, source, count=None, *, names=None, prefix=None, from_snapshot=None,
                      from_template=None, group=None, profile='restricted', offline=True,
                      lightweight=False, ram=None, cpus=None, cache=None, verify_hash=False):
        args = ['branch', 'fanout', source]
        if count is not None:
            args.append(str(int(count)))
        if names:
            args.extend(['--names', ','.join(names)])
        if prefix is not None:
            args.extend(['--prefix', prefix])
        if from_snapshot is not None:
            args.extend(['--from-snapshot', from_snapshot])
        if from_template is not None:
            args.extend(['--from-template', from_template])
        if group is not None:
            args.extend(['--group', group])
        args.extend(['--profile', profile])
        args.append('--offline' if offline else '--network')
        if lightweight:
            args.append('--lightweight')
        if ram is not None:
            args.extend(['--ram', str(ram)])
        if cpus is not None:
            args.extend(['--cpus', str(cpus)])
        if cache is not None:
            args.extend(['--cache', str(Path(cache).resolve())])
        if verify_hash:
            args.append('--verify-hash')
        return json.loads(self.cli(*args).stdout)

    def branch_list(self, parent=None, *, group=None):
        args = ['branch', 'list']
        if parent is not None:
            args.append(parent)
        if group is not None:
            args.extend(['--group', group])
        return json.loads(self.cli(*args).stdout)

    def branch_promote(self, branch, *, target=None, backup_label=None, discard_siblings=False, keep_branch=False):
        args = ['branch', 'promote', branch]
        if target is not None:
            args.extend(['--target', target])
        if backup_label is not None:
            args.extend(['--backup-label', backup_label])
        if discard_siblings:
            args.append('--discard-siblings')
        if keep_branch:
            args.append('--keep-branch')
        return json.loads(self.cli(*args).stdout)

    def branch_discard(self, branch, *, force_stop=False):
        args = ['branch', 'discard', branch]
        if force_stop:
            args.append('--force-stop')
        return json.loads(self.cli(*args).stdout)

    def branch_prune(self, parent=None, *, group=None, force_stop=False):
        args = ['branch', 'prune']
        if parent is not None:
            args.append(parent)
        if group is not None:
            args.extend(['--group', group])
        if force_stop:
            args.append('--force-stop')
        return json.loads(self.cli(*args).stdout)

    def range_index(self, image_path, *, name='custom', arch='arm64', fmt='erofs', chunk_size=262144, out_path=None):
        args = ['distro', 'index', str(image_path), '--name', name, '--arch', arch, '--format', fmt, '--chunk-size', str(chunk_size)]
        if out_path is not None:
            args.extend(['--out', str(out_path)])
        return json.loads(self.cli(*args).stdout)

    def range_register(self, manifest_path, url):
        return json.loads(self.cli('distro', 'add-range', str(manifest_path), '--url', url).stdout)

    def range_status(self, sha256=None):
        return json.loads(self.cli('distro', 'range-status', *([sha256] if sha256 else [])).stdout)

    def connect(self, name):
        """Attach an instance-bound local channel; leaving its context does not stop the guest."""
        env = Environment(self, name)
        env.channel = _Channel(self, name)
        return env


class _ShmClient:
    def __init__(self, env):
        self._env = env

    def _op(self, **params):
        r = self._env.call('guest_shm', params)
        if not r.get('ok', False):
            raise ChrixError(r.get('error', 'shm operation failed'))
        return r

    def list(self):
        return self._op(op='list')

    def create(self, name, size, *, writable=True):
        return self._op(op='create', name=name, size=size, writable=writable)

    def stat(self, name):
        return self._op(op='stat', name=name)

    def read(self, name, offset, length):
        r = self._op(op='read', name=name, offset=offset, length=length)
        return base64.b64decode(r['dataBase64'], validate=True)

    def write(self, name, offset, data):
        raw = data.encode('utf-8') if isinstance(data, str) else bytes(data)
        return self._op(op='write', name=name, offset=offset, dataBase64=base64.b64encode(raw).decode('ascii'))

    def close(self, name):
        return self._op(op='close', name=name)


class Environment:
    """Owns the broker it starts. close() shuts down, but preserves the environment/disk."""
    def __init__(self, runtime, name):
        self.runtime = runtime
        self.name = name
        self.channel = None
        self.broker = None
        self.log = None
        self._cb_stop = threading.Event()
        self._cb_thread = None
        self.shm = _ShmClient(self)

    def start(self, log_path=None, timeout=330, *, mode='interp', ram=None, cpus=None, safe_mode=False, discard_upper=False, shm=False, host_commands=None, cpu_affinity=None, priority=None, cpu_cap_pct=None, large_pages=False, net_fast=False, admin_opt_in=False, shared_aot=None):
        if self.broker is not None or self.channel is not None:
            raise ChrixError('environment already started or attached by this object')
        if log_path is None:
            log_path = self.runtime.home / f'{self.name}-{int(time.time()*1000)}.boot.log'
        self.log = Path(log_path).open('xb')
        start_args = ['start', self.name, mode]
        if ram is not None:
            start_args.extend(['--ram', str(ram)])
        if cpus is not None:
            start_args.extend(['--cpus', str(cpus)])
        if safe_mode:
            start_args.append('--safe')
        if discard_upper:
            start_args.append('--discard-upper')
        if shm:
            start_args.append('--shm')
        if cpu_affinity:
            start_args.extend(['--cpu-affinity', str(cpu_affinity)])
        if priority:
            start_args.extend(['--priority', str(priority)])
        if cpu_cap_pct is not None:
            start_args.extend(['--cpu-cap-pct', str(cpu_cap_pct)])
        if large_pages:
            start_args.append('--large-pages')
        if net_fast:
            start_args.append('--net-fast')
        if admin_opt_in:
            start_args.append('--admin-opt-in')
        if shared_aot:
            start_args.extend(['--shared-aot', str(shared_aot)])
        callbacks = {}
        if host_commands:
            start_args.append('--enable-host-cmds')
            for cname, handler in host_commands.items():
                if callable(handler):
                    start_args.extend(['--allow-host-cmd', f'{cname}=callback'])
                    callbacks[cname] = handler
                elif isinstance(handler, str):
                    start_args.extend(['--allow-host-cmd', f'{cname}={handler}'])
                else:
                    raise ValueError(f'host_commands[{cname!r}] must be callable or spec string')
        try:
            self.broker = self.runtime.popen(start_args, stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT)
            end = time.monotonic() + timeout
            while self.broker.poll() is None and time.monotonic() < end:
                r = self.runtime.cli('exec', self.name, 'printf CHRIX-READY', '--timeout', '4', timeout=20, check=False)
                if r.returncode == 0 and r.stdout == b'CHRIX-READY':
                    break
                time.sleep(.25)
            else:
                raise ChrixError('guest not ready; inspect the specified local boot log')
            self.channel = _Channel(self.runtime, self.name)
            if callbacks:
                self._cb_stop.clear()
                def poll_loop():
                    while not self._cb_stop.is_set() and self.broker is not None and self.broker.poll() is None:
                        try:
                            pr = self.runtime.cli('hostcmd', self.name, 'poll', '--timeout', '1', timeout=10, check=False)
                            if pr.returncode != 0 or not pr.stdout:
                                continue
                            req = json.loads(pr.stdout)
                            if not req.get('pending'):
                                continue
                            fn = callbacks.get(req['name'])
                            if fn is None:
                                reply = {'exit': 126, 'stdoutBase64': '', 'stderrBase64': base64.b64encode(b'unregistered callback\n').decode()}
                            else:
                                try:
                                    ctx = {'name': req['name'], 'args': req.get('args', []), 'cwd': req.get('cwd', '/'), 'stdin': base64.b64decode(req.get('stdinBase64', ''))}
                                    res = fn(ctx)
                                    if isinstance(res, str):
                                        reply = {'exit': 0, 'stdoutBase64': base64.b64encode(res.encode('utf-8')).decode(), 'stderrBase64': ''}
                                    elif isinstance(res, (bytes, bytearray)):
                                        reply = {'exit': 0, 'stdoutBase64': base64.b64encode(bytes(res)).decode(), 'stderrBase64': ''}
                                    elif isinstance(res, int):
                                        reply = {'exit': res, 'stdoutBase64': '', 'stderrBase64': ''}
                                    elif isinstance(res, dict):
                                        so = res.get('stdout', b'')
                                        se = res.get('stderr', b'')
                                        so = so.encode('utf-8') if isinstance(so, str) else bytes(so)
                                        se = se.encode('utf-8') if isinstance(se, str) else bytes(se)
                                        reply = {'exit': int(res.get('exit', 0)), 'stdoutBase64': base64.b64encode(so).decode(), 'stderrBase64': base64.b64encode(se).decode()}
                                    else:
                                        reply = {'exit': 0, 'stdoutBase64': '', 'stderrBase64': ''}
                                except Exception as ex:
                                    reply = {'exit': 1, 'stdoutBase64': '', 'stderrBase64': base64.b64encode((str(ex) + '\n').encode('utf-8')).decode()}
                            self.runtime.cli('hostcmd', self.name, 'reply', str(req['id']), json.dumps(reply), timeout=10, check=False)
                        except Exception:
                            time.sleep(0.1)
                self._cb_thread = threading.Thread(target=poll_loop, daemon=True)
                self._cb_thread.start()
            return self
        except BaseException:
            self.close()
            raise

    def call(self, tool, params, timeout=130, cancel=None):
        if self.channel is None:
            raise ChrixError('start the owned guest first')
        return self.channel.tool(tool, self.name, params, timeout, cancel)

    def host_capabilities(self, *, timeout=15, cancel=None):
        """Query live host topology, multicore recommendations, and flow-control bounds over MCP."""
        if self.channel is None:
            raise ChrixError('start the owned guest first')
        result = self.channel.rpc('tools/call', {'name': 'host_capabilities', 'arguments': {}}, timeout, cancel)
        return json.loads(result['content'][0]['text'])

    def execute(self, command, *, timeout=120, cancel=None):
        """Return (Linux exit code, UTF-8 text). For arbitrary bytes use read_file()."""
        if not 0 < timeout <= 120:
            raise ValueError('command timeout must be within 120 s')
        r = self.call('guest_exec', {'command': command}, timeout, cancel)
        return r['exit'], r['output']

    def run(self, path, args=(), *, cwd='/', stdin=b'', timeout=120, cancel=None, abi='native'):
        """No shell. Return (Linux exit code, stdout bytes, stderr bytes) in this instance."""
        if not isinstance(path, str) or not path.startswith('/') or not isinstance(cwd, str) or not cwd.startswith('/') or isinstance(args, (str, bytes)) or type(timeout) is not int or not 0 < timeout <= 120:
            raise ValueError('absolute guest paths, argument vector and timeout 1..120 required')
        args = list(args)
        if len(args) > 64 or any(not isinstance(s, str) or '\0' in s for s in [path, cwd, *args]) or not isinstance(stdin, bytes) or len(stdin) > 49152:
            raise ValueError('invalid argument vector or binary stdin')
        if abi not in ('native', 'amd64', 'i386'):
            raise ValueError('unknown guest ABI')
        options = {} if abi == 'native' else {'abi': abi}
        r = self.call('guest_run', {'path': path, 'args': args, 'cwd': cwd, 'stdinBase64': base64.b64encode(stdin).decode('ascii'), 'timeout': timeout, **options}, timeout + 5, cancel)
        return r['exit'], base64.b64decode(r['stdoutBase64'], validate=True), base64.b64decode(r['stderrBase64'], validate=True)

    def fetch(self, port, path='/', *, method='GET', body=None, timeout=15, cancel=None):
        """HTTP/1.1 request over vsock directly to guest 127.0.0.1:<port> (no host listening port)."""
        params = {'port': int(port), 'path': path, 'method': method.upper(), 'timeout': int(timeout)}
        if body is not None:
            raw = body.encode('utf-8') if isinstance(body, str) else bytes(body)
            params['bodyBase64'] = base64.b64encode(raw).decode('ascii')
        r = self.call('guest_fetch', params, timeout + 5, cancel)
        return {'status': r['status'], 'statusText': r['statusText'], 'headers': r['headers'], 'body': base64.b64decode(r['bodyBase64'], validate=True), 'text': r['bodyText']}

    def revoke(self, capability):
        self.runtime.cli('revoke', self.name, capability)

    def slot_status(self):
        return json.loads(self.runtime.cli('slot', 'status', self.name).stdout)

    def slot_commit(self):
        return json.loads(self.runtime.cli('slot', 'commit', self.name).stdout)

    def slot_rollback(self, reason=None):
        args = ['slot', 'rollback', self.name]
        if reason:
            args.extend(['--reason', reason])
        return json.loads(self.runtime.cli(*args).stdout)

    def overlay_status(self):
        return json.loads(self.runtime.cli('overlay', 'status', self.name).stdout)

    def checkpoint(self, label):
        return self.runtime.checkpoint(self.name, label)

    def list_checkpoints(self):
        return self.runtime.list_checkpoints(self.name)

    def rollback(self, label, *, keep_backup=False):
        return self.runtime.rollback(self.name, label, keep_backup=keep_backup)

    def branch_create(self, branch, **kwargs):
        return self.runtime.branch_create(self.name, branch, **kwargs)

    def branch_fanout(self, count=None, **kwargs):
        return self.runtime.branch_fanout(self.name, count, **kwargs)

    def branch_list(self, *, group=None):
        return self.runtime.branch_list(self.name, group=group)

    def branch_promote(self, branch, *, backup_label=None, discard_siblings=False, keep_branch=False):
        return self.runtime.branch_promote(branch, target=self.name, backup_label=backup_label, discard_siblings=discard_siblings, keep_branch=keep_branch)

    def branch_discard(self, branch, *, force_stop=False):
        return self.runtime.branch_discard(branch, force_stop=force_stop)

    def branch_prune(self, *, group=None, force_stop=False):
        return self.runtime.branch_prune(self.name, group=group, force_stop=force_stop)

    def branch_mcp(self, action, *, timeout=130, cancel=None, **params):
        return self.call('guest_branch', {'action': action, **params}, timeout, cancel)

    def create_file(self, path, data):
        if not path.startswith('/') or len(data) > 65536:
            raise ValueError('absolute guest path and at most 64 KiB required')
        self.call('guest_create_file', {'path': path, 'base64': base64.b64encode(data).decode('ascii')})

    def terminal(self, columns=80, rows=24):
        """Open a fresh Linux PTY; closing it does not stop a shared guest."""
        return Terminal(self, columns, rows)

    def open_session(self, *, persistent_shell=True):
        """Open a long-lived persistent guest exec session reusing the MCP/Broker NamedPipe."""
        return ExecSession(self, persistent_shell=persistent_shell)

    def read_file(self, path):
        if not path.startswith('/'):
            raise ValueError('absolute guest path required')
        return base64.b64decode(self.call('guest_read', {'path': path})['Base64'], validate=True)

    def close(self):
        self._cb_stop.set()
        try:
            if self.channel:
                self.channel.close()
            if self.broker and self.broker.poll() is None:
                self.runtime.cli('stop', self.name, timeout=230)
                code = self.broker.wait(25)
                if code:
                    raise ChrixError(f'broker exit {code}')
        finally:
            if self.broker and self.broker.poll() is None:
                self.broker.terminate()
                self.broker.wait(20)
            if self._cb_thread and self._cb_thread.is_alive():
                self._cb_thread.join(timeout=3)
            if self.log:
                self.log.close()
            self.channel = None
            self.broker = None
            self.log = None
            self._cb_thread = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class ExecSession:
    """Long-lived persistent guest exec session over the existing MCP/Broker keep-alive NamedPipe."""
    def __init__(self, env, *, persistent_shell=True):
        self.env = env
        self.persistent_shell = bool(persistent_shell)
        self.closed = False
        env.call('guest_session', {'action': 'open', 'persistentShell': self.persistent_shell})

    def status(self, *, timeout=15, cancel=None):
        if self.closed:
            raise ChrixError('session is closed')
        return self.env.call('guest_session', {'action': 'status'}, timeout, cancel)

    def exec(self, command, *, cwd=None, timeout=60, persistent_shell=None, cancel=None):
        if self.closed:
            raise ChrixError('session is closed')
        params = {'action': 'exec', 'command': command, 'timeout': int(timeout)}
        if cwd is not None:
            params['cwd'] = cwd
        if persistent_shell is not None:
            params['persistentShell'] = bool(persistent_shell)
        r = self.env.call('guest_session', params, int(timeout) + 10, cancel)
        return r['exit'], r['output']

    def run(self, path, args=(), *, cwd='/', stdin=b'', timeout=120, abi='native', cancel=None):
        if self.closed:
            raise ChrixError('session is closed')
        params = {
            'action': 'run',
            'path': path,
            'args': list(args),
            'cwd': cwd,
            'stdinBase64': base64.b64encode(stdin).decode('ascii'),
            'timeout': int(timeout),
        }
        if abi != 'native':
            params['abi'] = abi
        r = self.env.call('guest_session', params, int(timeout) + 10, cancel)
        return r['exit'], base64.b64decode(r['stdoutBase64'], validate=True), base64.b64decode(r['stderrBase64'], validate=True)

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.env.call('guest_session', {'action': 'close'})
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def open_vm(name=None, *, bundle=None, home=None, expected_inventory_sha256=None, verify=True,
            profile='lightweight', arch=None, distro='default', ram=None, cpus=None, mode='jit',
            safe_mode=False, shm=False, host_commands=None, log_path=None, timeout=180):
    """One-call zero-config VM launcher: discovers sibling portable bundle, creates environment, and starts VM."""
    rt = Runtime.discover(bundle=bundle, home=home, expected_inventory_sha256=expected_inventory_sha256, verify=verify, arch=arch)
    vm_name = name or f'vm-{int(time.time()*1000) % 1000000}'
    env = rt.create(vm_name, distro=distro, profile=profile, arch=arch or rt.arch, ram=ram, cpus=cpus, lightweight=(profile == 'lightweight'))
    return env.start(log_path=log_path, timeout=timeout, mode=mode, ram=ram, cpus=cpus, safe_mode=safe_mode, shm=shm, host_commands=host_commands)


class Terminal:
    def __init__(self, env, columns, rows):
        self.env = env
        self.handle = env.call('guest_terminal', {'action': 'open', 'columns': columns, 'rows': rows})['handle']

    def exchange(self, data=b''):
        """Return (accepted input bytes, available output bytes, shell exit code or None)."""
        if not self.handle or not isinstance(data, bytes) or len(data) > 4096:
            raise ValueError('closed terminal or oversized input')
        r = self.env.call('guest_terminal', {'action': 'io', 'handle': self.handle, 'inputBase64': base64.b64encode(data).decode('ascii')})
        return r['accepted'], base64.b64decode(r['outputBase64'], validate=True), r['exit']

    def resize(self, columns, rows):
        self.env.call('guest_terminal', {'action': 'resize', 'handle': self.handle, 'columns': columns, 'rows': rows})

    def close(self):
        if self.handle:
            self.env.call('guest_terminal', {'action': 'close', 'handle': self.handle})
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
