# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the P7 amd64 event and CPU-pause checks against a private real Chrix guest."""
import argparse
from base64 import b64decode, b64encode
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'sdk/python'))
from chrix import ChrixTimeout, MachineClient, RpcError, _PipeConnection, _encode_frame

NAME = 'g8-telemetry'
KINDS = ['kernel.exec', 'kernel.fileWrite', 'kernel.connect']
FIELDS = {
    'kernel.exec': {'vcpuId', 'pid', 'captureRevision'},
    'kernel.fileWrite': {'vcpuId', 'pid', 'captureRevision', 'prefixIndex', 'bytesWritten'},
    'kernel.connect': {'vcpuId', 'pid', 'captureRevision', 'family', 'peerScope'},
}

WITNESS = r'''
import errno, os, socket
os.makedirs('/work/out', exist_ok=True)
os.makedirs('/work/output', exist_ok=True)
for path, size in (('/work/out/p7-record', 11), ('/work/output/p7-reject', 23)):
    with open(path, 'wb', buffering=0) as f:
        assert f.write(b'x' * size) == size
for family, addr in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as server, socket.socket(family) as client:
        server.bind((addr, 0)); server.listen(1)
        client.settimeout(3); client.connect(server.getsockname())
        with server.accept()[0] as accepted:
            client.sendall(b'g8'); assert accepted.recv(2) == b'g8'
    with socket.socket(family) as server, socket.socket(family) as client:
        server.bind((addr, 0)); client.settimeout(3)
        assert client.connect_ex(server.getsockname()) == errno.ECONNREFUSED
print(os.getpid())
'''

CURL = r'''
import os, shutil, socket, subprocess
curl = shutil.which('curl')
assert curl, 'fixture must provide guest curl'
with socket.socket() as server:
    server.bind(('127.0.0.1', 0)); server.listen(1); server.settimeout(5)
    url = 'http://127.0.0.1:' + str(server.getsockname()[1]) + '/g8'
    with subprocess.Popen([curl, '--noproxy', '*', '-fsS', '--max-time', '5', url], stdout=subprocess.PIPE) as proc:
        with server.accept()[0] as peer:
            peer.settimeout(3)
            assert peer.recv(4096).startswith(b'GET /g8 ')
            peer.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\ng8')
        assert proc.communicate(timeout=6)[0] == b'g8' and proc.returncode == 0
        print(proc.pid)
'''

CGROUP_IDENTITY = r'''
import ctypes, json, os, sys
class Handle(ctypes.Structure):
    _fields_ = [('handle_bytes', ctypes.c_uint), ('handle_type', ctypes.c_int), ('payload', ctypes.c_ubyte * 8)]

with open('/proc/self/cgroup', encoding='utf-8') as f:
    relative = next(line[3:].strip() for line in f if line.startswith('0::'))
assert relative.startswith('/') and '..' not in relative.split('/')
root = '/sys/fs/cgroup'
fd = os.open(root + relative, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
try:
    handle = Handle(8, 0)
    mount_id = ctypes.c_int()
    libc = ctypes.CDLL(None, use_errno=True)
    libc.name_to_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(Handle), ctypes.POINTER(ctypes.c_int), ctypes.c_int]
    libc.name_to_handle_at.restype = ctypes.c_int
    if libc.name_to_handle_at(fd, b'', ctypes.byref(handle), ctypes.byref(mount_id), 0x1000):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    assert handle.handle_bytes == 8 and handle.handle_type == 0xfe
    identifier = int.from_bytes(bytes(handle.payload), sys.byteorder)
    # kernfs_id_ino() exposes the full ID on this 64-bit kernel. The relay
    # design uses the actual handle, retaining its directory FD.
    assert identifier and os.fstat(fd).st_ino == identifier
    def read(name):
        with os.fdopen(os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd), 'r') as f:
            return f.read()
    stat = dict(line.split() for line in read('cpu.stat').splitlines())
    assert int(stat['usage_usec']) >= 0
    try:
        memory = read('memory.current').strip()
        assert memory.isdecimal()
    except FileNotFoundError:
        memory = None
    with open(root + '/cgroup.controllers', encoding='utf-8') as f:
        controllers = f.read().split()
    assert 'cpu' in controllers and 'memory' in controllers
    print(json.dumps({'handleBytes': handle.handle_bytes, 'handleType': handle.handle_type,
                      'cgroupId': str(identifier), 'sameKernelInode': True,
                      'cpuUsageUsec': stat['usage_usec'], 'memoryCurrent': memory, 'rootControllers': controllers}))
finally:
    os.close(fd)
'''

FLOOD = r'''
import os, time
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
with open('/work/output/flood', 'wb', buffering=0) as f:
    for i in range(1200):
        assert f.write(b'x' * 13) == 13
    time.sleep(0.3)
    assert f.write(b'x' * 51) == 51
print(os.getpid())
'''

LOAD = r'''
import os, time
cpus = sorted(os.sched_getaffinity(0))
for i, cpu in enumerate(cpus):
    if os.fork() == 0:
        f = os.open('/work/out/heartbeat-' + str(i), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        for fd in (0, 1, 2):
            os.close(fd)
        os.sched_setaffinity(0, {cpu})
        time.sleep(2)
        end = time.monotonic() + 18
        while time.monotonic() < end and not os.path.exists('/run/g8-stop-work'):
            for j in range(8192):
                j * j
            os.write(f, b'x')
        os.close(f)
        os._exit(0)
print(len(cpus))
'''


def require(ok, evidence):
    if not ok:
        raise AssertionError(evidence)


def denied(code, cb):
    try:
        cb()
    except RpcError as failure:
        require(failure.code == code, f'expected {code}, got {failure!r}')
    else:
        raise AssertionError(f'expected RPC {code}')


def digest(file):
    with file.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


class Fixture:
    def __init__(self, bundle, assets, out, engine):
        self.bundle = bundle.resolve(strict=True)
        self.out = out.resolve()
        require(self.out.is_relative_to(ROOT / '.p7') or self.out.is_relative_to(ROOT / '.work'),
                'evidence root must be private to the source workspace')
        self.out.mkdir(parents=True, exist_ok=False)
        self.env = os.environ.copy()
        for key, leaf in {'CHRIX_HOME': 'home', 'CHRIX_STAGE_ROOT': 'stage', 'TEMP': 'tmp', 'TMP': 'tmp',
                          'DOTNET_BUNDLE_EXTRACT_BASE_DIR': 'dotnet'}.items():
            directory = self.out / leaf
            directory.mkdir(exist_ok=True)
            self.env[key] = str(directory)
        self.pipe = 'chrix-g8-' + uuid.uuid4().hex
        self.env.update(CHRIX_ASSETS=str(assets.resolve(strict=True)), CHRIX_RUNTIME=str(self.bundle / 'worker'),
                        CHRIX_PIPE=self.pipe, CHRIX_NO_WARM_POOL='1', CHRIX_NO_LARGE_PAGES='1',
                        CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_VERIFY_STRICT='1', CHRIX_RPC_TIMING='1',
                        CHRIX_DEV_CMDLINE={'jit': '', 'managed': 'chrix.x64-noaot=1',
                                           'reference': 'chrix.x64-reference=1 chrix.x64-noaot=1'}[engine])
        self.daemon = None
        self.client = None
        self.instance = None
        self.turn = 0
        self.report = {'checks': {}, 'bundle': str(self.bundle), 'requestedEngine': engine,
                       'assetsManifestSha256': digest(assets),
                       'kernelSha256': digest(self.bundle / 'x64/chrix-kernel.dll'),
                       'shimSha256': digest(self.bundle / 'worker/chrix-device-shim.dll'),
                       'productSha256': digest(self.bundle / 'chrix.dll'),
                       'workerSha256': digest(self.bundle / 'worker/Chrix.Worker.dll')}
        self.mark('fixture', 'created')

    def mark(self, key, result=True):
        self.report['checks'][key] = result
        self.save()
        print(key, result, flush=True)

    def save(self):
        (self.out / 'result.json').write_text(json.dumps(self.report, indent=2) + '\n', encoding='utf-8')

    def start_daemon(self):
        self.turn += 1
        with (self.out / f'daemon-{self.turn}.log').open('wb') as log:
            self.daemon = subprocess.Popen([self.bundle / 'chrix.exe', 'daemon', '--pipe', self.pipe, '--idle-seconds', '3'],
                                           cwd=self.out, env=self.env, stdin=subprocess.DEVNULL,
                                           stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
        self.client = MachineClient.connect(self.pipe, timeout=130, connect_timeout=12)
        caps = self.client.capabilities
        require({'events', 'kernelEvents', 'resourceBudgets'}.issubset(caps), sorted(caps))
        return self.client

    def stop_daemon(self, *, clean=True):
        if self.client is not None:
            self.client.close()
            self.client = None
        if self.daemon is not None:
            try:
                if clean:
                    require(self.daemon.wait(12) == 0, 'daemon failed to exit cleanly')
            finally:
                if self.daemon.poll() is None:
                    self.daemon.terminate()
                    self.daemon.wait(5)
                self.daemon = None

    def exec(self, argv, instance_id=None, *, timeout=24):
        # Run the fixture through the existing fixed argv agent. The test keeps
        # the EXE1 execution relay and its accounting out of the P7 evidence.
        body = b'ARG1' + struct.pack('<HH', len(argv) - 1, 0)
        for value in ('/', *argv[1:]):
            raw = value.encode('utf-8')
            body += struct.pack('<H', len(raw)) + raw
        pipe = _PipeConnection('chrix-' + (instance_id or self.instance), timeout=3)
        try:
            pipe.write_all(_encode_frame({'Op': 'run', 'Path': argv[0], 'Base64': b64encode(body).decode('ascii'), 'Timeout': timeout}), timeout=3)
            (size,) = struct.unpack('<I', pipe.read_exact(4, timeout + 6))
            require(0 < size <= 262144, size)
            reply = json.loads(pipe.read_exact(size, 3))
        finally:
            pipe.close()
        data = b64decode(reply['Base64'], validate=True)
        require(reply['Exit'] == 0 and len(data) >= 4, f'guest workload failed: {reply["Exit"]} {data[-800:]!r}')
        (length,) = struct.unpack_from('<I', data)
        require(length <= len(data) - 4, 'invalid stdout length')
        return data[4:4 + length].decode('utf-8').strip()

    def py(self, source, *, timeout=24):
        return self.exec(['/usr/bin/python3', '-I', '-B', '-c', source], timeout=timeout)

    def events(self, after=None, kinds=None):
        data = []
        for _ in range(65):
            page = self.client.events_query(name=NAME, after=after, kinds=kinds, limit=64)
            data.extend(page['items'])
            if not page['hasMore']:
                return data, page['head']
            after = page['next']
        raise AssertionError('event pagination did not reach the head')

    def await_events(self, predicate, *, kinds=None, after=None, timeout=12):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            rows, _ = self.events(after, kinds)
            if predicate(rows):
                return rows
            time.sleep(0.1)
        raise AssertionError(f'expected event missing for {kinds}: {rows[-12:]}')

    def wait_paused(self, target):
        limit = time.monotonic() + 7
        while time.monotonic() < limit:
            if self.client.machine_get(NAME)['state'] == target:
                return
            time.sleep(0.1)
        raise AssertionError(f'machine did not reach {target}')

    def cpu(self):
        data = self.client.metrics_get(NAME)
        counters = data['sample']['counters']
        require(data['sample']['scope'] == 'machine' and {'cpuTimeNs', 'retiredInstructions', 'diskWriteBytes'} <= counters.keys(), data)
        require(all(re.fullmatch(r'0|[1-9][0-9]*', value) for value in counters.values()), data)
        require(int(counters['retiredInstructions']) > 0, data)
        return data['runId'], int(counters['cpuTimeNs'])

    def parked_charge(self, run, before, cpus):
        actual, after = self.cpu()
        delta = after - before
        # The native barrier rechecks its halt predicate every 25ms. Win32 may
        # charge those waits in scheduler ticks, even when no guest code runs.
        require(actual == run and 0 <= delta <= cpus * 31_250_000, (actual, run, before, after))
        return delta


def fork_isolation(f, run):
    c = f.client
    target = NAME + '-fork'
    try:
        c.call('snapshot.fork', {'name': NAME, 'target': target, 'kind': 'live'}, timeout=120)
        child = c.machine_get(target)
        require(child['state'] == 'running', child)
        child_id = child['instanceId']
        child_run = c.metrics_get(target)['runId']
        require(child_run != run and child_id != f.instance, 'fork reused parent accounting identity')
        require(not (f.out / 'home' / target / 'event-capture.json').exists(), 'fork copied capture policy')
        output = f.exec(['/usr/bin/python3', '-I', '-B', '-c', WITNESS], instance_id=child_id)
        require(output.isdecimal(), output)
        time.sleep(0.4)
        history = c.events_query(name=target, limit=64)['items']
        require(not any(e['kind'] in KINDS for e in history), history)
        started = next(e for e in history if e['kind'] == 'machine.started')
        require(started['runId'] == child_run, history)
        c.events_configure(target, True, write_prefixes=['/work/out'], expected_id=child_id)
        witness_pid = int(f.exec(['/usr/bin/python3', '-I', '-B', '-c', WITNESS], instance_id=child_id))
        until = time.monotonic() + 12
        witness = []
        while time.monotonic() < until:
            rows = c.events_query(name=target, kinds=KINDS, limit=64)['items']
            witness = [r for r in rows if r['kind'] in KINDS and r['data']['pid'] == witness_pid]
            if {r['kind'] for r in witness} == set(KINDS) and sum(r['kind'] == 'kernel.connect' for r in witness) == 2:
                break
            time.sleep(0.1)
        require({r['kind'] for r in witness} == set(KINDS) and all(r['runId'] == child_run for r in witness), witness)
        require([r['data']['bytesWritten'] for r in witness if r['kind'] == 'kernel.fileWrite'] == [11], witness)
        require(sorted(r['data']['family'] for r in witness if r['kind'] == 'kernel.connect') == ['ipv4', 'ipv6'], witness)
        f.mark('liveForkIsolation', {'parentRunId': run, 'childRunId': child_run, 'childCaptureDefaultOff': True,
                                     'childCaptureAfterRebind': witness})
    finally:
        try:
            c.machine_get(target)
        except RpcError as e:
            if e.code != -32004:
                raise
        else:
            c.machine_stop(target)
            c.machine_delete(target)


def exercise(f, cpus, check_fork, verify_exe1, verify_cgroup_identity):
    c = f.start_daemon()
    machine = c.machine_create(NAME, arch='amd64', cpus=cpus, ram_mib=512, live=True)
    instance = machine['instanceId']
    f.instance = instance
    need = {'name': NAME, 'expectedId': instance}
    try:
        require(c.machine_start(NAME)['state'] == 'running', 'guest did not start')
        version = f.exec(['/bin/cat', '/proc/version'])
        require('Linux version' in version, version)
        f.mark('kernel', version)
        if verify_cgroup_identity:
            identity = json.loads(f.py(CGROUP_IDENTITY))
            f.mark('cgroupIdentityProbe', identity)
        run, cpu = f.cpu()
        require(run != instance and cpu > 0, 'machine accounting has an independent run identity and actual boot CPU time')
        require(not any(e['kind'] in KINDS for e in f.events()[0]), 'new guest captured events with default policy')
        f.mark('captureDefaultOff', {'runId': run, 'cpuTimeNs': str(cpu)})
        if verify_exe1:
            exit_code, output, error = c.exec_run(NAME, ['/bin/echo', 'g8-execution'], capture_stdout=True, capture_stderr=True, timeout_ms=15000)
            require((exit_code, output, error) == (0, b'g8-execution\n', b''), (exit_code, output, error))
            f.mark('exe1Compatibility', True)

        with c.subscribe_events(name=NAME, kinds=KINDS) as sub:
            denied(-32005, lambda: c.events_configure(NAME, True, expected_id='11111111111111111111111111111111'))
            config = c.events_configure(NAME, True, write_prefixes=['/work/out'], expected_id=instance)
            require(config == {'name': NAME, 'enabled': True, 'writePrefixes': ['/work/out'], 'retentionSeconds': 3600}, config)
            pid = int(f.py(WITNESS))
            witness = []
            until = time.monotonic() + 12
            while time.monotonic() < until:
                try:
                    row = sub.get(timeout=0.5)
                except ChrixTimeout:
                    continue
                if row['kind'] in FIELDS and row['data']['pid'] == pid:
                    witness.append(row)
                if {row['data']['family'] for row in witness if row['kind'] == 'kernel.connect'} == {'ipv4', 'ipv6'} and len(witness) >= 4:
                    break
            latest, _ = f.events(sub.head, KINDS)
            observed = [row for row in latest if row['kind'] in KINDS and row['data']['pid'] == pid]
            require(len(witness) >= 4, {'notified': witness, 'pid': pid, 'queried': latest[-12:]})
            require({row['kind'] for row in observed} == set(KINDS), observed)
            writes = [row['data'] for row in observed if row['kind'] == 'kernel.fileWrite']
            require([(item['prefixIndex'], item['bytesWritten']) for item in writes] == [(0, 11)], writes)
            connects = [(row['data']['family'], row['data']['peerScope']) for row in observed if row['kind'] == 'kernel.connect']
            require(sorted(connects) == [('ipv4', 'loopback'), ('ipv6', 'loopback')], connects)
            require(all(set(row['data']) == FIELDS[row['kind']] and row['runId'] == run for row in observed), observed)
            f.mark('kernelWitness', observed)

        if check_fork:
            fork_isolation(f, run)

        _, before = f.events()
        pid = int(f.py(CURL))

        def curl_rows(rows):
            return [r for r in rows if r['kind'] in KINDS and r['data']['pid'] == pid]

        rows = f.await_events(lambda rows: {r['kind'] for r in curl_rows(rows)} >= {'kernel.exec', 'kernel.connect'},
                              kinds=KINDS, after=before)
        f.mark('curlLoopback', curl_rows(rows))

        c.events_configure(NAME, True, write_prefixes=['/work/output'], expected_id=instance)
        _, before = f.events()
        pid = int(f.py(WITNESS))
        changed = f.await_events(lambda rows: any(r['kind'] == 'kernel.fileWrite' and r['data']['pid'] == pid for r in rows), after=before, kinds=KINDS)
        newer = [r['data'] for r in changed if r['kind'] == 'kernel.fileWrite' and r['data']['pid'] == pid]
        require(len(newer) == 1 and newer[0]['bytesWritten'] == 23 and newer[0]['captureRevision'] != writes[0]['captureRevision'], newer)
        f.mark('liveCaptureReplacement', newer[0])
        _, before = f.events()
        pid = int(f.py(FLOOD))
        rows = f.await_events(lambda rows: any(r['kind'] == 'kernel.fileWrite' and r['data']['pid'] == pid and r['data']['bytesWritten'] == 51
                                              for r in rows), after=before, kinds=['kernel.fileWrite'])
        retained = sum(r['kind'] == 'kernel.fileWrite' and r['data']['pid'] == pid and r['data']['bytesWritten'] == 13 for r in rows)
        known = sum(int(r['data'].get('lost', '0')) for r in rows if r['kind'] == 'stream.gap' and r['data']['reason'] == 'sourceLoss')
        require(0 < retained < 1200 and known >= 1200 - retained, (retained, known))
        require(all(r['kind'] != 'stream.gap' for r in f.events(before, ['budget.exceeded'])[0]), 'kernel loss reached the budget-only filter')
        f.mark('overflow', {'writes': 1200, 'retained': retained, 'knownLostAttempts': known})
        c.events_configure(NAME, False, expected_id=instance)
        _, before = f.events()
        f.py(WITNESS)
        time.sleep(0.4)
        require(not any(r['kind'] in KINDS for r in f.events(before, KINDS)[0]), 'events arrived after disabling capture')
        f.mark('captureDisabled')
        _, old = f.events()
        c.events_configure(NAME, False, retention_seconds=1, expected_id=instance)
        time.sleep(1.2)
        expired, _ = f.events(old, ['budget.exceeded'])
        if not expired:
            expired, _ = f.events({'epoch': old['epoch'], 'seq': '0'}, ['budget.exceeded'])
        require(expired and expired[0]['data'] == {'reason': 'retention'}, expired)
        c.events_configure(NAME, False, retention_seconds=3600, expected_id=instance)
        f.mark('retentionGap', expired[0])

        denied(-32003, lambda: c.call('budget.set', {'name': NAME, 'taskId': 'unbound', 'limits': {'diskWriteBytes': '1'}, 'action': 'pause'}))
        counters = c.metrics_get(NAME)['sample']['counters']
        if 'memoryBytes' in counters:
            require(0 < int(counters['memoryBytes']) < 512 * 1024 * 1024, counters)
            c.call('budget.set', {'name': NAME, 'limits': {'memoryBytes': '1'}, 'action': 'pause'})
            f.wait_paused('paused')
            denied(-32005, lambda: c.call('budget.resume', {'name': NAME}))
            require(c.budget_clear(NAME)['removed'] and c.budget_resume(NAME)['resumed'], 'memory budget recovery')
            f.wait_paused('running')
        else:
            denied(-32003, lambda: c.call('budget.set', {'name': NAME, 'limits': {'memoryBytes': '1'}, 'action': 'pause'}))
        f.mark('activationCounters', counters)
        denied(-32003, lambda: c.call('budget.set', {'name': NAME, 'limits': {'cpuTimeNs': '1'}, 'action': 'terminate'}))
        f.mark('unsupportedScopeAndActions')
        _, before = f.events()
        require(int(f.py(LOAD)) == cpus, 'workload must occupy each configured vCPU')
        _, cpu = f.cpu()
        limit = str(cpu + 900_000_000)
        budget = c.call('budget.set', {'name': NAME, 'limits': {'cpuTimeNs': limit}, 'action': 'pause'})
        denied(-32005, lambda: c.call('snapshot.checkpoint', {**need, 'tag': 'budget-conflict', 'kind': 'live'}))
        rows = f.await_events(lambda rows: any(r['kind'] == 'budget.exceeded' for r in rows), kinds=['budget.exceeded'], after=before)
        decision = next(r for r in rows if r['kind'] == 'budget.exceeded')
        d = decision['data']
        require(decision['runId'] == run and d['budgetRevision'] == budget['budgetRevision'] and d['metric'] == 'cpuTimeNs' and
                d['limit'] == limit and int(d['observed']) > int(limit) and d['outcome'] == 'applied', decision)
        f.wait_paused('paused')
        paused_run, paused_cpu = f.cpu()
        require(paused_run == run, 'paused scope changed run')
        time.sleep(0.45)
        parked_delta = f.parked_charge(run, paused_cpu, cpus)
        denied(-32005, lambda: c.machine_stop(NAME))
        denied(-32005, lambda: c.call('exec.run', {'name': NAME, 'argv': ['/bin/true']}))
        denied(-32005, lambda: c.call('budget.resume', {'name': NAME}))
        f.mark('allVcpusPaused', {'cpus': cpus, 'decision': decision, 'cpuTimeNs': str(paused_cpu), 'parkedDeltaNs': parked_delta})

        old_epoch = f.events()[1]
        f.stop_daemon()
        c = f.start_daemon()
        f.wait_paused('paused')
        restart_delta = f.parked_charge(run, paused_cpu, cpus)
        gaps, head = f.events(old_epoch)
        require(gaps[0]['data'] == {'reason': 'epochChanged'} and head['epoch'] != old_epoch['epoch'], gaps)
        require(not any(e['kind'] == 'machine.paused' or e['kind'] == 'stream.gap' and e['data']['reason'] == 'ownerLoss'
                        for e in gaps[1:]), gaps)
        require(c.call('budget.get', {'name': NAME})['budgetRevision'] == budget['budgetRevision'], 'daemon restart lost the budget')
        f.mark('daemonRestart', {'oldEpoch': old_epoch['epoch'], 'newEpoch': head['epoch'], 'runId': run, 'parkedDeltaNs': restart_delta})

        require(c.call('budget.clear', {'name': NAME})['removed'], 'budget was not cleared')
        require(c.machine_get(NAME)['state'] == 'paused', 'clear resumed a paused owner')
        _, cpu_after_clear = f.cpu()
        time.sleep(0.35)
        f.parked_charge(run, cpu_after_clear, cpus)
        require(c.call('budget.resume', {'name': NAME})['resumed'], 'resume was not applied')
        f.wait_paused('running')
        f.py("open('/run/g8-stop-work', 'wb').close()")
        require(f.cpu()[1] > cpu_after_clear, 'guest did not execute after resume')
        f.mark('clearAndExplicitResume')

        c.events_configure(NAME, True, write_prefixes=['/work/out'], expected_id=instance)
        _, before = f.events()
        pid = int(f.py("import os; f=open('/work/out/final', 'wb', buffering=0); assert f.write(b'x'*79)==79; print(os.getpid())"))
        require(c.machine_stop(NAME)['state'] == 'stopped', 'guest did not stop')
        final, _ = f.events(before)
        require(final and final[-1]['kind'] == 'machine.stopped' and final[-1]['runId'] == run, final[-10:])
        require(not any(e['kind'] == 'stream.gap' for e in final), final[-10:])
        require(any(e['kind'] == 'kernel.fileWrite' and e['data']['pid'] == pid and e['data']['bytesWritten'] == 79
                    for e in final[:-1]), final[-10:])
        f.mark('terminalDrain', {'events': len(final), 'kernelEvents': sum(e['kind'] in KINDS for e in final), 'terminal': final[-1]})
    finally:
        if f.client is not None:
            c = f.client
            try:
                if c.machine_get(NAME)['state'] == 'paused':
                    c.call('budget.clear', {'name': NAME})
                    c.call('budget.resume', {'name': NAME})
                c.machine_stop(NAME)
                c.machine_delete(NAME)
            except Exception as e:
                f.mark('cleanupError', str(e))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle', type=Path, required=True)
    p.add_argument('--assets', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--cpus', type=int, choices=(1, 2, 4), default=2)
    p.add_argument('--engine', choices=('jit', 'managed', 'reference'), default='jit')
    p.add_argument('--live-fork', action='store_true')
    p.add_argument('--verify-exe1', action='store_true', help='also exercise the merged G3 guest process relay')
    p.add_argument('--verify-cgroup-identity', action='store_true', help='check the real cgroup v2 handle ABI on a containers kernel')
    a = p.parse_args()
    f = Fixture(a.bundle, a.assets, a.out, a.engine)
    try:
        exercise(f, a.cpus, a.live_fork, a.verify_exe1, a.verify_cgroup_identity)
        require('cleanupError' not in f.report['checks'], 'fixture cleanup failed')
        f.report['status'] = 'pass'
    except Exception as e:
        f.report.update(status='fail', error=str(e))
        raise
    finally:
        f.save()
        f.stop_daemon(clean=f.report['status'] == 'pass')


if __name__ == '__main__':
    main()
