#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the real Windows amd64 single-vCPU record/replay backend in a private home."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'sdk/python'))
from chrix import MachineClient, RpcError

SOURCE, TAG, TARGET, DIVERGED, SMP = 'replay-source', 'whole-machine', 'replay-match', 'replay-diverged', 'replay-smp'
HEADER = struct.Struct('<BBHIQQQQ')
WORKLOAD = r'''
import hashlib, json, os, sys, time
payload = sys.stdin.buffer.read()
assert payload == b'chrix-replay-fixture\x00\xff'
start = time.monotonic_ns()
time.sleep(.08)
end = time.monotonic_ns()
assert end > start
sample = os.urandom(128 * 1024)
name = '/root/replay-witness.bin'
with open(name, 'wb', buffering=0) as f:
    assert f.write(sample) == len(sample)
    os.fsync(f.fileno())
with open(name, 'rb', buffering=0) as f:
    assert f.read() == sample
os.sync()
witness = json.dumps({'bytes': len(sample), 'guestTimeAdvanced': end > start, 'sha256': hashlib.sha256(sample).hexdigest()})
with open('/dev/console', 'wb', buffering=0) as console:
    output = (witness + '\n').encode()
    assert console.write(output) == len(output)
print(witness)
'''


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def denied(code, operation):
    try:
        operation()
    except RpcError as error:
        require(error.code == code, f'expected RPC error {code}, got {error.code}')
    else:
        raise AssertionError(f'expected RPC error {code}')


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def inspect_trace(path, ready):
    kinds = set()
    moved = 0
    records = 0
    with path.open('rb') as source:
        require(source.read(8) == b'CHRXRP1\x00', 'missing private trace header')
        while header := source.read(HEADER.size):
            kind, status, operation, length, boundary, retired, clock, ordinal = HEADER.unpack(header)
            require(ordinal == records + 1 and length <= 2 * 1024 * 1024, 'invalid trace frame')
            records += 1
            offset = source.tell()
            if kind == 2 and retired:
                moved = (offset + 8, ordinal, boundary, retired, clock)  # digest since the previous checkpoint
            if kind == 1:
                kinds.add(operation)
            if kind == 3:
                body = source.read(length)
                require(len(body) == 96 and not source.read(1), 'missing final guest state or trailing data')
                require(records == ready['Records'], 'record count does not match seal')
                require({'Boundary': boundary, 'Retired': retired, 'TimeNs': clock} == ready['Position'], 'terminal position differs')
                return kinds, moved, body[:32].hex(), body[32:64].hex(), body[64:].hex()
            source.seek(length, os.SEEK_CUR)
    raise AssertionError('unsealed trace')


def terminal(client, name, instance_id, home, timeout):
    path = home / name / 'replay-result.json'
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        machine = client.machine_get(name, expected_id=instance_id)
        if path.is_file() and machine['state'] in {'failed', 'stopped'}:
            return machine['state'], json.loads(path.read_text(encoding='utf-8'))
        time.sleep(.15)
    raise TimeoutError(f'{name} did not publish a settled replay result')


def check(client, home, report, timeout, playbacks=1):
    require({'liveFork', 'replay'} <= client.capabilities, f'paired runtime lacks replay capability: {sorted(client.capabilities)}')
    machines = report['machines']
    removed = report['cleaned']

    def delete_stopped(name, identity):
        require(client.machine_delete(name, expected_id=identity) == {'deleted': True}, 'machine delete receipt differs')
        removed[name] = True

    smp = client.machine_create(SMP, arch='amd64', live=True, cpus=2, ram_mib=384)
    machines[SMP] = smp['instanceId']
    denied(-32003, lambda: client.replay_record(SMP, TAG, expected_id=smp['instanceId']))
    report['smpRejected'] = True
    delete_stopped(SMP, smp['instanceId'])

    source = client.machine_create(SOURCE, arch='amd64', live=True, cpus=1, ram_mib=384)
    identity = machines[SOURCE] = source['instanceId']
    initial = sha(home / SOURCE / 'overlay.ext4')
    require(client.replay_record(SOURCE, TAG, expected_id=identity, timeout=timeout) ==
            {'name': SOURCE, 'tag': TAG, 'state': 'recording'}, 'unexpected record receipt')
    denied(-32005, lambda: client.replay_drop(SOURCE, TAG, expected_id=identity))
    denied(-32005, lambda: client.replay_start(SOURCE, TAG, TARGET, expected_id=identity))
    denied(-32005, lambda: client.replay_record(SOURCE, 'busy', expected_id=identity))
    code, out, err = client.exec_run(SOURCE, ['/usr/bin/python3', '-c', WORKLOAD], expected_id=identity,
                                    stdin=b'chrix-replay-fixture\x00\xff', capture_stdout=True, capture_stderr=True,
                                    timeout_ms=120_000, timeout=timeout)
    require(code == 0, f'real workload failed with exit {code}, {err.decode(errors="replace")[:500]}')
    report['workload'] = dict(json.loads(out), stdoutSha256=hashlib.sha256(out).hexdigest())
    require(report['workload']['bytes'] == 131072 and report['workload']['guestTimeAdvanced'], 'guest workload witness is incomplete')
    require(client.replay_stop(SOURCE, TAG, expected_id=identity)['state'] == 'ready', 'recording did not seal')
    require(client.replay_list(SOURCE, expected_id=identity) ==
            {'recordings': [{'name': SOURCE, 'tag': TAG, 'state': 'ready'}]}, 'list must contain metadata only')

    folder = home / SOURCE / 'replay' / TAG
    trace, seal = folder / 'inputs.bin', folder / 'ready.json'
    raw_seal = seal.read_bytes()
    ready = json.loads(raw_seal)
    require(ready['Sha256'] == sha(trace), 'sealed trace hash mismatch')
    channels, mutation, ram_hash, device_hash, console_hash = inspect_trace(trace, ready)
    require({2, 3, 4, 7, 0x100} <= channels and mutation and ready['Position']['Retired'] > 1000,
            f'missing real guest execution or input channels: {sorted(channels)}')
    require(sha(folder / 'base.ext4') == initial, 'baseline did not preserve the pre-record disk')
    require(client.machine_stop(SOURCE, expected_id=identity)['state'] == 'stopped', 'source did not stop')
    require(sha(home / SOURCE / 'overlay.ext4') != initial, 'recorded workload did not change the source disk')
    report['trace'] = {'externalOperations': sorted(channels), 'records': ready['Records'], 'seal': ready['Position'], 'sha256': ready['Sha256']}
    print(f"sealed {ready['Records']} records at {ready['Position']}", flush=True)

    # Reuse one sealed recording, never overwrite a failing proof or retry a
    # divergence. Each target has its own identity and clean writable disk.
    attempts = report['playbacks'] = []
    for index in range(playbacks):
        name = TARGET if index == 0 else f'{TARGET}-{index + 1}'
        played = client.replay_start(SOURCE, TAG, name, expected_id=identity, timeout=timeout)
        played_id = played['instanceId']
        require(played_id not in machines.values(), 'reused instance in replay')
        machines[name] = played_id
        require(played['cpus'] == 1 and played['arch'] == 'amd64', 'invalid replay target')
        state, proof = terminal(client, name, played_id, home, timeout)
        report['matchOutcome'] = proof
        attempts.append({'name': name, 'proof': proof})
        require(state == 'stopped' and proof['State'] == 'verified' and proof['Records'] == ready['Records'] and
                proof['Position'] == ready['Position'] and proof['RamSha256'] == ram_hash and
                proof['DeviceSha256'] == device_hash and proof['ConsoleSha256'] == console_hash and proof['ExitCode'] == 0,
                f'replay proof did not match: {proof}')
        require(sha(home / name / 'overlay.ext4') == initial, 'playback repeated disk writes')
        print(f"{name} verified {proof['Records']} records, RAM, devices and console", flush=True)
        delete_stopped(name, played_id)
    report['verified'] = report['matchOutcome']

    # Change one late execution checkpoint in our disposable recording. Update
    # the outer file digest so the run exercises the execution comparator.
    location, ordinal, boundary, retired, clock = mutation
    expected_point = {'Boundary': boundary, 'Retired': retired, 'TimeNs': clock}
    with trace.open('r+b') as stream:
        stream.seek(location)
        original = stream.read(1)
        stream.seek(location)
        stream.write(bytes([original[0] ^ 1]))
    try:
        changed = dict(ready, Sha256=sha(trace))
        seal.write_text(json.dumps(changed), encoding='utf-8')
        failed = client.replay_start(SOURCE, TAG, DIVERGED, expected_id=identity, timeout=timeout)
        failed_id = machines[DIVERGED] = failed['instanceId']
        state, proof = terminal(client, DIVERGED, failed_id, home, timeout)
        report['divergenceOutcome'] = proof
        divergence = proof.get('Divergence') or {}
        require(state == 'failed' and divergence.get('Reason') == 'CPU or device execution differs' and
                divergence['Record'] == ordinal == proof['Records'] and proof['Position'] == expected_point and
                divergence['ExpectedPosition'] == expected_point == divergence['ActualPosition'] and
                divergence['ExpectedRip'] == divergence['ActualRip'] and proof['ExitCode'] != 0,
                f'first divergence did not match the altered checkpoint: {proof}')
        require(sha(home / DIVERGED / 'overlay.ext4') == initial, 'diverged replay repeated disk writes')
        report['divergence'] = proof
        print(f'first divergence at trace record {ordinal}, vCPU boundary {boundary}', flush=True)
        delete_stopped(DIVERGED, failed_id)
    finally:
        with trace.open('r+b') as stream:
            stream.seek(location)
            stream.write(original)
        seal.write_bytes(raw_seal)
    require(client.replay_drop(SOURCE, TAG, expected_id=identity) == {'removed': True}, 'drop receipt differs')
    require(client.replay_list(SOURCE, expected_id=identity) == {'recordings': []}, 'dropped recording remains visible')
    delete_stopped(SOURCE, identity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True, type=Path, help='built candidate with chrix.exe, worker/, and x64/')
    parser.add_argument('--assets', required=True, type=Path, help='local amd64 manifest.json')
    parser.add_argument('--out', required=True, type=Path, help='new directory for the isolated home and evidence')
    parser.add_argument('--timeout', type=float, default=180, help='deadline in seconds for each machine operation')
    parser.add_argument('--playbacks', type=int, default=1, help='strict fresh-instance playbacks of the same trace')
    args = parser.parse_args()
    if args.playbacks < 1:
        parser.error('--playbacks must be positive')
    require(os.name == 'nt', 'Windows is required')
    bundle = args.bundle.resolve(strict=True)
    assets = args.assets.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    home = out / 'home'
    env = dict(os.environ)
    for key, leaf in {'CHRIX_HOME': 'home', 'CHRIX_STAGE_ROOT': 'stage', 'TEMP': 'tmp', 'TMP': 'tmp',
                      'DOTNET_BUNDLE_EXTRACT_BASE_DIR': 'extract', 'LOCALAPPDATA': 'local', 'APPDATA': 'appdata'}.items():
        path = out / leaf
        path.mkdir(exist_ok=True)
        env[key] = str(path)
    pipe = 'chrix-replay-test-' + uuid.uuid4().hex
    env.update(CHRIX_PIPE=pipe, CHRIX_ASSETS=str(assets), CHRIX_RUNTIME=str(bundle / 'worker'),
               CHRIX_SHARED_CACHE=str(out / 'cache'),
               CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_NO_WARM_POOL='1', CHRIX_NO_LARGE_PAGES='1', CHRIX_VERIFY_STRICT='1')
    report = {'machines': {}, 'cleaned': {}, 'assetsSha256': sha(assets), 'kernelSha256': sha(bundle / 'x64/chrix-kernel.dll'),
              'shimSha256': sha(bundle / 'worker/chrix-device-shim.dll'), 'workerSha256': sha(bundle / 'worker/Chrix.Worker.dll'),
              'productSha256': sha(bundle / 'chrix.dll'), 'requestedPlaybacks': args.playbacks}
    daemon = client = None
    try:
        with (out / 'daemon.log').open('wb') as log:
            daemon = subprocess.Popen([str(bundle / 'chrix.exe'), 'daemon', '--pipe', pipe, '--idle-seconds', '3'],
                                      cwd=out, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                      creationflags=subprocess.CREATE_NO_WINDOW)
            client = MachineClient.connect(pipe, timeout=args.timeout, connect_timeout=12)
            check(client, home, report, args.timeout, args.playbacks)
            report['passed'] = True
    except Exception as error:
        report.update(passed=False, error=f'{type(error).__name__}: {error}')
        raise
    finally:
        cleanup = report['cleanup'] = dict(report.pop('cleaned'))
        if client is not None:
            for name, identity in reversed(list(report['machines'].items())):
                if name in cleanup:
                    continue
                try:
                    client.machine_stop(name, expected_id=identity)
                    client.machine_delete(name, expected_id=identity)
                    cleanup[name] = True
                except Exception as error:
                    cleanup[name] = f'{type(error).__name__}: {error}'
            client.close()
        if daemon is not None:
            try:
                cleanup['daemon'] = daemon.wait(12) == 0
            except subprocess.TimeoutExpired:
                daemon.terminate()
                daemon.wait(12)
                cleanup['daemon'] = False
        report['passed'] = report.get('passed', False) and all(value is True for value in cleanup.values())
        (out / 'result.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    require(report['passed'], f'cleanup failed: {report["cleanup"]}')
    print(out / 'result.json')


if __name__ == '__main__':
    main()
