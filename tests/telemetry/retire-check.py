# SPDX-License-Identifier: GPL-2.0-or-later
"""Check exact retired-instruction differences through real EXA1 admissions.

Build once in WSL from the repository root:
  cc -nostdlib -static -no-pie -Wl,--build-id=none tests/telemetry/retire-witness.S -o "$out/retire-witness"
Run this driver on Windows with the same bundle and ELF for both modes. Use the
architectural-steps pure DynJIT DLL and its sidecar in the bundle's x64 directory.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import time

from real import Fixture, NAME, digest, require
from chrix import ChrixError


GUEST_WITNESS = '/tmp/g8-retire-witness'
COUNTER = 'retiredInstructions'
# Tested argv selectors and instructions per extra iteration, including loop control.
CASES = {'n': ('noRep', 4), 'p': ('crossPageRep', 9), 'z': ('zeroLengthRep', 5),
         'f': ('firstFaultRep', 28), 's': ('fastSyscall', 6)}
CMDLINES = {'managed': 'chrix.x64-noaot=1 chrix.x64-stats=1', 'jit': 'chrix.x64-stats=1'}


def read_witness(path):
    data = path.read_bytes()
    require(64 <= len(data) <= 64 * 1024 and data[:7] == b'\x7fELF\x02\x01\x01' and
            struct.unpack_from('<HH', data, 16) == (2, 62), 'witness must be a small amd64 ET_EXEC')
    start = struct.unpack_from('<Q', data, 32)[0]
    entry_size, count = struct.unpack_from('<HH', data, 54)
    require(start >= 64 and entry_size == 56 and 1 <= count <= 32 and start + entry_size * count <= len(data),
            'witness program headers are malformed')
    kinds = [struct.unpack_from('<I', data, start + i * entry_size)[0] for i in range(count)]
    require(1 in kinds and 2 not in kinds and 3 not in kinds, 'witness must be statically linked')
    return data


def dynjit_artifact(bundle):
    path = bundle / 'x64/chrix-aot.dll'
    info = json.loads(path.with_suffix('.json').read_text(encoding='utf-8'))
    value = digest(path)
    require(info.get('mode') == 'dynjit-only' and info.get('architecturalSteps') is True and
            info.get('pages') == 0 and info.get('dllSha256') == value,
            'expected matching --dynjit-only --architectural-steps DLL and build manifest')
    return {'sha256': value, 'manifestSha256': digest(path.with_suffix('.json')), 'buildId': info['buildId']}


def start_broker(f):
    # machine.start discards detached broker output. Own the normal live broker
    # so its shutdown diagnostics can prove DynJIT and fast syscalls ran.
    return subprocess.Popen([f.bundle / 'chrix.exe', 'live', '--serve', NAME, f.instance],
                            cwd=f.out, env=f.env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW)


def ready(f, broker):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        require(broker.poll() is None, f'live broker exited early, see {f.out / "home"}')
        if f.client.machine_get(NAME, expected_id=f.instance)['state'] == 'running':
            return
        time.sleep(0.25)
    raise AssertionError(f'guest readiness timed out, see {f.out / "home"}')


def retirement(f, task, run, identities):
    q = f.client.metrics_get(NAME, task_id=task, expected_id=f.instance)
    row = q['sample']
    identity = row.get('accountingId')
    require(q['runId'] == run and row['scope'] == 'task' and row['taskId'] == task and
            isinstance(identity, str) and re.fullmatch('[0-9a-f]{32}', identity) and identity not in identities, q)
    identities.add(identity)
    value = row['counters'].get(COUNTER)
    require(isinstance(value, str) and re.fullmatch('[1-9][0-9]{0,19}', value) and int(value) < 2**64,
            f'guest did not expose a valid calibrated task retirement sample: {q}')
    return {'taskId': task, 'accountingId': identity, 'retiredInstructions': value}


def workloads(f, args, run):
    identities = set()
    results = {}
    settings = {'cwd': '/', 'timeout_ms': 60000, 'capture_stdout': True, 'capture_stderr': True,
                'expected_id': f.instance}
    for selector, (case, per_iteration) in CASES.items():
        readings = []
        for index, count in enumerate((args.low, args.high, args.low)):
            task_id = f'retire-{selector}-{index}'
            code, out, err = f.client.exec_run(NAME, [GUEST_WITNESS, selector, f'{count:06d}'], task_id=task_id, **settings)
            require((code, out, err) == (0, b'OK\n', b''), (case, count, code, out, err))
            readings.append({'iterations': count, **retirement(f, task_id, run, identities)})
        low, high, repeat = (int(r[COUNTER]) for r in readings)
        expected = per_iteration * (args.high - args.low)
        result = {'perIteration': per_iteration, 'expectedDelta': expected, 'observedDelta': high - low,
                  'samples': readings}
        f.mark(case, result)
        require(low == repeat and high - low == expected, (case, result))
        results[case] = result
    return results


def engine_stats(f, mode):
    # LiveCli.Serve directs the worker's execution summary to the guest log.
    logs = list((f.out / 'home' / NAME).glob('live-*.guest.log'))
    require(len(logs) == 1, logs)
    path = logs[0]
    text = path.read_text(encoding='utf-8', errors='replace')
    rows = re.findall(r'^\[x64-execution\]\s+(\{[^\r\n]*\})', text, flags=re.M)
    require(len(rows) == 1, f'no unique x64 execution record in {path}')
    counts = json.loads(rows[0])['instructionCounts']
    fast = [int(value) for value in re.findall(r'^\[x64-stats\][^\r\n]*\bfastSys=([0-9]+)', text, flags=re.M)]
    # The default witness has one vCPU, so fastSys covers the whole activation.
    require(counts['total'] > 0, counts)
    if mode == 'managed':
        require(counts['aot'] == counts['dynjit'] == 0 and not any(fast), (counts, fast))
    else:
        require(counts['aot'] > 0 and counts['dynjit'] > 0 and any(fast), (counts, fast))
    # Keep only execution diagnostics, excluding arbitrary guest console data.
    diagnostics = '\n'.join(line for line in text.splitlines() if line.startswith(('[x64-execution]', '[x64-stats]')))
    (f.out / 'execution.log').write_text(diagnostics + '\n', encoding='utf-8')
    f.mark('activationEngine', {'instructionCounts': counts, 'fastSyscalls': sum(fast),
                                'logSha256': digest(f.out / 'execution.log'), 'log': 'execution.log'})


def run_mode(args, mode, witness, witness_sha):
    f = Fixture(args.bundle, args.assets, args.out / mode, mode)
    f.env['CHRIX_DEV_CMDLINE'] = CMDLINES[mode]
    for key in ('CHRIX_NO_FAST_SYSCALL', 'CHRIX_NO_NATIVE_LOOP', 'CHRIX_NO_DYNJIT', 'CHRIX_SHARED_CACHE', 'CHRIX_CACHE_PIPE'):
        f.env.pop(key, None)
    broker = None
    clean = False
    try:
        c = f.start_daemon()
        instance = c.machine_create(NAME, arch='amd64', cpus=1, ram_mib=512, live=True)
        f.instance = instance['instanceId']
        broker = start_broker(f)
        ready(f, broker)
        metrics = c.metrics_get(NAME, expected_id=f.instance)
        require(metrics['sample']['scope'] == 'machine' and COUNTER in metrics['sample']['counters'], metrics)
        f.mark('runId', metrics['runId'])
        f.mark('witnessSha256', witness_sha)
        cmp_args = {'name': NAME, 'task_id': 'retire-capability', 'expected_id': f.instance}
        c.budget_set(limits={COUNTER: '18446744073709551615'}, action='pause', **cmp_args)
        require(c.budget_clear(**cmp_args)['removed'], 'retirement capability probe policy did not clear')
        c.fs_write(NAME, GUEST_WITNESS, witness, expected_bytes=len(witness), expected_id=f.instance)
        f.exec(['/bin/chmod', '0755', GUEST_WITNESS])
        results = workloads(f, args, metrics['runId'])
        c.machine_stop(NAME, expected_id=f.instance)
        require(broker.wait(timeout=12) == 0, 'witness broker did not stop cleanly')
        engine_stats(f, mode)
        c.machine_delete(NAME, expected_id=f.instance)
        f.instance = None
        clean = True
        f.report['status'] = 'pass'
        return {'runId': metrics['runId'], 'cases': results,
                'artifacts': {k: v for k, v in f.report.items() if k.endswith('Sha256')}}
    except BaseException as error:
        f.report.update(status='fail', error=str(error))
        raise
    finally:
        try:
            if broker is not None and broker.poll() is None:
                try:
                    f.client.machine_stop(NAME, expected_id=f.instance, timeout=30)
                    broker.wait(timeout=12)
                except (ChrixError, OSError, subprocess.TimeoutExpired):
                    broker.terminate()
                    broker.wait(timeout=10)
        finally:
            f.save()
            f.stop_daemon(clean=clean)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle', required=True, type=Path)
    p.add_argument('--assets', required=True, type=Path)
    p.add_argument('--witness', required=True, type=Path, help='statically linked Linux amd64 retire-witness ELF')
    p.add_argument('--out', required=True, type=Path, help='fresh evidence directory in the private workspace')
    p.add_argument('--low', type=int, default=16)
    p.add_argument('--high', type=int, default=256)
    args = p.parse_args()
    if os.name != 'nt':
        p.error('run the EXA1 driver on the Windows Chrix host')
    if not 1 <= args.low < args.high <= 999999:
        p.error('expected 1 <= --low < --high <= 999999')
    if args.out.exists():
        p.error('--out must be a new directory')
    witness = read_witness(args.witness)
    witness_sha = hashlib.sha256(witness).hexdigest()
    receipt = {'witnessSha256': witness_sha, 'dynjit': dynjit_artifact(args.bundle), 'modes': {}}
    try:
        for mode in CMDLINES:
            receipt['modes'][mode] = run_mode(args, mode, witness, witness_sha)
        managed, jit = (receipt['modes'][m] for m in CMDLINES)
        require(managed['runId'] != jit['runId'], 'both modes claimed the same activation')
        require(managed['artifacts'] == jit['artifacts'] and dynjit_artifact(args.bundle) == receipt['dynjit'],
                'paired modes must use the same build and assets')
        for case in managed['cases']:
            a, b = managed['cases'][case], jit['cases'][case]
            require(a['observedDelta'] == b['observedDelta'] == a['expectedDelta'], (case, a, b))
        receipt['status'] = 'pass'
        print('PASS: both modes matched all five EXA1 retirement deltas', flush=True)
    except BaseException as error:
        receipt.update(status='fail', error=str(error))
        raise
    finally:
        if args.out.is_dir():
            (args.out / 'result.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
