#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Additional live busy_fork checks. Use a fresh, already initialized MachineClient.

Run this in a single-test process; its source/target names and lifetime are owned
by busy_fork.run. The wrapper preserves the original fork stopwatch and all its
assertions. It never prints or persists instance/worker/execution identifiers.
"""
import json
import secrets
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def observe(test, busy, rpc, report, before_fork, after_fork, clock=time.perf_counter_ns, hz=10**9):
    def ms(a, b):
        return round((b - a) * 1000 / hz, 3)

    # Add a passive observation to the existing active guest loop. No extra
    # process, host monitor RPC or file write in the timed part of the loop.
    # This is a scheduling/clock-gap proxy, NOT an exact VM suspension time.
    original = busy.WORKLOAD
    sleep = '            time.sleep(0.005)'
    end = "(root/'tmp').rename(root/'done')"
    assert original.count(sleep) == original.count(end) == 1
    workload = original.replace('acc = 0', 'wall = time.time_ns()\nmax_gap = 0\nacc = 0', 1)
    workload = workload.replace(sleep, sleep + '\n            now_ns = time.time_ns()'
                                '\n            max_gap = max(max_gap, now_ns - wall)\n            wall = now_ns')
    workload = workload.replace(end, "(root/'heartbeat').write_text(str(max_gap))\n" + end)
    assert 'max_gap = 0' in workload
    busy.WORKLOAD = workload
    run = test.run
    pending = None
    parent_id = None
    started = returned = None
    nonce = secrets.token_hex(8)
    marker = ('FORK-' + nonce + '\n').encode()
    child_file = '/root/child-' + nonce

    def immediate(child_id):
        # Observe only this fresh RPC's first download, i.e. stdout. Capture
        # the complete line before returning control to the SDK drain loop.
        opened, prefix, seen = [], bytearray(), []
        open_stream = rpc.open_stream

        def tap(*args, **kwargs):
            item = open_stream(*args, **kwargs)
            if not opened:
                opened.append(True)
                read = item.stream.read_some

                def read_some(*a, **kw):
                    part = read(*a, **kw)
                    if part and not seen:
                        prefix.extend(part)
                        if b'\n' in prefix:
                            seen.append(clock())
                    return part
                item.stream.read_some = read_some
            return item

        rpc.open_stream = tap
        sent = clock()
        try:
            status = rpc.exec_run('split', ['/bin/sh', '-c',
                'printf "FORK-' + nonce + '\\n"; printf child >' + child_file + '; exit 37'],
                execution_id='first-' + nonce, expected_id=child_id, capture_stdout=True,
                capture_stderr=True, timeout_ms=10000, timeout=15)
            finished = clock()
        finally:
            rpc.open_stream = open_stream
        assert status == (37, marker, b'') and seen and bytes(prefix) == marker
        report.update(firstLineMs=ms(started, seen[0]), dispatchDelayMs=ms(returned, sent),
                      sdkToLineMs=ms(sent, seen[0]), sdkToExitMs=ms(sent, finished),
                      firstLineTicks=seen[0], firstExit=37, identityBound=True)
        # This command is always AFTER first child output. Keep COW checks
        # independent of the inherited active-log check and worker PID check.
        parent_sent = clock()
        reply = rpc.exec_run('active', ['/bin/sh', '-c', 'test ! -e ' + child_file + ' && printf source'],
                             expected_id=parent_id, capture_stdout=True, capture_stderr=True,
                             timeout_ms=10000, timeout=15)
        report['parentResponseMs'] = ms(parent_sent, clock())
        assert reply == (0, b'source', b'')
        assert test.live_exec('split', 'cat ' + child_file).stdout == b'child'
        report['cowIndependent'] = True

    def cancel_child():
        exec_id = 'cancel-' + nonce
        argv = [str(test.cli), 'live', 'exec', 'split', '--stream', '--stdin', '--id', exec_id,
                '--timeout', '10', '--', '/bin/sh', '-c', 'printf WAIT; read x']
        with subprocess.Popen(argv, env=test.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
            with ThreadPoolExecutor(1) as pool:
                assert pool.submit(proc.stdout.read, 4).result(14) == b'WAIT'
                result = json.loads(run('live', 'cancel', 'split', '--id', exec_id, timeout=12).stdout)
                assert result == dict(cancelled=True, environment='split', id=exec_id)
                assert proc.wait(timeout=14) == 130 and proc.stdout.read() == b''
                assert proc.stderr.read().strip() == b'chrix live: cancelled'
        assert test.live_exec('active', 'printf alive').stdout == b'alive'
        report['cancelIsolated'] = True

    def hook(*args, **kwargs):
        nonlocal pending, parent_id, started, returned
        if pending is not None:
            # busy_fork has stopped its timer but has not made ANY further RPC.
            assert args[:3] == ('live', 'status', 'active')
            child, pending = pending, None
            immediate(child)
        if args[:3] == ('live', 'checkpoint', 'split'):
            gap = int(test.live_exec('active', 'cat /dev/shm/busy/heartbeat').stdout)
            assert gap > 0
            report['parentMaxHeartbeatGapMs'] = round(gap / 1e6, 3)
            cancel_child()
        if args[:2] == ('live', 'fork'):
            assert args[2:] == ('active', 'split') and parent_id
            started = clock()
            answer = run(*args, **kwargs)
            returned = clock()
            pending = json.loads(answer.stdout)['instanceId']
            assert pending and pending != parent_id
            after_fork()
            return answer
        answer = run(*args, **kwargs)
        if args[:3] == ('live', 'status', 'active') and not parent_id:
            parent_id = json.loads(answer.stdout)['instanceId']
            before_fork()
        return answer

    test.run = hook
    try:
        result = busy.run(test, 4, 512, 'amd64')
        assert pending is None and report['identityBound'] and report['cancelIsolated']
        return result
    finally:
        test.run = run
        busy.WORKLOAD = original


def main():
    """Run one functional regression, not a performance loop or promotion gate."""
    import argparse
    import ctypes
    import os
    import sys
    import tempfile

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--bundle', type=Path, required=True, help='read-only bundle with worker/, x64/ and assets/')
    parser.add_argument('--out', type=Path, required=True, help='new private result directory')
    args = parser.parse_args()
    if not __debug__:
        parser.error('requires Python assertions enabled')
    if os.name != 'nt':
        parser.error('requires Windows and the regular live standby prerequisites')
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'sdk' / 'python'))
    import busy_fork
    from chrix import MachineClient

    out, bundle, cli = args.out.resolve(), args.bundle.resolve(), args.cli.resolve()
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)

    def listening(name):
        return kernel.WaitNamedPipeW('\\\\.\\pipe\\' + name, 1)

    pool = 'chrix-warm-pool-v1'
    if listening(pool) or ctypes.get_last_error() != 2:
        raise SystemExit('resident pool not free; refusing to share it')
    out.mkdir(parents=True, exist_ok=False)
    for part in ('tmp', 'stage', 'cache'):
        (out / part).mkdir()
    tempfile.tempdir = str(out / 'tmp')
    # Only this one-shot test process and its own children see these settings.
    for key in list(os.environ):
        if key.upper().startswith('CHRIX_'):
            del os.environ[key]
    pipe = 'chrix-fork-ready-' + secrets.token_hex(8)
    os.environ.update(CHRIX_PIPE=pipe, CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_NO_WINTUN='1',
                      CHRIX_REQUIRE_FORK_SECTIONS='1', CHRIX_REQUIRE_LIVE_STANDBY='1',
                      CHRIX_DAEMON_IDLE_SECONDS='5', CHRIX_STAGE_ROOT=str(out / 'stage'),
                      CHRIX_SHARED_CACHE=str(out / 'cache'), CHRIX_RUNTIME=str(bundle / 'worker'),
                      CHRIX_ASSETS=str(bundle / 'assets/amd64/manifest.json'),
                      TEMP=tempfile.tempdir, TMP=tempfile.tempdir)
    test = busy_fork.LiveTest(cli)
    report = {}
    with (out / 'daemon.log').open('xb') as log:
        daemon = subprocess.Popen([cli, 'daemon', '--idle-seconds', '5'], env=test.env,
                                  stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                  creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        deadline = time.monotonic() + 10
        while not listening(pipe):
            if daemon.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError('private test daemon unavailable')
            time.sleep(0.02)
        with MachineClient.connect(pipe, timeout=20) as rpc:
            r = observe(test, busy_fork, rpc, report, lambda: None, lambda: None)
        report.update(requestToReadyMs=r['requestToReadyMs'], readyMs=r['brokerReadyMs'],
                      diskBackend=r['diskBackend'], standby=r['child']['standby'],
                      anonymousFork=r['child']['anonymousFork'], listenerRetained=r['listenerRetained'],
                      tcpReset=r['tcpReset'], entropyDiverged=r['entropyDiverged'])
    finally:
        test.cleanup()
        report.update(daemonExit=daemon.wait(timeout=15), homeRemoved=not test.tmp.exists(),
                      poolGone=not listening(pool) and ctypes.get_last_error() == 2)
        (out / 'summary.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    assert report['homeRemoved'] and report['daemonExit'] == 0 and report['poolGone']
    print('PASS fork ready:', report['requestToReadyMs'], 'ms; first line:', report['firstLineMs'], 'ms')


if __name__ == '__main__':
    main()
