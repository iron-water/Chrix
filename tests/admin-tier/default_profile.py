#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare actual Worker settings with CHRIX_USER_MODE, then check the daemon pool."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', required=True, type=Path)
    parser.add_argument('--pairs', type=int, default=3)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--network', action='store_true', help='exercise a temporary local network grant')
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    cli = root / 'chrix.exe'
    initrd = root / 'assets/amd64/native.cpio'
    digest = hashlib.sha256(initrd.read_bytes()).hexdigest()
    env = {k: v for k, v in os.environ.items() if not k.startswith('CHRIX_')}
    env['CHRIX_RUNTIME'] = str(root / 'worker')
    elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    results = {}

    def run(*args, **switches):
        start = time.perf_counter()
        p = subprocess.run([cli, *args], env={**env, **switches}, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=60, text=True, encoding='utf-8', errors='replace')
        elapsed = round((time.perf_counter() - start) * 1000, 1)
        assert p.returncode == 0, (args, p.returncode, p.stderr[-1500:])
        return p, elapsed

    def measure(group, *flags, **switches):
        p, elapsed = run('boot', initrd, digest, 'console=hvc0 rdinit=/init chrix.x64-stats=1', '64', 'jit',
                         '--arch', 'amd64', '--timeout', '30', *flags, **switches)
        devices = json.loads(next(line[10:] for line in p.stdout.splitlines() if line.startswith('[devices] ')))
        broker = dict(re.findall(r'(\w+)=([^\s]+)', next(line for line in p.stderr.splitlines() if line.startswith('[broker]'))))
        assert devices['rc'] == 0 and devices['machine'] == 62 and broker['exit'] == '0'
        assert (broker['appContainer'], broker['workerElevated'], broker['capabilities'], broker['jobLimit']) == ('true', 'False', '0', '1')
        assert devices['largePages'] == (broker['largePages'] == 'True'), broker
        if int(broker['priority'], 16) == 0x80:
            assert 10 <= int(broker['cpuCapPct']) <= 90
        if group == 'user':
            assert not devices['largePages'] and int(broker['priority'], 16) == 0x20 and broker['warmPool'] == 'False'
        sample = {k: broker[k] for k in ('tier', 'largePages', 'affinity', 'priority', 'cpuCapPct', 'ioPrio', 'wsBoost', 'warmPool', 'netMode')}
        results.setdefault(group, []).append(dict(ms=elapsed, **sample))
        return sample

    with tempfile.TemporaryDirectory(prefix='chrix-defaults-') as tmp:
        env['CHRIX_HOME'] = tmp
        for i in range(args.pairs):
            for mode in (('user', 'auto') if i % 2 == 0 else ('auto', 'user')):
                measure(mode, '--offline', CHRIX_USER_MODE=str(int(mode == 'user')), CHRIX_NO_WARM_POOL='1')
        # Own the daemon we start. It must replenish the slot and release the home lock on idle exit.
        daemon = subprocess.Popen([cli, 'daemon', '--idle-seconds', '8'], env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            for _ in range(100):
                if (Path(tmp) / '.chrixd.lock').exists() or daemon.poll() is not None:
                    break
                time.sleep(.05)
            assert daemon.poll() is None, daemon.stderr.read()
            caps = json.loads(run('host-info')[0].stdout)
            run('list')  # Test both control and raw pipes against the real daemon.
            assert caps['IsElevated'] == elevated
            if elevated:
                for _ in range(args.pairs):
                    for attempt in range(20):
                        time.sleep(.2)
                        if measure('resident', '--offline')['warmPool'] == 'True':
                            break
                    else:
                        raise AssertionError('no warm slot became available')
            if args.network:
                assert measure('fast', '--net-fast')['netMode'] == 'shm-fast'
                assert measure('network')['netMode'] in ('shm-wintun', 'shm-fast')
            assert daemon.wait(timeout=25) == 0, daemon.stderr.read()
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                daemon.wait(timeout=10)
            daemon.stderr.close()
    for group, items in results.items():
        print(group, statistics.median(s['ms'] for s in items), 'ms', items[-1])
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
