#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""One clean Linux + PostgreSQL per cell. QEMU is a separate Linux control, never a fallback."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

from pack_orders import inputs

SOURCES = ['SELECT subtotal - discount FROM orders ORDER BY id',
           'SELECT subtotal - COALESCE(discount, 0) FROM orders ORDER BY id',
           'SELECT CAST(subtotal - discount AS INTEGER) FROM orders ORDER BY id']


def boot(args, image):
    cmdline = args.cmdline
    if args.backend == 'qemu-control':
        return ['qemu-system-x86_64', '-enable-kvm', '-cpu', 'host', '-smp', str(args.cpus), '-m', '768M',
                '-display', 'none', '-no-reboot', '-serial', 'stdio', '-nodefaults', '-kernel', str(args.kernel),
                '-initrd', str(image), '-append', cmdline]
    if not args.worker:
        raise SystemExit('--worker is required for whp')
    return [str(args.worker), '--kernel', str(args.kernel), '--initrd', str(image), '--memory-mib', '768',
            '--cpus', str(args.cpus), '--timeout-ms', '60000', '--no-stdin', '--cmdline', cmdline,
            *(['--task-vsock'] if args.vsock else [])]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--backend', choices=('qemu-control','whp'), required=True)
    ap.add_argument('--worker', type=Path)
    ap.add_argument('--kernel', type=Path, required=True)
    ap.add_argument('--template', type=Path, required=True)
    ap.add_argument('--cpus', type=int, default=2, choices=(1,2))
    ap.add_argument('--cmdline', default='console=ttyS0 quiet nokaslr panic=1 rdinit=/init')
    ap.add_argument('--vsock', action='store_true', help='use the isolated task result stream')
    ap.add_argument('--require-vmgenid', action='store_true', help='verify the Linux VMGENID driver is bound')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='chrix-guest-check-') as temp:
        image = Path(temp) / 'trial.cpio'
        archive = args.template.read_bytes()
        print(json.dumps({'backend': args.backend, 'cpus': args.cpus,
                          'templateSha256': hashlib.sha256(archive).hexdigest(),
                          'kernelSha256': hashlib.sha256(args.kernel.read_bytes()).hexdigest()}))
        for data in ['D0', 'D1']:
            for index, sql in enumerate(SOURCES):
                with image.open('wb') as stream:
                    stream.write(archive)
                    stream.write(inputs(sql, data))
                start = time.monotonic()
                test = subprocess.run(boot(args, image), stdin=subprocess.DEVNULL, capture_output=True, timeout=80)
                duration = round((time.monotonic() - start) * 1000)
                lines = test.stdout.decode(errors='replace').splitlines()
                replies = [s for s in lines if s.startswith('CHRIX_ORDER=')]
                exits = [s for s in lines if s.startswith('CHRIX_EXIT=')]
                if test.returncode or len(replies) != 1 or exits != ['CHRIX_EXIT=0'] or 'CHRIX_READY' not in lines:
                    raise RuntimeError((test.returncode, lines[-8:], test.stderr[-1000:]))
                result = json.loads(replies[0].split('=',1)[1])
                expected = [100 if index == 1 or data == 'D1' else None,75]
                if args.require_vmgenid and result.get('vmgenidBound') is not True:
                    raise RuntimeError('vmgenid driver is not bound')
                if result.get('ok') is not True or result['cpus'] != args.cpus or (args.backend == 'whp' and not result.get('vmgenid')) or result['data'] != data or result['observed'] != expected or result['loaded'] != hashlib.sha256(sql.encode()).hexdigest():
                    raise RuntimeError(result)
                print(json.dumps({'state':f'S{index}', 'data':data, 'observed':expected, 'cpus':result['cpus'], 'vmgenid':result['vmgenid'], 'vmgenidBound':result.get('vmgenidBound'), 'elapsedMs':duration}), flush=True)
    print('PASS: six fresh Linux guests, original data selects only S1; D1 does not reproduce')


if __name__ == '__main__':
    main()
