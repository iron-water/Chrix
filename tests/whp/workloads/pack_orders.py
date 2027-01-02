#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the trusted, fixed prices-v1 initramfs. Only staged files go into the archive."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'guest/task'))
import pack

# The agent appends a second newc archive with these two data files per execution.
LAUNCH = b'''import sys, os, io, json, contextlib
from pathlib import Path
sys.path.insert(0, '/opt/chrix-workloads')
from order_query import main
with contextlib.redirect_stdout(io.StringIO()) as buf:
    code = main(['--', Path('/task/pricing.sql').read_text(encoding='utf8'), Path('/task/data').read_text(encoding='ascii')])
line = buf.getvalue().strip()
assert line.startswith('CHRIX_ORDER=')
result = json.loads(line.split('=', 1)[1])
result['cpus'] = len(os.sched_getaffinity(0))
result['vmgenid'] = any(Path('/sys/bus/acpi/devices').glob('VMGENCTR:*'))
result['vmgenidBound'] = any(Path('/sys/bus/platform/drivers/vmgenid').glob('VMGENCTR:*')) or any(Path('/sys/bus/acpi/drivers/vmgenid').glob('VMGENCTR:*'))
print('CHRIX_ORDER=' + json.dumps(result, separators=(',', ':')), flush=True)
raise SystemExit(code)
'''


def pack_tree(stage, agent):
    manifest = json.loads((stage / 'manifest.json').read_text(encoding='utf8'))
    files = {}
    for f in manifest['files']:
        name = pack.normalize_guest_path('/' + f['path'])
        if not name.startswith(('usr/', 'opt/chrix-workloads/')):
            raise ValueError('unexpected staged path ' + name)
        path = stage / name
        if not path.resolve(strict=True).is_relative_to(stage.resolve()) or path.is_symlink():
            raise ValueError('staged path escapes root')
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != f['sha256']:
            raise ValueError('manifest changed: ' + name)
        files[name] = content, int(f['mode'], 8)
    files.update({'etc/passwd': (b'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n', 0o644),
                  'etc/group': (b'root:x:0:\nnogroup:x:65534:\n', 0o644),
                  'etc/hosts': (b'127.0.0.1 localhost\n', 0o644),
                  'etc/nsswitch.conf': (b'passwd: files\ngroup: files\nhosts: files\n', 0o644),
                  'usr/share/zoneinfo/UTC': (Path('/usr/share/zoneinfo/UTC').read_bytes(), 0o644),
                  'usr/share/zoneinfo/GMT': (Path('/usr/share/zoneinfo/GMT').read_bytes(), 0o644),
                  'usr/bin/sh': (Path('/usr/bin/dash').read_bytes(), 0o755),
                  'task/launch.py': (LAUNCH, 0o644)})
    base = pack.build_initramfs(agent=agent.read_bytes(), timeout=45,
        argv=[b'/usr/bin/python3', b'-I', b'-B', b'/task/launch.py'],
        files=[('/' + n, data, mode) for n, (data, mode) in files.items()])
    extras = [('usr/lib64', 0o040755, b'', (0,0)), ('dev/shm', 0o041777, b'', (0,0)), ('dev/urandom', 0o020666, b'', (1,9)),
              ('dev/random', 0o020666, b'', (1,8)), ('dev/zero', 0o020666, b'', (1,5))]
    for link in manifest['symlinks']:
        name = pack.normalize_guest_path('/' + link['path'])
        if name not in {'bin','lib','lib64','usr/bin/python3','usr/lib64/ld-linux-x86-64.so.2'}:
            raise ValueError('unexpected link')
        target = link['target']
        if target.startswith('/') or not (stage / name).resolve(strict=True).is_relative_to(stage.resolve()):
            raise ValueError('symlink escapes root')
        if (stage / name).readlink().as_posix() != target:
            raise ValueError('staged link changed')
        extras.append((name, 0o120777, target.encode('ascii'), (0,0)))
    return base + pack.newc_image(extras)


def inputs(sql, data):
    return pack.newc_image([('task/pricing.sql',0o100644,sql.encode(),(0,0)),('task/data',0o100644,data.encode('ascii'),(0,0))])


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--stage', required=True, type=Path)
    ap.add_argument('--agent', required=True, type=Path)
    ap.add_argument('--out', required=True, type=Path)
    ap.add_argument('--example', type=Path)
    args = ap.parse_args()
    archive = pack_tree(args.stage, args.agent)
    args.out.write_bytes(archive)
    if args.example:
        args.example.write_bytes(archive + inputs('SELECT subtotal - discount FROM orders ORDER BY id', 'D0'))
    print('orders.cpio', len(archive), hashlib.sha256(archive).hexdigest())
