# SPDX-License-Identifier: GPL-2.0-or-later
"""Test this checkout's rebuilt CLI with read-only bundle assets/worker and disposable disks."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


class Fixture:
    def __init__(self, tmp, bundle, *, delivered=False):
        self.tmp, self.bundle = tmp, bundle
        self.delivered = delivered
        self.assets = bundle / 'assets/manifest.json'
        if delivered:
            self.exe=bundle/'chrix.exe'
            return
        feed, output = tmp / 'empty-feed', tmp / 'cli'
        feed.mkdir()
        subprocess.run(['dotnet', 'build', ROOT / 'product/Chrix.csproj', '-c', 'Release', '--source', feed,
                        '-p:NuGetAudit=false', '-p:UseAppHost=true', '--artifacts-path', tmp / 'obj', '-o', output, '--nologo'], check=True)
        shutil.copyfile(bundle / 'chrix-job.dll', output / 'chrix-job.dll')
        self.exe = output / 'chrix.exe'

    def use(self, home, assets):
        self.home = home
        self.env = dict(os.environ, CHRIX_HOME=str(home), CHRIX_RUNTIME=str(self.bundle / 'worker'), CHRIX_ASSETS=str(assets))
        for var in ('CHRIX_IMPORT_MAX_ARCHIVE_BYTES', 'CHRIX_COLD_SPACE_BUDGET_BYTES'):
            self.env.pop(var, None)

    def cli(self, *args, env=None, check=True, timeout=90):
        r = subprocess.run([self.exe, *args], env=self.env | (env or {}), stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW)
        if check and r.returncode:
            raise AssertionError((args, r.returncode, r.stdout[-600:], r.stderr[-600:]))
        return r

    @contextmanager
    def running(self, name):
        log_file = self.tmp / (name + '.log')
        with log_file.open('wb') as log, subprocess.Popen([self.exe, 'start', name, 'jit'], env=self.env,
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, creationflags=subprocess.CREATE_NO_WINDOW) as p:
            ready = False
            try:
                until = time.monotonic() + 330
                while p.poll() is None and time.monotonic() < until:
                    r = self.cli('exec', name, 'printf READY', '--timeout', '4', check=False, timeout=20)
                    if r.returncode == 0 and r.stdout == b'READY':
                        ready = True
                        break
                    time.sleep(0.5)
                if not ready:
                    raise RuntimeError('guest not ready: ' + log_file.read_bytes()[-1200:].decode(errors='replace'))
                yield
            finally:
                try:
                    if ready:
                        self.cli('stop', name, timeout=230)
                        assert p.wait(25) == 0
                finally:
                    if p.poll() is None:
                        p.terminate()
                        p.wait(20)


def boots(f):
    f.use(f.tmp / 'boot home', f.assets)
    source = f.home / 'original'
    share = f.tmp / 'own share'
    share.mkdir()
    f.cli('create', 'original', 'restricted')
    with f.running('original'):
        f.cli('exec', 'original', 'printf cold-witness > /root/chrix-cold-witness && sync')
    # Give the stopped source real grants. No guest needs to go online during this test.
    with socket.socket() as port:
        port.bind(('127.0.0.1', 0))
        mapping = f'127.0.0.1:{port.getsockname()[1]}=22'
        f.cli('configure', 'original', 'trusted', '--share-rw', share, '--forward', mapping)
        meta = (source / 'environment.json').read_bytes()
        old = json.loads(meta)
        assert old['Network'] and old['ShareWrite'] and old['Share'] == str(share) and old['Forwards'] == [mapping]
        snap = source / 'snapshots/base'
        assert json.loads(f.cli('snapshot', 'original', 'base').stdout)['kind'] == 'cold-disk'
        want = sha(source / 'overlay.ext4')
        assert json.loads((snap / 'snapshot.json').read_bytes())['UpperSha'] == want
        archive = f.tmp / 'cold.zip'
        f.cli('export', 'original', 'base', archive)
        f.cli('restore', 'original', 'base', 'restored')
        f.cli('import', archive, 'imported')
        print('PASS source marker persisted across shutdown; checkpoint exported, restored and imported', flush=True)
        ids = {old['Id']}
        for name in ('restored', 'imported'):
            target = f.home / name
            m = json.loads((target / 'environment.json').read_bytes())
            assert m['Id'] not in ids and m['Profile'] == 'restricted' and not (m['Network'] or m['ShareWrite'] or m['Forwards'])
            assert m['Share'] is None and m['RootSha'] == old['RootSha'] and sha(target / 'overlay.ext4') == want
            ids.add(m['Id'])
            with f.running(name):
                cmd = ("set -e; test ! -e /sys/class/net/eth0; "
                       "if grep -Eq '(^| )chrix\\.(net|share)=' /proc/cmdline; then exit 1; fi; "
                       f"if grep -Fq ' /mnt/{share.drive[0].lower()} ' /proc/mounts; then exit 1; fi; "
                       "readlink /proc/1/exe; cat /root/chrix-cold-witness")
                assert f.cli('exec', name, cmd).stdout == b'/usr/lib/systemd/systemd\ncold-witness'
            print(f'PASS {name}: exact disk digest, new ID, restricted; real systemd + marker, no eth0/share, stop=0', flush=True)
        assert (source / 'environment.json').read_bytes() == meta and sha(source / 'overlay.ext4') == sha(snap / 'overlay.ext4') == want
        print('PASS original and checkpoint unchanged after both guest boots', flush=True)


if __name__ == '__main__':
    if not __debug__: raise SystemExit('cold disk checks require Python without -O')
    sys.path.insert(0,str(ROOT/'tests/storage-refs'))
    from guest_session import inventory_pin, verify_package
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle', required=True, type=Path)
    p.add_argument('--case', choices=['limits', 'boot', 'all'], default='all')
    p.add_argument('--as-shipped', action='store_true', help='use the exact delivered CLI as well as its worker; never rebuild')
    p.add_argument('--expected-inventory-sha256',type=inventory_pin,help='independently supplied package digest for --as-shipped')
    args = p.parse_args()
    if args.as_shipped != bool(args.expected_inventory_sha256): p.error('use --as-shipped with an independent --expected-inventory-sha256')
    bundle=args.bundle.resolve()
    if args.as_shipped: verify_package(bundle,args.expected_inventory_sha256)
    with tempfile.TemporaryDirectory(prefix='chrix-cold-') as scratch:
        fixture = Fixture(Path(scratch).resolve(), bundle, delivered=args.as_shipped)
        if args.case in ('limits', 'all'):
            from limits import checks
            checks(fixture)
        if args.case in ('boot', 'all'):
            boots(fixture)
    if args.as_shipped:
        print('PASS shipped CLI + worker (unchanged), inventory='+verify_package(bundle,args.expected_inventory_sha256))
