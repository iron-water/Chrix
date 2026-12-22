# SPDX-License-Identifier: GPL-2.0-or-later
"""Windows regression for lease ordering and MCP instance grants. Builds this checkout's CLI;
--bundle supplies only read-only native runtime and guest assets. Both guest disks are disposable.
"""
import argparse
from contextlib import contextmanager
import json
import msvcrt
import os
from pathlib import Path
import queue
import shutil
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
NAME = 'fixture'


class Session:
    def __init__(self, proc):
        self.proc = proc
        self.inbox = queue.Queue()
        self.sequence = 0
        def reader():
            for line in proc.stdout:
                self.inbox.put(line)
            self.inbox.put(b'')
        threading.Thread(target=reader, daemon=True).start()

    def send(self, method, params, **other):
        self.proc.stdin.write((json.dumps(dict(jsonrpc='2.0', method=method, params=params, **other)) + '\n').encode())
        self.proc.stdin.flush()

    def receive(self, ident, timeout=60):
        line = self.inbox.get(timeout=timeout)
        if not line:
            raise RuntimeError('MCP exited before replying')
        reply = json.loads(line)
        assert reply['id'] == ident, reply
        return reply

    def begin(self, tool, **args):
        self.sequence += 1
        self.send('tools/call', {'name': tool, 'arguments': {'environment': NAME, **args}}, id=self.sequence)
        return self.sequence

    def call(self, tool, **args):
        return self.receive(self.begin(tool, **args))


def success(reply):
    assert 'result' in reply and not reply['result']['isError'], reply
    return json.loads(reply['result']['content'][0]['text'])


def denied(reply, reason):
    assert reply.get('error', {}).get('code') == -32602 and reason in reply['error']['message'], reply


def run(t, bundle):
    home = t / 'envs'
    assets = bundle / 'assets/manifest.json'
    if not assets.is_file():
        assets = bundle / 'assets/amd64/manifest.json'
    env = dict(os.environ, CHRIX_DAEMON_IDLE_SECONDS='1', CHRIX_HOME=str(home), CHRIX_RUNTIME=str(bundle / 'worker'),
               CHRIX_ASSETS=str(assets.resolve(strict=True)))
    feed, bin_dir = t / 'empty-feed', t / 'cli'
    feed.mkdir()
    subprocess.run(['dotnet', 'build', ROOT / 'product/Chrix.csproj', '-c', 'Release', '--source', feed,
                    '-p:NuGetAudit=false', '-p:UseAppHost=true', '--artifacts-path', t / 'build', '-o', bin_dir, '--nologo'], check=True)
    shutil.copyfile(bundle / 'chrix-job.dll', bin_dir / 'chrix-job.dll')
    exe = bin_dir / 'chrix.exe'
    # The detached daemon must release the disposable build before TemporaryDirectory removes it.

    def cli(*args, check=True, timeout=50):
        r = subprocess.run([exe, *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        if check and r.returncode:
            raise AssertionError((args, r.returncode, r.stdout[-500:], r.stderr[-500:]))
        return r

    @contextmanager
    def mcp():
        with subprocess.Popen([exe, 'mcp', NAME], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
            session = Session(p)
            try:
                session.send('initialize', {}, id=0)
                assert 'serverInfo' in session.receive(0)['result']
                yield session
            finally:
                p.stdin.close()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.terminate()
                    p.wait(10)
                    raise
                assert p.returncode == 0, p.returncode

    @contextmanager
    def boot(log_name):
        with (t / log_name).open('wb') as log, subprocess.Popen([exe, 'start', NAME, 'jit'], env=env,
                 stdin=subprocess.DEVNULL, stdout=log, stderr=log) as p:
            ready = False
            try:
                deadline = time.monotonic() + 330
                while p.poll() is None and time.monotonic() < deadline:
                    r = cli('exec', NAME, 'printf READY', '--timeout', '4', check=False, timeout=20)
                    if r.returncode == 0 and r.stdout == b'READY':
                        ready = True
                        break
                    time.sleep(0.5)
                if not ready:
                    raise RuntimeError('guest not ready: ' + (t / log_name).read_bytes()[-1200:].decode(errors='replace'))
                yield
            finally:
                try:
                    if ready:
                        cli('stop', NAME, timeout=230)
                        assert p.wait(20) == 0
                finally:
                    if p.poll() is None:
                        p.terminate()
                        p.wait(20)

    share = t / 'grant'
    share.mkdir()
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        mapping = f'127.0.0.1:{reserved.getsockname()[1]}=22'
        cli('create', NAME, 'trusted', '--share-rw', share, '--forward', mapping)
        original = json.loads(cli('desktop', NAME).stdout)
        assert original['explorer'] == str(share) and original['sshConfig']
        d = home / NAME
        with mcp() as old:
            # Deterministic order check: a busy lease and an independently unreadable metadata
            # file must yield the lease error, never a metadata read or a broker launch/copy.
            with (d / 'lease').open('a+b'), (d / 'environment.json').open('r+b') as meta:
                msvcrt.locking(meta.fileno(), msvcrt.LK_NBLCK, 1)
                assert cli('desktop', NAME, check=False).returncode != 0  # metadata read really is blocked
                busy = cli('start', NAME, check=False, timeout=10)
                assert busy.returncode != 0 and b'environment busy or locked' in busy.stderr, busy.stderr
                denied(old.call('checkpoint', label='busy'), 'environment busy or locked')
                assert not (d / 'snapshots').exists()
            print('PASS start and cold checkpoint take the lease before reading metadata', flush=True)

            configured = json.loads(cli('configure', NAME, 'restricted').stdout)
            assert configured['replacedGrants'] and not configured['Network']
            with boot('original.log'):
                probe = ("set -e; test ! -e /sys/class/net/eth0; "
                         "if grep -Eq '(^| )chrix\\.(net|share)=' /proc/cmdline; then exit 1; fi; "
                         f"if grep -Fq ' /mnt/{share.drive[0].lower()} ' /proc/mounts; then exit 1; fi; printf restricted")
                assert success(old.call('guest_exec', command=probe)) == {'exit': 0, 'output': 'restricted'}
                print('PASS configure committed: next real boot has no network device, host mount or stale grant arguments', flush=True)
                ident = old.begin('guest_exec', command=': > /run/chrix-auth-started; exec sleep 60')
                cli('exec', NAME, 'for i in 1 2 3 4 5; do test -f /run/chrix-auth-started && exit 0; sleep 1; done; exit 1')
                old.send('notifications/cancelled', {'requestId': ident})
                assert old.receive(ident, timeout=10)['error']['code'] == -32800
                assert success(old.call('guest_exec', command='printf after-cancel'))['output'] == 'after-cancel'
                print('PASS in-flight MCP cancellation (-32800) and follow-up on the same session', flush=True)
            assert success(old.call('checkpoint', label='original'))['kind'] == 'cold-disk'

            # Retire only this stopped scratch instance (the product has no delete command).
            retired = t / 'retired'
            if d.resolve().parent != home.resolve() or home.resolve().parent != t or retired.resolve().parent != t:
                raise RuntimeError('not an owned fixture path')
            d.rename(retired)
            cli('create', NAME, 'restricted')
            assert json.loads(cli('desktop', NAME).stdout)['terminalProfile']['guid'] != original['terminalProfile']['guid']
            stale = 'granted environment instance has changed'
            denied(old.call('checkpoint', label='stale'), stale)
            denied(old.call('environments_list'), stale)
            assert not (d / 'snapshots').exists()
            with mcp() as fresh:
                assert success(fresh.call('environments_list')) == [NAME]
                assert success(fresh.call('checkpoint', label='fresh'))['kind'] == 'cold-disk'
                with boot('replacement.log'):
                    denied(old.call('guest_exec', command='true'), stale)
                    denied(old.call('guest_read', path='/run/chrix-auth-sentinel'), stale)
                    denied(old.call('guest_create_file', path='/run/chrix-auth-sentinel', base64=''), stale)
                    assert success(fresh.call('guest_exec', command='test ! -e /run/chrix-auth-sentinel && printf fresh')) == {'exit': 0, 'output': 'fresh'}
            print('PASS new ID under same name: stale list/exec/read/write/checkpoint denied; fresh session and cold checkpoint succeeded', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='chrix-auth-') as tmp:
        try:
            run(Path(tmp).resolve(), args.bundle.resolve())
        finally:
            time.sleep(3)  # one second of daemon idle plus its polling interval
