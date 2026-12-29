#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise opt-in raw CLI streams against an isolated, offline amd64 guest."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'sdk' / 'python'))
from chrix import MachineClient, RpcError


NAME = 'cli-stream'
RUN = ['run', NAME]
LIVE = ['live', 'exec', NAME, '--id', 'shared']
CANCEL = ['live', 'cancel', NAME, '--id', 'shared']
SH = ['--', '/bin/sh', '-c']


def denied(code, action, *args, **kwargs):
    try:
        action(*args, **kwargs)
    except RpcError as exc:
        if exc.code == code:
            return
        raise
    raise AssertionError(f'expected RPC error {code}')


def exercise(exe, rpc, opts, iid):
    def cli(*argv, data=b''):
        p = sp.run([exe, *argv], input=data, capture_output=True, timeout=20, **opts)
        return p.returncode, p.stdout, p.stderr

    def start(*argv):
        return sp.Popen([exe, *argv], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, **opts)

    # The background child cannot finish until a *later* command releases it.
    script = ('(while [ ! -e /tmp/go ]; do sleep .05; done; printf alive >/tmp/ready) '
              '</dev/null >/tmp/bg.err 2>&1 &')
    assert cli(*LIVE, *SH, script) == (0, b'', b'')
    release = 'touch /tmp/go; while [ ! -s /tmp/ready ]; do sleep .05; done; cat /tmp/ready'
    assert cli(*RUN, '--timeout', '5', *SH, release) == (0, b'alive', b'')
    assert cli(*RUN, *SH, 'printf %s "$1"', 'sh', '--stream') == (0, b'--stream', b'')
    assert cli(*RUN, '--stdin', '--', '/bin/cat', data=bytes(49152)) == (0, bytes(49152), b'')
    denied(-32602, rpc.cli_invoke, [*RUN, '--stdin', '--', '/bin/cat'], stdin=bytes(49153))
    for abi in ('amd64', 'i386'):
        denied(-32602, rpc.cli_invoke, [*RUN, '--stream', '--abi', abi, '--', '/bin/true'])
    print('PASS default redirected background child, literal --stream, stdin limit, ABI refusal')

    # No timing threshold: the guest waits for input until *both* prefixes arrive.
    script = (r'''printf x >>/tmp/runs; printf 'out\000\377'; printf 'err\001\376' >&2; '''
              '''read value; printf '%s|%s|%s' "$value" "$1" "$PWD"; printf END >&2; exit 37''')
    for cmd in (RUN, LIVE):
        with start(*cmd, '--stream', '--stdin', '--timeout', '8', '--cwd', '/tmp',
                   *SH, script, 'sh', 'literal $1 *') as p, ThreadPoolExecutor(2) as pool:
            try:
                reads = [pool.submit(fd.read, 5) for fd in (p.stdout, p.stderr)]
                assert [r.result(10) for r in reads] == [b'out\0\xff', b'err\1\xfe'] and p.poll() is None
                assert p.communicate(b'ok\n', timeout=8) == (b'ok|literal $1 *|/tmp', b'END')
                assert p.returncode == 37
            finally:
                if p.poll() is None:
                    p.kill()
    assert cli(*RUN, '--', '/bin/cat', '/tmp/runs') == (0, b'xx', b'')
    data = bytes(range(256)) * 1025
    assert cli(*RUN, '--stdin', '--stream', *SH, 'tee /tmp/body && cat /tmp/body >&2 && exit 75',
               data=data) == (75, data, data)
    assert cli(*LIVE, '--stream', '--timeout', '1', *SH,
               'printf prefix; printf err >&2; sleep 30') == (124, b'prefix', b'err')
    assert not rpc.events_query(name=NAME, kinds=['exec.started', 'exec.exited', 'exec.lost'])['items']
    denied(-32004, rpc.exec_cancel, NAME, 'shared', expected_id=iid)
    print('PASS early binary stdout/stderr, incremental stdin, one dispatch, exact status, timeout, no API events')

    # The default backend must still own its id while its broker call is in flight.
    with start(*LIVE, '--timeout', '12', *SH, 'touch /tmp/pending; sleep 30') as p:
        try:
            probe = 'while [ ! -e /tmp/pending ]; do sleep .05; done'
            assert cli(*RUN, '--timeout', '5', *SH, probe) == (0, b'', b'')
            denied(-32005, rpc.cli_invoke, [*LIVE, '--stream', '--', '/bin/true'])
            assert cli(*CANCEL)[0] == 0
            assert p.wait(timeout=8) == 130 and p.stderr.read().strip() == b'chrix live: cancelled'
        finally:
            if p.poll() is None:
                p.kill()

    # Same text is allowed as a Machine API id, never a second concurrent CLI id.
    rpc.exec_spawn(NAME, ['/bin/sleep', '30'], execution_id='shared', expected_id=iid)
    with start(*LIVE, '--stream', '--stdin', '--timeout', '12', *SH, 'printf READY; read x') as p:
        try:
            assert p.stdout.read(5) == b'READY'
            for flags in ([], ['--stream']):
                denied(-32005, rpc.cli_invoke, [*LIVE, *flags, '--', '/bin/true'])
            rc, out, err = cli(*CANCEL)
            assert rc == 0 and not err and json.loads(out) == dict(cancelled=True, environment=NAME, id='shared')
            assert p.wait(timeout=8) == 130 and p.stderr.read().strip() == b'chrix live: cancelled'
        finally:
            if p.poll() is None:
                p.kill()
    assert cli(*CANCEL)[0] == 2
    assert rpc.exec_cancel(NAME, 'shared', expected_id=iid) == {'cancelled': True}
    exit_code = rpc.exec_wait(NAME, 'shared', expected_id=iid)['exit']
    assert exit_code in (137, 143)
    for flags in ([], ['--stream']):
        assert cli(*LIVE, *flags, *SH, 'exit 130') == (130, b'', b'')
    assert rpc.exec_wait(NAME, 'shared', expected_id=iid)['exit'] == exit_code
    print('PASS shared CLI id, scoped cancel during pending stdin, id reuse, ordinary exit 130, SDK history intact')


def main(*, before_boot=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--bundle', type=Path, help='read-only worker/assets root (default: CLI directory)')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    exe = args.cli.resolve()
    bundle = args.bundle.resolve() if args.bundle else exe.parent
    args.out.mkdir(parents=True, exist_ok=True)
    pipe = 'chrix-cli-stream-' + uuid.uuid4().hex
    with tempfile.TemporaryDirectory(dir=args.out.resolve()) as tmp, (args.out / (pipe + '.log')).open('wb') as log:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith('CHRIX_')}
        for key in ('HOME', 'SHARED_CACHE', 'MOUNT_ROOT', 'STAGE_ROOT'):
            env['CHRIX_' + key] = str(Path(tmp) / key)
        env.update(CHRIX_PIPE=pipe, CHRIX_ASSETS=str(bundle / 'assets/amd64/manifest.json'),
                   CHRIX_RUNTIME=str(bundle / 'worker'), CHRIX_USER_MODE='1', CHRIX_NO_WARM_POOL='1',
                   CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_NO_WINTUN='1', TEMP=tmp, TMP=tmp)
        opts = dict(cwd=tmp, env=env, creationflags=sp.CREATE_NO_WINDOW)
        with sp.Popen([exe, 'daemon', '--pipe', pipe, '--idle-seconds', '2'],
                      stdin=sp.DEVNULL, stdout=log, stderr=log, **opts) as daemon:
            try:
                with MachineClient.connect(pipe, timeout=20, connect_timeout=10) as rpc:
                    sp.run([exe, 'create', NAME, 'restricted', '--arch', 'amd64', '--offline', '--cpus', '2',
                            '--ram', '512'], check=True, stdout=log, stderr=log, timeout=30, **opts)
                    iid = rpc.machine_get(NAME)['instanceId']
                    if before_boot is not None:
                        return before_boot(rpc, env, iid)
                    try:
                        sp.run([exe, 'live', 'start', NAME, '--detach'], check=True, stdout=log, stderr=log,
                               timeout=45, **opts)
                        exercise(exe, rpc, opts, iid)
                    finally:
                        rpc.machine_stop(NAME, expected_id=iid, timeout=30)
            finally:
                try:
                    daemon.wait(timeout=8)
                except sp.TimeoutExpired:
                    daemon.terminate()
                    raise


if __name__ == '__main__':
    main()
