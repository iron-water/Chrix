"""Build this worktree's broker/worker and exercise mkdir/ls in the same trusted, offline Ubuntu image."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(bundle):
    work = ROOT / '.work/ninep'
    work.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix='guest-', dir=work))
    print('Guest evidence:', run, flush=True)
    binary = run / 'bin'
    manifest = bundle / 'assets/manifest.json'
    assets = json.loads(manifest.read_text(encoding='utf-8-sig'))
    env = dict(os.environ, CHRIX_HOME=str(run / 'home'), CHRIX_RUNTIME=str(binary / 'worker'), CHRIX_ASSETS=str(manifest))
    flags = subprocess.CREATE_NO_WINDOW
    with (run / 'build.log').open('wb') as log:
        subprocess.run(['pwsh', '-NoProfile', '-File', ROOT / 'tools/chrix-build.ps1', '-Out', binary],
                       cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, creationflags=flags, check=True)
    shutil.copyfile(bundle / 'worker/chrix-kernel.dll', binary / 'worker/chrix-kernel.dll')
    exe = binary / 'chrix.exe'

    def cli(*args, want=0, timeout=160):
        p = subprocess.run([exe, *args], env=env, cwd=binary, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace', timeout=timeout, creationflags=flags)
        with (run / 'commands.jsonl').open('a', encoding='utf-8') as f:
            print(json.dumps({'args': args, 'exit': p.returncode, 'output': p.stdout}, ensure_ascii=False), file=f)
        check(want is None or p.returncode == want, f'{args[:2]} exit={p.returncode}: {p.stdout}')
        return p

    def launch(name, raw, log):
        # Other worktrees may currently hold the normal machine-wide memory reservations.
        # Retry only admission refusals, without changing RAM, quota, host policy or any other Job.
        deadline = time.monotonic() + 240
        while True:
            offset = raw.stat().st_size
            p = subprocess.Popen([exe, 'start', name, 'jit'], cwd=binary, env=env, stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT, creationflags=flags)
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                return p
            with raw.open('rb') as f:
                f.seek(offset)
                refusal = f.read()
            if time.monotonic() >= deadline or not any(reason in refusal for reason in (
                    b'insufficient available guest memory/commit', b'per-user guest memory quota exhausted')):
                raise RuntimeError(f'{name} start exited {p.returncode}: {refusal[-300:]!r}')
            time.sleep(10)

    results = {}
    for grant in ('rw', 'ro'):
        name = f'ninep-{grant}-{uuid.uuid4().hex[:10]}'
        share = run / ('share-' + grant)
        share.mkdir()
        (share / 'witness').write_bytes(b'owner-granted\n')  # identical fixture bytes on Windows and Linux
        mount = '/mnt/' + share.drive[0].lower()
        cli('create', name, 'trusted', '--offline', '--share-' + grant, str(share))  # fresh overlay from the pinned blank
        raw = run / (grant + '.raw')
        with raw.open('wb') as log, launch(name, raw, log) as broker:
            try:
                deadline = time.monotonic() + 330
                while True:
                    check(broker.poll() is None, f'{grant} stopped before startup: {raw}')
                    ready = cli('exec', name, 'printf READY', '--timeout', '4', want=None, timeout=20)
                    if ready.returncode == 0 and ready.stdout == 'READY':
                        break
                    check(time.monotonic() < deadline, f'{grant} guest agent startup timeout')
                    time.sleep(0.5)

                def guest(command):
                    # ARM64 cold Python imports can exceed the interactive CLI default.
                    # Keep the four-second readiness checks and all file assertions separate.
                    args = ('--timeout', '120') if command.startswith('python3 ') else ()
                    return cli('exec', name, command, *args).stdout.strip()

                check(guest('. /etc/os-release; echo "$ID $VERSION_ID"; uname -m').splitlines() == ['ubuntu 26.04', 'aarch64'], 'wrong guest')
                row = guest(f'grep " {mount} 9p " /proc/mounts').split()
                check(row[:3] == ['host', mount, '9p'] and grant in row[3].split(','), f'wrong mount: {row}')
                check(guest(f'ls -1A {mount}') == 'witness' and guest(f'cat {mount}/witness') == 'owner-granted', 'initial listing or mount witness')
                save = '/tmp/ninep-save.py'
                cli('put', name, str(Path(__file__).with_name('guest_save.py').resolve()), save)
                edited = b'saved\0from Ubuntu\xff\n'
                if grant == 'rw':
                    guest(f'mkdir {mount}/MiXeD && mkdir {mount}/MiXeD/nested')
                    check(sorted(guest(f'ls -1A {mount}').splitlines()) == ['MiXeD', 'witness'] and
                          guest(f'ls -1A {mount}/MiXeD') == 'nested' and (share / 'MiXeD/nested').is_dir(), 'guest/host listing mismatch')
                    script = '/tmp/ninep-io.py'
                    cli('put', name, str(Path(__file__).with_name('guest_io.py').resolve()), script)
                    check(guest(f'python3 {script} {mount}/io-check') == 'PASS create/write/reopen, ftruncate shrink/grow, pwrite/fsync/close'
                          and (share / 'io-check').read_bytes() == b'ok\0\0\xff\0', 'guest size changes and host readback')
                    witness = share / 'witness'; previous = witness.stat().st_mode
                    witness.chmod(stat.S_IREAD)
                    try:
                        check(guest(f'python3 {save} conflict {mount}') == 'PASS conflict' and witness.read_bytes() == b'owner-granted\n'
                              and (share / '.draft.tmp').read_bytes() == edited, 'conflicting target or temporary file changed')
                    finally:
                        witness.chmod(previous)
                    check(guest(f'python3 {save} save {mount}') == 'PASS save' and (share / 'io-check').read_bytes() == edited
                          and {p.name for p in share.iterdir()} == {'MiXeD', 'io-check', 'witness'}, 'atomic save: guest/host entries or bytes differ')
                else:
                    denied = cli('exec', name, f'LC_ALL=C mkdir {mount}/denied', want=None)
                    check(denied.returncode != 0 and 'Read-only file system' in denied.stdout, 'mkdir was not refused as read-only')
                    denied = cli('exec', name, f'LC_ALL=C truncate -s 1 {mount}/witness', want=None)
                    check(denied.returncode != 0 and 'Read-only file system' in denied.stdout and
                          (share / 'witness').read_bytes() == b'owner-granted\n', 'read-only resize changed witness')
                    check(guest(f'python3 {save} ro {mount}') == 'PASS ro' and (share / 'witness').read_bytes() == b'owner-granted\n', 'read-only rename')
                    check(guest(f'ls -1A {mount}') == 'witness' and sorted(p.name for p in share.iterdir()) == ['witness'], 'read-only share changed')
                # This positive lookup cannot be satisfied from the guest's previous directory/data cache.
                cli('revoke', name, 'share')
                (share / 'after-revoke').write_bytes(b'host-only\n')
                denied = cli('exec', name, f'LC_ALL=C cat {mount}/after-revoke', want=None)
                check(denied.returncode != 0 and 'Permission denied' in denied.stdout and 'host-only' not in denied.stdout,
                      'revocation did not deny a fresh read')
                if grant == 'rw':
                    check(guest(f'python3 {save} revoked {mount}') == 'PASS revoked' and (share / 'witness').read_bytes() == b'owner-granted\n'
                          and (share / 'after-revoke').read_bytes() == b'host-only\n', 'rename after revoke')
            finally:
                if broker.poll() is None:
                    try:
                        cli('stop', name, timeout=230)
                        broker.wait(timeout=20)
                    finally:
                        if broker.poll() is None:  # only this invocation's broker/Job
                            broker.terminate()
                            broker.wait(timeout=15)
        records = [line for line in raw.read_text(encoding='utf-8', errors='replace').splitlines()
                   if line.startswith('[broker] ')]
        expected = {'appContainer=true', 'capabilities=0', 'workerElevated=False', 'jobLimit=1'}
        check(broker.returncode == 0 and len(records) == 1 and expected <= set(records[0].split()),
              'worker shutdown/isolation record')
        results[grant] = ('resize, protected target refusal, temp-file replace and reopen verified in Ubuntu and Windows; revoked rename denied' if grant == 'rw' else 'mkdir, truncate and rename refused, witness unchanged') + '; fresh read denied after revoke'
        print('PASS', grant, results[grant], flush=True)

    def sha(path):
        with path.open('rb') as f:
            return hashlib.file_digest(f, 'sha256').hexdigest()

    report = {'scope': 'trusted Ubuntu guest functionality only; not a security review', 'results': results,
              'assets': {k: assets[k] for k in ('InitrdSha', 'RootSha', 'BlankSha')},
              'sha256': {f: sha(binary / f) for f in ('chrix.dll', 'chrix-job.dll', 'worker/Chrix.Worker.dll', 'worker/chrix-device-shim.dll', 'worker/chrix-kernel.dll')}}
    (run / 'report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bundle', required=True, type=Path, help='read-only local trusted package (kernel and assets)')
    run(ap.parse_args().bundle.resolve())
