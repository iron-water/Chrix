#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Start a disposable private Windows Docker endpoint and run the native witness."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import uuid

from smoke import need, sha

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / 'tests/machine-v1'))
from contract_test import Client, DEFAULT_OPENRPC, load_spec, pipewin  # noqa: E402
from run_real import assert_isolated_root, build_daemon_env  # noqa: E402


def finish(daemon):
    if daemon.poll() is not None:
        return False
    try:
        daemon.send_signal(signal.CTRL_BREAK_EVENT)
        return daemon.wait(timeout=90) == 0
    except (OSError, subprocess.TimeoutExpired):
        if daemon.poll() is None:
            daemon.kill()
            daemon.wait(timeout=10)
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', required=True, choices=('engine', 'isolated'))
    for entry in ('bundle', 'fixture', 'docker', 'scratch'):
        parser.add_argument('--' + entry, type=Path, required=True)
    for entry in ('fixture', 'docker', 'witness-pins'):
        parser.add_argument('--' + entry + '-sha256', required=True)
    a = parser.parse_args()
    need(os.name == 'nt', 'run from a non-elevated Windows user session')
    config = a.fixture.resolve(strict=True)
    bundle = a.bundle.resolve(strict=True)
    pins = config.parent / 'witness-pins.json'
    archive = config.parent / 'witness.tar'
    need(sha(config) == a.fixture_sha256 and sha(a.docker) == a.docker_sha256 and sha(pins) == a.witness_pins_sha256,
         'fixture, Docker CLI or witness provenance differs from its pin')
    fixture = json.loads(config.read_bytes())
    need(fixture.get('architecture') == 'arm64', 'this run requires explicit native ARM64 fixture metadata')
    need(sha(archive) == json.loads(pins.read_bytes())['archiveSha256'], 'witness archive differs from its pin')
    with Path(fixture['kernel']).open('rb') as kernel:
        need(os.fstat(kernel.fileno()).st_nlink == 1, 'kernel must have exactly one filesystem link')
    name = fixture.get('name', '')
    request = uuid.uuid4().hex
    pipe = ('chrix-engine-probe-rpc-' if a.mode == 'engine' else 'chrix-p8-rpc-') + request
    endpoint = ('npipe:////./pipe/chrix-engine-probe-' + request if a.mode == 'engine' else
                'npipe:////./pipe/chrix-docker-' + pipewin.current_user_sid() + '-P8' + request[:24])
    need(not a.scratch.is_symlink() and not a.scratch.is_junction(), 'scratch must not be a redirect')
    parent = a.scratch.resolve(strict=True)
    assert_isolated_root(parent)
    need(shutil.disk_usage(parent).free >= 9 << 30, 'need 9 GiB of space for the fixture and guest copy')
    work = parent / ('p8-run-' + request)
    work.mkdir()
    print(f'P8 receipts: {work}', flush=True)
    home, temp, mount, stage, cache = (work / directory for directory in ('home', 'temp', 'mount', 'stage', 'cache'))
    for path in (home, temp, mount, stage, cache):
        path.mkdir()
    env = build_daemon_env(home, pipe, bundle / 'assets/manifest.json', bundle, work, temp, mount, stage, cache, request)
    env.update(CHRIX_CACHE_PIPE='chrix-p8-empty-' + request, CHRIX_JITCACHE_DIR=str(cache), CHRIX_VERIFY_STRICT='1',
               CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_NO_LARGE_PAGES='1', DOTNET_CLI_HOME=str(temp))
    dotnet = shutil.which('dotnet')
    need(dotnet is not None and (bundle / 'chrix.dll').is_file(), 'real .NET Chrix bundle and dotnet are required')
    chrix = [dotnet, str(bundle / 'chrix.dll')]
    receipt = {'mode': a.mode, 'endpoint': endpoint, 'fixtureSha256': a.fixture_sha256, 'pipe': pipe,
               'bundleSha256': sha(bundle / 'chrix.dll'), 'witnessPinsSha256': a.witness_pins_sha256}

    def command(role, argv, timeout):
        result = subprocess.run(argv, env=env, cwd=work, capture_output=True, timeout=timeout)
        (work / (role + '.stdout')).write_bytes(result.stdout)
        (work / (role + '.stderr')).write_bytes(result.stderr)
        need(result.returncode == 0, f'{role} exited {result.returncode}; see {role}.stderr')
        return result.stdout

    daemon = client = None
    instance = None
    try:
        if a.mode == 'engine':
            instance = json.loads(command('provision', [*chrix, 'engine', 'provision', str(config), '--confirm'], 180))['instanceId']
            attach = ['--docker-engine', name]
        else:
            fixture['pipeSuffix'] = 'P8' + request[:24]
            derived = work / 'fixture.json'
            derived.write_text(json.dumps(fixture, indent=2) + '\n', encoding='utf-8')
            attach = ['--docker-isolated', str(derived)]
        with (work / 'daemon.stdout').open('wb') as stdout, (work / 'daemon.stderr').open('wb') as stderr:
            daemon = subprocess.Popen([*chrix, 'daemon', '--pipe', pipe, '--resident', *attach], env=env, cwd=work,
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        spec = load_spec(DEFAULT_OPENRPC)
        client = Client(spec, pipe, timeout=90.0 if a.mode == 'isolated' else 20.0)
        client.initialize()
        if instance is not None:
            state = client.request('machine.start', {'name': name, 'expectedId': instance}, timeout=285)
            need(state['instanceId'] == instance and state['state'] == 'running', 'Engine machine did not start')
        deadline = time.monotonic() + (870 if a.mode == 'isolated' else 510)
        expected = {'mode': a.mode, 'contextName': 'chrix-engine' if a.mode == 'engine' else 'chrix', 'endpoint': endpoint}
        while daemon.poll() is None and time.monotonic() < deadline:
            found = client.request('docker.endpoints', {}, timeout=10)
            if found['endpoints'] == [expected]:
                break
            startup = (work / 'daemon.stderr').read_text(encoding='utf-8', errors='replace')
            need('[docker-isolated] startup failed:' not in startup, 'isolated guest startup failed; see daemon.stderr')
            time.sleep(1)
        else:
            raise RuntimeError('private endpoint did not become ready; see daemon.stdout and daemon.stderr')
        command('witness', [sys.executable, '-B', str(HERE / 'smoke.py'), '--mode', a.mode, '--endpoint', endpoint,
            '--docker', str(a.docker.resolve(strict=True)), '--docker-sha256', a.docker_sha256, '--witness', str(archive),
            '--witness-pins', str(pins), '--witness-pins-sha256', a.witness_pins_sha256, '--scratch', str(work)],
                1250 if a.mode == 'isolated' else 850)
        receipt['witnessPassed'] = True
    except BaseException as error:
        receipt['error'] = str(error)
        raise
    finally:
        try:
            if client is not None and instance is not None:
                stop = client.request('machine.stop', {'name': name, 'expectedId': instance}, timeout=105)
                need(stop['instanceId'] == instance and stop['state'] == 'stopped', 'Engine machine stop was not acknowledged')
                client.request('machine.delete', {'name': name, 'expectedId': instance}, timeout=60)
        except BaseException as error:
            receipt['cleanupError'] = str(error)
        finally:
            if client is not None:
                client.close()
            receipt['daemonExited'] = daemon is None or finish(daemon)
            receipt['remainingDisks'] = [str(path.relative_to(work)) for path in home.rglob('*.ext4')]
            (work / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    need(receipt['daemonExited'] and not receipt.get('cleanupError') and not receipt['remainingDisks'], 'incomplete owned cleanup; see receipt.json')
    print(f'PASS native ARM64 {a.mode} endpoint', flush=True)


if __name__ == '__main__':
    main()
