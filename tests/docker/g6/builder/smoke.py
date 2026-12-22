#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Isolated G6 builder smoke: stock Docker CLI Buildx and legacy output.

All state lives in one fresh work directory.  The daemon gets a unique
CHRIX_HOME, DOCKER_CONFIG, pipe suffix and guest temporary directories; the
system Docker context and default pipe are never used.  Both routes build a
tiny scratch image, save it, and check every stored OCI blob and the original
layer bytes.  Owned guests are stopped and disposable disks are reclaimed on
exit unless --keep-disks is given.  Evidence logs/archives stay in --work.

Exit codes: 0 pass, 1 failed check, 2 missing inputs or usage error.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid

DROP_ENV_PREFIXES = ('CHRIX_', 'DOCKER_', 'BUILDKIT_', 'BUILDX_')
MARKER = b'G6 BUILD CONTEXT FROM THE STOCK WINDOWS CLI\n'
DOCKERFILE = b'FROM scratch\nCOPY marker /payload\nLABEL chrix.fixture=g6-builder\n'
DISPOSABLE_DIRS = ('home', 'stage', 'mount', 'cache', 'temp')


def sha256(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_json(path, value):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + '.part')
    tmp.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    tmp.replace(path)


def read_receipt_json(path):
    lines = Path(path).read_text(encoding='utf-8').splitlines()
    if not lines or lines[0] != 'exit=0':
        raise RuntimeError(f'command failed: {path}')
    return [json.loads(line) for line in lines[1:] if line.strip()]


def link_or_copy(source, target):
    try:
        os.link(source, target)
    except OSError:
        shutil.copyfile(source, target)


def validate_image_archive(archive, layers):
    """Check every OCI blob digest and the ordered image layers' file bytes."""
    archive = Path(archive)
    if not archive.is_file():
        raise AssertionError(f'missing image archive: {archive}')
    with tarfile.open(archive, 'r:*') as outer:
        members = {m.name: m for m in outer.getmembers() if m.isfile()}
        blobs = {}
        for name, member in members.items():
            if not name.startswith('blobs/sha256/'):
                continue
            expected = name.rsplit('/', 1)[1]
            if len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected):
                raise AssertionError(f'invalid OCI blob name: {name}')
            data = outer.extractfile(member).read()
            actual = hashlib.sha256(data).hexdigest()
            if actual != expected:
                raise AssertionError(f'OCI blob digest mismatch: {name}')
            blobs[expected] = data

        def blob(digest):
            if not isinstance(digest, str) or not digest.startswith('sha256:') or digest[7:] not in blobs:
                raise AssertionError(f'missing OCI blob: {digest}')
            return blobs[digest[7:]]

        def metadata(name):
            if name not in members:
                raise AssertionError(f'missing OCI archive member: {name}')
            return json.loads(outer.extractfile(members[name]).read())

        if 'manifest.json' not in members or 'oci-layout' not in members or 'index.json' not in members:
            raise AssertionError('image save archive is missing OCI/Docker metadata')
        layout = metadata('oci-layout')
        if layout.get('imageLayoutVersion') != '1.0.0':
            raise AssertionError('unsupported OCI layout version')
        index = metadata('index.json')
        manifest_digests = {item.get('digest') for item in index.get('manifests', [])}
        if len(manifest_digests) != 1:
            raise AssertionError('expected exactly one image manifest in the saved archive')
        manifest_digest = manifest_digests.pop()
        manifest = json.loads(blob(manifest_digest))
        config_digest = manifest.get('config', {}).get('digest')
        config = json.loads(blob(config_digest))
        image_layers = manifest.get('layers', [])
        if len(image_layers) != len(layers):
            raise AssertionError(f'expected {len(layers)} image layers, got {len(image_layers)}')
        if config.get('architecture') != 'amd64' or config.get('os') != 'linux':
            raise AssertionError('unexpected image config platform')
        for layer, (name, expected) in zip(image_layers, layers.items(), strict=True):
            compressed = blob(layer['digest'])
            if len(compressed) != layer.get('size'):
                raise AssertionError('image layer size mismatch')
            with tarfile.open(fileobj=io.BytesIO(compressed), mode='r:*') as inner:
                found = [m for m in inner.getmembers() if m.isfile() and m.name.lstrip('./') == name]
                if len(found) != 1 or inner.extractfile(found[0]).read() != expected:
                    raise AssertionError(f'image layer payload mismatch: {name}')
        return {
            'configDigest': config_digest,
            'manifestDigest': manifest_digest,
            'layerDigests': [layer['digest'] for layer in image_layers],
            'archiveSha256': sha256(archive),
        }


def build(args):
    bundle = args.bundle.resolve(strict=True)
    fixture_source = args.fixture.resolve(strict=True)
    cli_dir = args.cli_dir.resolve(strict=True)
    docker_exe = cli_dir / 'docker.exe'
    buildx_exe = cli_dir / 'docker-buildx.exe'
    launcher = ('chrix.dll', 'chrix.runtimeconfig.json', 'chrix.deps.json')
    dependencies = json.loads((bundle / 'chrix.deps.json').read_bytes())
    runtime_files = {name for target in dependencies['targets'].values()
                     for entry in target.values() for name in entry.get('runtime', {})}
    # The merged broker loads display/audio types even on a headless builder.
    launcher += tuple(name for name in ('Chrix.Audio.dll', 'Chrix.Wayland.Protocol.dll') if name in runtime_files)
    required = (
        *(bundle / name for name in launcher),
        bundle / 'chrix-owner.exe', bundle / 'chrix-job.dll', bundle / 'worker/chrix-net.exe',
        bundle / 'worker/Chrix.Worker.exe', bundle / 'worker/Chrix.Worker.dll',
        bundle / 'worker/Chrix.Worker.runtimeconfig.json', bundle / 'worker/chrix-device-shim.dll',
        docker_exe, buildx_exe,
    )
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise ValueError('missing required inputs: ' + ', '.join(missing))
    dotnet = shutil.which('dotnet')
    if not dotnet:
        raise ValueError('dotnet is required on PATH')

    if args.work:
        work = args.work.resolve()
        if work.exists() and any(work.iterdir()):
            raise ValueError(f'--work must be a fresh or empty directory: {work}')
        work.mkdir(parents=True, exist_ok=True)
    else:
        work = Path(tempfile.mkdtemp(prefix='chrix-g6-builder-'))
    for name in ('home', 'temp', 'client', 'guest-logs', 'context', 'launcher', 'worker',
                 'stage', 'mount', 'cache', 'dotnet-home'):
        (work / name).mkdir(exist_ok=True)

    for asset in launcher:
        link_or_copy(bundle / asset, work / 'launcher' / asset)
    for asset in ('chrix-owner.exe', 'chrix-job.dll'):
        link_or_copy(bundle / asset, work / 'launcher' / asset)
        link_or_copy(bundle / asset, work / 'worker' / asset)
    for asset in ('Chrix.Worker.exe', 'Chrix.Worker.dll', 'Chrix.Worker.runtimeconfig.json',
                  'Chrix.Worker.deps.json', 'chrix-device-shim.dll', 'Chrix.Arm64.dll',
                  'Chrix.Arm64.deps.json', 'self-contained-v1'):
        source = bundle / 'worker' / asset
        if source.exists():
            link_or_copy(source, work / 'worker' / asset)
    link_or_copy(bundle / 'worker/chrix-net.exe', work / 'worker/chrix-net.exe')
    chrix = [dotnet, str(work / 'launcher/chrix.dll')]

    fixture = json.loads(fixture_source.read_text(encoding='utf-8'))
    if not fixture.get('builderManifest'):
        raise ValueError('--fixture must be an isolated fixture with a dedicated builderManifest')
    suffix = 'G6B' + uuid.uuid4().hex[:10]
    fixture['pipeSuffix'] = suffix
    if args.cpus:
        fixture['cpus'] = args.cpus
    fixture_path = work / 'fixture.json'
    fixture_path.write_text(json.dumps(fixture, indent=2), encoding='utf-8')
    (work / 'client/config.json').write_text(json.dumps({'cliPluginsExtraDirs': [str(cli_dir)]}), encoding='utf-8')
    sid = subprocess.check_output(['whoami', '/user', '/fo', 'csv', '/nh'], text=True,
                                  encoding='utf-8', errors='replace').split(',')[1].strip().strip('"')
    name = 'chrix-docker-' + sid + '-' + suffix
    endpoint = 'npipe:////./pipe/' + name

    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(DROP_ENV_PREFIXES)}
    env.update(CHRIX_HOME=str(work / 'home'), CHRIX_RUNTIME=str(work / 'worker'),
               CHRIX_NO_WARM_POOL='1', CHRIX_NO_AUTO_DEVDRIVE='1',
               CHRIX_SHARED_CACHE=str(work / 'cache'), CHRIX_JITCACHE_DIR=str(work / 'cache'),
               CHRIX_STAGE_ROOT=str(work / 'stage'), CHRIX_MOUNT_ROOT=str(work / 'mount'),
               CHRIX_CACHE_PIPE='chrix-build-empty-' + suffix, CHRIX_VERIFY_STRICT='1',
               TEMP=str(work / 'temp'), TMP=str(work / 'temp'), DOCKER_CONFIG=str(work / 'client'),
               DOTNET_CLI_HOME=str(work / 'dotnet-home'), DOTNET_NOLOGO='1', DOTNET_CLI_TELEMETRY_OPTOUT='1')
    print('run', work, endpoint, flush=True)

    def result(argv, timeout, extra_env=None):
        route_env = dict(env)
        if extra_env:
            route_env.update(extra_env)
        return subprocess.run(argv, cwd=work, env=route_env, capture_output=True, text=True,
                              encoding='utf-8', errors='replace', timeout=timeout)

    def docker(*argv, timeout=50, extra_env=None):
        return result([str(docker_exe), '--host', endpoint, *argv], timeout, extra_env)

    def receipt(label, process, expected=0):
        log = f'exit={process.returncode}\n{process.stdout}{process.stderr}'
        (work / label).write_text(log, encoding='utf-8')
        if process.returncode != expected:
            raise RuntimeError(log)
        return process.stdout

    def build_and_inspect(legacy):
        kind = 'legacy' if legacy else 'session'
        tag = 'chrix-build-proof:' + kind
        alias = tag + '-alias'
        cmd = ['build', '-t', tag, '-t', alias, str(work / 'context')]
        if not legacy:
            cmd.insert(1, '--progress=plain')
        print('building', kind, flush=True)
        build_env = {'DOCKER_BUILDKIT': '0'} if legacy else {}
        log = work / (kind + '-build.log')
        with log.open('w', encoding='utf-8', buffering=1) as output:
            process = subprocess.run([str(docker_exe), '--host', endpoint, *cmd], cwd=work,
                                     env={**env, **build_env}, stdout=output,
                                     stderr=subprocess.STDOUT, timeout=420)
            output.write(f'\nexit={process.returncode}\n')
        if process.returncode != 0:
            raise RuntimeError(log.read_text(encoding='utf-8', errors='replace'))
        listed = docker('image', 'inspect', tag, alias, '--format', '{{json .}}')
        rows = [json.loads(line) for line in receipt(kind + '-inspect.json', listed).splitlines() if line.strip()]
        if len(rows) != 2 or rows[0]['Id'] != rows[1]['Id'] or not rows[0]['Id'].startswith('sha256:'):
            raise AssertionError('image tags do not resolve to one image')
        image = rows[0]
        if image['Config']['Labels']['chrix.fixture'] != 'g6-builder' or image['Architecture'] != 'amd64':
            raise AssertionError('unexpected image metadata')
        by_digest = docker('image', 'inspect', image['RepoDigests'][0], '--format', '{{.Id}}')
        if receipt(kind + '-digest.log', by_digest).strip() != image['Id']:
            raise AssertionError('image digest lookup mismatch')
        archive = work / (kind + '-saved.tar')
        receipt(kind + '-save.log', docker('image', 'save', '-o', str(archive), tag))
        info = validate_image_archive(archive, {'payload': MARKER})
        if info['configDigest'] != image['Id']:
            raise AssertionError('saved config digest differs from image inspect Id')
        if info['manifestDigest'] != image['RepoDigests'][0].split('@', 1)[1]:
            raise AssertionError('saved manifest digest differs from RepoDigests')
        info['repoTags'] = image['RepoTags']
        print('PASS', kind, info['configDigest'], info['manifestDigest'], flush=True)
        return info

    stop = threading.Event()

    def pane_logs():
        while not stop.wait(0.25):
            for source in (work / 'home').glob('iso-*/*.log'):
                try:
                    target = work / 'guest-logs' / (source.parent.name + '-' + source.name)
                    if not target.exists() or source.stat().st_size > target.stat().st_size:
                        target.write_bytes(source.read_bytes())
                except OSError:
                    pass

    def stop_owned():
        states = {}
        errors = []
        log_lines = []
        machine_dir = work / 'machine-environments'
        machine_dir.mkdir(exist_ok=True)
        for owned in sorted((work / 'home').glob('iso-*/environment.json')):
            owner = owned.parent.name
            try:
                raw = owned.read_bytes()
                instance = json.loads(raw)
                if not instance.get('DockerIsolated') or instance.get('Name') != owner:
                    continue
                (machine_dir / (owner + '.json')).write_bytes(raw)
                proc = result([*chrix, '--internal-app', 'stop', owner], 45)
                log_lines.append(f'{owner} exit={proc.returncode}\n{proc.stdout}{proc.stderr}')
                if proc.returncode != 0:
                    errors.append(f'stop {owner} exited {proc.returncode}')
            except Exception as exc:  # keep stopping other owned placements
                log_lines.append(f'{owner} stop failed: {type(exc).__name__}: {exc}\n')
                errors.append(f'stop {owner} raised {type(exc).__name__}')
        for owned in sorted(machine_dir.glob('*.json')):
            owner = owned.stem
            try:
                proc = result([*chrix, '--internal-app', 'live', 'status', owner], 20)
                state = json.loads(proc.stdout) if proc.returncode == 0 else {'error': proc.returncode}
            except Exception as exc:
                state = {'error': type(exc).__name__}
            states[owner] = state
            if state.get('backend') != 'stopped' or state.get('running'):
                errors.append(f'{owner} did not stop cleanly')
        (work / 'cleanup.log').write_text(''.join(log_lines), encoding='utf-8')
        write_json(work / 'cleanup-state.json', states)
        reclaimed = False
        if not args.keep_disks and not errors:
            for child in DISPOSABLE_DIRS:
                path = work / child
                if path.exists():
                    shutil.rmtree(path)
            reclaimed = True
        return {'states': states, 'errors': errors, 'disksReclaimed': reclaimed}

    monitor = threading.Thread(target=pane_logs, daemon=True)
    monitor.start()
    daemon = None
    session = None
    legacy = None
    runtime = None
    worker = None
    failure = None
    cleanup = None
    try:
        authenticated = result([*chrix, 'isolated', 'verify', str(fixture_path)], 85)
        receipt('verify.json', authenticated)
        with (work / 'daemon.stdout.log').open('wb') as stdout, (work / 'daemon.stderr.log').open('wb') as stderr:
            daemon = subprocess.Popen(
                [*chrix, 'daemon', '--resident', '--pipe', 'chrix-build-' + suffix, '--docker-isolated', str(fixture_path)],
                cwd=work, env=env, stdout=stdout, stderr=stderr, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
            deadline = time.monotonic() + args.seconds
            version = None
            while time.monotonic() < deadline and daemon.poll() is None:
                try:
                    version = docker('version', '--format', '{{json .Server}}', timeout=15)
                except subprocess.TimeoutExpired:
                    continue
                if version.returncode == 0:
                    assert json.loads(receipt('version.json', version))['ApiVersion'] == '1.48'
                    break
                if 'startup failed:' in (work / 'daemon.stderr.log').read_text(encoding='utf-8', errors='replace'):
                    break
                time.sleep(1)
            if version is None:
                raise RuntimeError('no reply from the dedicated Docker pipe')
            if version.returncode != 0:
                receipt('version.json', version)
            runtime = json.loads((work / 'version.json').read_text(encoding='utf-8').splitlines()[1])
            with open('\\\\.\\pipe\\' + name, 'r+b', buffering=0) as pipe:
                pipe.write(b'HEAD /_ping HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n')
                headers = pipe.read(8192)
            (work / 'ping.txt').write_bytes(headers)
            if b'Builder-Version: 2\r\n' not in headers:
                raise AssertionError(f'BuildKit builder was not advertised: {headers!r}')
            receipt('buildx-version.log', docker('buildx', 'version'))
            placement, = (work / 'home').glob('iso-bld-*')
            probe = result([*chrix, '--internal-app', 'live', 'exec', placement.name, '--id', 'g6-builder-receipt',
                            '--timeout', '30', '--', '/usr/bin/env', 'GODEBUG=cpu.all=off',
                            '/usr/bin/chrix-buildkit-bridge', 'probe'], 40)
            receipt('builder.json', probe)
            worker = json.loads((work / 'builder.json').read_text(encoding='utf-8').splitlines()[1])

            context = work / 'context'
            (context / 'marker').write_bytes(MARKER)
            (context / 'Dockerfile').write_bytes(DOCKERFILE)
            try:
                session = build_and_inspect(False)
            except (RuntimeError, AssertionError, subprocess.TimeoutExpired, OSError) as error:
                failure = error
                print('session build failed', error, flush=True)
            if args.negative and failure is None:
                (context / 'Dockerfile').write_bytes(b'FROM scratch\nCOPY absent /absent\n')
                invalid = docker('build', '-t', 'chrix-build-proof:failed', str(context), timeout=150)
                if invalid.returncode == 0:
                    raise AssertionError('missing COPY unexpectedly succeeded')
                (work / 'negative.log').write_text(invalid.stdout + invalid.stderr, encoding='utf-8')
                receipt('negative-inspect.log', docker('image', 'inspect', 'chrix-build-proof:failed'), 1)
                print('PASS failed COPY leaves the tag absent', flush=True)
            (context / 'Dockerfile').write_bytes(DOCKERFILE)
            try:
                legacy = build_and_inspect(True)
            except (RuntimeError, AssertionError, subprocess.TimeoutExpired, OSError) as error:
                if failure is None:
                    failure = error
                print('legacy build failed', error, flush=True)
            if failure is not None:
                raise failure
    except Exception as exc:
        if failure is None:
            failure = exc
    finally:
        stop.set()
        monitor.join(timeout=5)
        if daemon is not None:
            if daemon.poll() is None:
                daemon.send_signal(signal.CTRL_BREAK_EVENT)
                try:
                    daemon.wait(35)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(8)
            print('daemon exit', daemon.returncode, flush=True)
        cleanup = stop_owned()
        if cleanup['errors'] and failure is None:
            failure = RuntimeError('guest cleanup failed: ' + '; '.join(cleanup['errors']))

    if failure is not None:
        write_json(work / 'failure.json', {
            'schema': 1, 'result': 'FAIL', 'error': f'{type(failure).__name__}: {failure}',
            'work': str(work),
        })
        raise failure
    if not session or not legacy:
        raise RuntimeError('both Buildx and legacy routes must complete')
    if session['configDigest'] != legacy['configDigest'] or session['manifestDigest'] != legacy['manifestDigest']:
        raise AssertionError('Buildx and legacy produced different image identities')
    cli_versions = {
        'docker': subprocess.check_output([str(docker_exe), '--version'], text=True, timeout=10).strip(),
        'buildx': subprocess.check_output([str(buildx_exe), 'version'], text=True, timeout=10).splitlines()[0],
    }
    evidence = {}
    for relative in (
        'fixture.json', 'verify.json', 'version.json', 'builder.json', 'ping.txt', 'buildx-version.log',
        'session-build.log', 'session-inspect.json', 'session-digest.log', 'session-save.log', 'session-saved.tar',
        'legacy-build.log', 'legacy-inspect.json', 'legacy-digest.log', 'legacy-save.log', 'legacy-saved.tar',
        'cleanup.log', 'cleanup-state.json',
    ):
        if (work / relative).is_file():
            evidence[relative] = sha256(work / relative)
    if args.negative and (work / 'negative.log').is_file():
        evidence['negative.log'] = sha256(work / 'negative.log')
        evidence['negative-inspect.log'] = sha256(work / 'negative-inspect.log')
    for path in sorted((work / 'machine-environments').glob('*.json')):
        evidence[path.relative_to(work).as_posix()] = sha256(path)
    write_json(work / 'receipt.json', {
        'schema': 1, 'result': 'PASS', 'work': str(work), 'bundle': str(bundle),
        'fixture': str(fixture_source), 'testedRoutes': ['session', 'legacy'],
        'inputs': {
            'fixtureSourceSha256': sha256(fixture_source),
            'bundleAssets': {rel: sha256(bundle / rel) for rel in (
                *launcher, 'chrix-owner.exe', 'chrix-job.dll',
                'worker/chrix-net.exe', 'worker/Chrix.Worker.exe', 'worker/Chrix.Worker.dll',
                'worker/Chrix.Worker.runtimeconfig.json', 'worker/chrix-device-shim.dll')},
            'cliAssets': {'docker.exe': sha256(docker_exe), 'docker-buildx.exe': sha256(buildx_exe)},
            'cliVersions': cli_versions,
        },
        'runtime': runtime, 'worker': worker,
        'routes': {'session': session, 'legacy': legacy},
        'cleanup': cleanup,
        'daemonExit': daemon.returncode,
        'evidenceSha256': evidence,
    })
    print('PASS session+legacy', session['configDigest'], session['manifestDigest'], flush=True)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, required=True, help='Chrix daemon/worker bundle directory')
    parser.add_argument('--fixture', type=Path, required=True, help='isolated builder fixture JSON')
    parser.add_argument('--cli-dir', type=Path, required=True, help='directory with stock docker.exe and docker-buildx.exe')
    parser.add_argument('--work', type=Path, help='fresh empty run directory (default: unique temp directory)')
    parser.add_argument('--seconds', type=int, default=510)
    parser.add_argument('--cpus', type=int, choices=[1, 2])
    parser.add_argument('--negative', action='store_true', help='also require a missing-COPY build to fail without a tag')
    parser.add_argument('--keep-disks', action='store_true', help='retain stopped guest disks instead of reclaiming them')
    args = parser.parse_args(argv)
    try:
        return build(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    except Exception as exc:
        print(f'FAIL: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
