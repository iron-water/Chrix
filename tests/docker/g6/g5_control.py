#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""G5 Docker Engine control driver for the unchanged Testcontainers Go modules.

Provisions a disposable G5 engine machine from the G5 fixture and release bundle
named in `g5/fixed-options.json`, loads the same pinned OCI images used by the
G6 isolated suite, and runs the stock Postgres/Redis module test binaries over
the private `chrix-engine-probe-*` pipe. All state stays in an isolated work
directory; the system Docker context and default pipe are never used.

Exit codes: 0 pass, 1 failed check, 2 missing inputs or usage error.
"""
import argparse
import gzip
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run as R  # noqa: E402  (shared helpers: env, receipts, wrapped test runner)

MODULES = {
    'postgres': {'pattern': 'TestPostgres/Postgres', 'pass': '--- PASS: TestPostgres'},
    'redis': {'pattern': 'TestIntegrationSetGet', 'pass': '--- PASS: TestIntegrationSetGet'},
}
LOAD_TAGS = {
    'busybox': 'busybox:1.38.0',
    'postgres': 'postgres:15.2-alpine',
    'redis': 'redis:7',
    'ryuk': 'testcontainers/ryuk:0.13.0',
}


def parse_options(path, repo_root):
    tokens = json.loads(Path(path).read_text(encoding='utf-8'))
    values = {}
    i = 0
    while i < len(tokens):
        key = tokens[i]
        if key not in ('--bundle', '--fixture', '--manifest-sha256', '--provenance-sha256') or i + 1 >= len(tokens):
            raise RuntimeError(f'unsupported fixed-options token: {key}')
        value = tokens[i + 1]
        i += 2
        if key in ('--bundle', '--fixture'):
            candidate = Path(value)
            if not candidate.is_absolute():
                candidate = repo_root / candidate
            values[key[2:]] = candidate.resolve()
        else:
            values[key[2:].replace('-', '_')] = value
    for required in ('bundle', 'fixture', 'manifest_sha256', 'provenance_sha256'):
        if required not in values:
            raise RuntimeError(f'fixed-options missing {required}')
    return values


def classic_archive(oci_path, output, tag, decompress):
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(oci_path, 'r:') as source:
        index = json.load(source.extractfile('index.json'))
        desc = index['manifests'][0]
        manifest = json.load(source.extractfile('blobs/sha256/' + desc['digest'].split(':')[1]))
        config_digest = manifest['config']['digest']
        layers = [layer['digest'] for layer in manifest['layers']]
    if not decompress:
        shutil.copyfile(oci_path, output)
        entry = [{'Config': 'blobs/sha256/' + config_digest.split(':')[1], 'RepoTags': [tag],
                  'Layers': ['blobs/sha256/' + digest.split(':')[1] for digest in layers]}]
        data = json.dumps(entry, separators=(',', ':')).encode()
        with tarfile.open(output, 'a') as target:
            info = tarfile.TarInfo('manifest.json')
            info.size = len(data)
            target.addfile(info, io.BytesIO(data))
        return output
    with tarfile.open(oci_path, 'r:') as source, tarfile.open(output, 'w', format=tarfile.PAX_FORMAT) as target:
        config_bytes = source.extractfile('blobs/sha256/' + config_digest.split(':')[1]).read()
        info = tarfile.TarInfo('config.json')
        info.size = len(config_bytes)
        target.addfile(info, io.BytesIO(config_bytes))
        layer_paths = []
        for position, digest in enumerate(layers):
            raw = source.extractfile('blobs/sha256/' + digest.split(':')[1]).read()
            if raw[:2] == b'\x1f\x8b':
                raw = gzip.decompress(raw)
            name = f'layers/{position}/layer.tar'
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            target.addfile(info, io.BytesIO(raw))
            layer_paths.append(name)
        entry = [{'Config': 'config.json', 'RepoTags': [tag], 'Layers': layer_paths}]
        data = json.dumps(entry, separators=(',', ':')).encode()
        info = tarfile.TarInfo('manifest.json')
        info.size = len(data)
        target.addfile(info, io.BytesIO(data))
    return output


def docker_cli(docker_exe, endpoint, config_dir, base_env, work, args, *, api='1.48', timeout=180):
    env = dict(base_env)
    env.update(DOCKER_HOST=endpoint, DOCKER_CONFIG=str(config_dir))
    if api:
        env['DOCKER_API_VERSION'] = api
    return subprocess.run([str(docker_exe), '--host', endpoint, *map(str, args)], cwd=work, env=env,
                          capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)


def load_images(assets, docker, endpoint, config_dir, base_env, work, receipt):
    loaded = {}
    for name, tag in LOAD_TAGS.items():
        source = assets / 'images' / f'{name}-amd64.oci.tar'
        output = work / 'images' / f'{name}.docker.tar'
        entry = {}
        for decompress in (False, True):
            classic_archive(source, output, tag, decompress)
            result = docker_cli(docker, endpoint, config_dir, base_env, work, ['load', '--input', output], timeout=300)
            entry['loadMethod'] = 'uncompressed' if decompress else 'oci-appended'
            if result.returncode == 0:
                break
            entry['loadError'] = (result.stdout + result.stderr).strip()[-600:]
        output.unlink(missing_ok=True)
        R.require(result.returncode == 0, f'G5 docker load {name} failed: {entry.get("loadError", "")}')
        inspect = docker_cli(docker, endpoint, config_dir, base_env, work, ['image', 'inspect', tag, '--format', '{{json .}}'], timeout=60)
        R.require(inspect.returncode == 0, f'G5 image inspect {tag} failed: {inspect.stderr.strip()}')
        doc = json.loads(inspect.stdout)
        entry.update(tag=tag, imageId=doc.get('Id', ''),
                     matchesPin=doc.get('Id') == R.IMAGES[name]['configDigest'])
        R.require(entry['matchesPin'], f'G5 {tag} image id {entry["imageId"]} differs from pinned config digest')
        loaded[name] = entry
    receipt['images'] = loaded
    return loaded


class ContainerPoller(threading.Thread):
    """Capture workload container state/logs while a stock test is running."""

    def __init__(self, docker, endpoint, config_dir, base_env, work):
        super().__init__(daemon=True)
        self.args = (docker, endpoint, config_dir, base_env, work)
        self.stop = threading.Event()
        self.capture = {}
        self.errors = []

    def run(self):
        while not self.stop.wait(0.7):
            docker, endpoint, config_dir, base_env, work = self.args
            try:
                ps = docker_cli(docker, endpoint, config_dir, base_env, work,
                                ['ps', '-a', '-q', '--no-trunc', '--filter', 'label=org.testcontainers=true'], timeout=30)
                for cid in ps.stdout.split():
                    ins = docker_cli(docker, endpoint, config_dir, base_env, work, ['inspect', cid], timeout=20)
                    if ins.returncode != 0:
                        continue
                    doc = json.loads(ins.stdout)[0]
                    labels = (doc.get('Config') or {}).get('Labels') or {}
                    if labels.get('org.testcontainers.ryuk') == 'true':
                        continue
                    record = self.capture.setdefault(cid, {'id': cid, 'samples': 0})
                    record['samples'] += 1
                    record['name'] = (doc.get('Name') or '').lstrip('/')
                    record['state'] = doc.get('State')
                    logs = docker_cli(docker, endpoint, config_dir, base_env, work, ['logs', cid], timeout=20)
                    if logs.returncode == 0:
                        record['logsStdout'] = logs.stdout[-4000:]
                        record['logsStderr'] = logs.stderr[-3000:]
            except Exception as error:
                self.errors.append(f'{type(error).__name__}: {error}')



def collect_containers(docker, endpoint, config_dir, base_env, work):
    ps = docker_cli(docker, endpoint, config_dir, base_env, work,
                    ['ps', '-a', '-q', '--no-trunc', '--filter', 'label=org.testcontainers=true'], timeout=45)
    rows = []
    for cid in ps.stdout.split():
        ins = docker_cli(docker, endpoint, config_dir, base_env, work, ['inspect', cid], timeout=45)
        logs = docker_cli(docker, endpoint, config_dir, base_env, work, ['logs', cid], timeout=45)
        row = {'id': cid, 'inspectExit': ins.returncode, 'logsExit': logs.returncode,
               'logsStdout': logs.stdout[-3000:], 'logsStderr': logs.stderr[-2500:]}
        if ins.returncode == 0:
            try:
                doc = json.loads(ins.stdout)[0]
                row.update(name=doc.get('Name'), state=(doc.get('State') or {}).get('Status'),
                           exitCode=(doc.get('State') or {}).get('ExitCode'),
                           error=(doc.get('State') or {}).get('Error'),
                           labels=(doc.get('Config') or {}).get('Labels') or {},
                           image=(doc.get('Config') or {}).get('Image'))
            except (ValueError, IndexError):
                pass
        rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', type=Path, required=True, help='prepared g6-tests directory')
    parser.add_argument('--options', type=Path, required=True, help='g5/fixed-options.json')
    parser.add_argument('--work', type=Path, help='fresh isolated run directory')
    parser.add_argument('--modules', default='postgres,redis')
    parser.add_argument('--kernel', type=Path, help='optional kernel override matching the fixture provenance pin')
    parser.add_argument('--ready-timeout', type=int, default=300)
    parser.add_argument('--test-timeout', type=int, default=900)
    parser.add_argument('--keep-work', action='store_true', help='keep home/cache disks after the run')
    args = parser.parse_args()
    args.assets = args.assets.resolve()
    options_path = args.options.resolve()
    args.modules = [module.strip() for module in args.modules.split(',') if module.strip()]
    R.require(all(module in MODULES for module in args.modules), f'unknown module in {args.modules}')
    repo_root = options_path.parent.parents[2] if len(options_path.parent.parents) > 2 else Path.cwd()
    opts = parse_options(options_path, repo_root)
    bundle, fixture = opts['bundle'], opts['fixture']
    manifest, provenance = fixture / 'manifest.json', fixture / 'engine-provenance.json'
    R.require((bundle / 'chrix.exe').is_file(), f'missing G5 release launcher {bundle / "chrix.exe"}')
    R.require((bundle / 'worker').is_dir() and (bundle / 'sdk/python/chrix.py').is_file(), 'G5 release bundle is incomplete')
    R.require((fixture / 'engine-overlay.ext4').is_file(), 'G5 fixture assets missing')
    R.require(R.sha256(manifest) == opts['manifest_sha256'] and R.sha256(provenance) == opts['provenance_sha256'],
              'G5 fixture manifest/provenance differs from fixed-options pins')
    R.verify_assets(args.assets)
    kernel = (args.kernel.resolve() if args.kernel else (bundle / 'x64/chrix-kernel.dll'))
    R.require(kernel.is_file() and R.sha256(kernel) == json.loads(provenance.read_text(encoding='utf-8'))['kernelSha256'],
              'G5 bundle kernel differs from fixture provenance')
    work = args.work.resolve() if args.work else Path(R.tempfile.mkdtemp(prefix='g5tc-'))
    R.require(not work.exists() or not any(work.iterdir()), f'work directory must be fresh: {work}')
    work.mkdir(parents=True, exist_ok=True)
    for name in ('home', 'stage', 'cache', 'mount', 'temp', 'docker-config', 'user-home'):
        (work / name).mkdir(exist_ok=True)
    token = uuid.uuid4().hex
    name = 'g5tc-' + token[:8]
    pipe = 'chrix-engine-probe-rpc-' + token
    endpoint = 'npipe:////./pipe/chrix-engine-probe-' + token
    base_env = R.clean_env()
    env = dict(base_env)
    env.update(CHRIX_HOME=str(work / 'home'), CHRIX_PIPE=pipe, CHRIX_RUNTIME=str(bundle / 'worker'),
               CHRIX_STAGE_ROOT=str(work / 'stage'), CHRIX_SHARED_CACHE=str(work / 'cache'),
               CHRIX_MOUNT_ROOT=str(work / 'mount'), CHRIX_CACHE_PIPE='chrix-g5-empty-' + token,
               CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_NO_WARM_POOL='1', CHRIX_VERIFY_STRICT='1',
               CHRIX_JITCACHE_DIR=str(work / 'cache'), CHRIX_NO_LARGE_PAGES='1',
               TEMP=str(work / 'temp'), TMP=str(work / 'temp'), PYTHONDONTWRITEBYTECODE='1',
               DOTNET_EnableDiagnostics='0', DOCKER_CONFIG=str(work / 'docker-config'))
    receipt = {'schema': 1, 'mode': 'engine-g5-control', 'startedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
               'work': str(work), 'endpoint': endpoint, 'options': str(options_path),
               'fixture': str(fixture), 'manifestSha256': opts['manifest_sha256'],
               'provenanceSha256': opts['provenance_sha256'], 'bundle': str(bundle), 'kernel': str(kernel),
               'inputsSha256': R.sha256(HERE / 'inputs.json'), 'modules': args.modules}
    chrix = str(bundle / 'chrix.exe')
    profile_path = work / 'engine-profile.json'
    profile = {'name': name, 'manifest': str(manifest), 'manifestSha256': opts['manifest_sha256'],
               'provenance': str(provenance), 'provenanceSha256': opts['provenance_sha256'],
               'kernel': str(kernel), 'ramMiB': 1024, 'cpus': 2,
               'ports': [{'protocol': 'tcp', 'hostPort': 0}, {'protocol': 'udp', 'hostPort': 0}], 'shares': []}
    R.write_json(profile_path, profile)
    daemon = None
    client = None
    instance = None
    docker = args.assets / 'clients/docker.exe'
    try:
        R.log(f'provisioning disposable G5 engine machine {name}')
        provision = subprocess.run([chrix, 'engine', 'provision', str(profile_path), '--confirm'], cwd=work, env=env,
                                   capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=150)
        R.require(provision.returncode == 0, f'engine provision failed: {(provision.stdout + provision.stderr)[-1000:]}')
        receipt['provision'] = json.loads(provision.stdout)
        instance = receipt['provision']['instanceId']
        R.log(f'starting private G5 engine daemon (pipe {pipe})')
        stdout_handle = (work / 'daemon.stdout.log').open('wb')
        stderr_handle = (work / 'daemon.stderr.log').open('wb')
        daemon = subprocess.Popen([chrix, 'daemon', '--pipe', pipe, '--docker-engine', name], cwd=work, env=env,
                                  stdout=stdout_handle, stderr=stderr_handle, creationflags=0x00000200)
        sys.path.insert(0, str(bundle / 'sdk/python'))
        from chrix import MachineClient
        client = MachineClient.connect(pipe, connect_timeout=15)
        receipt['capabilities'] = sorted(client.capabilities)
        R.log('starting machine')
        state = client.machine_start(name, expected_id=instance, timeout=180)
        receipt['machine'] = state
        # The G5 guest dockerd listens on /run/chrix-docker/docker.sock. Provide
        # the conventional /var/run/docker.sock path inside the disposable guest
        # so Testcontainers' Ryuk bind source resolves to the real socket; the
        # EnginePolicy reserved-path rule forbids binding /run/chrix-docker from
        # the client side.
        code, out, err = client.exec_run(
            name, ['/bin/sh', '-c', 'if [ ! -S /var/run/docker.sock ]; then ln -s /run/chrix-docker/docker.sock /var/run/docker.sock; fi; ls -l /var/run/docker.sock'],
            expected_id=instance, capture_stdout=True, capture_stderr=True, timeout=35, timeout_ms=25000)
        receipt['guestSocket'] = {'exit': code, 'output': (out + err).decode('utf-8', 'replace').strip()[:400]}
        R.require(code == 0, f'guest docker socket preparation failed: {receipt["guestSocket"]["output"]}')
        deadline = time.monotonic() + args.ready_timeout
        visible = None
        while time.monotonic() < deadline and daemon.poll() is None:
            try:
                visible = client.call('docker.endpoints', {}, timeout=5)
            except Exception:
                visible = None
            if visible == {'endpoints': [{'mode': 'engine', 'contextName': 'chrix-engine', 'endpoint': endpoint}]}:
                break
            time.sleep(1)
        else:
            raise RuntimeError('engine endpoint never became available: ' + (work / 'daemon.stderr.log').read_text(encoding='utf-8', errors='replace')[-1500:])
        receipt['dockerEndpoints'] = visible
        version = docker_cli(docker, endpoint, work / 'docker-config', base_env, work, ['version', '--format', '{{json .}}'], timeout=45)
        R.require(version.returncode == 0, f'G5 docker version failed: {(version.stdout + version.stderr)[-800:]}')
        vdoc = json.loads(version.stdout)
        receipt['server'] = {key: vdoc.get('Server', {}).get(key) for key in ('Version', 'ApiVersion', 'MinAPIVersion', 'Os', 'Arch')}
        R.log('G5 engine endpoint ready: ' + json.dumps(receipt['server']))
        load_images(args.assets, docker, endpoint, work / 'docker-config', base_env, work, receipt)
        R.log('G5 images loaded and inspected')
        child_env = R.test_child_env(endpoint, work / 'docker-config', work / 'user-home', work / 'temp')
        receipt['testcontainers'] = {}
        for module in args.modules:
            spec = MODULES[module]
            log_path = work / f'{module}.test.log'
            R.log(f'running stock Testcontainers {module} module test on G5 engine')
            poller = ContainerPoller(docker, endpoint, work / 'docker-config', base_env, work)
            poller.start()
            try:
                code, elapsed = R.run_wrapped(args.assets / 'bin' / f'{module}.test.exe',
                                              ['-test.v', f'-test.run={spec["pattern"]}', f'-test.timeout={args.test_timeout}s'],
                                              child_env, log_path, args.test_timeout + 60, work)
            finally:
                poller.stop.set()
                poller.join(timeout=10)
            output = log_path.read_text(encoding='utf-8', errors='replace')
            passed = code == 0 and spec['pass'] in output and '--- FAIL' not in output
            receipt['testcontainers'][module] = {'exitCode': code, 'passed': passed, 'elapsedSeconds': round(elapsed, 2),
                                                 'log': str(log_path), 'tail': output[-500:],
                                                 'captured': list(poller.capture.values())}
            if not passed:
                receipt['testcontainers'][module]['containers'] = collect_containers(
                    docker, endpoint, work / 'docker-config', base_env, work)
            R.require(passed, f'G5 {module} module test failed (exit {code}): {output[-1500:]}')
            R.log(f'{module}: PASS on G5 engine in {elapsed:.1f}s')
        receipt['result'] = 'PASS'
    except Exception as error:
        import traceback
        receipt['result'] = 'FAIL'
        receipt['error'] = f'{type(error).__name__}: {error}'
        receipt['traceback'] = traceback.format_exc()[-2000:]
        try:
            receipt['daemonStderrTail'] = (work / 'daemon.stderr.log').read_text(encoding='utf-8', errors='replace')[-2500:]
        except OSError:
            pass
        R.log(f'FAILED: {receipt["error"]}')
    finally:
        if client is not None:
            try:
                receipt['machineCleanup'] = client.machine_stop(name, expected_id=instance, timeout=120)
            except Exception as error:
                receipt['machineCleanup'] = f'{type(error).__name__}: {error}'
            try:
                client.close()
            except Exception:
                pass
        R.stop_daemon(daemon, receipt)
        receipt['finishedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        R.write_json(work / 'receipt.json', receipt)
        if not args.keep_work:
            for part in ('home', 'stage', 'cache', 'mount', 'temp', 'images'):
                target = work / part
                if target.exists():
                    shutil.rmtree(target, ignore_errors=True)
        R.log(f'receipt: {work / "receipt.json"}')
    if receipt['result'] != 'PASS':
        return 1
    print(json.dumps({'result': 'PASS', 'mode': 'engine-g5-control', 'work': str(work), 'endpoint': endpoint,
                      'modules': args.modules}, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except RuntimeError as error:
        print(f'G5 control failed: {error}', file=sys.stderr)
        sys.exit(1)
