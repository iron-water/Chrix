#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""G6 isolated Docker acceptance runner: stock Testcontainers Postgres/Redis/Ryuk and Compose.

Every run creates its own CHRIX_HOME, DOCKER_CONFIG, pipe suffix and derived
offline fixture.  The system Docker context and host daemon are never used.
Exit codes: 0 pass, 1 failed check, 2 missing inputs or usage error, 77 blocked
(endpoint not ready / not the isolated backend).
"""
import argparse
import ctypes
from ctypes import wintypes
import csv
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid

HERE = Path(__file__).resolve().parent
PIN = json.loads((HERE / 'inputs.json').read_text(encoding='utf-8'))
TC = PIN['testcontainers']
IMAGES = PIN['images']
COMPOSE_FILE = HERE / 'compose.yaml'
DROP_PREFIXES = ('CHRIX_', 'DOCKER_', 'BUILDKIT_', 'TESTCONTAINERS_', 'RYUK_')
DROP_NAMES = {'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'COMPOSE_PROJECT_NAME', 'COMPOSE_FILE', 'COMPOSE_PROFILES', 'CONTAINER_HOST'}
CREATE_NEW_PROCESS_GROUP = 0x00000200
CTRL_BREAK_EVENT = 1


def log(message):
    print(f'[g6] {message}', flush=True)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha256(path):
    import hashlib
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_json(path, value):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + '.part')
    tmp.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    tmp.replace(path)


def clean_env():
    return {k: v for k, v in os.environ.items()
            if not k.upper().startswith(DROP_PREFIXES) and k.upper() not in DROP_NAMES}


def current_sid():
    out = subprocess.check_output(['whoami', '/user', '/fo', 'csv', '/nh'], text=True, encoding='utf-8', errors='replace')
    return next(csv.reader([out.strip().splitlines()[0]]))[1]


class DockerHttp:
    """Minimal HTTP/1.1 over the isolated Docker message-mode Windows pipe."""

    def __init__(self, endpoint):
        require(endpoint.startswith('npipe:////./pipe/'), 'expected an explicit local npipe endpoint')
        self.pipe = '\\\\.\\pipe\\' + endpoint[len('npipe:////./pipe/'):]

    def request(self, method, path, body=None, headers=None, timeout_ms=60000):
        payload = b'' if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode('utf-8'))
        lines = [f'{method} {path} HTTP/1.1', 'Host: docker', 'Connection: close',
                 'Accept: application/json, application/vnd.docker.raw-stream', f'Content-Length: {len(payload)}']
        for key, value in (headers or {}).items():
            lines.append(f'{key}: {value}')
        raw = ('\r\n'.join(lines) + '\r\n\r\n').encode('ascii') + payload
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                         wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel32.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        kernel32.WriteFile.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel32.CreateFileW(self.pipe, 0xC0000000, 0, None, 3, 0, None)
        if handle in (None, 0, wintypes.HANDLE(-1).value):
            raise OSError(ctypes.get_last_error(), f'cannot open {self.pipe}')
        try:
            sent = 0
            while sent < len(raw):
                chunk = raw[sent:sent + 65536]
                block = ctypes.create_string_buffer(chunk, len(chunk))
                written = wintypes.DWORD()
                if not kernel32.WriteFile(handle, block, len(chunk), ctypes.byref(written), None):
                    raise OSError(ctypes.get_last_error(), 'pipe write failed')
                require(written.value > 0, 'zero-byte pipe write')
                sent += written.value
            response = bytearray()
            buffer = ctypes.create_string_buffer(1 << 20)
            while True:
                got = wintypes.DWORD()
                ok = kernel32.ReadFile(handle, buffer, len(buffer), ctypes.byref(got), None)
                if got.value:
                    response.extend(buffer.raw[:got.value])
                if not ok:
                    error = ctypes.get_last_error()
                    if error in (109, 232, 233):  # broken pipe / no data / pipe closing
                        break
                    if error == 234 and got.value:  # more data in this message
                        continue
                    raise OSError(error, 'pipe read failed')
                if got.value == 0:
                    break
        finally:
            kernel32.CloseHandle(handle)
        head, sep, body = bytes(response).partition(b'\r\n\r\n')
        require(sep, 'incomplete HTTP response from isolated pipe')
        status_line, *header_lines = head.split(b'\r\n')
        status = int(status_line.split()[1])
        parsed = {}
        for line in header_lines:
            key, _, value = line.partition(b':')
            parsed[key.decode('latin1').strip().lower()] = value.decode('latin1').strip()
        if parsed.get('transfer-encoding', '').lower() == 'chunked':
            decoded = bytearray()
            rest = body
            while rest:
                size_line, _, rest = rest.partition(b'\r\n')
                size = int(size_line.split(b';')[0], 16)
                if size == 0:
                    break
                decoded.extend(rest[:size])
                rest = rest[size + 2:]
            body = bytes(decoded)
        elif 'content-length' in parsed:
            body = body[:int(parsed['content-length'])]
        return status, parsed, body

    def json(self, method, path, body=None, expect=200):
        status, headers, raw = self.request(method, path, body)
        require(status == expect, f'{method} {path} returned {status}, expected {expect}: {raw[:400]!r}')
        return json.loads(raw) if raw else None


class DockerCli:
    def __init__(self, exe, endpoint, config_dir, base_env, cwd):
        self.exe = str(exe)
        self.endpoint = endpoint
        self.config_dir = str(config_dir)
        self.base_env = base_env
        self.cwd = str(cwd)

    def env(self, api_version='1.48'):
        env = dict(self.base_env)
        env.update(DOCKER_HOST=self.endpoint, DOCKER_CONFIG=self.config_dir)
        if api_version:
            env['DOCKER_API_VERSION'] = api_version
        return env

    def run(self, args, *, api_version='1.48', timeout=180, check=False):
        command = [self.exe, '--host', self.endpoint, *map(str, args)]
        result = subprocess.run(command, cwd=self.cwd, env=self.env(api_version), capture_output=True, text=True,
                                encoding='utf-8', errors='replace', timeout=timeout)
        if check and result.returncode != 0:
            raise RuntimeError(f'docker {" ".join(map(str, args))} failed ({result.returncode}): {result.stderr.strip()}')
        return result


def compose_run(compose, docker_env, project, compose_file, args, timeout=240):
    env = dict(docker_env)
    env.update(COMPOSE_ANSI='never', COMPOSE_PROGRESS='plain')
    command = [str(compose), '-p', project, '-f', str(compose_file), *map(str, args)]
    return subprocess.run(command, env=env, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)


def verify_assets(assets):
    required = [assets / 'clients' / 'docker.exe', assets / 'clients' / 'docker-compose.exe',
                assets / 'bin' / 'postgres.test.exe', assets / 'bin' / 'redis.test.exe', assets / 'bin' / 'witness.exe']
    for name in IMAGES:
        required.append(assets / 'images' / f'{name}-amd64.oci.tar')
    for path in required:
        require(path.is_file(), f'missing prepared input {path}')
    images_receipt = json.loads((assets / 'prepared-images.json').read_text(encoding='utf-8'))['images']
    for name, pin in IMAGES.items():
        archive = assets / 'images' / f'{name}-amd64.oci.tar'
        require(images_receipt[name]['archiveSha256'] == sha256(archive), f'{name} archive digest differs from prepared receipt')
        require(images_receipt[name]['manifestDigest'] == pin['manifestDigest'], f'{name} manifest pin differs from inputs.json')
    tests = json.loads((assets / 'go-tests.json').read_text(encoding='utf-8'))
    require(tests['inputsSha256'] == sha256(HERE / 'inputs.json'), 'Go suite was built from different inputs.json')
    for module in ('postgres', 'redis'):
        require(tests['binaries'][module] == sha256(assets / 'bin' / f'{module}.test.exe'), f'{module} test binary digest mismatch')
    require(tests.get('witness') == sha256(assets / 'bin' / 'witness.exe'), 'Ryuk witness digest mismatch')
    clients = json.loads((assets / 'prepared-clients.json').read_text(encoding='utf-8'))['clients']
    require(clients['docker.exe']['sha256'] == sha256(assets / 'clients' / 'docker.exe'), 'docker.exe digest mismatch')
    require(clients['docker-compose.exe']['sha256'] == sha256(assets / 'clients' / 'docker-compose.exe'), 'docker-compose.exe digest mismatch')


def derive_fixture(base, output, suffix, cpus=None):
    data = json.loads(Path(base).read_text(encoding='utf-8'))
    kernel = Path(data['kernel'])
    with kernel.open('rb') as source:
        require(os.fstat(source.fileno()).st_nlink == 1,
                f'RuntimeOwner requires a single-link kernel file. Copy the pinned DLL into the fixture: {kernel}')
    overrides = {'pipeSuffix': suffix, 'ryukImages': [IMAGES['ryuk']['manifestDigest']],
                 'templateImages': [IMAGES['postgres']['manifestDigest']],
                 'registries': [], 'registryRedirectHosts': []}
    replaced = {key.casefold() for key in overrides} | {'ports'}
    config = {key: value for key, value in data.items() if key.casefold() not in replaced}
    ports = next((value for key, value in data.items() if key.casefold() == 'ports'), None) or []
    dynamic_tcp = {'hostPort': 0, 'protocol': 'tcp'}
    if dynamic_tcp not in ports:
        ports = [*ports, dynamic_tcp]
    config.update(overrides, ports=ports)
    if cpus is not None:
        config['cpus'] = cpus
    write_json(output, config)
    return config


def wait_endpoint(docker, daemon, daemon_log, timeout):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            raise RuntimeError('daemon exited before endpoint became ready: ' + Path(daemon_log).read_text(encoding='utf-8', errors='replace')[-2000:])
        try:
            tail = Path(daemon_log).read_text(encoding='utf-8', errors='replace')[-1500:]
        except OSError:
            tail = ''
        if 'startup failed:' in tail:
            raise RuntimeError('isolated daemon startup failed: ' + tail[-800:])
        try:
            result = docker.run(['version', '--format', '{{json .Server}}'], api_version=None, timeout=20)
        except subprocess.TimeoutExpired:
            last = 'timeout'
            time.sleep(1)
            continue
        if result.returncode == 0:
            server = json.loads(result.stdout)
            if (server.get('Platform') or {}).get('Name') == 'Chrix isolated':
                return server
            raise RuntimeError(f'endpoint does not identify the isolated backend: {server}')
        last = result.stderr.strip()
        time.sleep(1)
    raise RuntimeError(f'isolated endpoint not ready within {timeout}s: {last}')


def load_images(docker, assets, receipt):
    loaded = {}
    for name in ('busybox', 'postgres', 'redis', 'ryuk'):
        pin = IMAGES[name]
        archive = assets / 'images' / f'{name}-amd64.oci.tar'
        result = docker.run(['load', '--input', str(archive)], timeout=300)
        require(result.returncode == 0, f'docker load {name} failed: {result.stderr.strip()}')
        reference = f"docker.io/{pin['repository']}@{pin['manifestDigest']}"
        inspect = docker.run(['image', 'inspect', reference, '--format', '{{json .}}'], timeout=60)
        require(inspect.returncode == 0, f'image inspect {reference} failed: {inspect.stderr.strip()}')
        doc = json.loads(inspect.stdout)
        require(doc.get('Id') == pin['configDigest'], f'{name} image id differs from pinned config digest')
        require(doc.get('Os') == 'linux' and doc.get('Architecture') == 'amd64', f'{name} image platform mismatch')
        display = pin['repository'].removeprefix('library/') + '@' + pin['manifestDigest']
        require(display in (doc.get('RepoDigests') or []), f'{name} RepoDigests missing {display}: {doc.get("RepoDigests")}')
        loaded[name] = {'manifestDigest': pin['manifestDigest'], 'configDigest': pin['configDigest'], 'load': result.stdout.strip()[-400:]}
    receipt['images'] = loaded
    return loaded


def summarize_container(doc):
    labels = ((doc.get('Config') or {}).get('Labels') or {})
    state = doc.get('State') or {}
    ports = ((doc.get('NetworkSettings') or {}).get('Ports') or {})
    mapped = {}
    for key, bindings in ports.items():
        if bindings:
            mapped[key] = [{'HostIp': item.get('HostIp', ''), 'HostPort': item.get('HostPort', '')} for item in bindings]
    return {'id': doc.get('Id'), 'name': (doc.get('Name') or '').lstrip('/'), 'image': doc.get('Image'),
            'state': state.get('Status'), 'running': bool(state.get('Running')),
            'labels': {k: v for k, v in labels.items() if k.startswith(('org.testcontainers', 'g6.', 'com.docker.compose', 'chrix.'))},
            'placement': (doc.get('Chrix') or {}).get('Placement'), 'ports': mapped}


def list_containers(http):
    return http.json('GET', '/containers/json?all=1')


def inspect_container(http, cid):
    status, _, raw = http.request('GET', f'/containers/{cid}/json')
    if status == 404:
        return None
    require(status == 200, f'inspect {cid} returned {status}: {raw[:300]!r}')
    return json.loads(raw)


class Poller(threading.Thread):
    def __init__(self, http, stop):
        super().__init__(daemon=True)
        self.http = http
        self.stop = stop
        self.records = {}
        self.errors = []

    def run(self):
        while not self.stop.wait(0.5):
            try:
                for summary in list_containers(self.http):
                    labels = summary.get('Labels') or {}
                    if labels.get('org.testcontainers') != 'true':
                        continue
                    cid = summary['Id']
                    record = self.records.setdefault(cid, {'id': cid, 'samples': 0, 'labels': {}, 'ports': {}})
                    record['samples'] += 1
                    record['name'] = (summary.get('Names') or [''])[0].lstrip('/')
                    record['imageId'] = summary.get('ImageID') or summary.get('Image')
                    record['labels'] = {k: v for k, v in labels.items() if k.startswith('org.testcontainers')}
                    record['state'] = summary.get('State')
                    role = 'ryuk' if labels.get('org.testcontainers.ryuk') == 'true' else (
                        'reaper' if labels.get('org.testcontainers.reaper') == 'true' else 'workload')
                    record['role'] = role
                    doc = inspect_container(self.http, cid)
                    if not doc:
                        continue
                    record['inspect'] = summarize_container(doc)
                    for key, bindings in record['inspect']['ports'].items():
                        for binding in bindings:
                            host, port = binding['HostIp'], binding['HostPort']
                            if host == '127.0.0.1' and str(port).isdigit():
                                record['ports'][key] = int(port)
                                # A connection to a reaper registers a cleanup client. Observe its
                                # metadata only, leaving the actual session to Testcontainers.
                                if role == 'workload' and not record.get('reachable'):
                                    try:
                                        with socket.create_connection(('127.0.0.1', int(port)), timeout=1.0):
                                            record['reachable'] = True
                                    except OSError:
                                        pass
            except Exception as error:  # keep polling; reported in the receipt
                self.errors.append(f'{type(error).__name__}: {error}')


def run_wrapped(exe, arguments, env, log_path, timeout, cwd):
    comspec = os.environ.get('COMSPEC', r'C:\Windows\System32\cmd.exe')
    command = [comspec, '/d', '/c', str(exe), *arguments]
    started = time.monotonic()
    with Path(log_path).open('wb') as log:
        completed = subprocess.run(command, env=env, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
    return completed.returncode, time.monotonic() - started


def test_child_env(endpoint, docker_config, user_home, temp):
    env = clean_env()
    env.update(DOCKER_HOST=endpoint, DOCKER_CONFIG=str(docker_config),
               TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE='/var/run/docker.sock',
               TESTCONTAINERS_HOST_OVERRIDE='localhost',
               # The upstream TCP wait probe disconnects before the reaper
               # client attaches. Allow time for the cold guest's first exec.
               TESTCONTAINERS_RYUK_RECONNECTION_TIMEOUT='45s',
               USERPROFILE=str(user_home), HOME=str(user_home), TEMP=str(temp), TMP=str(temp))
    for key in list(env):
        if key.upper().startswith(('TESTCONTAINERS_RYUK_DISABLED', 'RYUK_', 'DOCKER_API_VERSION')):
            env.pop(key, None)
    return env


def wait_absent(http, cid, timeout, interval=0.5):
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        if inspect_container(http, cid) is None:
            return time.monotonic() - started
        time.sleep(interval)
    return None


def run_testcontainers(args, docker, http, work, env, receipt):
    results = {}
    tests = {'postgres': {'pattern': 'TestPostgres/Postgres', 'pass': '--- PASS: TestPostgres',
                          'port': '5432/tcp', 'container_port': 5432},
             'redis': {'pattern': 'TestIntegrationSetGet', 'pass': '--- PASS: TestIntegrationSetGet',
                       'port': '6379/tcp', 'container_port': 6379}}
    for module, spec in tests.items():
        if module not in args.modules:
            continue
        exe = args.assets / 'bin' / f'{module}.test.exe'
        log_path = work / f'{module}.test.log'
        stop = threading.Event()
        poller = Poller(http, stop)
        poller.start()
        log(f'running stock Testcontainers {module} module test')
        try:
            code, elapsed = run_wrapped(exe, ['-test.v', f'-test.run={spec["pattern"]}', f'-test.timeout={args.test_timeout}s'],
                                        env, log_path, args.test_timeout + 60, work)
        finally:
            stop.set()
            poller.join(timeout=10)
        output = log_path.read_text(encoding='utf-8', errors='replace')
        write_json(work / f'{module}.observations.json', {'containers': poller.records, 'errors': poller.errors[:5]})
        require(code == 0, f'{module} module test exited {code}: {output[-2500:]}')
        require(spec['pass'] in output and '--- FAIL' not in output, f'{module} module test did not report PASS')
        records = {cid: rec for cid, rec in poller.records.items() if isinstance(rec, dict)}
        pin = IMAGES[module]
        workloads = [rec for rec in records.values() if rec.get('role') == 'workload'
                     and (rec.get('imageId') == pin['configDigest'] or
                          ((rec.get('inspect') or {}).get('image') == pin['configDigest']))]
        require(workloads, f'{module} workload container with pinned image was not observed')
        workload = max(workloads, key=lambda rec: rec['samples'])
        session = workload['labels'].get('org.testcontainers.sessionId', '')
        require(len(session) >= 16, f'{module} workload lacks a Testcontainers session label')
        port = workload['ports'].get(spec['port'])
        require(port is not None, f'{module} mapped port was not reported: {workload}')
        require(1024 <= port <= 65535 and port != spec['container_port'], f'{module} host port {port} is not random/unprivileged')
        require(workload.get('reachable') is True, f'{module} mapped port {port} was not reachable on 127.0.0.1')
        ryuk = [rec for rec in records.values() if rec.get('role') == 'ryuk' and rec['labels'].get('org.testcontainers.sessionId') == session]
        require(ryuk, f'{module} run has no real Ryuk container for session {session}')
        ryuk = max(ryuk, key=lambda rec: rec['samples'])
        require(ryuk.get('imageId') == IMAGES['ryuk']['configDigest'], 'Ryuk container image differs from pinned digest')
        require(ryuk['name'] == f'reaper_{session}', f'unexpected Ryuk container name {ryuk["name"]}')
        cleanup = wait_absent(http, ryuk['id'], args.ryuk_timeout)
        require(cleanup is not None, f'{module} Ryuk reaper did not retire and exit within {args.ryuk_timeout}s')
        results[module] = {'exitCode': code, 'elapsedSeconds': round(elapsed, 2), 'sessionId': session,
                           'workload': {k: workload.get(k) for k in ('id', 'name', 'imageId', 'state', 'placement', 'ports', 'reachable')},
                           'ryuk': {'id': ryuk['id'], 'name': ryuk['name'], 'imageId': ryuk['imageId'], 'samples': ryuk['samples']},
                           'ryukExitSeconds': round(cleanup, 2), 'pollerErrors': poller.errors[:5]}
        log(f'{module}: PASS, mapped port {port} reachable, Ryuk {ryuk["name"]} exited in {cleanup:.1f}s')
    receipt['testcontainers'] = results


def create_unrelated(docker, suffix):
    container = f'g6-unrelated-{suffix}'
    network = f'g6-unrelated-net-{suffix}'
    volume = f'g6-unrelated-vol-{suffix}'
    created = docker.run(['run', '-d', '--name', container, '--label', 'g6.unrelated=keep',
                          'busybox:1.38.0', 'sleep', '900'], timeout=240)
    require(created.returncode == 0, f'unrelated container failed: {(created.stdout + created.stderr).strip()[-800:]}')
    made = docker.run(['network', 'create', '--label', 'g6.unrelated=keep', network], timeout=60)
    require(made.returncode == 0, f'unrelated network failed: {(made.stdout + made.stderr).strip()[-400:]}')
    made = docker.run(['volume', 'create', '--label', 'g6.unrelated=keep', volume], timeout=60)
    require(made.returncode == 0, f'unrelated volume failed: {(made.stdout + made.stderr).strip()[-400:]}')
    return {'container': container, 'network': network, 'volume': volume}


def run_ryuk(args, docker, http, work, env, receipt):
    suffix = uuid.uuid4().hex[:8]
    unrelated = create_unrelated(docker, suffix)
    log_path = work / 'ryuk.witness.log'
    try:
        code, elapsed = run_wrapped(args.assets / 'bin' / 'witness.exe', [], env, log_path, 240, work)
        output = log_path.read_text(encoding='utf-8', errors='replace')
        require(code == 0, f'Ryuk witness exited {code}: {output[-2000:]}')
        lines = [line for line in output.splitlines() if line.strip().startswith('{')]
        require(lines, f'Ryuk witness produced no receipt: {output[-2000:]}')
        witness = json.loads(lines[-1])
        session, cid, volume = witness['sessionId'], witness['containerId'], witness['volume']
        doc = inspect_container(http, cid)
        require(doc is not None, 'witness container vanished before Ryuk could retire it')
        require((doc.get('State') or {}).get('Running') is True, 'witness container is not running after abrupt exit')
        reapers = []
        for summary in list_containers(http):
            labels = summary.get('Labels') or {}
            if labels.get('org.testcontainers.sessionId') == session and labels.get('org.testcontainers.ryuk') == 'true':
                reapers.append(summary)
        require(reapers, 'witness session has no real Ryuk reaper container')
        reaper_id = reapers[0]['Id']
        reaper = inspect_container(http, reaper_id)
        require(reaper and reaper.get('Image') == IMAGES['ryuk']['configDigest'], 'witness Ryuk image differs from pinned digest')
        log('waiting for real Ryuk to retire the abandoned session')
        container_gone = wait_absent(http, cid, args.ryuk_timeout)
        require(container_gone is not None, f'Ryuk did not retire witness container within {args.ryuk_timeout}s')
        reaper_gone = wait_absent(http, reaper_id, args.ryuk_timeout)
        require(reaper_gone is not None, f'Ryuk reaper container did not exit within {args.ryuk_timeout}s')
        status, _, raw = http.request('GET', '/volumes/' + urllib.parse.quote(volume))
        require(status == 404, f'Ryuk did not retire session volume {volume} (status {status})')
        unrelated_doc = inspect_container(http, unrelated['container'])
        require(unrelated_doc is not None and (unrelated_doc.get('State') or {}).get('Running') is True,
                'unrelated container did not survive Ryuk')
        require(http.request('GET', '/networks/' + urllib.parse.quote(unrelated['network']))[0] == 200,
                'unrelated network did not survive Ryuk')
        require(http.request('GET', '/volumes/' + urllib.parse.quote(unrelated['volume']))[0] == 200,
                'unrelated volume did not survive Ryuk')
        receipt['ryuk'] = {'sessionId': session, 'containerId': cid, 'volume': volume, 'reaperId': reaper_id,
                           'containerRetiredSeconds': round(container_gone, 2), 'reaperExitSeconds': round(reaper_gone, 2),
                           'unrelated': unrelated, 'unrelatedSurvived': True, 'witnessSeconds': round(elapsed, 2)}
        log(f'ryuk: PASS, session container retired in {container_gone:.1f}s, unrelated resources survived')
    finally:
        for command, value in ((['rm', '-f'], unrelated['container']), (['network', 'rm'], unrelated['network']),
                               (['volume', 'rm'], unrelated['volume'])):
            docker.run([*command, value], timeout=60)


def run_smoke(docker, work, receipt):
    name = 'g6-netnone-' + uuid.uuid4().hex[:8]
    result = {}
    created = docker.run(['create', '--pull=never', '--network', 'none', '--name', name,
                          'busybox:1.38.0', 'sh', '-c', 'printf G6-NETNONE-OK; exit 37'], timeout=300)
    require(created.returncode == 0, f'network none create failed: {(created.stdout + created.stderr).strip()[-800:]}')
    cid = created.stdout.strip().splitlines()[-1]
    try:
        started = docker.run(['start', cid], timeout=300)
        require(started.returncode == 0, f'network none start failed: {(started.stdout + started.stderr).strip()[-800:]}')
        waited = docker.run(['wait', cid], timeout=120)
        require(waited.returncode == 0, f'network none wait failed: {(waited.stdout + waited.stderr).strip()[-400:]}')
        logs = docker.run(['logs', cid], timeout=120)
        require(logs.returncode == 0, f'network none logs failed: {logs.stderr.strip()[-400:]}')
        require(waited.stdout.strip() == '37' and logs.stdout.strip() == 'G6-NETNONE-OK',
                f'network none workload mismatch: exit={waited.stdout.strip()} logs={logs.stdout.strip()!r}')
        result = {'containerId': cid, 'exitCode': 37, 'stdout': logs.stdout.strip()}
        log('smoke: network none busybox create/start/wait/logs passed')
    finally:
        docker.run(['rm', '-f', cid], timeout=120)
    exec_name = 'g6-exec-' + uuid.uuid4().hex[:8]
    created = docker.run(['create', '--pull=never', '--network', 'none', '--name', exec_name,
                          'busybox:1.38.0', 'sleep', '120'], timeout=300)
    require(created.returncode == 0, f'exec create failed: {(created.stdout + created.stderr).strip()[-800:]}')
    exec_id = created.stdout.strip().splitlines()[-1]
    try:
        started = docker.run(['start', exec_id], timeout=300)
        require(started.returncode == 0, f'exec start failed: {(started.stdout + started.stderr).strip()[-800:]}')
        executed = docker.run(['exec', exec_id, 'sh', '-c', 'printf G6-EXEC-OK; printf G6-EXEC-ERR >&2; exit 7'], timeout=120)
        require(executed.returncode == 7 and 'G6-EXEC-OK' in executed.stdout and 'G6-EXEC-ERR' in executed.stderr,
                f'exec mismatch: exit={executed.returncode} out={executed.stdout!r} err={executed.stderr!r}')
        result['exec'] = {'containerId': exec_id, 'exitCode': 7, 'stdout': executed.stdout.strip(), 'stderr': executed.stderr.strip()}
        log('smoke: network none busybox exec passed')
    finally:
        docker.run(['rm', '-f', exec_id], timeout=120)
    receipt['smoke'] = result


def run_compose(args, docker, http, work, env, receipt):
    project, other = 'g6c' + uuid.uuid4().hex[:8], 'g6o' + uuid.uuid4().hex[:8]
    docker_env = docker.env()
    compose = args.compose
    version = subprocess.run([str(compose), 'version'], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=30)
    require(version.returncode == 0, f'docker-compose version failed: {version.stderr}')
    result = {}
    try:
        log(f'compose project {project}: up server and placement override')
        up = compose_run(compose, docker_env, project, COMPOSE_FILE, ['up', '-d', '--no-build', 'server', 'private'])
        require(up.returncode == 0, f'compose up failed: {up.stdout[-1500:]}{up.stderr[-1500:]}')
        ids = compose_run(compose, docker_env, project, COMPOSE_FILE, ['ps', '-q', 'server']).stdout.strip().splitlines()
        require(ids, 'compose did not report the server container id')
        server_id = ids[0]
        server_doc = inspect_container(http, server_id)
        require(server_doc is not None and (server_doc.get('State') or {}).get('Running') is True, 'compose server is not running')
        require((server_doc.get('Chrix') or {}).get('Placement') == 'project', 'compose server placement is not project')
        bindings = ((server_doc.get('NetworkSettings') or {}).get('Ports') or {}).get('8080/tcp') or []
        require(bindings and bindings[0].get('HostIp') == '127.0.0.1' and str(bindings[0].get('HostPort', '')).isdigit(),
                f'compose server port is not published on 127.0.0.1: {bindings}')
        port = int(bindings[0]['HostPort'])
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        body = None
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            try:
                with opener.open(f'http://127.0.0.1:{port}/', timeout=2) as response:
                    body = response.read(64)
                break
            except OSError:
                time.sleep(0.5)
        require(body == b'G6-COMPOSE-OK', f'compose published endpoint did not return marker: {body!r}')
        private_ids = compose_run(compose, docker_env, project, COMPOSE_FILE, ['ps', '-q', 'private']).stdout.strip().splitlines()
        require(private_ids, 'compose did not report the placement override container id')
        private_doc = inspect_container(http, private_ids[0])
        require(private_doc is not None and (private_doc.get('Chrix') or {}).get('Placement') == 'container',
                'chrix.placement=container did not select a per-container machine')
        log('compose: service DNS via stock compose run')
        client = compose_run(compose, docker_env, project, COMPOSE_FILE, ['run', '-T', '--rm', '--no-deps', 'client'])
        require(client.returncode == 0 and 'G6-COMPOSE-OK' in client.stdout,
                f'compose service DNS request failed: {client.stdout[-1000:]}{client.stderr[-1500:]}')
        networks = http.json('GET', '/networks')
        by_name = {n['Name']: n for n in networks}
        first_net = by_name.get(project + '_default')
        require(first_net is not None, f'compose default network {project}_default missing')
        first_members = (first_net.get('Containers') or {})
        require(server_id in first_members, 'server is not attached to the project default network')
        log('compose: second project must not resolve or reach the first project')
        denied = compose_run(compose, docker_env, other, COMPOSE_FILE, ['run', '-T', '--rm', '--no-deps', 'client'])
        require(denied.returncode != 0, 'second project unexpectedly resolved/reached the first project service')
        networks = http.json('GET', '/networks')
        by_name = {n['Name']: n for n in networks}
        second_net = by_name.get(other + '_default')
        require(second_net is not None and second_net['Id'] != first_net['Id'], 'second project did not get an isolated network')
        require(server_id not in (second_net.get('Containers') or {}), 'second project network exposes the first project server')
        result = {'composeVersion': version.stdout.strip(), 'project': project, 'otherProject': other,
                  'serverPort': port, 'serverPlacement': (server_doc.get('Chrix') or {}).get('Placement'),
                  'privatePlacement': (private_doc.get('Chrix') or {}).get('Placement'),
                  'firstNetwork': first_net['Id'], 'secondNetwork': second_net['Id'],
                  'clientOutput': client.stdout.strip()[-200:], 'deniedExit': denied.returncode,
                  'deniedOutput': (denied.stdout + denied.stderr).strip()[-400:]}
        log('compose: PASS (DNS, cross-project denial, per-container placement)')
    finally:
        for name in (project, other):
            down = compose_run(compose, docker_env, name, COMPOSE_FILE, ['down', '--remove-orphans', '--timeout', '2'], timeout=120)
            if down.returncode != 0:
                log(f'compose down {name} exit {down.returncode}: {down.stderr.strip()[-300:]}')
        # Fallback cleanup must never mask the original failure.
        try:
            for summary in list_containers(http):
                labels = summary.get('Labels') or {}
                if labels.get('com.docker.compose.project') in (project, other):
                    docker.run(['rm', '-f', summary['Id']], timeout=60)
            for network in http.json('GET', '/networks'):
                if network.get('Name') in (project + '_default', other + '_default'):
                    docker.run(['network', 'rm', network['Id']], timeout=60)
        except Exception as error:
            log(f'compose cleanup fallback error: {error}')
        result['cleanup'] = 'attempted'
    receipt['compose'] = result


def stop_owned_machines(args, work, env, receipt):
    home = work / 'home'
    stopped = []
    for metadata in sorted(home.glob('iso-*/environment.json')):
        try:
            value = json.loads(metadata.read_text(encoding='utf-8'))
            if not value.get('DockerIsolated') or metadata.parent.name != value.get('Name'):
                continue
            name = metadata.parent.name
            result = subprocess.run([args.dotnet, str(args.bundle / 'chrix.dll'), '--internal-app', 'stop', name],
                                    cwd=work, env=env, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=40)
            stopped.append({'name': name, 'exit': result.returncode})
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            stopped.append({'name': metadata.parent.name, 'error': type(error).__name__})
    receipt['ownedMachineCleanup'] = stopped


def stop_daemon(daemon, receipt):
    if daemon is None:
        return
    if daemon.poll() is None:
        try:
            daemon.send_signal(signal.CTRL_BREAK_EVENT)
            daemon.wait(30)
        except (OSError, subprocess.TimeoutExpired):
            daemon.kill()
            try:
                daemon.wait(10)
            except subprocess.TimeoutExpired:
                pass
    receipt['daemonExitCode'] = daemon.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', type=Path, required=True, help='prepared g6-tests directory')
    parser.add_argument('--bundle', type=Path, required=True, help='built Chrix bundle directory (chrix.dll + worker)')
    parser.add_argument('--runtime', type=Path, help='worker runtime directory (default <bundle>/worker)')
    parser.add_argument('--fixture', type=Path, required=True, help='base isolated fixture JSON with pinned absolute paths')
    parser.add_argument('--work', type=Path, help='fresh isolated run directory (default new temp directory)')
    parser.add_argument('--dotnet', default='dotnet')
    parser.add_argument('--docker-cli', type=Path)
    parser.add_argument('--compose-cli', type=Path)
    parser.add_argument('--parts', default='handshake,images,testcontainers,ryuk,compose')
    parser.add_argument('--modules', default='postgres,redis', help='comma list of Testcontainers modules to run')
    parser.add_argument('--ready-timeout', type=int, default=420)
    parser.add_argument('--test-timeout', type=int, default=900)
    parser.add_argument('--ryuk-timeout', type=int, default=90)
    parser.add_argument('--cpus', type=int, help='override fixture cpus (e.g. 1 for low-load runs)')
    parser.add_argument('--keep-going', action='store_true', help='run remaining parts after a part fails')
    args = parser.parse_args()
    args.assets = args.assets.resolve()
    args.bundle = args.bundle.resolve()
    args.fixture = args.fixture.resolve()
    args.runtime = (args.runtime or (args.bundle / 'worker')).resolve()
    args.docker = (args.docker_cli or (args.assets / 'clients' / 'docker.exe')).resolve()
    args.compose = (args.compose_cli or (args.assets / 'clients' / 'docker-compose.exe')).resolve()
    parts = [part.strip() for part in args.parts.split(',') if part.strip()]
    args.modules = [module.strip() for module in args.modules.split(',') if module.strip()]
    require(all(module in {'postgres', 'redis'} for module in args.modules), f'unknown module in {args.modules}')
    require(all(part in {'handshake', 'images', 'smoke', 'testcontainers', 'ryuk', 'compose'} for part in parts),
            f'unknown part in {args.parts}')
    require((args.bundle / 'chrix.dll').is_file(), f'missing {args.bundle / "chrix.dll"}')
    require(args.runtime.is_dir(), f'missing runtime directory {args.runtime}')
    require(args.docker.is_file() and args.compose.is_file(), 'missing stock Docker CLI or Compose binary')
    verify_assets(args.assets)
    work = args.work.resolve() if args.work else Path(tempfile.mkdtemp(prefix='g6tests-'))
    require(not work.exists() or not any(work.iterdir()), f'work directory must be fresh: {work}')
    work.mkdir(parents=True, exist_ok=True)
    for name in ('home', 'cache', 'temp', 'docker-config', 'user-home'):
        (work / name).mkdir(exist_ok=True)
    suffix = 'G6' + uuid.uuid4().hex[:10]
    fixture = work / 'fixture.json'
    derive_fixture(args.fixture, fixture, suffix, args.cpus)
    sid = current_sid()
    endpoint = f'npipe:////./pipe/chrix-docker-{sid}-{suffix}'
    pipe_name = 'chrix-g6-' + suffix
    base_env = clean_env()
    daemon_env = dict(base_env)
    daemon_env.update(CHRIX_HOME=str(work / 'home'), CHRIX_RUNTIME=str(args.runtime), CHRIX_NO_WARM_POOL='1',
                      CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_SHARED_CACHE=str(work / 'cache'),
                      TEMP=str(work / 'temp'), TMP=str(work / 'temp'), DOCKER_CONFIG=str(work / 'docker-config'))
    receipt = {'schema': 1, 'startedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'work': str(work),
               'endpoint': endpoint, 'pipe': pipe_name, 'fixture': str(fixture), 'fixtureSha256': sha256(fixture),
               'inputsSha256': sha256(HERE / 'inputs.json'), 'parts': parts}
    daemon = None
    daemon_log = work / 'daemon.stderr.log'
    try:
        stdout_handle = (work / 'daemon.stdout.log').open('wb')
        stderr_handle = daemon_log.open('wb')
        command = [args.dotnet, str(args.bundle / 'chrix.dll'), 'daemon', '--pipe', pipe_name,
                   '--docker-isolated', str(fixture)]
        log(f'starting daemon with pipe {pipe_name}')
        daemon = subprocess.Popen(command, cwd=work, env=daemon_env, stdout=stdout_handle, stderr=stderr_handle,
                                  creationflags=CREATE_NEW_PROCESS_GROUP)
        docker = DockerCli(args.docker, endpoint, work / 'docker-config', base_env, work)
        http = DockerHttp(endpoint)
        server = wait_endpoint(docker, daemon, daemon_log, args.ready_timeout)
        receipt['server'] = server
        if 'handshake' in parts:
            negotiated = server
            require(negotiated.get('ApiVersion') == '1.48' and negotiated.get('MinAPIVersion') == '1.44',
                    f'unexpected API range: {negotiated}')
            require(negotiated.get('Os') == 'linux' and negotiated.get('Arch') == 'amd64', 'unexpected server platform')
            info = docker.run(['info', '--format', '{{json .}}'], api_version='1.48', timeout=60)
            require(info.returncode == 0, f'docker info failed: {info.stderr.strip()}')
            info_doc = json.loads(info.stdout)
            require(info_doc.get('Name') == 'chrix' and info_doc.get('OperatingSystem') == 'Chrix isolated Linux'
                    and info_doc.get('Driver') == 'erofs', f'unexpected isolated info: {info_doc.get("Name")}/{info_doc.get("OperatingSystem")}/{info_doc.get("Driver")}')
            receipt['handshake'] = {'negotiated': negotiated, 'explicit148': {'name': info_doc.get('Name'),
                                    'serverVersion': info_doc.get('ServerVersion'), 'driver': info_doc.get('Driver'),
                                    'operatingSystem': info_doc.get('OperatingSystem')}}
            version_doc = http.json('GET', '/version')
            require(version_doc.get('ApiVersion') == '1.48' and version_doc.get('MinAPIVersion') == '1.44',
                    f'raw pipe version mismatch: {version_doc}')
            containers_doc = http.json('GET', '/containers/json?all=1')
            networks_doc = http.json('GET', '/networks')
            require(isinstance(containers_doc, list) and isinstance(networks_doc, list), 'raw pipe list endpoints returned non-arrays')
            receipt['handshake']['rawPipe'] = {'version': {'ApiVersion': version_doc.get('ApiVersion'),
                'MinAPIVersion': version_doc.get('MinAPIVersion')}, 'containers': len(containers_doc), 'networks': len(networks_doc)}
            log('handshake: negotiated 1.48 and explicit 1.48 info confirmed')
        if 'images' in parts or 'smoke' in parts or 'testcontainers' in parts or 'ryuk' in parts or 'compose' in parts:
            load_images(docker, args.assets, receipt)
            log('images: four pinned OCI archives loaded and inspected')
        child_env = test_child_env(endpoint, work / 'docker-config', work / 'user-home', work / 'temp')
        receipt['ryukReconnectionTimeout'] = child_env['TESTCONTAINERS_RYUK_RECONNECTION_TIMEOUT']

        def attempt(name, action):
            try:
                action()
            except Exception as error:
                if not args.keep_going:
                    raise
                receipt.setdefault('failures', []).append({'part': name, 'error': f'{type(error).__name__}: {error}'})
                log(f'{name} failed: {type(error).__name__}: {str(error)[:300]}')

        if 'smoke' in parts:
            attempt('smoke', lambda: run_smoke(docker, work, receipt))
        if 'testcontainers' in parts:
            attempt('testcontainers', lambda: run_testcontainers(args, docker, http, work, child_env, receipt))
        if 'ryuk' in parts:
            attempt('ryuk', lambda: run_ryuk(args, docker, http, work, child_env, receipt))
        if 'compose' in parts:
            attempt('compose', lambda: run_compose(args, docker, http, work, docker.env(), receipt))
        if receipt.get('failures'):
            raise RuntimeError('; '.join(f'{item["part"]}: {item["error"][:300]}' for item in receipt['failures']))
        receipt['result'] = 'PASS'
    except Exception as error:
        receipt['result'] = 'FAIL'
        receipt['error'] = f'{type(error).__name__}: {error}'
        try:
            receipt['daemonStderrTail'] = daemon_log.read_text(encoding='utf-8', errors='replace')[-3000:]
        except OSError:
            pass
        log(f'FAILED: {receipt["error"]}')
    finally:
        stop_daemon(daemon, receipt)
        try:
            stop_owned_machines(args, work, daemon_env, receipt)
        except Exception as error:
            receipt['ownedMachineCleanupError'] = f'{type(error).__name__}: {error}'
        receipt['finishedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        write_json(work / 'receipt.json', receipt)
        log(f'receipt: {work / "receipt.json"}')
    if receipt['result'] != 'PASS':
        return 1
    print(json.dumps({'result': 'PASS', 'work': str(work), 'endpoint': endpoint,
                      'checks': [name for name in ('handshake', 'images', 'smoke', 'testcontainers', 'ryuk', 'compose') if name in receipt]}, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except RuntimeError as error:
        print(f'G6 run failed: {error}', file=sys.stderr)
        sys.exit(1)
