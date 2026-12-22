#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare stock Windows clients, checked OCI seeds and unmodified Go test binaries."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

from images import LOCK, PIN, download, opener, prepare_image, require, sha256


TC = PIN['testcontainers']
MODULE = 'github.com/testcontainers/testcontainers-go'
WITNESS = Path(__file__).with_name('witness')


def write_json(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, suffix='.part', delete=False) as stream:
        partial = Path(stream.name)
        try:
            stream.write((json.dumps(value, indent=2, sort_keys=True) + '\n').encode('utf-8'))
            stream.close()
            partial.replace(path)
        finally:
            stream.close()
            partial.unlink(missing_ok=True)


def prepare_client(root, assets_cache, client, offline, name, pin):
    output = root / 'clients' / name
    if output.is_file():
        require(sha256(output) == pin['sha256'], f'prepared {name} digest mismatch')
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    cached = assets_cache / 'cli' / name if assets_cache else None
    if cached and cached.is_file():
        require(sha256(cached) == pin['sha256'], f'cached {name} digest mismatch')
        shutil.copyfile(cached, output)
        require(sha256(output) == pin['sha256'], f'copied {name} digest mismatch')
        return
    require(not offline, f'missing stock {name} in offline inputs')
    if 'member' in pin:
        archive = root / 'cache' / (name + '.zip')
        download(client, pin['url'], archive, pin['archiveSha256'])
        partial = output.with_suffix('.part')
        try:
            with zipfile.ZipFile(archive) as release, release.open(pin['member']) as raw, partial.open('wb') as copy:
                shutil.copyfileobj(raw, copy)
            require(sha256(partial) == pin['sha256'], f'published {name} digest mismatch')
            partial.replace(output)
        finally:
            partial.unlink(missing_ok=True)
    else:
        download(client, pin['url'], output, pin['sha256'])


def verify_tests(root):
    receipt = json.loads((root / 'go-tests.json').read_text(encoding='utf-8'))
    require(receipt['inputsSha256'] == sha256(LOCK) and receipt['revision'] == TC['revision'] and receipt['version'] == TC['version'],
            'prepared Go suite uses a different input pin')
    for module in ('postgres', 'redis'):
        path = root / 'bin' / f'{module}.test.exe'
        require(sha256(path) == receipt['binaries'][module], f'prepared Go {module} test binary digest mismatch')
    require(receipt.get('witness') == sha256(root / 'bin' / 'witness.exe'), 'prepared Ryuk witness digest mismatch')
    return receipt


def go_environment(root, args):
    go = shutil.which(args.go)
    require(go, 'Go 1.24.0 or newer is required to build the pinned suites')
    cache = root / 'cache'
    work = cache / 'go-work'
    modcache = cache / 'go' / 'mod'
    tmp = cache / 'tmp'
    for path in (work, modcache, tmp):
        path.mkdir(parents=True, exist_ok=True)
    env = {key: val for key, val in os.environ.items()
           if not key.upper().startswith(('GO', 'CGO_')) and key.upper() not in ('CC', 'CXX')}
    if args.direct:
        env = {key: val for key, val in env.items() if key.upper() not in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY')}
    proxies = [(args.go_proxy_cache.resolve(strict=True).as_uri())] if args.go_proxy_cache else []
    proxies.append('https://proxy.golang.org')
    env.update(GOENV='off', GOWORK='off', GOTOOLCHAIN='local', GOSUMDB='sum.golang.org', GOPROXY=','.join(proxies),
               GOPATH=str(modcache.parent), GOMODCACHE=str(modcache), GOCACHE=str(cache / 'go-build'),
               GOTELEMETRYDIR=str(cache / 'go-telemetry'), GOTELEMETRY='off', GOTMPDIR=str(tmp), TEMP=str(tmp), TMP=str(tmp),
               GOOS='windows', GOARCH='amd64', CGO_ENABLED='0')
    return go, env, work


def build_witness(root, go, env):
    binary = root / 'bin' / 'witness.exe'
    print('Compile unchanged Testcontainers Ryuk witness', flush=True)
    subprocess.run([go, 'mod', 'verify'], env=env, cwd=WITNESS, check=True)
    subprocess.run([go, 'build', '-mod=readonly', '-trimpath', '-buildvcs=false', '-o', str(binary), '.'],
                   env=env, cwd=WITNESS, check=True)
    return sha256(binary)


def prepare_tests(root, args):
    receipt_path = root / 'go-tests.json'
    receipt = None
    if receipt_path.is_file():
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        require(receipt['inputsSha256'] == sha256(LOCK) and receipt['revision'] == TC['revision'] and receipt['version'] == TC['version'],
                'prepared Go suite uses a different input pin')
        for module in ('postgres', 'redis'):
            path = root / 'bin' / f'{module}.test.exe'
            require(path.is_file() and sha256(path) == receipt['binaries'][module],
                    f'prepared Go {module} test binary digest mismatch')
        witness = root / 'bin' / 'witness.exe'
        if receipt.get('witness') and witness.is_file() and sha256(witness) == receipt['witness']:
            return receipt
    require(not args.offline, 'missing compiled Go test inputs in offline mode')
    go, env, work = go_environment(root, args)
    if receipt is None:
        cache = root / 'cache'
        modcache = cache / 'go' / 'mod'
        (root / 'bin').mkdir(exist_ok=True)
        version = subprocess.check_output([go, 'version'], env=env, cwd=work, text=True).strip()
        modules = {}
        for module, pin in TC['modules'].items():
            versioned = f'{module}@{TC["version"]}'
            result = subprocess.run([go, 'mod', 'download', '-json', versioned], cwd=work, env=env,
                                    capture_output=True, check=False, text=True, encoding='utf-8')
            require(result.returncode == 0, f'official Go module download failed for {versioned}\n{result.stdout}{result.stderr}')
            row = json.loads(result.stdout)
            origin = json.loads(Path(row['Info']).read_text(encoding='utf-8'))['Origin']
            require(row['Sum'] == pin['sum'] and row['GoModSum'] == pin['goModSum'] and origin['Hash'] == TC['revision'],
                    f'Go source pin or revision mismatch for {versioned}')
            modules[module] = row
        # The upstream submodules use replace => ../.. in their own go.mod files.
        # Keep that directory topology and build within the original modules.
        source = cache / 'sources' / TC['revision']
        if source.exists():
            for parent, directories, files in os.walk(source):
                for name in directories + files:
                    (Path(parent) / name).chmod(stat.S_IWRITE)
            source.chmod(stat.S_IWRITE)
            shutil.rmtree(source)
        for module, row in modules.items():
            target = source / module.removeprefix(MODULE).lstrip('/')
            shutil.copytree(row['Dir'], target, dirs_exist_ok=True, copy_function=shutil.copyfile)
        # copytree preserves directory attributes from Go's read-only module cache.
        for parent, directories, _ in os.walk(source):
            for name in directories:
                (Path(parent) / name).chmod(stat.S_IWRITE)
        source.chmod(stat.S_IWRITE)
        binaries = {}
        for module in ('postgres', 'redis'):
            test_dir = source / 'modules' / module
            binary = root / 'bin' / f'{module}.test.exe'
            print(f'Compile unchanged Testcontainers {module} module tests', flush=True)
            subprocess.run([go, 'test', '-mod=readonly', '-trimpath', '-buildvcs=false', '-c', '-o', str(binary), '.'],
                           env=env, cwd=test_dir, check=True)
            subprocess.run([go, 'mod', 'verify'], env=env, cwd=test_dir, check=True)
            binaries[module] = sha256(binary)
        receipt = {'inputsSha256': sha256(LOCK), 'revision': TC['revision'], 'version': TC['version'], 'goVersion': version,
                   'moduleArchiveSha256': {module: sha256(Path(row['Zip'])) for module, row in modules.items()},
                   'binaries': binaries}
    receipt['witness'] = build_witness(root, go, env)
    write_json(receipt_path, receipt)
    return receipt


def fixture(root, original, suffix):
    require(re.fullmatch(r'[A-Za-z0-9]{8,32}', suffix or ''), 'fixture requires an alphanumeric 8–32 character pipe suffix')
    data = json.loads(original.read_text(encoding='utf-8'))
    overrides = {'pipeSuffix': suffix, 'ryukImages': [PIN['images']['ryuk']['manifestDigest']],
                 'registries': [], 'registryRedirectHosts': []}
    replaced = {k.casefold() for k in overrides} | {'ports'}
    config = {key: value for key, value in data.items() if key.casefold() not in replaced}
    ports = next((val for key, val in data.items() if key.casefold() == 'ports'), None) or []
    dynamic_tcp = {'hostPort': 0, 'protocol': 'tcp'}
    config.update(overrides, ports=ports if dynamic_tcp in ports else [*ports, dynamic_tcp])
    path = root / 'fixture.json'
    require(path.resolve() != original.resolve(), 'use a fresh output directory for a derived fixture')
    write_json(path, config)
    return {'sha256': sha256(path), 'inputSha256': sha256(original), 'pipeSuffix': suffix}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--assets-cache', type=Path, help='optional read-only G5 docker-assets directory')
    parser.add_argument('--go', default='go', help='Go executable')
    parser.add_argument('--go-proxy-cache', type=Path, help='optional read-only Go module proxy directory')
    parser.add_argument('--part', default='all', choices=('all', 'clients', 'images', 'tests', 'fixture'))
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--direct', action='store_true', help='connect directly to official artifact sources for this process')
    parser.add_argument('--fixture', type=Path, help='base isolated daemon JSON with pinned absolute fixture paths')
    parser.add_argument('--pipe-suffix', help='unique suffix for a derived offline daemon fixture')
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    client = opener(args.direct)
    receipt = {'inputsSha256': sha256(LOCK), 'platform': PIN['platform']}
    if args.part in ('all', 'clients'):
        for name, pin in PIN['clients'].items():
            prepare_client(root, args.assets_cache, client, args.offline, name, pin)
        receipt['clients'] = PIN['clients']
    if args.part in ('all', 'images'):
        with ThreadPoolExecutor(max_workers=4) as threads:
            jobs = {name: threads.submit(prepare_image, root, name, args.assets_cache, client, args.offline) for name in PIN['images']}
            receipt['registry'] = 'Docker Hub, selected by immutable index and platform manifest digests'
            receipt['images'] = {name: jobs[name].result() for name in PIN['images']}
    if args.part in ('all', 'tests'):
        receipt['goTests'] = prepare_tests(root, args)
    if args.fixture or args.part == 'fixture':
        require(args.fixture, '--fixture is required for --part fixture')
        receipt['fixture'] = fixture(root, args.fixture, args.pipe_suffix)
    path = root / f'prepared-{args.part}.json'
    write_json(path, receipt)
    print(path)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f'G6 input preparation failed: {error}')
