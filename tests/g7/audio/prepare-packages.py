#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Lock and stage Ubuntu Resolute guest audio packages, without a host install."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shutil
import subprocess
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / '.work/product-v1'
OUT = WORK / 'merge-v326/g7-audio-final'
GUI = WORK / 'gui-assets'
LOCK = HERE / 'ubuntu-resolute-amd64.lock.json'
ROOT_SHA = '9add9d1168e3b92becc1310d7258a58d51ad20f620eeefab6c2bcaa65b8ee399'
STATUS_SHA = '9bb55de44a8232bdf09c4f0c2cb1fe1542c215ab09302ca9f94394d7b6942e12'
TARGETS = {
    'pulseaudio': ['pulseaudio=1:17.0+dfsg1-2ubuntu4', 'pulseaudio-utils=1:17.0+dfsg1-2ubuntu4'],
    'pipewire-pulse': ['pipewire-pulse', 'pipewire-bin', 'wireplumber', 'dbus', 'pulseaudio-utils=1:17.0+dfsg1-2ubuntu4'],
}
MIRROR = 'https://archive.ubuntu.com/ubuntu/'
SNAPSHOT = 'https://snapshot.ubuntu.com/ubuntu/20261124T000000Z/'
BASE_MEDIA = WORK / 'merge-v326/verified/assets/amd64/ubuntu-amd64.squashfs'


def need(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(path):
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def input_status():
    need(sha(BASE_MEDIA) == ROOT_SHA, 'verified Ubuntu root hash differs')
    status = subprocess.check_output(['unsquashfs', '-cat', BASE_MEDIA, 'var/lib/dpkg/status'])
    need(hashlib.sha256(status).hexdigest() == STATUS_SHA, 'unexpected dpkg status in base')
    return status


def signed_indexes(work):
    # Use the already delivered signing checks, key and immutable signed metadata.
    helpers = runpy.run_path(str(GUI / 'plan-packages.py'))
    sources, indexes = [], []
    for suite, release_hash in helpers['UBUNTU_RELEASES'].items():
        filename = 'InRelease' if suite == 'resolute' else f'{suite}.InRelease'
        plain, table, record = helpers['verify_release'](
            'ubuntu', 'ubuntu-archive-keyring.gpg', helpers['UBUNTU_KEY'], release_hash,
            helpers['UBUNTU_FPR'], work, filename)
        source = {**record, 'suite': suite}
        for component in ('main', 'universe') if suite == 'resolute' else ('main',):
            title = f'{component}/binary-amd64/Packages.xz'
            local = f'{component}-amd64.xz' if suite == 'resolute' else f'{suite}-{component}-amd64.xz'
            path = GUI / 'metadata/ubuntu' / local
            data = helpers['index'](path, title, table, source)
            indexes.append((suite, component, plain, data, list(helpers['records'](data, 'ubuntu', suite, title))))
        sources.append(source)
    return sources, indexes


def resolve(work, sources, indexes):
    lists = work / 'lists'
    for p in (lists, work / 'empty', work / 'archives'):
        p.mkdir()
    candidates, stanzas = {}, {}
    for suite, component, plaintext, binary, rows in indexes:
        prefix = 'archive.ubuntu.com_ubuntu_dists_' + suite + '_'
        (lists / (prefix + 'Release')).write_bytes(plaintext)
        (lists / (prefix + component + '_binary-amd64_Packages')).write_bytes(binary)
        for row, stanza in rows:
            identity = (row['package'], row['version'], row['arch'])
            if identity in candidates:
                old = candidates[identity]
                need((old['sha256'], old['size']) == (row['sha256'], row['size']), f'signed indices disagree on {identity}')
            else:
                candidates[identity] = row
                stanzas[identity] = stanza
    status = work / 'status'
    base_status = input_status()
    status.write_bytes(base_status)
    # Nothing from /etc/apt, /var/lib/apt or the host dpkg database participates.
    (work / 'sources.list').write_text(''.join(f'deb [arch=amd64] {MIRROR.rstrip("/")} {suite} {component}\n'
                                            for suite, component, *_ in indexes), encoding='utf-8')
    conf = work / 'apt.conf'
    conf.write_text(f'''Dir::Etc "{work}";
Dir::Etc::Parts "empty";
Dir::Etc::Main "no-main";
Dir::Etc::SourceParts "empty";
Dir::Etc::PreferencesParts "empty";
Dir::State "{work}";
Dir::State::status "{status}";
Dir::Cache "{work}";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Dir::Log "{work}";
APT::Architecture "amd64";
APT::Architectures {{ "amd64"; }};
''', encoding='utf-8')
    expected = re.compile(r'^Inst (\S+?)(?::\S+)?(?: \[[^\]]+\])? \((\S+).* \[([^\]]+)\]\)(?: \[.*\])?$')
    def simulate(label, *args):
        result = subprocess.run(['apt-get', '--simulate', '--no-install-recommends', '--no-remove', *args],
                                env={**os.environ, 'APT_CONFIG': str(conf), 'LC_ALL': 'C'}, capture_output=True, text=True)
        logfile = OUT / f'apt-{label}.log'
        logfile.write_text(result.stdout + result.stderr, encoding='utf-8')
        need(result.returncode == 0, f'isolated APT plan failed: {logfile}')
        selected = []
        for line in result.stdout.splitlines():
            if line.startswith('Inst '):
                parsed = expected.fullmatch(line)
                need(parsed is not None and parsed.groups() in candidates, f'unexpected selection: {line}')
                selected.append(parsed.groups())
        return selected

    repairs = simulate('base-repair', '--fix-broken', 'install')
    paragraphs = runpy.run_path(str(GUI / 'plan-packages.py'))['paragraphs']
    installed = {fields['Package']: stanza for stanza, fields in paragraphs(base_status.decode())}
    for identity in repairs:
        installed[identity[0]] = 'Status: install ok installed\n' + stanzas[identity]
    status.write_text('\n\n'.join(installed.values()) + '\n\n', encoding='utf-8')
    repair_pins = [f'{p}={v}' for p, v, _ in repairs]
    profiles = {}
    for backend, targets in TARGETS.items():
        selected = {identity[0]: candidates[identity] for identity in (*repairs, *simulate(backend, 'install', *targets, *repair_pins))}
        need(selected, f'invalid package plan: {backend}')
        profiles[backend] = sorted(selected.values(), key=lambda row: row['package'])
    return {'version': 1, 'architecture': 'amd64', 'rootSha256': ROOT_SHA, 'statusSha256': STATUS_SHA,
            'sources': sources, 'targets': TARGETS, 'profiles': profiles}


def package_file(row):
    # Archive paths and installed identity must agree with a signed Packages row.
    filename = PurePosixPath(row['filename'])
    need(filename.parts[0] == 'pool' and '..' not in filename.parts and filename.suffix == '.deb',
         f'unexpected package archive path {filename}')
    return OUT / 'debs' / filename.name


def package_matches(path, row):
    return not path.is_symlink() and path.is_file() and path.stat().st_size == row['size'] and sha(path) == row['sha256']


def cache_sources(path, row):
    yield GUI / 'debs/amd64' / path.name
    # apt's local cache encodes the epoch in some filename versions.
    cache = Path('/var/cache/apt/archives')
    yield from cache.glob(row['package'] + '_*.deb')


def stage_package(row, download):
    path = package_file(row)
    if path.exists():
        need(package_matches(path, row), f'existing private package changed: {path}')
        return 'existing'
    for source in cache_sources(path, row):
        if package_matches(source, row):
            shutil.copyfile(source, path)
            need(package_matches(path, row), f'cache copy changed: {path}')
            return 'cache'
    need(download, f'missing {path.name}; use --download to fetch the exact signed payload')
    mirrors = [MIRROR, SNAPSHOT, 'https://security.ubuntu.com/ubuntu/']
    errors = []
    for base in mirrors:
        partial = path.with_suffix('.part')
        try:
            with urllib.request.urlopen(base + row['filename'], timeout=25) as net, partial.open('xb') as out:
                left = row['size']
                while left:
                    data = net.read(min(left, 1 << 20))
                    if not data:
                        break
                    out.write(data)
                    left -= len(data)
                need(not left and not net.read(1), f'wrong HTTP payload length for {path.name}')
            need(package_matches(partial, row), f'the downloaded payload fails the signed digest: {path.name}')
            partial.rename(path)
            return base
        except (OSError, ValueError) as error:
            errors.append(f'{base} {error}')
        finally:
            partial.unlink(missing_ok=True)
    raise ValueError(f'no signed payload found for {path.name}: {errors}')


def verify_lock(lock, sources, indexes):
    need((lock['version'], lock['architecture'], lock['rootSha256'], lock['statusSha256']) ==
         (1, 'amd64', ROOT_SHA, STATUS_SHA) and lock['sources'] == sources and lock['targets'] == TARGETS,
         'lock source or target drift')
    pins = {(row['suite'], row['filename']): row for *_, rows in indexes for row, _ in rows}
    need(lock['profiles'].keys() == TARGETS.keys(), 'unexpected audio backend in package lock')
    selected = {}
    for backend, rows in lock['profiles'].items():
        need(rows and len({row['package'] for row in rows}) == len(rows), f'invalid profile pins: {backend}')
        for row in rows:
            need(pins.get((row['suite'], row['filename'])) == row, f'package row has no signed match: {row["filename"]}')
            path = package_file(row)
            need(path not in selected or selected[path] == row, f'package lock conflicts at {path.name}')
            selected[path] = row
    return selected


def check_control(path, row):
    control = subprocess.check_output(['dpkg-deb', '-f', path, 'Package', 'Version', 'Architecture'], text=True)
    fields = dict(line.split(': ', 1) for line in control.splitlines())
    need((fields['Package'], fields['Version'], fields['Architecture']) == (row['package'], row['version'], row['arch']),
         f'DEB control metadata differs from signed index: {path.name}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('plan', 'stage', 'verify'))
    parser.add_argument('--download', action='store_true', help='allow fetching missing locked DEBs into the private directory')
    args = parser.parse_args()
    if args.download and args.action != 'stage':
        parser.error('--download is only for stage')
    need(OUT.parent.resolve() == OUT.parent and not OUT.is_symlink(), 'unexpected private output directory')
    OUT.mkdir(exist_ok=True)
    verified = OUT / 'package-stage.exit'
    if args.action != 'plan':
        verified.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT, prefix='apt-') as scratch:
        work = Path(scratch)
        sources, indexes = signed_indexes(work)
        if args.action == 'plan':
            plan = resolve(work, sources, indexes)
            path = OUT / LOCK.name
            path.write_text(json.dumps(plan, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
            print(f'{path}: ' + ', '.join(f'{name} {len(rows)} packages' for name, rows in plan['profiles'].items()))
            return
        lock = json.loads(LOCK.read_bytes())
        # Re-solve from the pinned base and signed indices. This detects omission
        # of a dependency in an otherwise correctly signed package set.
        need(lock == resolve(work, sources, indexes), 'locked closure differs from isolated APT simulation')
        rows = verify_lock(lock, sources, indexes)
    need(sum(row['size'] for row in rows.values()) < 100 * (1 << 20), 'unexpectedly large private DEB closure')
    (OUT / 'debs').mkdir(exist_ok=True)
    # The lock is byte-for-byte equal to the independently simulated closure.
    # Stage cache misses in a small bounded pool to avoid extended serial waits.
    if args.action == 'stage':
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=6) as pool:
            tasks = {path: pool.submit(stage_package, row, args.download) for path, row in rows.items()}
            for path in sorted(tasks):
                print(f'{tasks[path].result():8} {path.name}', flush=True)
    for path, row in sorted(rows.items()):
        need(package_matches(path, row), f'SHA-256 or size mismatch: {path.name}')
        check_control(path, row)
        print(f'verified {path.name} {row["sha256"]}', flush=True)
    # Publish the lock and completion marker only after checking every DEB.
    (OUT / LOCK.name).write_bytes(LOCK.read_bytes())
    verified.write_text('0\n', encoding='ascii')
    print(f'PASS signed Ubuntu indices, both offline APT closures, {len(rows)} packages, '
          f'{sum(row["size"] for row in rows.values())} bytes')


if __name__ == '__main__':
    main()
