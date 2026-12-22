#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build small guest-only playback prefixes from the already verified DEBs."""
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[2] / '.work/product-v1/merge-v326/g7-audio-final'
LOCK = HERE / 'ubuntu-resolute-amd64.lock.json'
MAX_PAYLOAD_BYTES = 390 * (1 << 20)
MAX_PREFIX_BYTES = 165 * (1 << 20)
PULSE_MODULES = {'module-null-sink.so', 'module-native-protocol-unix.so', 'libprotocol-native.so'}
PIPEWIRE_MODULES = {
    'protocol-native', 'protocol-pulse', 'metadata', 'spa-node-factory', 'client-node',
    'adapter', 'link-factory', 'session-manager', 'rt', 'access', 'client-device',
    'spa-device-factory',
}
SPA_LIBRARIES = {'libspa-support.so', 'libspa-audioconvert.so', 'libspa-audiomixer.so', 'libspa-control.so'}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def keep(name, backend):
    p = PurePosixPath(name)
    if p.parts[:2] == ('usr', 'bin'):
        common = {'pactl', 'parec', 'pacat', 'paplay'}
        server = {'pulseaudio'} if backend == 'pulseaudio' else {'pipewire', 'pipewire-pulse', 'wireplumber', 'wpctl'}
        return p.name in common | server
    if p.parts[:2] == ('usr', 'lib'):
        if len(p.parts) == 3 and p.name.startswith('x86_64-linux-gnu'):
            return True
        if len(p.parts) > 3 and p.parts[2] == 'x86_64-linux-gnu':
            if len(p.parts) == 4 or p.parts[3] == 'pulseaudio':
                return p.suffix == '.so' or '.so.' in p.name
            if backend == 'pipewire-pulse' and p.parts[3] == 'pipewire-0.3':
                return p.name.removeprefix('libpipewire-module-').removesuffix('.so') in PIPEWIRE_MODULES
            if backend == 'pipewire-pulse' and p.parts[3] == 'wireplumber-0.5':
                return p.name.endswith('.so')
            return backend == 'pipewire-pulse' and p.parts[3] == 'spa-0.2' and p.name in SPA_LIBRARIES
        return backend == 'pulseaudio' and '/modules/' in name and p.parts[2].startswith('pulse-') and p.name in PULSE_MODULES
    return backend == 'pipewire-pulse' and ((p.parts[:3] == ('usr', 'share', 'pipewire') and p.suffix == '.conf') or
                                           p.parts[:3] == ('usr', 'share', 'wireplumber'))


def collect_members(archive_path, backend, declared, contents):
    # Only copy approved binary/data members. Verify-only hashes these in the
    # package stream and does not create an unpacked tree or retain file data.
    with subprocess.Popen(['dpkg-deb', '--fsys-tarfile', archive_path], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode='r|') as archive:
            for member in archive:
                name = member.name.removeprefix('./')
                if member.isdir() or not keep(name, backend):
                    continue
                path = PurePosixPath(name)
                require(not path.is_absolute() and '..' not in path.parts and path.as_posix() == name,
                        f'unsafe DEB member: {name}')
                data = None
                if member.isfile():
                    require(0 <= member.size <= MAX_PREFIX_BYTES, f'oversized DEB member: {name}')
                    with archive.extractfile(member) as stream:
                        if contents is None or name in declared:
                            checksum = hashlib.file_digest(stream, 'sha256').hexdigest()
                        else:
                            data = stream.read()
                            require(len(data) == member.size, f'truncated DEB member: {name}')
                            checksum = hashlib.sha256(data).hexdigest()
                    mark = ('file', checksum, member.mode & 0o777, member.size)
                elif member.issym():
                    # The pinned libraries and Pulse command aliases only
                    # use same-directory links.
                    link = member.linkname
                    require(link not in ('', '.', '..') and '/' not in link and '\\' not in link,
                            f'unexpected DEB symlink: {name} to {link}')
                    mark = ('link', link)
                elif member.islnk():
                    target = member.linkname.removeprefix('./')
                    require(target in declared and declared[target][0] == 'file', f'unknown DEB hardlink target: {target}')
                    mark = declared[target]
                    if contents is not None:
                        data = contents[target]
                else:
                    raise ValueError(f'unexpected DEB member type: {name}')
                require(declared.setdefault(name, mark) == mark, f'conflicting DEB member: {name}')
                if data is not None:
                    contents[name] = data
        while proc.stdout.read(1 << 20):
            pass
        require(proc.wait() == 0, f'cannot decode {archive_path}')


def stream_payload(target, declared, contents, directories):
    # Write canonical owner/timestamp and the mode from the DEB, even when
    # the Windows staging filesystem synthesizes POSIX permission bits.
    with target.open('xb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0, compresslevel=3) as packed:
        with tarfile.open(fileobj=packed, mode='w|', format=tarfile.GNU_FORMAT) as archive:
            for name in sorted(directories | declared.keys()):
                item = tarfile.TarInfo(name)
                mark = declared.get(name)
                if mark is None:
                    item.type = tarfile.DIRTYPE
                    item.mode = 0o755
                    archive.addfile(item)
                elif mark[0] == 'file':
                    item.mode, item.size = mark[2:]
                    with io.BytesIO(contents[name]) as data:
                        archive.addfile(item, data)
                else:
                    item.type = tarfile.SYMTYPE
                    item.linkname = mark[1]
                    item.mode = 0o777
                    archive.addfile(item)


def verify_payload(target, declared, directories):
    seen = set()
    with tarfile.open(target, mode='r|gz') as archive:
        for member in archive:
            name = member.name
            require(name not in seen, f'repeated archive member: {name}')
            seen.add(name)
            require(member.uid == member.gid == member.mtime == 0, f'non-canonical archive metadata: {name}')
            if member.isdir():
                require(name in directories and member.mode == 0o755, f'unexpected archive directory: {name}')
                continue
            if member.isfile():
                with archive.extractfile(member) as payload:
                    mark = ('file', hashlib.file_digest(payload, 'sha256').hexdigest(), member.mode, member.size)
            elif member.issym() and member.mode == 0o777:
                mark = ('link', member.linkname)
            else:
                raise ValueError(f'unexpected archive record: {name}')
            require(declared.get(name) == mark, f'{target.name} differs from the locked DEB member: {name}')
    require(seen == directories | declared.keys(), f'{target.name} is missing locked members')


def artifact_size():
    return sum(p.stat().st_size for p in OUT.rglob('*') if p.is_file() and not p.is_symlink())


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-only', action='store_true')
    parser.add_argument('--backend', choices=('pulseaudio','pipewire-pulse'), help='verify or replace only one prepared artifact')
    parsed = parser.parse_args()
    lock = json.loads(LOCK.read_bytes())
    require((OUT / 'package-stage.exit').read_text().strip() == '0', 'verified package stage did not complete')
    require((OUT / LOCK.name).read_bytes() == LOCK.read_bytes(), 'staging lock differs from the checked-in input')
    outputs = OUT / 'payloads'
    require(outputs.exists() == (parsed.verify_only or parsed.backend is not None),
            'backend selection applies only to an existing payload directory')
    existing = json.loads((outputs / 'payloads.json').read_bytes()) if outputs.exists() else None
    result = dict(existing['profiles']) if existing else {}
    with tempfile.TemporaryDirectory(dir=OUT, prefix='payload-') as work:
        work = Path(work)
        candidate = work / 'payloads'
        candidate.mkdir()
        for backend, packages in lock['profiles'].items():
            if parsed.backend and backend != parsed.backend:
                continue
            declared = {}
            contents = None if parsed.verify_only else {}
            for row in packages:
                name = PurePosixPath(row['filename']).name
                deb = OUT / 'debs' / name
                require(not deb.is_symlink() and deb.stat().st_size == row['size'] and digest(deb) == row['sha256'],
                        f'{deb} differs from the signed lock')
                collect_members(deb, backend, declared, contents)
            expected = {'usr/bin/pactl', 'usr/bin/parec', 'usr/bin/pacat', f'usr/bin/{backend}',
                        'usr/lib/x86_64-linux-gnu/libpulse-simple.so.0'}
            if backend == 'pipewire-pulse':
                expected |= {'usr/bin/pipewire', 'usr/bin/wireplumber', 'usr/share/wireplumber/wireplumber.conf'}
            require(expected <= declared.keys(), f'missing playback tools for {backend}: {expected - declared.keys()}')
            directories = {parent.as_posix() for name in declared for parent in PurePosixPath(name).parents if parent.parts}
            require(not directories & declared.keys(), f'{backend} has file and directory collisions')
            extracted = sum(mark[3] for mark in declared.values() if mark[0] == 'file')
            require(extracted <= MAX_PREFIX_BYTES, f'{backend} private prefix is oversized')
            target = (outputs if parsed.verify_only else candidate) / (backend + '.tar.gz')
            if not parsed.verify_only:
                require(artifact_size() + extracted <= MAX_PAYLOAD_BYTES, 'transient output could exceed the private budget')
                stream_payload(target, declared, contents, directories)
            verify_payload(target, declared, directories)
            result[backend] = {'file': target.name, 'sha256': digest(target), 'bytes': target.stat().st_size,
                               'unpackedBytes': extracted, 'files': len(declared), 'packages': len(packages)}
            print(backend, result[backend], flush=True)
        receipt = {'version': 1, 'lockSha256': digest(LOCK), 'profiles': result}
        if parsed.verify_only:
            require(receipt == existing, 'audio payload receipt differs')
        else:
            (candidate / 'payloads.json').write_text(json.dumps(receipt, indent=2)+'\n', encoding='utf-8')
            if parsed.backend:
                (candidate / result[parsed.backend]['file']).replace(outputs / result[parsed.backend]['file'])
                (candidate / 'payloads.json').replace(outputs / 'payloads.json')
            else:
                candidate.rename(outputs)
        require(artifact_size() < MAX_PAYLOAD_BYTES, 'package and payload output exceeds the private budget')
    print(f'PASS guest-only audio prefixes, no maintainer scripts, {artifact_size()} private bytes')


if __name__ == '__main__':
    main()
