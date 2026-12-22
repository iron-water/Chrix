# SPDX-License-Identifier: GPL-2.0-or-later
"""Build an amd64 graphics acceptance upper from the local, hash-pinned packages."""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import subprocess
import tarfile

ASSETS = runpy.run_path(str(Path(__file__).with_name('repack-guest.py')))


def package_plan(pins_path, firefox_path, packages):
    pins = json.loads(pins_path.read_bytes())
    firefox = json.loads(firefox_path.read_bytes())['packages']
    if len(firefox) != 1 or any(firefox[0].get(key) != value for key, value in
                                [('package', 'firefox'), ('arch', 'amd64'), ('source', 'mozilla')]):
        raise ValueError('expected one pinned native Mozilla Firefox package')
    pins[Path(firefox[0]['filename']).name] = firefox[0]['sha256']
    candidates = {package.name: package for package in packages.glob('*.deb')}
    absent = pins.keys() - candidates.keys()
    if absent:
        raise ValueError('pending GUI packages: ' + ', '.join(sorted(absent)))
    for name, expected in sorted(pins.items()):
        package = candidates[name]
        if package.is_symlink() or ASSETS['digest'](package) != expected:
            raise ValueError(f'GUI package does not match its pin: {package}')
        yield package, expected


def guest_path(raw):
    path = PurePosixPath(raw)
    if path.is_absolute() or '..' in path.parts or path.parts and path.parts[0] in {'bin', 'sbin', 'lib', 'lib64'}:
        raise ValueError('unexpected path in GUI package: ' + raw)
    return path


def app_upper(packages, target):
    seen = set()
    with target.open('xb') as stream, tarfile.open(fileobj=stream, mode='w|', bufsize=1 << 20, format=tarfile.PAX_FORMAT) as archive:
        for name in ('upper', 'work'):
            entry = tarfile.TarInfo(name)
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o755
            archive.addfile(entry)
        for package, _ in packages:
            with subprocess.Popen(['dpkg-deb', '--fsys-tarfile', package], stdout=subprocess.PIPE) as reader:
                with tarfile.open(fileobj=reader.stdout, mode='r|', bufsize=1 << 20) as members:
                    for member in members:
                        path = guest_path(member.name)
                        if not path.parts:
                            continue
                        name = ('upper' / path).as_posix()
                        if member.isdir() and name in seen:
                            continue
                        if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
                            raise ValueError(f'unsupported archive member: {path}')
                        member.name = name
                        member.pax_headers.pop('path', None)
                        if member.islnk():
                            member.linkname = ('upper' / guest_path(member.linkname)).as_posix()
                            member.pax_headers.pop('linkpath', None)
                        archive.addfile(member, members.extractfile(member) if member.isfile() else None)
                        seen.add(name)
                if reader.wait():
                    raise RuntimeError(f'dpkg-deb failed to unpack {package}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('base_manifest', 'debs', 'ubuntu_pins', 'firefox_pins', 'out'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    base = ASSETS['read_manifest'](args.base_manifest)
    packages = list(package_plan(args.ubuntu_pins, args.firefox_pins, args.debs))
    args.out.mkdir()
    overlay = args.out / 'blank-gui.ext4'
    tmp = args.out / 'upper.tar'
    app_upper(packages, tmp)
    with overlay.open('xb') as file:
        file.truncate(1024 << 20)
    subprocess.run(['mke2fs', '-q', '-t', 'ext4', '-L', 'chrix-g1-rw', '-E', 'lazy_itable_init=0,nodiscard', '-d', tmp, overlay], check=True)
    tmp.unlink()
    # Record relative asset paths so the manifest also resolves on Windows for Chrix.
    manifest = {'Version': 1, 'Architecture': 'amd64', 'CatalogId': 'ubuntu-gui'}
    for key in ('Initrd', 'Root'):
        original = (args.base_manifest.parent / base[key]).resolve(strict=True)
        manifest[key] = os.path.relpath(original, args.out)
        manifest[key + 'Sha'] = base[key + 'Sha']
    manifest.update(Blank=overlay.name, BlankSha=ASSETS['digest'](overlay))
    (args.out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    (args.out / 'packages.json').write_text(json.dumps({p.name: sha for p, sha in packages}, indent=2) + '\n')
    print(f'Prepared {len(packages)} pinned guest packages in {overlay.name}')


if __name__ == '__main__':
    main()
