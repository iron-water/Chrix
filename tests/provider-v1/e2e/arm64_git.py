# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare a private ARM64 Git overlay for the real FumoHost test on Linux.

Use the signed Ubuntu snapshot pinned by tools/chrix-x11-kit.py. Supply the
three downloads in --inputs. The paths below are relative to the snapshot at
https://snapshot.ubuntu.com/ubuntu/20261124T000000Z/.

    dists/resolute/InRelease
    dists/resolute/main/binary-arm64/Packages.xz
    pool/main/g/git/git_2.53.0-1ubuntu1_arm64.deb

The builder preserves the source rootfs, initrd and volume label. It does not
run package scripts or install software on the host.
"""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import subprocess
import tempfile

RELEASE = '45f95ce276cdba3e41870516a130e03c58b8b7a79e9546b0efe9e526d255740c'
INDEX = 'main/binary-arm64/Packages.xz'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify(path, expected, size=None):
    if digest(path) != expected or (size is not None and path.stat().st_size != int(size)):
        raise ValueError(f'Input verification failed for {path}')


def build(bundle, inputs, output):
    assets = bundle.resolve(strict=True) / 'assets'
    manifest = json.loads((assets / 'manifest.json').read_bytes())
    manifest_template = manifest.copy()
    if manifest['Architecture'] != 'arm64' or output.resolve().is_relative_to(bundle.resolve()):
        raise ValueError('Use an ARM64 source and a separate output directory')
    for key in ('Initrd', 'Root', 'Blank'):
        source = (assets / manifest[key]).resolve(strict=True)
        if source.parent != assets:
            raise ValueError(f'External source {source}')
        verify(source, manifest[key + 'Sha'])
        manifest[key] = os.path.relpath(source, output)
    release = inputs / 'InRelease'
    verify(release, RELEASE)
    subprocess.run(['gpgv', '--keyring', '/usr/share/keyrings/ubuntu-archive-keyring.gpg', release], check=True)
    hashes = release.read_text().split('\nSHA256:\n', 1)[1].split('\nSHA512:', 1)[0].splitlines()
    sha, size, _ = next(row.split() for row in hashes if row.split()[-1:] == [INDEX])
    index = inputs / 'Packages.xz'
    verify(index, sha, size)
    entry = next(row for row in lzma.decompress(index.read_bytes()).decode().split('\n\n')
                 if row.startswith('Package: git\n'))
    fields = dict(line.split(': ', 1) for line in entry.splitlines() if ': ' in line and not line.startswith(' '))
    if fields['Architecture'] != 'arm64':
        raise ValueError('Expected the ARM64 build of git')
    deb = inputs / Path(fields['Filename']).name
    verify(deb, fields['SHA256'], fields['Size'])
    output.mkdir(parents=True, exist_ok=False)
    image = output / 'blank-git.ext4'
    with tempfile.TemporaryDirectory(prefix='chrix-g4-git-') as tmp:
        tree = Path(tmp)
        (tree / 'work').mkdir()
        subprocess.run(['dpkg-deb', '-x', deb, tree / 'upper'], check=True)
        with image.open('xb') as f:
            f.truncate(128 << 20)
        label = subprocess.check_output(['e2label', assets / manifest_template['Blank']], text=True).strip()
        subprocess.run(['fakeroot', 'bash', '-euc',
                        'chown -Rh 0:0 -- "$1"\n'
                        'mke2fs -q -F -t ext4 -L "$3" -m 0 -E lazy_itable_init=0,nodiscard -d "$1" "$2"',
                        'bash', tree, image, label], check=True)
    subprocess.run(['e2fsck', '-fn', image], check=True)
    manifest.update(Blank=image.name, BlankSha=digest(image))
    pins = {'InRelease': RELEASE, 'Packages.xz': sha, deb.name: fields['SHA256']}
    (output / 'inputs.json').write_text(json.dumps(pins, indent=2) + '\n')
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(output / 'manifest.json', manifest['BlankSha'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for param in ('--bundle', '--inputs', '--out'):
        parser.add_argument(param, required=True, type=Path)
    args = parser.parse_args()
    build(args.bundle, args.inputs, args.out)
