# SPDX-License-Identifier: GPL-2.0-or-later
"""Pin the borrowed image and append current G7 guest binaries to a new initrd."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[2]


def digest(path):
    with path.open('rb') as payload:
        return hashlib.file_digest(payload, 'sha256').hexdigest()


def read_manifest(path):
    with path.open(encoding='utf-8-sig') as source:
        manifest = json.load(source)
    if manifest.get('Version') != 1 or manifest.get('Architecture') != 'amd64':
        raise ValueError(f'expected a version 1 amd64 asset manifest: {path}')
    return manifest


def checked_asset(path, manifest, key):
    asset = (path.parent / manifest[key]).resolve(strict=True)
    if digest(asset) != manifest[key + 'Sha'].lower():
        raise ValueError(f'digest mismatch: {asset}')
    return asset


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('base', 'applications', 'out', 'compiled'):
        parser.add_argument(arg, type=Path)
    opts = parser.parse_args()
    base = read_manifest(opts.base)
    apps = read_manifest(opts.applications)
    initrd = checked_asset(opts.base, base, 'Initrd').read_bytes()
    if not initrd.startswith(b'070701') or b'TRAILER!!!\0' not in initrd:
        raise ValueError('expected the Chrix native amd64 newc initrd')
    append = runpy.run_path(str(ROOT / 'tools/chrix-initramfs.py'))['append']
    guest = ROOT / 'native/g3/guest'
    entries = [(name, 0o100755, (opts.compiled / name).read_bytes())
               for name in ('init', 'supervise', 'chrix-wayland-relay', 'chrix-audio', 'chrix-virgl-relay')]
    entries.extend([
        ('chrix-wayland.service', 0o100644, (guest / 'chrix-wayland.service').read_bytes()),
        ('wayland-xterm', 0o100755, (guest / 'wayland-xterm.sh').read_bytes()),
        ('chrix-audio-init.sh', 0o100755, (guest / 'chrix-audio-init.sh').read_bytes()),
        ('chrix-audio.service', 0o100644, (guest / 'chrix-audio.service').read_bytes()),
    ])
    image = append(initrd, entries)
    with (opts.out / 'native.cpio').open('xb') as target:
        target.write(image)
    receipt = {
        'Version': 1, 'Architecture': 'amd64', 'WaylandRelay': True, 'AudioRelay': True, 'VirglRelay': True,
        'Initrd': 'native.cpio', 'InitrdSha': hashlib.sha256(image).hexdigest(),
    }
    for key in ('Root', 'Blank'):
        receipt[key] = str(checked_asset(opts.applications, apps, key))
        receipt[key + 'Sha'] = apps[key + 'Sha'].lower()
    if 'CatalogId' in apps:
        receipt['CatalogId'] = apps['CatalogId']
    with (opts.out / 'manifest.json').open('x', encoding='utf-8') as target:
        json.dump(receipt, target, indent=2)
        target.write('\n')


if __name__ == '__main__':
    main()
