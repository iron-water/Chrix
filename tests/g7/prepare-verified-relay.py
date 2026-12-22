#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare and verify the local v3.0.26 AMD64 G7 assets from pinned inputs in WSL.

This stages the verified host byte-for-byte, without starting a guest or copying a disk.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import shutil
import stat
import subprocess
import tarfile
import tempfile
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.work/product-v1'
MERGE = WORK / 'merge-v326'
DELIVERY = MERGE / 'g7-final'
VERIFIED = MERGE / 'verified'
GUI = WORK / 'gui-assets'
DONOR = ROOT / 'tests/g7/.artifacts/real/475d85a9a76a'
ASSETS = Path('assets/amd64')
MAX_BYTES = 300 * (1 << 20)
MANIFEST_SHA = 'c1b7b44e224a2150710409b08c2307a2c2c4a148f5582cff6eceb73ec1d19fab'
BASE_INITRD_SHA = 'b0bff1cd9df954d0afed1c71c42d399ec6bd09c3c2669df1d5143c6521a164e7'
AGENT_SHA = '8f00cd6811b0f292f464499a34a2fff267b36a576b8f44fca08c55fe6d2221d5'
DONOR_INITRD_SHA = '9e7dfabc0e4c898f76ae12203837e8f3466ec28d534bc12b9fcb9cf4008de4d3'
DONOR_PREFIX_SHA = '5df24f9671893e40a42c892d1b539e2e33c61445cd49a6859292a1bd7bc15698'
GUI_RECEIPT_SHA = 'bd9309fddfeab9ab2edaec308ae3f5322216606b0c7805d03ba8c69dc94edf62'
RELAY_MEMBERS = {
    'init': 0o100755, 'supervise': 0o100755, 'chrix-wayland-relay': 0o100755,
    'chrix-audio': 0o100755, 'chrix-wayland.service': 0o100644,
    'wayland-xterm': 0o100755, 'chrix-audio-init.sh': 0o100755, 'chrix-audio.service': 0o100644,
}
GUI_FILES = {
    'foot': ('usr/bin/foot',),
    'gtk-3-examples': ('usr/bin/gtk3-demo',),
    'xauth': ('usr/bin/xauth',),
    'xterm': ('usr/bin/xterm',),
    'xwayland': ('usr/bin/Xwayland',),
    'firefox': ('usr/bin/firefox', 'usr/lib/firefox/firefox', 'usr/lib/firefox/libxul.so'),
    'shared-mime-info': ('usr/share/mime/packages/freedesktop.org.xml',),
}
AUDIO_FILES = (
    'usr/bin/pulseaudio', 'usr/bin/pipewire-pulse', 'usr/bin/pactl', 'usr/bin/parec', 'usr/bin/pacat',
    'usr/lib/x86_64-linux-gnu/libpulse-simple.so.0', 'usr/lib/systemd/user/pulseaudio.service',
    'usr/lib/systemd/user/pipewire-pulse.service',
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args):
    return subprocess.check_output(args)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    require(stat.S_ISREG(path.lstat().st_mode), f'expected regular file: {path}')
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def pinned(path, expected):
    require(digest(path) == expected, f'SHA-256 mismatch: {path}')
    return path


def metadata(path, expected=None):
    if expected is not None:
        pinned(path, expected)
    return json.loads(path.read_bytes())


def write_json(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write('\n')


def wpath(path):
    return run('wslpath', '-w', str(path)).decode().strip()


def describe(path, known_sha=None):
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': path.stat().st_size,
            'sha256': known_sha if known_sha is not None else digest(path)}


def asset(manifest_path, manifest, key):
    return pinned(manifest_path.parent / manifest[key], manifest[key + 'Sha'])


def load_guest(full):
    normal = VERIFIED / ASSETS / 'manifest.json'
    first = MERGE / 'all-net' / ASSETS / 'manifest.json'
    base = metadata(normal, MANIFEST_SHA)
    require(metadata(first, MANIFEST_SHA) == base, 'verified and all-net manifest mismatch')
    require((base['Version'], base['Architecture'], base['InitrdSha']) == (1, 'amd64', BASE_INITRD_SHA),
            'unexpected all-net AMD64 manifest')
    root = normal.parent / base['Root']
    blank = normal.parent / base['Blank']
    if full:
        pinned(root, base['RootSha'])
        pinned(blank, base['BlankSha'])
    base_path = asset(first, base, 'Initrd')
    base_cpio = base_path.read_bytes()
    require(asset(normal, base, 'Initrd').read_bytes() == base_cpio, 'verified and all-net initrd mismatch')

    donor_path = DONOR / 'assets/native.cpio'
    donor_cpio = pinned(donor_path, DONOR_INITRD_SHA).read_bytes()
    donor_prefix = pinned(MERGE / 'g7-net' / ASSETS / 'native.cpio', DONOR_PREFIX_SHA).read_bytes()
    require(donor_cpio.startswith(donor_prefix), 'real G7 archive has an unexpected prefix')
    relay_cpio = donor_cpio[len(donor_prefix):]
    helpers = runpy.run_path(str(WORK / 'guest-repack/chrix-guest-agent-repack.py'))
    parse = helpers['parse_newc']
    base_records = parse(base_cpio, 'all-net base')
    prefix_records = parse(donor_prefix, 'G7 donor prefix')
    relay_records = parse(relay_cpio, 'G7 donor supplement')
    for blob, records in ((base_cpio, base_records), (donor_prefix, prefix_records), (relay_cpio, relay_records)):
        require(helpers['emit_newc'](records) == blob, 'newc did not round-trip')
    normal_members = {row['name']: row for row in base_records[:-1]}
    prefix_members = {row['name']: row for row in prefix_records[:-1]}
    relay = {row['name']: row for row in relay_records[:-1]}
    require({n: r for n, r in normal_members.items() if n != 'agent'} ==
            {n: r for n, r in prefix_members.items() if n != 'agent'}, 'donor and all-net bootstrap bases diverged')
    require({n: r['mode'] for n, r in relay.items()} == RELAY_MEMBERS, 'unexpected G7 supplement members or modes')
    require(normal_members.keys() & relay.keys() == {'init', 'supervise'}, 'unexpected newc member replacement')
    agent = normal_members['agent']['payload']
    require(sha(agent) == AGENT_SHA and b'EXA1' in agent and normal_members['agent']['mode'] == 0o100755,
            'EXA1-capable agent differs from the pinned payload')
    for name in ('agent', 'init', 'supervise', 'chrix-wayland-relay', 'chrix-audio'):
        payload = agent if name == 'agent' else relay[name]['payload']
        helpers['require_static_exec'](payload, 'amd64', name)
    markers = {
        'init': (b'chrix.wayland=1\0', b'chrix.audio=1\0', b'/agent\0', b'/supervise\0'),
        'supervise': (b'chrix.wayland=1\0', b'chrix.audio=1\0', b'/usr/local/lib/chrix/agent\0'),
        'chrix-wayland-relay': (b'chrix-wayland-0\0', b'wl_shm\0'),
        'chrix-audio': (b'AUD1', b'libpulse-simple.so.0\0'),
        'chrix-wayland.service': (b'ConditionKernelCommandLine=chrix.wayland=1', b'ExecStart=/usr/local/lib/chrix/chrix-wayland-relay'),
        'chrix-audio.service': (b'ConditionKernelCommandLine=chrix.audio=1', b'ExecStart=/usr/local/lib/chrix/chrix-audio-init.sh'),
    }
    for name, required in markers.items():
        require(all(text in relay[name]['payload'] for text in required), f'missing expected production binding: {name}')

    # The prefix is preserved byte-for-byte. Linux unpacks the verified second
    # archive last, so only init/supervise replace existing entries.
    image = base_cpio + relay_cpio
    for row in relay_records[:-1]:
        print(f"relay {row['name']} {len(row['payload'])} bytes {sha(row['payload'])}", flush=True)
    return base, root, blank, image, {
        'allNetManifest': describe(first, MANIFEST_SHA), 'verifiedManifest': describe(normal, MANIFEST_SHA),
        'allNetInitrd': describe(base_path, BASE_INITRD_SHA), 'donorInitrd': describe(donor_path, DONOR_INITRD_SHA),
        'baseAgent': {'bytes': len(agent), 'sha256': AGENT_SHA, 'EXA1Marker': True},
        'supplementSha256': sha(relay_cpio), 'replaced': ['init', 'supervise'],
        'effectiveMembers': {n: {'bytes': r['size'], 'mode': oct(r['mode']), 'sha256': sha(r['payload'])}
                             for n, r in {**normal_members, **relay}.items()},
    }


def read_status(data):
    rows = {}
    for stanza in data.decode().split('\n\n'):
        fields = dict(line.split(': ', 1) for line in stanza.splitlines() if ': ' in line and not line[0].isspace())
        if fields.get('Status') == 'install ok installed':
            rows[fields['Package']] = (fields['Version'], fields['Architecture'])
    return rows


def ext_stat(image, path):
    return subprocess.check_output(['debugfs', '-R', 'stat ' + path, image], stderr=subprocess.DEVNULL, text=True)


def guest_file_hash(image, path):
    with subprocess.Popen(['debugfs', '-R', 'cat ' + path, image], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        result = hashlib.file_digest(process.stdout, 'sha256').hexdigest()
        require(process.wait() == 0, f'cannot read {path} from {image}')
    return result


def check_payloads(image, package_files):
    matches = {}
    for package, paths in GUI_FILES.items():
        expected = set(paths)
        with subprocess.Popen(['dpkg-deb', '--fsys-tarfile', package_files[package]], stdout=subprocess.PIPE) as process:
            with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
                for member in archive:
                    name = member.name.removeprefix('./')
                    if name not in expected:
                        continue
                    guest = '/upper/' + name
                    info = ext_stat(image, guest)
                    if member.issym():
                        require('Type: symlink' in info and f'"{member.linkname}"' in info, f'guest symlink differs: {guest}')
                        matches[name] = {'package': package, 'symlink': member.linkname}
                    else:
                        require(member.isfile() and 'Type: regular' in info and f'Mode:  {member.mode & 0o777:04o}' in info,
                                f'guest file type or executable mode differs: {guest}')
                        with archive.extractfile(member) as payload:
                            digest_in_deb = hashlib.file_digest(payload, 'sha256').hexdigest()
                        require(guest_file_hash(image, guest) == digest_in_deb, f'guest file differs from pinned .deb: {guest}')
                        matches[name] = {'package': package, 'sha256': digest_in_deb, 'bytes': member.size}
                    expected.remove(name)
            # Drain GNU tar end padding before waiting for dpkg-deb.
            while process.stdout.read(1 << 20):
                pass
            require(process.wait() == 0 and not expected, f'missing payloads in {package}: {sorted(expected)}')
        print(f'PASS GUI disk matches {package} package payloads', flush=True)
    return matches


def gui_inputs(base):
    files = GUI / 'overlay-amd64'
    inventory = metadata(GUI / 'VERIFIED.json', GUI_RECEIPT_SHA)
    overlay = inventory['amd64']['overlay']
    gui_path = files / 'manifest.json'
    gui = metadata(gui_path, overlay['manifest'])
    require((gui['Version'], gui['Architecture'], gui['CatalogId'], gui['RootSha'], gui['BlankSha']) ==
            (1, 'amd64', 'ubuntu-gui', base['RootSha'], overlay['blank']), 'GUI overlay has other disk bindings')
    return inventory, gui_path, gui


def check_packages(root, blank, inventory, gui_path, gui):
    files = gui_path.parent
    ubuntu = inventory['amd64']
    overlay = ubuntu['overlay']
    image = asset(gui_path, gui, 'Blank')
    lock = metadata(GUI / 'packages-amd64.lock.json', ubuntu['lockSha256'])['packages']
    pins = metadata(GUI / 'debs-amd64.pins.json', ubuntu['pinsSha256'])
    packages = metadata(files / 'packages.json', overlay['packages'])
    lock_records = {PurePosixPath(row['filename']).name: {k: row[k] for k in ('package', 'version', 'arch', 'size', 'sha256')}
                    for row in lock}
    require(len(lock) == len(lock_records) == len(packages) == ubuntu['packages'] == 142 and
            sum(row['size'] for row in packages) == ubuntu['bytes'] and image.stat().st_size == overlay['blankBytes'] and
            {row['file']: {k: v for k, v in row.items() if k != 'file'} for row in packages} == lock_records and
            gui['OverlayDebs'] == pins == {n: row['sha256'] for n, row in lock_records.items()}, 'GUI package receipts disagree')
    debs = GUI / 'debs/amd64'
    require({p.name for p in debs.glob('*.deb')} == pins.keys(), 'staged .deb set differs from the signed lock')
    package_files = {}
    for name, row in lock_records.items():
        p = pinned(debs / name, row['sha256'])
        require(p.stat().st_size == row['size'], f'.deb size mismatch: {p}')
        package_files[row['package']] = p
    print(f'PASS {len(pins)} local DEB files match the pinned SHA-256 and size', flush=True)

    status = run('unsquashfs', '-cat', root, 'var/lib/dpkg/status')
    installed = read_status(status)
    require(sha(status) == inventory['baseRoot']['amd64StatusSha256'], 'unexpected base dpkg status')
    root_debs = {}
    for name, expected in base['OverlayDebs'].items():
        pkg, version, arch = unquote(name.removesuffix('.deb')).rsplit('_', 2)
        require(installed.get(pkg) == (version, arch), f'base package was not installed at its pinned version: {pkg}')
        if name in pins:
            require(pins[name] == expected, f'base/GUI archive pin conflict: {name}')
        root_debs[pkg] = {'archive': name, 'sha256': expected, 'installedVersion': version, 'arch': arch,
                         'archiveRehashedFromGuiSet': name in pins}
    print(f'PASS {len(root_debs)} base package versions in pinned squashfs dpkg status', flush=True)
    for path in (image, blank):
        subprocess.run(['e2fsck', '-fn', path], check=True, stdout=subprocess.DEVNULL)
    for directory in ('/upper', '/work'):
        info = ext_stat(image, directory)
        require('Type: directory' in info and 'User:     0' in info and 'Group:     0' in info,
                f'expected GUI directory owned by root: {directory}')
    for needed in ('usr/share/mime/mime.cache', 'usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders.cache'):
        require(('Type: regular' in ext_stat(image, '/upper/' + needed)) == (not needed.endswith('/mime.cache')),
                f'unexpected GUI cache inventory: {needed}')
    audio = {}
    for path in AUDIO_FILES:
        listing = run('unsquashfs', '-lls', root, path).decode()
        audio[path] = {'lower': 'squashfs-root/' + path in listing, 'upper': 'Inode:' in ext_stat(image, '/upper/' + path)}
    require(not any(row['lower'] or row['upper'] for row in audio.values()), 'the pinned audio dependency inventory changed')
    return image, {wpath(debs / name): expected for name, expected in pins.items()}, {
        'baseDpkgStatusSha256': sha(status), 'baseDeclaredPackages': root_debs,
        'guiManifest': describe(gui_path, overlay['manifest']), 'guiPackageReceiptSha256': overlay['packages'],
        'guiPackageLockSha256': ubuntu['lockSha256'], 'guiPackageCount': len(pins),
        'guiPackageBytes': sum(row['size'] for row in packages), 'guiUpperHasDpkgStatus': 'Inode:' in ext_stat(image, '/upper/var/lib/dpkg/status'),
        'guiArchiveAndDiskPayloads': check_payloads(image, package_files), 'audioDependencyFiles': audio,
    }


def runtime_files():
    paths = [VERIFIED, VERIFIED / 'worker', VERIFIED / 'x64']
    return {p.relative_to(VERIFIED).as_posix(): {'sha256': digest(p), 'bytes': p.stat().st_size}
            for directory in paths for p in sorted(directory.iterdir()) if p.suffix.lower() in ('.dll', '.exe', '.json')}


def outputs(destination, build, full):
    base, root, blank, image, guest = load_guest(full)
    inventory, gui_path, gui_input = gui_inputs(base)
    gui_blank = gui_path.parent / gui_input['Blank']
    recorded = None if build else metadata(destination / 'receipt.json')
    if full:
        gui_blank, gui_pins, packages = check_packages(root, blank, inventory, gui_path, gui_input)
    else:
        # The prepared bundle has independent copies of the small runtime. The
        # Windows contract preflight can rehash the borrowed disks separately.
        debs = GUI / 'debs/amd64'
        gui_pins = {wpath(debs / name): expected for name, expected in gui_input['OverlayDebs'].items()}
        packages = recorded['packages']
    runtime = runtime_files()
    require({'chrix.exe', 'chrix.dll', 'worker/chrix-net.exe', 'worker/Chrix.Worker.exe', 'worker/Chrix.Worker.dll',
             'worker/chrix-device-shim.dll', 'x64/chrix-kernel.dll', 'Chrix.Wayland.Protocol.dll', 'Chrix.Audio.dll'} <= runtime.keys(),
            'verified runtime is incomplete')
    mime = pinned(DONOR / 'mime.cache', '6fd7ef67f7be559e85ccc71d8fad9ce2d14840bbfc6eedfdf0a2fcf1d22ac94d')
    package_dir = destination / 'bundle'
    assets = package_dir / ASSETS
    manifest = {**base, 'Initrd': 'native.cpio', 'InitrdSha': sha(image), 'Root': wpath(root), 'Blank': wpath(blank),
                'WaylandRelay': True, 'AudioRelay': False}
    gui = {**manifest, 'CatalogId': 'ubuntu-gui', 'Blank': wpath(gui_blank), 'BlankSha': gui_input['BlankSha'],
           'OverlayDebs': gui_pins}
    manifests = {'manifest.json': manifest, 'manifest-gui.json': gui, 'manifest-gui-audio-relay.json': {**gui, 'AudioRelay': True}}
    if build:
        # Leave a bounded margin for the three manifests and the receipt.
        require(sum(row['bytes'] for row in runtime.values()) + len(image) + mime.stat().st_size + (1 << 20) <= MAX_BYTES,
                'planned runtime copies exceed 300 MiB')
        assets.mkdir(parents=True)
        (assets / 'native.cpio').write_bytes(image)
        for name, obj in manifests.items():
            write_json(assets / name, obj)
        for name in runtime:
            p = package_dir / name
            p.parent.mkdir(exist_ok=True)
            shutil.copyfile(VERIFIED / name, p)
        shutil.copyfile(mime, destination / 'mime.cache')
    for name, obj in manifests.items():
        require(metadata(assets / name) == obj, f'output manifest differs: {name}')
    primary = assets / 'native.cpio'
    require(primary.stat().st_nlink == 1 and primary.read_bytes() == image, 'output initrd bytes or link count differs')
    for name, row in runtime.items():
        source, copy = VERIFIED / name, package_dir / name
        require(copy.stat().st_nlink == 1 and digest(copy) == row['sha256'] == digest(source), f'bad runtime byte copy: {name}')
    require(digest(destination / 'mime.cache') == digest(mime), 'MIME cache copy differs')
    manifest_info = {n: {'bytes': (assets / n).stat().st_size, 'sha256': digest(assets / n)} for n in manifests}
    receipt = {'version': 1, 'scope': 'amd64-prepare-only', 'guest': guest, 'packages': packages, 'runtimeCopies': runtime,
               'borrowedDisks': [describe(root, base['RootSha']), describe(blank, base['BlankSha']), describe(gui_blank, gui['BlankSha'])],
               'initrd': {'bytes': len(image), 'sha256': sha(image), 'linkCount': primary.stat().st_nlink}, 'manifests': manifest_info,
               'mimeCache': describe(mime), 'guestBooted': False, 'microphoneAccessed': False}
    if build:
        write_json(destination / 'receipt.json', receipt)
    else:
        require(recorded == receipt, 'output receipt differs')
    added = sum(p.stat().st_size for p in destination.rglob('*') if p.is_file())
    require(added <= MAX_BYTES, 'new files exceed 300 MiB')
    print(f'PASS EXA1 and G7 initrd {receipt["initrd"]}', flush=True)
    if full:
        print(f'PASS {len(runtime)} verified runtime copies, {packages["guiPackageCount"]} GUI DEBs, '
              f'{len(packages["guiArchiveAndDiskPayloads"])} matching on-disk payloads; {added} output bytes', flush=True)
    else:
        print(f'PASS output receipts, manifests and {len(runtime)} runtime copies; {added} output bytes '
              '(external disk and DEB data not reread)', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-only', action='store_true', help='verify published files and all original inputs without writing')
    parser.add_argument('--outputs-only', action='store_true', help='with --verify-only, skip rereading external disk and DEB data')
    args = parser.parse_args()
    if args.outputs_only and not args.verify_only:
        parser.error('--outputs-only requires --verify-only')
    require(shutil.which('wslpath') is not None, 'run this preparation from WSL')
    os.environ['LC_ALL'] = 'C'
    require(not DELIVERY.is_symlink() and DELIVERY.parent.resolve() == MERGE, 'unexpected output parent')
    destination = DELIVERY / 'prepared'
    if args.verify_only:
        require(destination.is_dir() and not destination.is_symlink(), 'prepared directory missing or linked')
        outputs(destination, build=False, full=not args.outputs_only)
    else:
        require(not destination.exists(), 'prepared output already exists; use --verify-only')
        DELIVERY.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=DELIVERY, prefix='.g7-stage-') as stage:
            ready = Path(stage) / 'prepared'
            outputs(ready, build=True, full=True)
            require(not destination.exists(), 'prepared output appeared during staging')
            ready.rename(destination)
    print(wpath(destination))


if __name__ == '__main__':
    main()
