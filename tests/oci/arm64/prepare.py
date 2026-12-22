#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare native ARM64 Docker Engine or isolated media from approved offline inputs."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

from ext4_tree import populate_ext4, staging_name
from ubuntu_inputs import HERE, digest, local, mirror_archives, need, pin, selected_tar
from witness_archive import package as witness_archive

REPO = HERE.parents[2]
ENGINE_SOURCE = REPO / 'native/g3/guest/docker-engine.sh'
OVERLAY_SOURCE = REPO / 'product/Docker/Isolated/guest/prepare-overlay.py'
ARCH = 'arm64'
LIB = 'usr/lib/aarch64-linux-gnu/'


# This dedicated appliance boots Ubuntu's cloud image with an IPv4 interface.
# Keep distro background jobs from reaching public services or changing the
# pinned payload. Leave guest networking, systemd and containerd intact.
ISOLATED_BACKGROUND_UNITS = (
    'chrony.service', 'systemd-timesyncd.service', 'apt-daily.timer', 'apt-daily.service',
    'apt-daily-upgrade.timer', 'apt-daily-upgrade.service', 'unattended-upgrades.service',
    'motd-news.timer', 'motd-news.service', 'ua-timer.timer', 'ua-timer.service',
    'apport-autoreport.timer', 'apport-autoreport.service', 'snapd.service', 'snapd.socket',
    'snapd.seeded.service', 'snapd.snap-repair.timer', 'snapd.snap-repair.service',
)


def populate_isolated(tree, disk, executables, *, private_dirs):
    units = tree / 'upper/etc/systemd/system'
    for name in ISOLATED_BACKGROUND_UNITS:
        (units / name).symlink_to('/dev/null')
    populate_ext4(tree, disk, executables, private_dirs=private_dirs)


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def kernel_identity(a, overlay):
    pin(a.build_inputs, a.build_inputs_sha256, 'kernel build record')
    lines = a.build_inputs.read_text(encoding='ascii').splitlines()
    match = re.fullmatch(r'build=([0-9a-f]{12})', lines[0]) if lines else None
    need(match, 'missing kernel build ID')
    hashes = {}
    for line in lines[1:]:
        row = re.fullmatch(r'([0-9a-f]{64})  (.+/)?([^/]+)', line)
        need(row and row[3] not in hashes, 'invalid kernel build record')
        hashes[row[3]] = row[1]
    need(hashes.keys() == {'g3-linked.elf', '.config', 'chrix-kernel.dll', 'adapter.o'}, 'incomplete kernel build record')
    pin(a.kernel, hashes['chrix-kernel.dll'], 'ARM64 containers kernel')
    overlay.kernel_options(a.kernel_config, hashes['.config'], ARCH)
    pak = module(REPO / 'tools/chrix-bundle.py', 'chrix_bundle')
    image = a.kernel.read_bytes()
    desc = pak.kernel_descriptor(image)
    need(struct.unpack_from('<II', desc, 128) == (183, 1) and desc[48:80].hex() == hashes['g3-linked.elf'], 'wrong kernel guest ABI or ELF pin')
    pe = struct.unpack_from('<I', image, 60)[0]
    section = pe + 24 + struct.unpack_from('<H', image, pe + 20)[0]
    size, _, raw, offset = struct.unpack_from('<4I', image, section + 8)
    need(min(size, raw) >= 176, 'ARM64 kernel live descriptor missing')
    magic, *rvas, cpus = struct.unpack_from('<8s4Q', image, offset + 136)
    need(magic == b'CHRXARP1' and all(rvas) and 1 <= a.cpus <= cpus <= 8, 'ARM64 kernel does not support the configured vCPU count')
    need(re.search(rb'Linux version [^\x00\n]* #' + match[1].encode() + rb' ', image), 'kernel banner build ID differs')
    return match[1], hashes


def base_assets(a, overlay):
    manifest = overlay.document(local(a.base_assets, 'manifest.json'), a.base_manifest_sha256)
    need(manifest.get('Version') == 1 and manifest.get('Architecture') == ARCH and not manifest.get('ForeignAbis'),
         'expected a pinned native ARM64 base with foreign ABIs disabled')
    for role in ('Root', 'Initrd', 'Blank'):
        leaf = manifest[role]
        need(Path(leaf).name == leaf, 'asset filename must be local to the manifest')
        pin(local(a.base_assets, leaf), manifest[role + 'Sha'], role)
    return manifest


def payloads(a, lock, archives, manifest, tree, overlay):
    groups, total = {}, 0
    # A selected member's aliases are separate regular files. No host hardlinks
    # are needed for names such as libxt_MASQUERADE.so or iptables.
    def install(path, data, mode, group):
        nonlocal total
        total += len(data)
        need(total <= overlay.MAX_PAYLOAD and len(groups) < 16384, 'guest payload exceeds fixture bounds')
        need(path.startswith(('usr/bin/', 'usr/sbin/', 'usr/lib/', 'usr/share/', 'opt/cni/bin/')) and
             not path.startswith('usr/share/systemd/') and path not in groups and group in ('runtime', 'builder') and
             mode in ('0644', '0755'), 'invalid or conflicting payload destination: ' + path)
        if a.mode == 'engine':
            need(group == 'runtime', 'unexpected builder payload')
        dest = overlay.secure_relative(tree, staging_name(path), False)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open('xb') as stream:
            stream.write(data)
        dest.chmod(int(mode, 8))
        if data.startswith(b'\x7fELF'):
            overlay.elf(dest, ARCH)
        groups[path] = {'path': path, 'sha256': digest(dest), 'size': len(data), 'mode': mode, 'group': group}

    requests = {}
    seen = set()
    rows = lock.get('members', [])
    need(isinstance(rows, list) and 0 < len(rows) <= 4096, 'missing or excessive payload selection')
    for row in rows:
        if a.runtime_only and row['group'] == 'builder':
            continue
        package, member = row['package'], row['member']
        need(package in archives and (package, member) not in seen and not Path(member).is_absolute() and
             member == Path(member).as_posix() and '..' not in Path(member).parts and '\\' not in member and
             isinstance(row['paths'], list) and 1 <= len(row['paths']) <= 12, 'invalid payload selection')
        seen.add((package, member))
        requests.setdefault(package, {})[member] = row
    for package, members in requests.items():
        archive, deb, expected = archives[package]
        pin(archive, expected, package)
        selected = selected_tar(archive, deb, members.keys())
        for name, blob in selected.items():
            row = members[name]
            for path in row['paths']:
                install(path, blob, row['mode'], row['group'])
    if a.mode == 'isolated':
        # The base's python3 is a symlink. Materialize a native, regular copy
        # from the exact root used by the fixture, informed by the input lock.
        member = lock['basePython']
        need(re.fullmatch(r'usr/bin/python3\.[0-9]+', member), 'expected a Python interpreter member in the pinned base')
        data = subprocess.check_output(['unsquashfs', '-cat', str(a.base_assets / manifest['Root']), member])
        install('usr/bin/python3', data, '0755', 'runtime')
    return groups


def settings(a, args, manifest, provenance):
    # Use Windows-native absolute paths when the builder is WSL. On any other
    # host, the metadata remains usable after relocating its explicit paths.
    def host_path(path):
        raw = str(path.resolve())
        if re.match(r'^/mnt/[a-zA-Z]/', raw):
            return raw[5].upper() + ':\\' + raw[7:].replace('/', '\\')
        return raw
    return dict(architecture=ARCH, kernel=host_path(a.kernel), manifest=host_path(manifest),
                manifestSha256=digest(manifest), provenance=host_path(provenance), provenanceSha256=digest(provenance),
                cpus=a.cpus, ramMiB=a.ram_mib, ports=[dict(protocol='tcp', hostPort=0), dict(protocol='udp', hostPort=0)], **args)


def engine_inputs(overlay, payload, entries):
    core = ('dockerd', 'docker-proxy', 'containerd', 'containerd-shim-runc-v2', 'runc', 'ctr')
    executables = {}
    for name in core:
        path = payload / 'usr/bin' / name
        need(entries.get(f'usr/bin/{name}', {}).get('mode') == '0755', 'missing native Engine executable: ' + name)
        overlay.elf(path, ARCH)
        executables[name] = digest(path)
    net_helpers = [f'usr/sbin/{command}{suffix}' for command in ('iptables', 'ip6tables') for suffix in ('', '-save', '-restore')]
    net_helpers.extend(LIB + 'xtables/libxt_' + name + '.so' for name in (
        'MASQUERADE', 'DNAT', 'SNAT', 'NAT', 'conntrack', 'comment', 'mark', 'MARK', 'multiport', 'tcp', 'udp', 'addrtype', 'standard'))
    for path in net_helpers:
        need(path in entries, 'missing native Engine networking payload: ' + path)
        overlay.elf(payload / staging_name(path), ARCH)
    return executables


def compile_guest(a, source, output, scratch):
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(scratch / 'zig-global'), ZIG_LOCAL_CACHE_DIR=str(scratch / 'zig-local'))
    subprocess.run([str(a.zig), 'cc', '-target', 'aarch64-linux-musl', '-mcpu=generic', '-static', '-O2', '-s',
                    '-Wall', '-Wextra', '-Werror', str(source), '-o', str(output)], env=env, check=True)


def engine(a, overlay, manifest, payload, output, scratch, entries):
    legacy = module(HERE.parent / 'amd64/prepare.py', 'engine_prepare_assets')
    tree = scratch / 'engine'
    tree.mkdir()
    upper = tree / 'upper'
    payload.rename(upper)
    (tree / 'work').mkdir()
    data = tree / 'docker-data'
    data.mkdir(mode=0o700)
    (data / '.chrix-engine-data-v1').write_text('arm64 containers\n', encoding='ascii')
    prefix = upper / 'usr/local/lib/chrix-docker'
    prefix.mkdir(parents=True)
    relay = prefix / 'relay'
    source = REPO / 'native/g3/guest/docker-relay.c'
    compile_guest(a, source, relay, scratch)
    overlay.elf(relay, ARCH)
    entry = prefix / 'engine'
    text = ENGINE_SOURCE.read_text(encoding='utf-8')
    gate = 'case "$(uname -m):$(uname -r)" in x86_64:*-chrix-g3*|x86_64:*-chrix-g5*) ;; *) exit 126;; esac'
    layout = "= 'amd64 containers'"
    need(text.count(gate) == 1 and text.count(layout) == 2, 'upstream Engine supervisor changed; reconcile its ARM64 platform gate')
    arm_gate = (REPO / 'product/Docker/Engine/guest/arm64-engine.sh').read_text(encoding='utf-8').strip()
    entry.write_text(text.replace(gate, arm_gate).replace(layout, '= "$engine_layout"'), encoding='utf-8')
    entry.chmod(0o755)
    config = upper / 'etc/chrix-docker'
    config.mkdir(parents=True)
    overlay.dump(config / 'daemon.json', legacy.DAEMON)
    units = upper / 'etc/systemd/system'
    wants = units / 'multi-user.target.wants'
    wants.mkdir(parents=True)
    (units / 'chrix-docker.service').write_text(legacy.UNIT, encoding='utf-8')
    (wants / 'chrix-docker.service').symlink_to('../chrix-docker.service')
    for service in ('docker.service', 'docker.socket', 'containerd.service'):
        (units / service).symlink_to('/dev/null')
    (upper / 'var/lib/chrix-engine-data').mkdir(mode=0o700, parents=True)
    output.mkdir()
    disk = output / 'engine-overlay.ext4'
    with disk.open('xb') as stream:
        stream.truncate(a.disk_gib << 30)
    programs = {'upper/' + path for path, row in entries.items() if row['mode'] == '0755'}
    programs.update(('upper/usr/local/lib/chrix-docker/relay', 'upper/usr/local/lib/chrix-docker/engine'))
    populate_ext4(tree, disk, programs, private_dirs={'docker-data', 'upper/var/lib/chrix-engine-data'})
    for role in ('Root', 'Initrd'):
        leaf = manifest[role]
        overlay.install(a.base_assets / leaf, output / leaf)
    overlay.dump(output / 'manifest.json', {**manifest, 'Blank': disk.name, 'BlankSha': digest(disk)})
    return {'relaySha256': digest(relay), 'relaySourceSha256': digest(source), 'entrypointSha256': digest(entry),
            'daemonConfigSha256': digest(config / 'daemon.json')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', required=True, choices=('engine', 'isolated'))
    for name in ('mirror', 'keyring', 'lock', 'base-assets', 'kernel', 'kernel-config', 'build-inputs', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('lock', 'base-manifest', 'build-inputs'):
        parser.add_argument('--' + name + '-sha256', required=True)
    parser.add_argument('--zig', type=Path, required=True)
    parser.add_argument('--zig-sha256', required=True)
    parser.add_argument('--name', default='arm64-engine')
    parser.add_argument('--cpus', type=int, default=1, choices=range(1, 9))
    parser.add_argument('--ram-mib', type=int, default=1024, metavar='512..8192')
    parser.add_argument('--disk-gib', type=int, default=4, choices=range(1, 5))
    parser.add_argument('--runtime-only', action='store_true')
    parser.add_argument('--preflight', action='store_true', help='verify inputs and executable headers before writing fixture disks')
    a = parser.parse_args()
    need(sys.platform == 'linux' and os.geteuid() != 0, 'run as a regular Linux builder user')
    need(a.mode != 'engine' or not a.runtime_only, 'runtime-only is an isolated profile option')
    need(512 <= a.ram_mib <= 8192, 'guest RAM is outside 512..8192 MiB')
    need(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,50}', a.name), 'invalid Engine machine name')
    a.output = a.output.absolute()
    need(a.output.parent.is_dir() and not a.output.exists() and not a.output.is_symlink(), 'expected a new output directory')
    a.base_assets = a.base_assets.resolve(strict=True)
    need(not a.kernel.is_symlink() and a.kernel.stat().st_nlink == 1, 'kernel must be a regular single-link file')
    a.kernel = a.kernel.resolve(strict=True)
    a.zig = a.zig.resolve(strict=True)
    pin(a.zig, a.zig_sha256, 'Zig compiler')
    need(subprocess.check_output([str(a.zig), 'version'], text=True).strip() == '0.16.0', 'unexpected Zig compiler version')
    overlay = module(OVERLAY_SOURCE, 'isolated_overlay')
    reference = json.loads((HERE / 'snapshot-pins.json').read_bytes())
    lock = overlay.document(a.lock, a.lock_sha256)
    need(lock.get('schema') == 1 and lock.get('arch') == ARCH and lock.get('mode') == a.mode and lock.get('snapshot') == reference['snapshot'],
         'wrong ARM64 payload lock')
    manifest = base_assets(a, overlay)
    build_id, hashes = kernel_identity(a, overlay)
    with tempfile.TemporaryDirectory(prefix='.arm64-input-', dir=a.output.parent) as folder:
        scratch = Path(folder)
        archives = mirror_archives(a.mirror.resolve(strict=True), lock, a.keyring.resolve(strict=True), reference, a.mode, scratch)
        tree = scratch / 'payload'
        tree.mkdir()
        entries = payloads(a, lock, archives, manifest, tree, overlay)
        staged_lock = scratch / 'overlay-inputs.json'
        overlay.dump(staged_lock, dict(schema=1, arch=ARCH, files=[entries[name] for name in sorted(entries)]))
        executables = None
        if a.mode == 'isolated':
            overlay.assets(tree, staged_lock, digest(staged_lock), ARCH, not a.runtime_only, staged_name=staging_name)
        else:
            executables = engine_inputs(overlay, tree, entries)
        if a.preflight:
            print(f'{a.mode} ARM64 build {build_id}, {len(entries)} native payload entries verified')
            return
        witness = scratch / 'witness.elf'
        compile_guest(a, HERE / 'witness.c', witness, scratch)
        overlay.elf(witness, ARCH)
        evidence = scratch / 'witness.tar'
        witness_info = witness_archive(witness, evidence)
        provenance = a.output / ('engine-provenance.json' if a.mode == 'engine' else 'isolated-provenance.json')
        if a.mode == 'engine':
            details = engine(a, overlay, manifest, tree, a.output, scratch, entries)
            result = a.output / 'manifest.json'
            overlay.dump(provenance, dict(architecture=ARCH, kernelProfile='containers', buildId=build_id,
                fixtureManifestSha256=digest(result), executables=executables, **details, status='prepared-not-runtime-verified',
                inputLockSha256=a.lock_sha256, kernelSha256=hashes['chrix-kernel.dll'], kernelConfigSha256=hashes['.config'],
                baseAssetsSha256=a.base_manifest_sha256, builderZigSha256=a.zig_sha256))
            config = settings(a, {'name': a.name}, result, provenance)
        else:
            flags = ['--runtime-only'] if a.runtime_only else []
            overlay.main(['--arch', ARCH, '--input-tree', str(tree), '--input-lock', str(staged_lock),
                          '--input-lock-sha256', digest(staged_lock), '--base-assets', str(a.base_assets),
                          '--base-manifest-sha256', a.base_manifest_sha256, '--kernel-config', str(a.kernel_config),
                          '--kernel-config-sha256', hashes['.config'], '--output', str(a.output), '--disk-gib', str(a.disk_gib), *flags],
                         staged_name=staging_name, populate=populate_isolated)
            proof = json.loads(provenance.read_bytes())
            proof.update(sourceLockSha256=a.lock_sha256, kernelSha256=hashes['chrix-kernel.dll'], buildId=build_id,
                         maskedBackgroundUnits=ISOLATED_BACKGROUND_UNITS)
            overlay.dump(provenance, proof)
            result = a.output / 'runtime/manifest.json'
            config = settings(a, {'buildId': build_id, 'kernelSha256': hashes['chrix-kernel.dll']}, result, provenance)
            if not a.runtime_only:
                builder = a.output / 'builder/manifest.json'
                config.update(builderManifest=settings(a, {}, builder, provenance)['manifest'], builderManifestSha256=digest(builder))
        overlay.install(staged_lock, a.output / 'overlay-inputs.json')
        overlay.install(evidence, a.output / 'witness.tar')
        overlay.dump(a.output / 'witness-pins.json', {**witness_info, 'archiveSha256': digest(evidence),
            'elfSha256': digest(witness), 'sourceSha256': digest(HERE / 'witness.c'), 'builderZigSha256': a.zig_sha256})
        overlay.dump(a.output / 'fixture.json', config)
    print(f'fixture={a.output / "fixture.json"}')
    print(f'fixtureSha256={digest(a.output / "fixture.json")}')
    print(f'provenanceSha256={digest(provenance)}')
    print(f'witnessPinsSha256={digest(a.output / "witness-pins.json")}')


if __name__ == '__main__':
    try:
        main()
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'ARM64 Docker preparation: {error}', file=sys.stderr)
        sys.exit(1)
