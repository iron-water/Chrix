#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare two offline, pinned Chrix AMD64 overlays on a disposable Linux builder.

Inputs are independently-verified, unpacked/pinned guest binaries and libraries (regular
files only), not a host package manager or any P3 fixture. This script never runs them.
Both the asset manifest and its receipt remain candidates until a real guest probe passes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MAX_PAYLOAD = 3 << 30
MULTIARCH = {'amd64': (62, 'x86_64-linux-gnu'), 'arm64': (183, 'aarch64-linux-gnu')}
ARM64_KERNEL = ('64BIT', 'KW_PARK', 'PID_NS', 'USER_NS', 'UTS_NS', 'NF_CONNTRACK', 'NF_NAT',
                'NFT_CT', 'NFT_REJECT', 'NETFILTER_XT_MATCH_MULTIPORT', 'NFT_FIB_IPV4', 'CGROUP_BPF')
REQUIRED_KERNEL = ('EROFS_FS', 'SYSVIPC', 'IPC_NS', 'NETFILTER_XT_MATCH_COMMENT', 'NETFILTER_XT_MARK',
                   'CGROUPS', 'CGROUP_PIDS', 'MEMCG', 'NAMESPACES', 'NET_NS', 'TUN', 'VETH', 'BRIDGE', 'OVERLAY_FS',
                   'EXT4_FS', 'BRIDGE_NETFILTER', 'NF_TABLES', 'NF_TABLES_IPV4', 'NFT_COMPAT', 'NFT_NAT', 'NFT_MASQ',
                   'SECCOMP', 'SECCOMP_FILTER', 'VIRTIO_NET', 'VIRTIO_VSOCKETS', 'NET_9P_VIRTIO')
RUNTIME = ('usr/bin/python3', 'usr/bin/containerd', 'usr/bin/containerd-shim-runc-v2', 'usr/bin/ctr', 'usr/bin/runc',
           'usr/bin/nerdctl', 'usr/sbin/dnsmasq', 'usr/sbin/mkfs.erofs', 'usr/sbin/iptables', 'opt/cni/bin/bridge',
           'opt/cni/bin/host-local', 'opt/cni/bin/loopback', 'opt/cni/bin/portmap')
BUILDER = ('usr/bin/buildctl', 'usr/bin/buildkitd')
BUILD_BRIDGE = 'usr/bin/chrix-buildkit-bridge'
# iptables loads these by target/match name. Validate the actual guest paths
# before creating either disk so a missing alias fails at image build time.
RUNTIME_XTABLES = ('MASQUERADE', 'DNAT', 'SNAT', 'NAT', 'conntrack', 'tcp', 'udp', 'comment')
CONTAINERD = 'isolated-runtime.service'
BUILDKIT = 'isolated-buildkit.service'


def need(condition, message):
    if not condition:
        raise ValueError(message)


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate fixture key')
        result[key] = value
    return result


def document(path, pin):
    data = path.read_bytes()
    need(len(data) <= 4 << 20 and hashlib.sha256(data).hexdigest() == pin, 'unverified fixture metadata')
    return json.loads(data, object_pairs_hook=no_duplicates)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def secure_relative(root, raw, must_exist=True):
    need(isinstance(raw, str) and re.fullmatch(r'[A-Za-z0-9_.+@/-]{1,512}', raw), 'invalid fixture path')
    need(not raw.startswith('/') and all(p not in ('', '.', '..') for p in raw.split('/')), 'not a relative fixture path')
    dest = root
    for part in PurePosixPath(raw).parts:
        dest = dest / part
        need(not dest.is_symlink(), 'fixture path uses a link')
    if must_exist:
        need(dest.is_file(), 'missing fixture file')
    return dest


def elf(path, architecture='amd64'):
    with path.open('rb') as f:
        data = f.read(64)
    need(len(data) == 64 and data[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<H', data, 18)[0] == MULTIARCH[architecture][0],
         f'expected {architecture} ELF: {path.name}')


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8', newline='\n')


def assets(inputs, lock_path, pin, architecture='amd64', builder=True, *, staged_name=None):
    lock = document(lock_path, pin)
    need(lock.get('schema') == 1 and lock.get('arch') == architecture and isinstance(lock.get('files'), list)
         and 1 <= len(lock['files']) <= 16384, f'bad {architecture} fixture lock')
    lib = f'usr/lib/{MULTIARCH[architecture][1]}'
    entries, total = {}, 0

    def source_path(name):
        return secure_relative(inputs, staged_name(name) if staged_name else name)

    for record in lock['files']:
        need(set(record) == {'path', 'sha256', 'mode', 'size', 'group'}, 'bad payload entry')
        relative = record['path']
        source = source_path(relative)
        need(relative.startswith(('usr/bin/', 'usr/sbin/', 'usr/lib/', 'usr/share/', 'opt/cni/bin/')) and
             not relative.startswith('usr/share/systemd/') and relative not in entries, 'unexpected or duplicate overlay path')
        mode, size, group = record['mode'], record['size'], record['group']
        need(mode in ('0644', '0755') and type(size) is int and 0 <= size <= MAX_PAYLOAD and group in ('runtime', 'builder'), 'invalid payload metadata')
        total += size
        need(total <= MAX_PAYLOAD and source.stat().st_size == size and digest(source) == record['sha256'], 'payload digest or quota failure')
        if architecture == 'arm64':
            with source.open('rb') as stream:
                native = stream.read(4) == b'\x7fELF'
            if native:
                elf(source, architecture)
        entries[relative] = record
    required_runtime = RUNTIME + (('usr/bin/mkfs.erofs', 'opt/cni/bin/firewall', 'opt/cni/bin/tuning',
                                 'usr/sbin/ip6tables') if architecture == 'arm64' else ())
    required = required_runtime + (BUILDER + (BUILD_BRIDGE,) if builder else ())
    for path in required:
        need(path in entries and entries[path]['mode'] == '0755' and entries[path]['group'] == ('runtime' if path in required_runtime else 'builder'),
             'missing pinned executable: ' + path)
        elf(source_path(path), architecture)
    xtables = RUNTIME_XTABLES + (('addrtype', 'mark', 'MARK', 'multiport', 'standard') if architecture == 'arm64' else ())
    for name in xtables:
        path = f'{lib}/xtables/libxt_{name}.so'
        need(path in entries and entries[path]['group'] == 'runtime', 'missing pinned runtime xtables library: ' + path)
        elf(source_path(path), architecture)
    if builder:
        path = f'{lib}/libnftables.so.1'
        need(path in entries, 'missing pinned libnftables for the isolated builder')
        elf(source_path(path), architecture)
    need(not any(Path(p).name in ('dockerd', 'docker', 'docker-proxy') for p in entries), 'P4 fixture must not contain Docker daemon or CLI')
    return entries


def install(source, destination, mode=0o644):
    destination.parent.mkdir(parents=True, exist_ok=True)
    with source.open('rb') as inp, destination.open('xb') as out:
        shutil.copyfileobj(inp, out, 1 << 20)
    destination.chmod(mode)


def stage_overlay(root, inputs, entries, builder, *, staged_name=None):
    upper = root / 'upper'
    (root / 'work').mkdir(parents=True)
    upper.mkdir()
    for name, row in entries.items():
        if row['group'] == 'builder' and not builder:
            continue
        physical = staged_name(name) if staged_name else name
        dest = secure_relative(upper, physical, False)
        install(secure_relative(inputs, physical), dest, int(row['mode'], 8))
        need(dest.stat().st_size == row['size'] and digest(dest) == row['sha256'], 'fixture input changed during copy')
    install(HERE / 'isolated-runtime.py', upper / 'usr/local/lib/chrix/isolated-runtime.py', 0o755)
    install(HERE / 'isolated-data.sh', upper / 'usr/local/lib/chrix/isolated-data.sh')
    install(HERE / 'isolated-containerd.toml', upper / 'etc/chrix/isolated-containerd.toml')
    units = upper / 'etc/systemd/system'
    install(HERE / CONTAINERD, units / CONTAINERD)
    wants = units / 'multi-user.target.wants'
    wants.mkdir()
    (wants / CONTAINERD).symlink_to('../' + CONTAINERD)
    for unit in ('docker.service', 'docker.socket', 'containerd.service', 'buildkit.service'):
        (units / unit).symlink_to('/dev/null')
    if builder:
        install(HERE / BUILDKIT, units / BUILDKIT)
        install(HERE / 'isolated-buildkit.toml', upper / 'etc/chrix/isolated-buildkit.toml')
        install(HERE / 'buildkit-cni.conflist', upper / 'etc/chrix/buildkit-cni.conflist')
        (wants / BUILDKIT).symlink_to('../' + BUILDKIT)
    return upper


def kernel_options(config_path, pin, architecture):
    need(digest(config_path) == pin, 'unverified kernel configuration')
    config = set(config_path.read_text('utf-8').splitlines())
    required = REQUIRED_KERNEL + (ARM64_KERNEL if architecture == 'arm64' else ())
    missing = [f'CONFIG_{key}=y' for key in required if f'CONFIG_{key}=y' not in config]
    need(not missing, f'{architecture} containers kernel missing: {", ".join(missing)}')


def populate_directory(tree, disk, executables, *, private_dirs):
    command = ('tree=$1; disk=$2; shift 2; chown -hR 0:0 "$tree"; '
               'find "$tree" -type d -exec chmod 755 {} +; '
               'find "$tree" -type f -exec chmod 644 {} +; '
               'chmod 700 "$1"; shift; chmod 755 "$@"; '
               'exec mke2fs -q -F -t ext4 -m 0 -L chrix-g1-rw '
               '-E lazy_itable_init=0,nodiscard -d "$tree" "$disk"')
    private_dir, = private_dirs
    subprocess.run(['fakeroot', 'sh', '-ceu', command, 'p4', str(tree), str(disk), str(tree / private_dir),
                    *(str(tree / name) for name in sorted(executables))], check=True)


def main(argv=None, *, staged_name=None, populate=populate_directory):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', choices=MULTIARCH, default='amd64')
    parser.add_argument('--runtime-only', action='store_true', help='prepare the runtime without an optional BuildKit disk')
    for name in ('input-tree', 'input-lock', 'base-assets', 'kernel-config', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('input-lock', 'base-manifest', 'kernel-config'):
        parser.add_argument('--' + name + '-sha256', required=True)
    parser.add_argument('--disk-gib', type=int, default=4, choices=range(1, 5), metavar='1..4')
    args = parser.parse_args(argv)
    tools = ('fakeroot', 'mke2fs', 'chown') if populate is populate_directory else ('mke2fs',)
    need(sys.platform == 'linux' and all(shutil.which(name) for name in tools),
         'Linux image builder requires ' + ', '.join(tools))
    need(os.geteuid() != 0, 'do not run the fixture image builder as root')
    inputs = args.input_tree.resolve(strict=True)
    base = args.base_assets.resolve(strict=True)
    manifest = document(secure_relative(base, 'manifest.json'), args.base_manifest_sha256)
    need(manifest.get('Version') == 1 and manifest.get('Architecture') == args.arch and not manifest.get('ForeignAbis'), 'wrong native base image')
    kernel_options(args.kernel_config, args.kernel_config_sha256, args.arch)
    entries = assets(inputs, args.input_lock, args.input_lock_sha256, args.arch, not args.runtime_only, staged_name=staged_name)
    for name in ('Root', 'Initrd', 'Blank'):
        path = secure_relative(base, manifest[name])
        need(digest(path) == manifest[name + 'Sha'], 'base image digest mismatch')
    out = args.output.absolute()
    need(out.parent.is_dir() and not out.exists() and not out.is_symlink(), 'use a new local output directory')
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='.candidate-', dir=out) as work:
        receipts = {}
        for kind in (('runtime',) if args.runtime_only else ('runtime', 'builder')):
            target = out / kind
            target.mkdir()
            for item in ('Root', 'Initrd'):
                source = secure_relative(base, manifest[item]); install(source, target / source.name)
            tree = Path(work) / kind
            upper = stage_overlay(tree, inputs, entries, kind == 'builder', staged_name=staged_name)
            data = tree / 'isolated-data'
            data.mkdir(mode=0o700)
            (data / '.chrix-isolated-v1').write_text(args.arch + '\n', encoding='ascii')
            disk = target / 'p4-overlay.ext4'
            with disk.open('xb') as f:
                f.truncate(args.disk_gib << 30)
            executables = {'upper/' + name for name, row in entries.items()
                           if row['mode'] == '0755' and (kind == 'builder' or row['group'] == 'runtime')}
            executables.add('upper/usr/local/lib/chrix/isolated-runtime.py')
            populate(tree, disk, executables, private_dirs={'isolated-data'})
            doc = {**manifest, 'Root': Path(manifest['Root']).name, 'Initrd': Path(manifest['Initrd']).name,
                   'Blank': disk.name, 'BlankSha': digest(disk)}
            dump(target / 'manifest.json', doc)
            receipts[kind] = {'manifestSha256': digest(target / 'manifest.json'), 'diskSha256': doc['BlankSha'],
                              'runtimeScriptSha256': digest(upper / 'usr/local/lib/chrix/isolated-runtime.py')}
        dump(out / 'isolated-provenance.json', {'status': 'prepared-not-runtime-verified', 'arch': args.arch,
              'kernelConfigSha256': args.kernel_config_sha256, 'baseManifestSha256': args.base_manifest_sha256,
              'inputLockSha256': args.input_lock_sha256, 'contents': receipts,
              'pins': {name: entries['usr/bin/' + name]['sha256'] for name in
                       ('containerd', 'runc', 'nerdctl', 'buildctl', 'buildkitd', 'chrix-buildkit-bridge') if 'usr/bin/' + name in entries}})
    print('P4 fixture provenance SHA256 (pin separately): ' + digest(out / 'isolated-provenance.json'))


if __name__ == '__main__':
    main()
