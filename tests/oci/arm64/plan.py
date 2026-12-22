#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Describe exactly which local ARM64 inputs will populate each guest fixture."""
import argparse
import json
import re
from pathlib import Path

from ubuntu_inputs import HERE, digest, need

NATIVE = 'usr/lib/aarch64-linux-gnu/'
LIBRARIES = {
    'libseccomp2': 'libseccomp.so.2', 'libip4tc2': 'libip4tc.so.2', 'libip6tc2': 'libip6tc.so.2',
    'libxtables12': 'libxtables.so.12', 'libnftables1': 'libnftables.so.1', 'libnftnl11': 'libnftnl.so.11',
    'libmnl0': 'libmnl.so.0', 'libnetfilter-conntrack3': 'libnetfilter_conntrack.so.3',
    'libnfnetlink0': 'libnfnetlink.so.0', 'libjansson4': 'libjansson.so.4',
}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--mode', choices=('engine', 'isolated'), required=True)
    cli.add_argument('--out', type=Path, required=True)
    cli.add_argument('--index', action='append', required=True, metavar='SUITE=INRELEASE=SIGNED_NAME=LOCAL_INDEX')
    cli.add_argument('--version', action='append', required=True, metavar='PACKAGE=EXACT_VERSION')
    cli.add_argument('--archive', action='append', default=[], metavar='NAME=LOCAL_PATH=APPROVED_SHA256')
    cli.add_argument('--base-python', default='usr/bin/python3.14')
    a = cli.parse_args()
    pins = json.loads((HERE / 'snapshot-pins.json').read_bytes())
    versions = {k: pin['version'] for k, pin in pins['packages'].items() if a.mode == 'engine' or k != 'docker.io'}
    for raw in a.version:
        name, version = raw.split('=', 1)
        need(name not in versions and version, f'duplicate, frozen or empty package version: {name}')
        versions[name] = version
    archives = {}
    for raw in a.archive:
        name, file, sha = raw.split('=', 2)
        need(name not in archives and re.fullmatch(r'[0-9a-f]{64}', sha), 'duplicate archive or invalid approved hash')
        archives[name] = dict(file=file, sha256=sha)
    members, indices = [], []

    def add(package, member, *paths, mode='0755', group='runtime'):
        need(package in (versions.keys() | archives.keys()), f'missing an exact version or archive pin for {package}')
        members.append(dict(package=package, member=member, paths=list(paths), mode=mode, group=group))

    def library(package, soname):
        path = NATIVE + soname
        add(package, re.escape(path) + r'(?:\.[0-9]+)*', path, mode='0644')

    for package, names in {'containerd': ('containerd', 'containerd-shim-runc-v2', 'ctr'),
                           **({'docker.io': ('dockerd', 'docker-proxy')} if a.mode == 'engine' else {})}.items():
        for name in names:
            path = f'usr/bin/{name}'
            add(package, path, path)
    # Prefer the regular /usr/bin entry when the package installs both names.
    add('runc', r'usr/bin/runc', 'usr/bin/runc')
    add('iptables', 'usr/sbin/xtables-nft-multi', *(f'usr/sbin/{proto}{suffix}'
        for proto in ('iptables', 'ip6tables') for suffix in ('', '-save', '-restore')))
    add('iptables', NATIVE + 'xtables/libxt_NAT.so', *(NATIVE + 'xtables/libxt_' + name + '.so'
        for name in ('NAT', 'MASQUERADE', 'DNAT', 'SNAT', 'REDIRECT')), mode='0644')
    for name in ('addrtype', 'conntrack', 'comment', 'tcp', 'udp', 'mark', 'MARK', 'multiport', 'standard'):
        path = NATIVE + 'xtables/libxt_' + name + '.so'
        add('iptables', path, path, mode='0644')
    for package, soname in LIBRARIES.items():
        library(package, soname)
    if a.mode == 'isolated':
        add('nerdctl', 'nerdctl', 'usr/bin/nerdctl')
        add('dnsmasq-base', 'usr/sbin/dnsmasq', 'usr/sbin/dnsmasq')
        add('erofs-utils', r'usr/(?:sbin|bin)/mkfs\.erofs', 'usr/sbin/mkfs.erofs', 'usr/bin/mkfs.erofs')
        for name in ('bridge', 'host-local', 'loopback', 'portmap', 'firewall', 'tuning'):
            add('containernetworking-plugins', f'usr/lib/cni/{name}', f'opt/cni/bin/{name}')
        for package, soname in {'libdeflate0': 'libdeflate.so.0', 'libxml2-16': 'libxml2.so.16'}.items():
            library(package, soname)
        if 'buildkit' in archives or 'bridge' in archives:
            for name in ('buildkitd', 'buildctl'):
                add('buildkit', 'bin/' + name, 'usr/bin/' + name, group='builder')
            add('bridge', 'chrix-buildkit-bridge', 'usr/bin/chrix-buildkit-bridge', group='builder')
    for raw in a.index:
        suite, release, signed, index = raw.split('=', 3)
        indices.append(dict(suite=suite, inRelease=release, signedName=signed, index=index))
    with a.out.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(dict(mode=a.mode, indices=indices, packages=versions, archives=archives, basePython=a.base_python,
                       members=members), stream, indent=2, sort_keys=True)
        stream.write('\n')
    print('Review and record ARM64 payload plan SHA-256: ' + digest(a.out))


if __name__ == '__main__':
    main()
