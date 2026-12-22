# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify a local Ubuntu ARM64 mirror against an independently pinned payload lock."""
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE.parent / 'amd64'))
from inputs import digest, fields, local, need, packages, pin, signed_release  # noqa: E402

INDEX = re.compile(r'(main|universe)/binary-arm64/Packages(?:\.(xz|gz))?\Z')
CORE = {'docker.io', 'containerd', 'runc'}
NATIVE_PACKAGES = CORE | {'iptables', 'dnsmasq-base', 'erofs-utils', 'containernetworking-plugins', 'libseccomp2',
                          'libip4tc2', 'libip6tc2', 'libxtables12', 'libnftables1', 'libnftnl11', 'libmnl0',
                          'libnetfilter-conntrack3', 'libnfnetlink0', 'libjansson4', 'libdeflate0', 'libxml2-16'}


def signed_packages(mirror, indices, keyring, reference, scratch):
    need(1 <= len(indices) <= 12, 'missing or excessive signed ARM64 indices')
    releases, found, seen = {}, {}, set()
    with tempfile.TemporaryDirectory(prefix='gpgv-', dir=scratch) as home:
        for row in indices:
            suite, index = row['suite'], row['signedName']
            need(suite in reference['releases'] and INDEX.fullmatch(index) and (suite, index) not in seen,
                 'expected a unique pinned Resolute ARM64 Packages index')
            seen.add((suite, index))
            release = local(mirror, row['inRelease'])
            pin(release, reference['releases'][suite], 'frozen InRelease')
            if release not in releases:
                releases[release] = signed_release(release, keyring, home)
            metadata, hashed = releases[release]
            need(metadata.get('Suite') == suite and metadata.get('Codename') == 'resolute' and
                 'arm64' in metadata.get('Architectures', '').split(), 'signed suite does not publish ARM64')
            path = local(mirror, row['index'])
            sha, size = hashed[index]
            need(path.stat().st_size == size, 'signed Packages size differs')
            pin(path, sha, 'signed Packages')
            with packages(path, index) as reader:
                stanza = []

                def record():
                    data = fields(stanza)
                    if data.get('Architecture') not in ('arm64', 'all'):
                        return
                    k = (data['Package'], data['Version'], data['Architecture'], data['SHA256'])
                    found.setdefault(k, set()).add((suite, index, data['Filename'], int(data['Size'])))
                for line in reader:
                    if line.strip():
                        stanza.append(line)
                    elif stanza:
                        record()
                        stanza.clear()
                if stanza:
                    record()
    return found


def mirror_archives(mirror, lock, keyring, reference, mode, scratch):
    pin(keyring, reference['keyringSha256'], 'Ubuntu archive keyring')
    index = signed_packages(mirror, lock['indices'], keyring, reference, scratch)
    packages_by_name = {}
    rows = lock.get('packages', [])
    need(isinstance(rows, list) and 1 <= len(rows) <= 128, 'missing or excessive signed ARM64 packages')
    for row in rows:
        name, version, arch, sha = (row[key] for key in ('package', 'version', 'architecture', 'sha256'))
        need(name not in packages_by_name and arch in ('arm64', 'all') and (name not in NATIVE_PACKAGES or arch == 'arm64'),
             'duplicate or wrong-architecture Debian package')
        if name in reference['packages']:
            exact = reference['packages'][name]
            need(arch == 'arm64' and version == exact['version'] and sha == exact['sha256'], f'{name} differs from the DKR ARM64 pin')
        archive = local(mirror, row['file'])
        signed = (row['suite'], row['signedName'], row['filename'], archive.stat().st_size)
        need(archive.suffix == '.deb' and signed in index.get((name, version, arch, sha), ()), f'{name} is not in the signed index')
        pin(archive, sha, name)
        info = fields(subprocess.check_output(['dpkg-deb', '-f', str(archive), 'Package', 'Version', 'Architecture'], text=True).splitlines())
        need(tuple(info[key] for key in ('Package', 'Version', 'Architecture')) == (name, version, arch), 'Debian control architecture mismatch')
        packages_by_name[name] = (archive, True, sha)
    required = CORE if mode == 'engine' else CORE - {'docker.io'}
    need(required <= packages_by_name.keys(), 'missing signed native core runtime packages: ' + ', '.join(sorted(required - packages_by_name.keys())))
    for name, row in lock.get('archives', {}).items():
        need(name not in packages_by_name, 'duplicate ARM64 archive identity')
        archive = local(mirror, row['file'])
        pin(archive, row['sha256'], name)
        packages_by_name[name] = (archive, False, row['sha256'])
    return packages_by_name


def visit_archive(archive, deb, visitor):
    if not deb:
        with tarfile.open(archive, 'r:*') as source:
            return visitor(source)
    with subprocess.Popen(['dpkg-deb', '--fsys-tarfile', str(archive)], stdout=subprocess.PIPE) as process:
        try:
            with tarfile.open(fileobj=process.stdout, mode='r|') as source:
                output = visitor(source)
            while process.stdout.read(65536):
                pass
        except BaseException:
            process.kill()
            raise
        need(process.wait() == 0, 'cannot read signed Debian package')
        return output


def selected_tar(archive, deb, names):
    """Extract only explicitly requested regular members, never tar links or specials."""
    def read(source):
        found, total = {}, 0
        for member in source:
            key = member.name.removeprefix('./')
            if key not in names:
                continue
            total += member.size
            need(member.isfile() and 0 <= member.size <= 256 << 20 and total <= 512 << 20 and key not in found,
                 f'invalid payload member {key}')
            found[key] = source.extractfile(member).read()
        need(names == found.keys(), f'{archive.name} is missing regular members: {sorted(names - found.keys())}')
        return found
    return visit_archive(archive, deb, read)
