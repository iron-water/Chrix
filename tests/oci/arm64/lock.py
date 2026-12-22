#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Propose a reviewable ARM64 payload lock from frozen local package indexes."""
import argparse
import json
from pathlib import Path
import re
import sys
import tempfile
import subprocess

from ubuntu_inputs import HERE, NATIVE_PACKAGES, digest, local, mirror_archives, need, pin, signed_packages, visit_archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('mirror', 'keyring', 'plan', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--plan-sha256', required=True)
    a = parser.parse_args()
    pin(a.plan, a.plan_sha256, 'reviewed payload plan')
    plan = json.loads(a.plan.read_bytes())
    reference = json.loads((HERE / 'snapshot-pins.json').read_bytes())
    need(plan.get('mode') in ('engine', 'isolated') and isinstance(plan.get('packages'), dict) and
         isinstance(plan.get('members'), list), 'expected mode, exact package versions and a member map')
    mirror, keyring = a.mirror.resolve(strict=True), a.keyring.resolve(strict=True)
    pin(keyring, reference['keyringSha256'], 'Ubuntu archive keyring')
    need(a.output.parent.is_dir() and not a.output.exists() and not a.output.is_symlink(), 'output must be a new file')
    with tempfile.TemporaryDirectory(prefix='.arm64-lock-', dir=a.output.parent) as work:
        found = signed_packages(mirror, plan['indices'], keyring, reference, Path(work))
        lock = {**plan, 'schema': 1, 'arch': 'arm64', 'snapshot': reference['snapshot'], 'packages': []}
        for name, version in sorted(plan['packages'].items()):
            rows = [(key, row) for key, records in found.items() if key[:2] == (name, version) for row in records]
            native = [pair for pair in rows if pair[0][2] == 'arm64']
            if native or name in NATIVE_PACKAGES:
                rows = native
            need(rows, f'{name}={version} is absent from the local signed ARM64 packages')
            choices = {(key[2], key[3], row[2], row[3]) for key, row in rows}
            need(len(choices) == 1, f'ambiguous package identity for {name}={version}')
            (_, _, arch, sha), (suite, index, filename, _) = min(rows)
            relative = str(Path(plan.get('debDirectory', 'debs')) / Path(filename).name).replace('\\', '/')
            pin(local(mirror, relative), sha, name)
            lock['packages'].append(dict(package=name, version=version, architecture=arch, sha256=sha,
                                          suite=suite, signedName=index, filename=filename, file=relative))
        lock.pop('debDirectory', None)
        # Recheck the exact proposed records, including actual Debian control metadata.
        artifacts = mirror_archives(mirror, lock, keyring, reference, plan['mode'], Path(work))
        # Resolve aliases in the signed metadata before writing a lock. The
        # materializer will later read only these regular member names.
        by_artifact = {}
        for row in lock['members']:
            by_artifact.setdefault(row['package'], []).append(row)
        for name, rows in by_artifact.items():
            archive, deb, expected = artifacts[name]
            pin(archive, expected, name)
            names = visit_archive(archive, deb, lambda source: {member.name.removeprefix('./') for member in source if member.isfile()})
            for row in rows:
                selector = row['member']
                if selector in names:
                    continue
                alternatives = [key for key in names if re.fullmatch(selector, key)]
                need(len(alternatives) == 1, f'{name}: expected exactly one regular member matching {selector}')
                row['member'] = alternatives[0]
    with a.output.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(lock, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print('Review and independently record ARM64 payload lock SHA-256: ' + digest(a.output))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        print(f'ARM64 Docker input lock: {error}', file=sys.stderr)
        sys.exit(1)
