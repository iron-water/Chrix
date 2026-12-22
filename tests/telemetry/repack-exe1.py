#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Replace the amd64 initrd's agent with the G8 EXE1 agent in a private bundle."""
import argparse
import json
from pathlib import Path
import runpy
import shutil


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--helper', type=Path, required=True, help='existing guest-repack parser and writer')
    p.add_argument('--assets', type=Path, required=True, help='trusted amd64 source manifest')
    p.add_argument('--asset-sha', required=True)
    p.add_argument('--agent', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    helper = runpy.run_path(str(a.helper.resolve(strict=True)))
    obj, _ = helper['load_manifest'](a.assets, 'amd64', a.asset_sha, 'amd64 input')
    source = a.assets.parent
    for key in ('Initrd', 'Root', 'Blank'):
        assert helper['sha256_file'](source / obj[key]) == obj[key + 'Sha'], key
    original = (source / obj['Initrd']).read_bytes()
    info = helper['analyze_initrd'](original, 'amd64', 'amd64 input')
    agent = a.agent.read_bytes()
    helper['require_static_exec'](agent, 'amd64', 'EXA1 agent')
    before = info['members']
    index = info['agentIndex']
    after = before.copy()
    after[index] = dict(before[index], payload=agent, size=len(agent))
    initrd = helper['emit_newc'](after)
    checked = helper['analyze_initrd'](initrd, 'amd64', 'EXA1 output')
    assert info['otherMembersDigest'] == checked['otherMembersDigest']
    helper['compare_members'](before, index, checked['members'], index, 'EXA1 output')
    candidate, manifest = helper['rebuild_manifest'](obj, helper['sha256_bytes'](initrd))
    assert {k for k in obj if candidate[k] != obj[k]} <= {'InitrdSha'}
    a.out.mkdir(parents=True, exist_ok=False)
    for key in ('Root', 'Blank'):
        link = a.out / obj[key]
        try:
            link.hardlink_to(source / obj[key])
        except OSError:
            shutil.copyfile(source / obj[key], link)
    (a.out / obj['Initrd']).write_bytes(initrd)
    (a.out / 'manifest.json').write_bytes(manifest)
    provenance = {'inputManifestSha256': a.asset_sha, 'outputManifestSha256': helper['sha256_bytes'](manifest),
                  'initrdSha256': candidate['InitrdSha'], 'agentSha256': helper['sha256_bytes'](agent),
                  'otherMembersSha256': checked['otherMembersDigest']}
    (a.out / 'provenance.json').write_text(json.dumps(provenance, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(provenance, indent=2))


if __name__ == '__main__':
    main()
