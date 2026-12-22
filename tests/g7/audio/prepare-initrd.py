#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Overlay a deterministic guest playback build and its fixture bootstrap."""
import hashlib
import json
from pathlib import Path
import runpy
import stat
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / '.work/product-v1'
OUT = WORK / 'merge-v326/g7-audio-final/fixture-playback'
SOURCE = WORK / 'merge-v326/g7-final/prepared'
ASSETS = SOURCE / 'bundle/assets/amd64'
ORIGINAL = '0de2d3144091077c6573b9fb3fe0732c0675295d20fb7f16d7c921077388927e'
AGENT = '8f00cd6811b0f292f464499a34a2fff267b36a576b8f44fca08c55fe6d2221d5'
RELAY = '8d03b6377e043d5c0527f84eec2b4b22b53eb24d57aa198dd6dbe66666f85c50'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(ok, message):
    if not ok:
        raise ValueError(message)


def windows(path):
    return subprocess.check_output(['wslpath','-w',path], text=True).strip()


def main():
    receipt = json.loads((SOURCE/'receipt.json').read_bytes())
    raw = (ASSETS/'native.cpio').read_bytes()
    need(sha(raw) == receipt['initrd']['sha256'] == ORIGINAL, 'prepared joint initrd differs')
    base_path = ASSETS/'manifest.json'
    audio_path = ASSETS/'manifest-gui-audio-relay.json'
    need(sha(base_path.read_bytes()) == receipt['manifests'][base_path.name]['sha256'], 'base manifest differs')
    need(sha(audio_path.read_bytes()) == receipt['manifests'][audio_path.name]['sha256'], 'audio manifest differs')
    base = json.loads(base_path.read_bytes())
    audio = json.loads(audio_path.read_bytes())
    need(audio['AudioRelay'] and audio['WaylandRelay'] and base['WaylandRelay'] and not base['AudioRelay'], 'unexpected relay flags')
    helpers = runpy.run_path(str(WORK/'guest-repack/chrix-guest-agent-repack.py'))
    split_at = receipt['guest']['allNetInitrd']['bytes']
    parse = helpers['parse_newc']
    first = parse(raw[:split_at], 'exact all-net initrd')
    second = parse(raw[split_at:], 'exact G7 relay supplement')
    effective = {entry['name']: entry for entry in first[:-1] + second[:-1]}
    need(sha(effective['agent']['payload']) == AGENT and b'EXA1' in effective['agent']['payload'], 'agent changed')
    need(sha(effective['chrix-audio']['payload']) == RELAY, 'original audio relay changed')
    script = HERE/'supervised-bootstrap.sh'
    boot = script.read_bytes()
    need(boot.startswith(b'#!/bin/sh\n') and b'\r' not in boot, 'bootstrap is not the pinned Unix script')
    subprocess.run(['sh', '-n', script], check=True)

    # Verify the original before replacing the relay and bootstrap. Preserve
    # modes and ownership, and require a reproducible static executable.
    OUT.mkdir(exist_ok=True)
    zig = Path.home()/'.cache/chrix-core-m1/zig-x86_64-linux-0.16.0/zig'
    target = OUT / 'chrix-audio'
    subprocess.run([zig, 'cc', '-target', 'x86_64-linux-musl', '-mcpu=baseline', '-std=c17',
                    '-static', '-Os', '-s', '-Wall', '-Wextra', '-Werror',
                    'native/g3/guest/chrix-audio.c', '-o', target], cwd=ROOT, check=True)
    program = target.read_bytes()
    need(sha(program) == 'f05de7c9b9fe9d8d38302b68b6e2b94ade826dcf57fe43a91e5bf0d0698d6e9e', 'unrecognized relay build')
    helpers['require_static_exec'](program,'amd64','guest playback')
    relay = {**effective['chrix-audio'], 'payload': program, 'size': len(program)}
    old = effective['chrix-audio-init.sh']
    replacement = {**old, 'payload': boot, 'size': len(boot)}
    extra = helpers['emit_newc']([relay, replacement, second[-1]])
    need(helpers['parse_newc'](extra,'fixture overlay')[:-1] == [relay, replacement], 'playback newc roundtrip')
    image = raw + extra
    OUT.mkdir(exist_ok=True)
    cpio = OUT/'native.cpio'
    base['Initrd'] = windows(cpio)
    base['InitrdSha'] = sha(image)
    base['AudioRelay'] = True
    manifest = (json.dumps(base, indent=2) + '\n').encode()
    report = {
        'baseInitrdSha256': ORIGINAL, 'initrdSha256': sha(image), 'initrdBytes': len(image),
        'agentSha256': AGENT, 'relaySha256': sha(program), 'bootstrapSha256': sha(boot),
        'manifestSha256': sha(manifest), 'overrideMembers': ['chrix-audio', 'chrix-audio-init.sh'],
        'runtimeReceiptSha256': sha((SOURCE/'receipt.json').read_bytes()),
        'guestBooted': False, 'microphoneAccessed': False,
    }
    for path, data in ((cpio, image),(OUT/'manifest.json',manifest),(OUT/'receipt.json',(json.dumps(report,indent=2)+'\n').encode())):
        if path.exists(): need(path.read_bytes() == data, f'fixture output differs: {path}')
        else:
            with path.open('xb') as f: f.write(data)
        need(stat.S_ISREG(path.lstat().st_mode) and path.stat().st_nlink == 1, f'not a private byte copy: {path}')
    print(f'PASS EXA1 preserved, 4046 relay and test bootstrap verified, {len(image)} bytes {sha(image)}')
    print(windows(OUT/'manifest.json'))


if __name__ == '__main__':
    main()
