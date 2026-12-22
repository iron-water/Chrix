#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Native ARM64 container witness on a caller-started private Docker endpoint."""
import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools/docker'))
from context import current_sid, fresh, plan, register


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(path):
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', required=True, choices=('engine', 'isolated'))
    parser.add_argument('--endpoint', required=True)
    parser.add_argument('--docker', required=True, type=Path)
    parser.add_argument('--docker-sha256', required=True)
    parser.add_argument('--witness', required=True, type=Path)
    parser.add_argument('--witness-pins', required=True, type=Path)
    parser.add_argument('--witness-pins-sha256', required=True)
    parser.add_argument('--scratch', required=True, type=Path)
    args = parser.parse_args()
    need(os.name == 'nt', 'requires stock Docker CLI on Windows')
    pattern = (r'chrix-engine-probe-[0-9a-f]{32}' if args.mode == 'engine' else
               r'chrix-docker-S-1-[0-9-]+-[A-Za-z0-9]{8,32}')
    need(re.fullmatch(r'npipe:////\./pipe/' + pattern, args.endpoint), 'explicit private Docker pipe required')
    need(sha(args.docker) == args.docker_sha256, 'Docker CLI digest differs')
    need(sha(args.witness_pins) == args.witness_pins_sha256, 'witness manifest digest differs')
    pins = json.loads(args.witness_pins.read_bytes())
    need(sha(args.witness) == pins['archiveSha256'] and pins['tag'] == 'chrix-p8-witness:arm64', 'witness archive digest differs')
    need(not args.scratch.is_symlink() and not args.scratch.is_junction(), 'scratch must not be a redirect')
    work = args.scratch.resolve(strict=True) / ('p8-' + uuid.uuid4().hex[:12])
    work.mkdir()
    config = fresh(work)
    selected = plan(current_sid(), 'absent', args.mode == 'isolated', engine=args.mode == 'engine')
    row, = selected['endpoints']
    row['endpoint'] = args.endpoint
    register(args.docker.resolve(strict=True), config, selected)
    env = {key: val for key, val in os.environ.items() if not key.upper().startswith(('DOCKER_', 'BUILDKIT_', 'BUILDX_', 'COMPOSE_'))}
    env.update(DOCKER_CONFIG=str(config), DOCKER_API_VERSION='1.48')
    commands = []

    def cli(*argv, timeout=100, ok=True):
        command = [str(args.docker.resolve(strict=True)), '--context', row['contextName'], *argv]
        proc = subprocess.run(command, env=env, cwd=work, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
        commands.append(dict(argv=argv, exit=proc.returncode, stdout=proc.stdout, stderr=proc.stderr))
        if ok:
            need(proc.returncode == 0, f'Docker {argv[0]} failed: {proc.stderr.strip()}')
        return proc

    tag = pins['tag']
    name = work.name + '-witness'
    receipt = {'mode': args.mode, 'endpoint': args.endpoint, 'archiveSha256': pins['archiveSha256'], 'stages': commands}
    image_loaded = False
    container_created = False
    try:
        metadata, = json.loads(cli('context', 'inspect', row['contextName']).stdout)
        need(metadata['Endpoints']['docker']['Host'] == args.endpoint, 'context resolved to a different pipe')
        receipt['context'] = row['contextName']
        server = json.loads(cli('version', '--format', '{{json .Server}}').stdout)
        need(server['Os'] == 'linux' and server['Arch'] == 'arm64', 'expected an ARM64 Linux Docker server')
        if args.mode == 'isolated':
            need(server['Platform']['Name'] == 'Chrix isolated', 'unexpected isolated Docker server')
        driver = cli('info', '--format', '{{.Driver}}').stdout.strip()
        need(driver == ('overlay2' if args.mode == 'engine' else 'erofs'), 'unexpected Docker storage driver')
        receipt.update(server=server, driver=driver)
        need(cli('image', 'inspect', tag, ok=False).returncode != 0, 'witness tag already exists in this daemon')
        image_loaded = True
        cli('image', 'load', '--input', str(args.witness.resolve(strict=True)), timeout=160)
        image_id = cli('image', 'inspect', '--format', '{{.Id}} {{.Os}} {{.Architecture}}', tag).stdout.strip()
        need(image_id == pins['configDigest'] + ' linux arm64', 'wrong loaded OCI config or architecture')
        for platform in ('windows/amd64', 'linux/amd64'):
            rejected = cli('create', '--platform', platform, '--pull=never', '--name', name + '-wrong-platform', tag, ok=False)
            if rejected.returncode == 0:
                cli('rm', '-f', name + '-wrong-platform', ok=False)
                raise RuntimeError(f'Docker accepted the unsupported platform {platform}')
        container_created = True
        cli('create', '--platform', 'linux/arm64', '--pull=never', '--name', name, '--network', 'none', tag, timeout=540 if args.mode == 'isolated' else 280)
        cli('start', name, timeout=540 if args.mode == 'isolated' else 150)
        need(cli('wait', name).stdout.strip() == '37', 'unexpected workload exit')
        need(cli('logs', name).stdout.strip() == 'CHRX-P8 aarch64 pid=1', 'missing native PID 1 workload witness')
        cli('rm', '-f', name, timeout=180 if args.mode == 'isolated' else 100)
        container_created = False
        cli('image', 'rm', tag)
        image_loaded = False
        receipt['passed'] = True
    except BaseException as error:
        receipt['error'] = str(error)
        raise
    finally:
        try:
            if container_created:
                cli('rm', '-f', name, ok=False)
            if image_loaded:
                cli('image', 'rm', tag, ok=False)
        finally:
            (work / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(work / 'receipt.json', flush=True)


if __name__ == '__main__':
    main()
