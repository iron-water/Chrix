#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run one real template or Compose case on a fresh private Chrix endpoint."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import uuid

from run import (DockerCli, IMAGES, PIN, clean_env, current_sid, derive_fixture, require,
                 sha256, stop_daemon, stop_owned_machines, wait_endpoint, write_json)
from template_cases import compose_case, first_request, postgres_controls, template_key


def exercise(docker, work, archive, receipt, args):
    def cli(*args, timeout=480):
        result = docker.run(args, timeout=timeout)
        with (work / 'commands.log').open('a', encoding='utf-8') as log:
            log.write(f'{args[0]} rc={result.returncode}\n{result.stdout[-1000:]}{result.stderr[-1000:]}\n')
        require(result.returncode == 0, f'{args[0]} failed: {result.stderr[-400:]}')
        return result.stdout.strip()

    def sql(cid, statement):
        return cli('exec', cid, 'psql', '-U', 'postgres', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-c', statement)

    name = receipt['image']
    pin = IMAGES[name]
    ref = name + '@' + pin['manifestDigest']
    cli('load', '-i', str(archive))
    require(cli('image', 'inspect', ref, '--format', '{{.Id}}') == pin['configDigest'], 'wrong image config')
    store = work / 'home' / '.docker-isolated-v1' / 'resources.json'
    identifiers = []
    seen = set()
    samples = receipt['samples'] = []
    try:
        if args.case == 'boundaries':
            postgres_controls(args, docker, work, cli, ref, receipt, identifiers)
        elif args.case == 'first-request':
            first_request(docker, work, cli, ref, receipt, identifiers)
        elif args.case == 'compose':
            compose_case(docker, work, ref, receipt)
        else:
            health(cli, sql, ref, store, work, samples, identifiers, seen, receipt)
    except Exception:
        if identifiers:
            detail = docker.run(['logs', '--tail', '60', identifiers[-1]], timeout=60)
            (work / 'last-container.log').write_text(detail.stdout + detail.stderr, encoding='utf-8')
        raise
    finally:
        receipt['remove'] = [docker.run(['rm', '-fv', cid], timeout=140).returncode for cid in reversed(identifiers)]
    require(not any(receipt['remove']), 'failed to retire a test container')


def health(cli, sql, ref, store, work, samples, identifiers, seen, receipt):
    for seq in range(3):
        before = {p.name for p in (work / 'home').glob('iso-run-*')}
        begin = time.monotonic()
        cid = cli('create', '--pull=never', '--network=none', '--label', 'chrix.placement=container',
                  '--name', 'pg-template-' + str(seq), '--hostname', 'pg-template',
                  '--env', 'POSTGRES_HOST_AUTH_METHOD=trust',
                  '--health-cmd', 'pg_isready -h 127.0.0.1 -U postgres -d postgres',
                  '--health-interval', '3s', '--health-timeout', '20s', '--health-retries', '50', ref)
        identifiers.append(cid)
        created = time.monotonic()
        created_disks = sorted({p.name for p in (work / 'home').glob('iso-run-*')} - before)
        cli('start', cid)
        started = time.monotonic()
        deadline = started + 420
        while True:
            state = json.loads(cli('inspect', '--format', '{{json .State}}', cid))
            require(state['Running'], f'Postgres did not stay up: {state}')
            if state.get('Health', {}).get('Status') == 'healthy':
                break
            require(time.monotonic() < deadline, f'Postgres not healthy: {state}')
            time.sleep(1)
        ready = time.monotonic()
        data = json.loads(store.read_bytes())
        row = data['Containers'][cid]
        machine = row['Machine']['InstanceId']
        sample = dict(container=cid, machine=machine, restored=row['Restored'], key=template_key(row), health=row['Health'],
                      createSeconds=round(created - begin, 3), startSeconds=round(started - created, 3),
                      internalStartMs=row['StartMilliseconds'], timeToHealthySeconds=round(ready - begin, 3),
                      newColdPlacements=created_disks)
        samples.append(sample)
        print(json.dumps(sample), flush=True)
        require(machine not in seen and len(data['Templates']) == 1, 'missing template or reused live machine')
        recorded, = data['Templates'].values()
        require(sample['health'] == 'healthy' and recorded['Key'] == sample['key'] and
                recorded['Source']['InstanceId'] == samples[0]['machine'], 'wrong health checkpoint')
        seen.add(machine)
        require(row['Restored'] is bool(seq), 'expected exactly one cold start followed by two restores')
        require(not seq or not created_disks, 'a restored container allocated a cold machine during create')
        marker = sql(cid, "SELECT extract(epoch FROM pg_postmaster_start_time()), system_identifier FROM pg_control_system()")
        require('|' in marker and (not seq or samples[0]['postmaster'] == marker), 'postmaster restarted')
        sample['postmaster'] = marker
        require(sql(cid, "SELECT to_regclass('public.after_capture') IS NULL") == 't', 'post-capture changes leaked')
        sql(cid, f'CREATE TABLE after_capture AS SELECT {seq} AS witness')
        require(sql(cid, 'SELECT witness FROM after_capture') == str(seq), 'restored database is not writable')
        write_json(work / 'receipt.json', receipt)
    require(sql(identifiers[0], 'SELECT witness FROM after_capture') == '0', 'child wrote into parent database')
    receipt.update(firstPostgresHealthyColdStartRecorded=True, nextSameKeyStartupRestores=True,
                   independentWrites=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('bundle', 'assets', 'fixture', 'work'):
        parser.add_argument('--' + key, required=True, type=Path)
    parser.add_argument('--dotnet', default='dotnet')
    parser.add_argument('--case', choices=['health', 'boundaries', 'first-request', 'compose'], default='health')
    parser.add_argument('--check-only', action='store_true', help='verify local inputs without creating a work tree or starting processes')
    args = parser.parse_args()
    args.bundle = args.bundle.resolve(strict=True)
    assets = args.assets.resolve(strict=True)
    cli = assets / 'clients/docker.exe'
    require(sha256(cli) == PIN['clients']['docker.exe']['sha256'], 'unexpected Docker client')
    image = 'busybox' if args.case in ('first-request', 'compose') else 'postgres'
    archive = assets / f'images/{image}-amd64.oci.tar'
    meta = json.loads((assets / 'prepared-images.json').read_bytes())['images'][image]
    require(sha256(archive) == meta['archiveSha256'] and meta['manifestDigest'] == IMAGES[image]['manifestDigest']
            and meta['configDigest'] == IMAGES[image]['configDigest'], 'unexpected pinned archive')
    work = args.work.resolve()
    require(not work.exists() and not work.is_relative_to(args.bundle) and not work.is_relative_to(assets),
            'work must be a new directory separate from the bundle and pinned assets')
    args.fixture = args.fixture.resolve(strict=True)
    base = json.loads(args.fixture.read_bytes())
    for key in ('kernel', 'manifest', 'provenance'):
        require(sha256(base[key]) == base[key + 'Sha256'], 'mismatched fixture ' + key)
    require(Path(base['kernel']).stat().st_nlink == 1 and base.get('architecture', 'amd64') == 'amd64',
            'requires an amd64 fixture with single-link kernel')
    require(shutil.which(args.dotnet) and (args.bundle / 'worker').is_dir(), 'missing dotnet or worker')
    host_pin = sha256(args.bundle / 'chrix.dll')
    compose = assets / 'clients/docker-compose.exe'
    if args.case == 'compose':
        require(sha256(compose) == PIN['clients'][compose.name]['sha256'], 'unexpected Compose client')
    if args.check_only:
        print('Inputs verified', args.case, image, host_pin, 'no endpoint started')
        return
    require(os.name == 'nt', 'a Windows console is required')
    import ctypes
    require(not ctypes.windll.shell32.IsUserAnAdmin(), 'use a non-elevated Windows console')
    work.mkdir(parents=True, exist_ok=False)
    for part in ('home', 'cache', 'temp', 'docker-config', 'stage', 'mount'):
        (work / part).mkdir()
    suffix = 'G6' + uuid.uuid4().hex[:10]
    fixture = work / 'fixture.json'
    config = derive_fixture(args.fixture, fixture, suffix)
    config = {k: v for k, v in config.items() if k.casefold() not in
              {'cpus', 'shares', 'buildermanifest', 'buildermanifestsha256'}}
    config['cpus'] = 1
    config['templateImages'] = [] if args.case == 'compose' else [IMAGES[image]['manifestDigest']]
    config['ports'] = [{'protocol': 'tcp', 'hostPort': 0}] if image == 'busybox' else []
    config['ryukImages'] = []
    config['shares'] = []
    if args.case == 'compose':
        plugin = work / 'docker-config/cli-plugins/docker-compose.exe'
        plugin.parent.mkdir()
        shutil.copyfile(compose, plugin)
        require(sha256(plugin) == PIN['clients'][compose.name]['sha256'], 'private Compose copy mismatch')
    write_json(fixture, config)
    endpoint = f'npipe:////./pipe/chrix-docker-{current_sid()}-{suffix}'
    env = dict(clean_env(), CHRIX_HOME=str(work / 'home'), CHRIX_RUNTIME=str(args.bundle / 'worker'),
               CHRIX_NO_WARM_POOL='1', CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_SHARED_CACHE=str(work / 'cache'),
               CHRIX_STAGE_ROOT=str(work / 'stage'), CHRIX_MOUNT_ROOT=str(work / 'mount'),
               TEMP=str(work / 'temp'), TMP=str(work / 'temp'), DOCKER_CONFIG=str(work / 'docker-config'))
    client = DockerCli(cli, endpoint, work / 'docker-config', env, work)
    diagnostic = work / 'daemon.stderr.log'
    receipt = dict(result='FAIL', case=args.case, image=image, manifest=IMAGES[image]['manifestDigest'],
                   archiveSha256=meta['archiveSha256'], dockerSha256=sha256(cli), bundleSha256=host_pin,
                   endpoint=endpoint, pipe='chrix-g6-' + suffix, fixtureSha256=sha256(fixture),
                   provenanceSha256=config['provenanceSha256'], kernelSha256=config['kernelSha256'])
    if args.case == 'compose':
        receipt['composeSha256'] = sha256(plugin)
    write_json(work / 'receipt.json', receipt)
    command = [args.dotnet, str(args.bundle / 'chrix.dll'), 'daemon', '--pipe', receipt['pipe'],
               '--docker-isolated', str(fixture)]
    with (work / 'daemon.stdout.log').open('wb') as out, diagnostic.open('wb') as err:
        daemon = subprocess.Popen(command, cwd=work, env=env, stdout=out, stderr=err,
                                  creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        try:
            server = wait_endpoint(client, daemon, diagnostic, 360)
            require(server['ApiVersion'] == '1.48' and server['Arch'] == 'amd64', 'unexpected isolated API or arch')
            receipt['server'] = dict(api=server['ApiVersion'], arch=server['Arch'], platform=server['Platform']['Name'])
            exercise(client, work, archive, receipt, args)
        finally:
            stop_daemon(daemon, receipt)
            stop_owned_machines(args, work, env, receipt)
            write_json(work / 'receipt.json', receipt)
        require(receipt['daemonExitCode'] == 0 and all(m.get('exit') == 0 for m in receipt['ownedMachineCleanup']),
                'daemon or private machine did not shut down normally')
        receipt['result'] = 'PASS'
        write_json(work / 'receipt.json', receipt)
        print('PASS G6', args.case, work / 'receipt.json')


if __name__ == '__main__':
    main()
