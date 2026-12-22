# SPDX-License-Identifier: GPL-2.0-or-later
"""Optional real-endpoint controls for postgres_template.py. No daemon at import time."""
import hashlib
import http.client
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time
import uuid

from run import DockerHttp, IMAGES, require, write_json

HERE = Path(__file__).resolve().parent
CONTRACT = runpy.run_path(str(HERE.parents[2] / 'api/docker-v1/verify.py'))
POLICY = CONTRACT['read']('contract.json')['templates']
VOLUME = '/var/lib/postgresql/data'
PSQL = ('psql', '-U', 'postgres', '-d', 'postgres', '-XAtq', '-v', 'ON_ERROR_STOP=1')
GUEST_RUNTIME = '/usr/local/lib/chrix/isolated-runtime.py'


def template_key(row):
    """Apply the contract to the daemon's effective fields. Return only the digest."""
    mounts = []
    for item in row['Mounts']:
        require(item['Type'] in ('anonymous', 'tmpfs'), 'expected private mounts only')
        mounts.append(dict(type='volume' if item['Type'] == 'anonymous' else 'tmpfs',
                           target=item['Target'], mode='ro' if item.get('ReadOnly') else 'rw'))
    return CONTRACT['template_digest'](POLICY, dict(imageDigest=row['ImageDigest'],
        env=dict(x.split('=', 1) for x in row['Env']), entrypoint=row['Entrypoint'], cmd=row['Cmd'], mounts=mounts))


def volume_path(row, volumes):
    cid = row['Id']
    require(re.fullmatch('[a-f0-9]{64}', cid) and row['Placement'] == 'container:' + cid and
            row['State'] == 'created' and not row.get('Generation') and not row.get('Intent') and row['GuestId'] == cid,
            'seed requires an unstarted private container')
    mount, = row['Mounts']
    source = hashlib.sha256((cid + '\0' + VOLUME).encode()).hexdigest()
    require(mount['Type'] == 'anonymous' and mount['Target'] == VOLUME and not mount.get('ReadOnly') and
            not mount.get('GuestSource') and mount['Source'] == source, 'unexpected anonymous mount')
    v = volumes[source]
    require(v['Anonymous'] and v['Name'] == source and v['Placement'] == row['Placement'] and
            v['Machine'] == row['Machine'] and not v.get('GuestSource'), 'volume owner mismatch')
    return '/var/lib/chrix-isolated/volumes/' + hashlib.sha256(source.encode()).hexdigest()


def pg_witness(execute, seeded):
    # One SQL row ties the marker (or its absence) to this running cluster and mount.
    value = '(SELECT token FROM public.g6_seed)' if seeded else "to_regclass('public.g6_seed') IS NULL"
    row = execute(*PSQL, '-c', 'SELECT extract(epoch FROM pg_postmaster_start_time()), system_identifier, '
                  f"current_setting('data_directory'), {value} FROM pg_control_system()")
    require(row.count('|') == 3 and '\n' not in row, 'expected a single SQL witness row')
    postmaster, directory, marker = row.rsplit('|', 2)
    require(directory == VOLUME and re.fullmatch(r'\d+(?:\.\d+)?\|\d+', postmaster),
            'invalid postmaster or effective PGDATA')
    require(re.fullmatch('[a-f0-9]{32}', marker) if seeded else marker == 't',
            'missing seed or unexpected seed table in a clean control')
    return postmaster, marker


def initialize_volume(nerd, path):
    # Only the helper touches the empty volume. The Docker target stays at generation 0.
    require(re.fullmatch('/var/lib/chrix-isolated/volumes/[a-f0-9]{64}', path), 'unexpected guest volume path')
    image = 'chrix.local/isolated/' + IMAGES['postgres']['manifestDigest'][7:] + ':verified'
    helper = 'g6-seed-' + uuid.uuid4().hex
    token = uuid.uuid4().hex
    nerd('create', '--name', helper, '--pull=never', '--network=none', '--env', 'POSTGRES_HOST_AUTH_METHOD=trust',
         '--mount', f'type=bind,src={path},dst={VOLUME}', '--entrypoint', 'docker-entrypoint.sh', '--', image, 'postgres')
    stopped = False
    try:
        nerd('start', helper)

        def execute(*argv):
            return nerd('exec', '--', helper, *argv)

        # The stock entrypoint's temporary init server accepts Unix sockets only.
        deadline = time.monotonic() + 420
        while True:
            ready = execute('/bin/sh', '-c', 'for i in 1 2 3 4 5; do '
                            'if pg_isready -q -t 2 -h 127.0.0.1 -U postgres -d postgres; then echo ready; exit 0; fi; '
                            'sleep 1; done; echo waiting')
            if ready == 'ready':
                break
            require(ready == 'waiting' and time.monotonic() < deadline, 'seed database did not become ready')
        execute(*PSQL, '-c', f"CREATE TABLE public.g6_seed AS SELECT '{token}'::text AS token")
        postmaster, readback = pg_witness(execute, True)
        require(readback == token, 'seed SQL readback failed')
        nerd('kill', '--signal', 'SIGINT', helper)
        deadline = time.monotonic() + 90
        while True:
            doc, = json.loads(nerd('inspect', helper))
            state = doc['State']
            require(doc['Name'].lstrip('/') == helper, 'seed helper identity changed')
            if state['Status'] in ('exited', 'stopped'):
                require(not state['Running'] and state['ExitCode'] == 0, 'seed database shutdown failed')
                stopped = True
                break
            require(time.monotonic() < deadline, 'seed database shutdown timed out')
            time.sleep(1)
        return postmaster, readback
    finally:
        if stopped:
            nerd('rm', helper)
        else:
            nerd('rm', '-f', helper)


def seed_volume(args, docker, work, row, volumes):
    # The server defers creates on a hit. Reserve this private volume BEFORE the
    # source template exists, then seed only its empty directory before start.
    path = volume_path(row, volumes)
    machine = row['Machine']
    name = machine['Name']
    scope = sha256_fixture(work)
    expected = hashlib.sha256((scope + '\0' + row['Placement']).encode()).hexdigest()[:24]
    require(name == 'iso-run-' + expected, 'unexpected placement name')
    metadata = json.loads((work / 'home' / name / 'environment.json').read_bytes())
    require(metadata['Name'] == name and metadata['Id'] == machine['InstanceId'] and
            metadata['DockerIsolated']['Key'] == row['Placement'] and
            metadata['DockerIsolated']['Scope'] == scope, 'not the test placement')

    def guest(*argv):
        result = subprocess.run([args.dotnet, str(args.bundle / 'chrix.dll'), '--internal-app', 'live', 'exec', name,
                                 '--id', 'g6-seed-' + uuid.uuid4().hex, '--timeout', '100', '--',
                                 '/usr/bin/python3', '-S', *argv], cwd=work, env=docker.base_env,
                                capture_output=True, timeout=120)
        action = argv[2] if argv[0] == GUEST_RUNTIME else 'volume verification'
        require(result.returncode == 0, f'private seed {action} failed (exit {result.returncode})')
        return result.stdout.decode('utf-8').strip()

    verify = '''import os,sys
fd = os.open(sys.argv[1], os.O_DIRECTORY | os.O_NOFOLLOW)
if sys.argv[2] == 'empty':
    if os.listdir(fd): raise ValueError('volume not empty')
else:
    if 'postmaster.pid' in os.listdir(fd): raise ValueError('database still running')
    with os.fdopen(os.open('PG_VERSION', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)) as f:
        if f.read(16).strip() != '15': raise ValueError('expected initialized PostgreSQL 15 data')
'''
    guest('-c', verify, path, 'empty')
    seed = initialize_volume(lambda *argv: guest(GUEST_RUNTIME, 'nerd', *argv), path)
    guest('-c', verify, path, 'initialized')
    return seed


def sha256_fixture(work):
    return hashlib.sha256((work / 'fixture.json').read_bytes()).hexdigest()


def check_existing(sample, source, machine, before, after):
    old_start, old_cluster = sample['seedPostmaster'].split('|')
    new_start, new_cluster = sample['postmaster'].split('|')
    require(sample['key'] == source['key'] and sample['restored'] is False and
            sample['machine'] == machine != source['machine'] and before == after and
            re.fullmatch('[a-f0-9]{32}', before) and old_start != new_start and
            old_cluster == new_cluster != source['postmaster'].split('|')[1],
            'pre-existing same-key data was not cold-started intact')


def check_different(sample, source, templates):
    left, right = (templates[s['key']] for s in (sample, source))
    require(sample['key'] != source['key'] and sample['restored'] is False and
            sample['machine'] != source['machine'] and sample['postmaster'] != source['postmaster'] and
            left['RuntimeFingerprint'] == right['RuntimeFingerprint'] and left['Scope'] == right['Scope'] and
            left['Source']['InstanceId'] == sample['machine'] and right['Source']['InstanceId'] == source['machine'],
            'different-key cold control did not isolate the key change')


def postgres_controls(args, docker, work, cli, ref, receipt, ids):
    store = work / 'home/.docker-isolated-v1/resources.json'
    samples = receipt['samples'] = []
    def snapshot():
        return json.loads(store.read_bytes())

    def create(case):
        # Keep the official PGDATA at the anonymous mount root for every control.
        before = time.monotonic()
        env = ['-e', 'POSTGRES_HOST_AUTH_METHOD=trust']
        if case == 'different':
            env.extend(['-e', 'POSTGRES_DB=g6_other'])
        cid = cli('create', '--pull=never', '--network=none', '--label', 'chrix.placement=container',
                  '--hostname', 'pg-template', *env, '--health-cmd', 'pg_isready -h 127.0.0.1 -U postgres -d postgres',
                  '--health-interval', '3s', '--health-timeout', '20s', '--health-retries', '50', ref)
        ids.append(cid)
        row = snapshot()['Containers'][cid]
        pin = IMAGES['postgres']
        require(row['Id'] == cid and row['ImageDigest'] == pin['manifestDigest'] and row['ImageId'] == pin['configDigest'] and
                row['Entrypoint'] == ['docker-entrypoint.sh'] and row['Cmd'] == ['postgres'] and
                [e for e in row['Env'] if e.startswith('PGDATA=')] == ['PGDATA=' + VOLUME],
                'expected pinned PostgreSQL image, official entrypoint and default PGDATA')
        return dict(case=case, container=cid, createSeconds=round(time.monotonic() - before, 3), key=template_key(row))

    def start(sample):
        cid = sample['container']
        # The outer failure handler collects logs from the last ID.
        ids.remove(cid)
        ids.append(cid)
        start = time.monotonic()
        cli('start', cid)
        ready = time.monotonic()
        while True:
            state = json.loads(cli('inspect', '--format', '{{json .State}}', cid))
            require(state['Running'], 'Postgres stopped before ready')
            if (state.get('Health') or {}).get('Status') == 'healthy':
                break
            require(time.monotonic() - ready < 420, 'Postgres health timeout')
            time.sleep(1)
        data = snapshot()
        row = data['Containers'][cid]
        require(row['Health'] == 'healthy' and row['Generation'] == 1 and template_key(row) == sample['key'],
                'wrong generation, status or key')
        templates = {t['Key']: t for t in data['Templates'].values()}
        require(sample['key'] in templates and len(templates) == len(data['Templates']),
                'missing or ambiguous compatible checkpoint before first SQL')
        sample.update(machine=row['Machine']['InstanceId'], restored=row['Restored'], health=row['Health'],
                      startSeconds=round(ready - start, 3), startToHealthySeconds=round(time.monotonic() - start, 3),
                      internalStartMs=row['StartMilliseconds'])
        sample['runtimeFingerprint'] = templates[sample['key']]['RuntimeFingerprint']
        seeded = sample['case'] == 'prepopulated'
        sample['postmaster'], marker = pg_witness(lambda *cmd: cli('exec', cid, *cmd), seeded)
        if seeded:
            require(row['GuestId'] == cid and row['Mounts'] == target['Mounts'] and
                    data['Volumes'][volume['Name']] == volume, 'seeded volume or guest identity changed')
            sample['afterStartSeedSha256'] = hashlib.sha256(marker.encode()).hexdigest()
            check_existing(sample, source, machine, seed, marker)
        else:
            sample['seedTableAbsent'] = True
        print(sample['case'], sample['health'], 'restored', sample['restored'], flush=True)
        samples.append(sample)
        write_json(work / 'receipt.json', receipt)
        return templates

    def retire(sample):
        cli('rm', '-fv', sample['container'])
        ids.remove(sample['container'])

    pending = create('prepopulated')
    data = snapshot()
    require(not data['Templates'], 'expected empty template store before staging')
    row = data['Containers'][pending['container']]
    machine = row['Machine']['InstanceId']
    volume = data['Volumes'][row['Mounts'][0]['Source']]
    pending['seedPostmaster'], seed = seed_volume(args, docker, work, row, data['Volumes'])
    pending['preStartSeedSha256'] = hashlib.sha256(seed.encode()).hexdigest()
    receipt['seed'] = dict(pgdata=VOLUME, machine=machine, initialized=True, cleanShutdown=True,
                           postmaster=pending['seedPostmaster'], sha256=pending['preStartSeedSha256'])
    write_json(work / 'receipt.json', receipt)
    source = create('source')
    templates = start(source)
    require(source['restored'] is False and source['key'] == pending['key'] and
            templates[source['key']]['Source']['InstanceId'] == source['machine'], 'missing fresh same-key control')
    data = snapshot()
    target = data['Containers'][pending['container']]
    original = data['Containers'][source['container']]
    require(target == row and data['Volumes'][volume['Name']] == volume and
            all(target.get(k) == original.get(k) for k in ('Arch', 'User', 'WorkingDir', 'Hostname', 'Tty',
                'OpenStdin', 'Healthcheck', 'StopSignal', 'Networks', 'Ports', 'Labels')) and
            target['Machine']['Compatibility'] == original['Machine']['Compatibility'],
            'target was started, replaced or incompatible before first Docker start')
    require(start(pending) == templates, 'prepopulated volume changed the source template')
    require('template restore failed:' not in (work / 'daemon.stderr.log').read_text(errors='replace'),
            'restore failure cannot prove the existing-volume guard')
    retire(pending)
    fresh = create('fresh')
    require(start(fresh) == templates and fresh['key'] == source['key'] and fresh['restored'] is True and
            fresh['machine'] != source['machine'] and fresh['postmaster'] == source['postmaster'],
            'fresh same-key positive control failed')
    retire(fresh)
    receipt['existingMountDataForcesColdStart'] = True
    write_json(work / 'receipt.json', receipt)
    other = create('different')
    check_different(other, source, start(other))
    receipt['distinctKeyDoesNotHitTemplate'] = True


# Same argv, environment and digest on every launch. Each HTTP response reports
# the previous request token, so a restored, already-used server cannot pass.
SERVER = r'''set -eu
mkdir -p /www/cgi-bin
cat /proc/sys/kernel/random/uuid > /www/boot
cat > /www/cgi-bin/visit <<'CGI'
#!/bin/sh
set -eu
prior=empty
if test -f /www/last; then prior=$(cat /www/last); fi
token=${QUERY_STRING#id=}
printf '%s' "$token" > /www/last
printf 'Content-Type: text/plain\r\n\r\n%s %s %s\n' "$(cat /www/boot)" "$prior" "$token"
CGI
chmod 755 /www/cgi-bin/visit
(while ! netstat -ltn | grep -q ':8080 .*LISTEN'; do sleep 1; done; echo G6-LISTENING) &
exec httpd -f -p 8080 -h /www
'''


def mark_ready(pipe, cid):
    # The existing machine-v1 client validates envelopes and method responses.
    require(re.fullmatch('chrix-g6-G6[0-9a-f]{10}', pipe) and re.fullmatch('[0-9a-f]{64}', cid),
            'expected a private G6 daemon and full container ID')
    sys.path.insert(0, str(HERE.parents[1] / 'machine-v1'))
    try:
        import contract_test
    finally:
        sys.path.pop(0)
    client = contract_test.Client(contract_test.load_spec(contract_test.DEFAULT_OPENRPC), pipe, timeout=150)
    try:
        client.initialize()
        require('dockerIsolated' in client.capabilities, 'missing isolated capability')
        result = client.request('docker.template.markReady', {'containerId': cid})
        require(result.get('accepted') is True, 'markReady not accepted')
    finally:
        client.close()


def visit(port, token):
    require(1024 <= port <= 65535, 'invalid loopback publication')
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=25)
    try:
        conn.request('GET', '/cgi-bin/visit?id=' + token, headers={'Connection': 'close'})
        response = conn.getresponse()
        require(response.status == 200, 'expected HTTP 200 from published workload')
        return response.read(256).decode('ascii').strip()
    finally:
        conn.close()


def check_visit(response, token, prior='empty', boot=None):
    actual, previous, echoed = response.split()
    require(str(uuid.UUID(actual)) == actual and (not boot or boot == actual) and previous == prior and echoed == token,
            'unexpected server identity, inherited request or response token')
    return actual


def first_request(docker, work, cli, ref, receipt, ids):
    store = work / 'home/.docker-isolated-v1/resources.json'
    http = DockerHttp(docker.endpoint)
    samples = receipt['samples'] = []

    def launch(case, publish):
        options = ['-p', '127.0.0.1::8080'] if publish else []
        before = time.monotonic()
        cid = cli('create', '--pull=never', '--hostname', 'g6-first', '--label', 'chrix.placement=container',
                  *options, ref, 'sh', '-c', SERVER)
        ids.append(cid)
        cli('start', cid)
        until = time.monotonic() + 80
        while 'G6-LISTENING' not in cli('logs', '--tail', '5', cid, timeout=60).splitlines():
            require(time.monotonic() < until, 'no listener marker before first HTTP request')
            time.sleep(1)
        doc = http.json('GET', '/containers/' + cid + '/json')
        row = json.loads(store.read_bytes())['Containers'][cid]
        require(doc['State']['Running'] and row['Generation'] == 1 and not row.get('Healthcheck') and
                row['ImageDigest'] == IMAGES['busybox']['manifestDigest'] and row['Placement'] == 'container:' + cid and
                doc['Chrix']['MachineId'] == row['Machine']['InstanceId'] and doc['Chrix']['Restored'] is row['Restored'],
                'wrong workload, generation or automatic health signal')
        sample = dict(case=case, container=cid, machine=doc['Chrix']['MachineId'], key=template_key(row),
                      restored=row['Restored'], internalStartMs=row['StartMilliseconds'],
                      createToRunningSeconds=round(time.monotonic() - before, 3))
        if publish:
            binding, = doc['NetworkSettings']['Ports']['8080/tcp']
            require(binding['HostIp'] == '127.0.0.1', 'expected loopback-only publication')
            sample['port'] = int(binding['HostPort'])
        else:
            require(not row['Ports'], 'expected unpublished control')
        require(not samples or sample['key'] == samples[0]['key'], 'witness changed template key')
        require(all(s['machine'] != sample['machine'] for s in samples), 'private machine was reused')
        samples.append(sample)
        print(case, 'listening', 'restored', sample['restored'], flush=True)
        write_json(work / 'receipt.json', receipt)
        return sample

    def signal(sample, expect_capture):
        data = json.loads(store.read_bytes())
        require(not data['Templates'] and not data['Execs'], 'mark must start free of templates and Docker execs')
        before = time.monotonic()
        mark_ready(receipt['pipe'], sample['container'])
        sample.update(accepted=True, markSeconds=round(time.monotonic() - before, 3))
        data = json.loads(store.read_bytes())
        current = data['Containers'][sample['container']]
        require(current['State'] == 'running' and current['Generation'] == 1, 'workload exited or restarted')
        templates = list(data['Templates'].values())
        sample['templateCountAfterMark'] = len(templates)
        write_json(work / 'receipt.json', receipt)
        if expect_capture:
            require(len(templates) == 1 and templates[0]['GuestId'] == sample['container'] and
                    templates[0]['Key'] == sample['key'] and templates[0]['Source']['InstanceId'] == sample['machine'],
                    'manual positive control did not commit a checkpoint')
        else:
            require(not templates, 'manual mark captured previously admitted traffic')
            require('template capture failed:' not in (work / 'daemon.stderr.log').read_text(errors='replace'),
                    'checkpoint error cannot prove ingress refusal')

    # No exec, attach, readiness probe or other workload connection before the first real HTTP GET.
    for name in ('published-first', 'published-same-key'):
        sample = launch(name, True)
        require(sample['restored'] is False, 'request-bearing template reused')
        token = uuid.uuid4().hex
        sample['boot'] = check_visit(visit(sample['port'], token), token)
        require(len(samples) == 1 or samples[0]['boot'] != sample['boot'], 'published boot state inherited')
        sample['firstRequestSawEmpty'] = True
        signal(sample, False)
        second = uuid.uuid4().hex
        check_visit(visit(sample['port'], second), second, token, sample['boot'])
        sample['priorRequestSurvivedMark'] = True
        cli('rm', '-fv', sample['container'])
        ids.remove(sample['container'])
        write_json(work / 'receipt.json', receipt)
    receipt['publishedRequestBeforeMarkNoCapture'] = True

    # Ports have a three-second ingress fence. The positive control has no published
    # port and thus a different runtime fingerprint, while retaining the same key.
    source = launch('manual-unpublished', False)
    require(source['restored'] is False, 'manual source not cold')
    signal(source, True)
    def local(sample, token):
        return cli('exec', sample['container'], 'wget', '-T', '15', '-qO-', 'http://127.0.0.1:8080/cgi-bin/visit?id=' + token)
    token = uuid.uuid4().hex
    source['boot'] = check_visit(local(source, token), token)
    child = launch('manual-restored', False)
    require(child['restored'] is True, 'no restore from clean manual checkpoint')
    new = uuid.uuid4().hex
    child['boot'] = check_visit(local(child, new), new, boot=source['boot'])
    again = uuid.uuid4().hex
    check_visit(local(source, again), again, token, source['boot'])
    receipt.update(machineReadyMarkRespectsCaptureGuards=True, unpublishedRestoreIsolated=True,
                   noInheritedExternalRequestState=True)


def compose_case(docker, work, ref, receipt):
    script = HERE.parent / 'isolated-placement.py'
    env = docker.env()
    env.pop('PYTHONOPTIMIZE', None)
    with (work / 'compose.log').open('wb') as log:
        status = subprocess.run([sys.executable, '-I', '-B', '-u', str(script), '--docker', docker.exe,
                                 '--endpoint', docker.endpoint, '--image', ref, '--scratch', str(work), '--compose'],
                                cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=1800)
    require(status.returncode == 0, 'stock Compose isolation failed, see compose.log and placement.log')
    evidence = json.loads((work / 'compose-receipt.json').read_bytes())
    require(evidence['otherProjectInternal'] is False and evidence['peer']['MachineId'] != evidence['client']['MachineId']
            and all(evidence[k] is True for k in ('otherProjectDnsResolvesOwnName', 'crossMachineHttpByName',
                    'otherProjectJoinDenied', 'otherProjectDnsDenied', 'otherProjectDirectHttpDenied', 'windowsPortReleased')),
            'incomplete Compose evidence')
    receipt['compose'] = evidence
