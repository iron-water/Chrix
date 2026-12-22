#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Real CLI fixtures for the private G6 endpoint. All paths and ports are per run."""
import argparse
import errno
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import urllib.request


def cli(args):
    def docker(*argv, check=True, timeout=230):
        started = time.monotonic()
        with (args.scratch / 'placement.log').open('a', encoding='utf-8', buffering=1) as log:
            log.write(f'{argv!r} pending\n')
            proc = subprocess.run([args.docker, '--host', args.endpoint, *argv], cwd=args.scratch, env=os.environ,
                                  capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
            log.write(f'exit={proc.returncode} elapsed={time.monotonic() - started:.2f}s\n{proc.stdout}{proc.stderr}\n')
            if check and proc.returncode != 0:
                raise RuntimeError(f'docker {argv[0]} failed: {proc.stderr.strip()}')
        return proc
    return docker


def inspect_chrix(args, identity):
    # The stock CLI decodes Docker inspect into its own typed struct and omits
    # extension fields. Read the same private endpoint when asserting Chrix data.
    if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,128}', identity):
        raise ValueError('invalid test container identity')
    pipe = args.endpoint.removeprefix('npipe:////./pipe/')
    path = '\\\\.\\pipe\\' + pipe
    request = f'GET /v1.48/containers/{identity}/json HTTP/1.1\r\nHost: chrix\r\nConnection: close\r\n\r\n'.encode('ascii')
    with open(path, 'r+b', buffering=0) as stream:
        stream.write(request)
        response = bytearray()
        while b'\r\n\r\n' not in response and len(response) < 65536:
            chunk = stream.read(4096)
            if not chunk:
                raise EOFError('short inspect response header')
            response.extend(chunk)
        head, body = response.split(b'\r\n\r\n', 1)
        if not head.startswith(b'HTTP/1.1 200 '):
            raise AssertionError(head.decode('ascii', 'replace'))
        header = re.search(rb'(?im)^content-length: ([0-9]+)\r?$', head)
        assert header is not None
        size = int(header[1])
        while len(body) < size:
            chunk = stream.read(min(4096, size - len(body)))
            if not chunk:
                raise EOFError('short inspect response')
            body.extend(chunk)
        return json.loads(body)


def assert_port_released(address, port):
    # HTTP can fail while the Windows listener remains open. Winsock may report
    # a timeout for a closed port, so require that the address can also be rebound.
    try:
        with socket.create_connection((address, port), timeout=2):
            raise AssertionError('Windows TCP listener is still accepting connections after stop')
    except OSError as error:
        if not isinstance(error, TimeoutError) and error.errno != errno.ECONNREFUSED:
            raise AssertionError(f'Unexpected TCP probe failure after stop: {error!r}') from error
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        probe.bind((address, port))


def run_compose(args, docker):
    config = args.scratch / 'placements.json'
    config.write_text(json.dumps({'services': {
        'peer': {'image': args.image, 'pull_policy': 'never',
                 'command': ['sh', '-c', 'mkdir -p /www; printf G6-COMPOSE >/www/index.html; exec httpd -f -p 8080 -h /www'],
                 'ports': [{'target': 8080, 'host_ip': '127.0.0.1'}]},
        'client': {'image': args.image, 'pull_policy': 'never', 'labels': {'chrix.placement': 'container'},
                   'command': ['sleep', '600']},
    }}), encoding='utf-8')
    project = ('c' + args.scratch.name).lower()
    other = project + 'other'
    compose = ['compose', '-p', project, '-f', str(config)]
    resources = []
    net = other + '_default'
    net_created = False
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        docker('compose', 'version')
        docker(*compose, 'up', '-d', '--pull', 'never', 'peer', timeout=260)
        peer_id = docker(*compose, 'ps', '-q', 'peer').stdout.strip()
        peer = inspect_chrix(args, peer_id)
        assert peer['State']['Running'] and peer['Chrix']['Placement'] == 'project'
        bind = peer['NetworkSettings']['Ports']['8080/tcp'][0]
        assert bind['HostIp'] == '127.0.0.1' and int(bind['HostPort']) >= 1024
        host, port = bind['HostIp'], int(bind['HostPort'])
        url = f'http://{host}:{port}/'
        with opener.open(url, timeout=10) as response:
            assert response.status == 200 and response.read(32) == b'G6-COMPOSE'
        print('Verified Windows loopback publication', flush=True)

        docker(*compose, 'up', '-d', '--pull', 'never', 'client', timeout=260)
        client_id = docker(*compose, 'ps', '-q', 'client').stdout.strip()
        client = inspect_chrix(args, client_id)
        assert client['State']['Running'] and client['Chrix']['Placement'] == 'container'
        assert peer['Chrix']['MachineId'] and client['Chrix']['MachineId']
        assert peer['Chrix']['MachineId'] != client['Chrix']['MachineId']
        peer_ip = peer['NetworkSettings']['Networks'][project + '_default']['IPAddress']
        client_ip = client['NetworkSettings']['Networks'][project + '_default']['IPAddress']
        assert peer_ip and client_ip and peer_ip != client_ip
        receipt_path = args.scratch / 'compose-receipt.json'
        receipt = {'peer': peer['Chrix'], 'client': client['Chrix'], 'peerIp': peer_ip, 'clientIp': client_ip,
                   'publication': bind, 'windowsHttp': True}
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
        witness = docker(*compose, 'exec', '-T', 'client', 'wget', '-T', '8', '-qO-', 'http://peer:8080/', check=False)
        if witness.returncode != 0:
            docker(*compose, 'exec', '-T', 'client', 'sh', '-c',
                   'cat /etc/resolv.conf; cat /etc/hosts; ip addr; ip route; nslookup peer; wget -T 4 -O- "$1"',
                   'dns', f'http://{peer_ip}:8080/', check=False, timeout=60)
            chrix = Path(os.environ['CHRIX_RUNTIME']).parent / 'chrix.dll'
            for machine in (args.scratch / 'home').glob('iso-run-*'):
                command = ('ip -brief addr; ip route; ls -l /run/chrix-isolated; cat /run/chrix-isolated/dns-*.hosts; '
                           'cat /run/chrix-isolated/dns-*.conf /run/chrix-isolated-dns/dns-*.hosts; ps -ef | grep dnsmasq; ss -lunp; '
                           'bridge fdb show; journalctl -b -n 15 --no-pager')
                receipt = subprocess.run(['dotnet', str(chrix), '--internal-app', 'live', 'exec', machine.name,
                                          '--id', 'g6-dns-diagnostic', '--timeout', '30', '--', '/bin/sh', '-c', command],
                                         cwd=args.scratch, env=os.environ, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=45)
                (args.scratch / (machine.name + '-network.log')).write_text(f'exit={receipt.returncode}\n' + receipt.stdout + receipt.stderr, encoding='utf-8')
        assert witness.returncode == 0 and witness.stdout == 'G6-COMPOSE'
        receipt['crossMachineHttpByName'] = True
        print('Verified stock Compose project DNS and HTTP between distinct Machine IDs', flush=True)

        docker('rm', '-f', client_id, timeout=100)
        receipt['clientRetiredBeforeOtherProject'] = True
        docker('network', 'create', *(['--internal'] if args.internal_peer else []), '--label', 'com.docker.compose.project=' + other, net)
        net_created = True
        bad = project + '-bad-join'
        denied = docker('create', '--pull=never', '--name', bad, '--label', 'com.docker.compose.project=' + other,
                        '--network', project + '_default', args.image, 'true', check=False)
        if denied.returncode == 0:
            resources.append(bad)
        assert denied.returncode != 0 and 'different placement scope' in denied.stderr
        excluded = project + '-excluded'
        resources.append(excluded)
        network = json.loads(docker('network', 'inspect', net).stdout)[0]
        assert network['Driver'] == 'bridge' and network['Internal'] is args.internal_peer
        dns_ip = network['IPAM']['Config'][0]['Gateway']
        docker('create', '--pull=never', '--name', excluded, '--label', 'com.docker.compose.project=' + other,
               '--network', net, args.image, 'sleep', '600')
        docker('start', excluded)
        second = inspect_chrix(args, excluded)
        other_ip = second['NetworkSettings']['Networks'][net]['IPAddress']
        assert second['State']['Running'] and second['Chrix']['MachineId'] != peer['Chrix']['MachineId']
        assert other_ip and other_ip not in (peer_ip, client_ip)
        denied = docker('exec', excluded, 'sh', '-c',
                        'nslookup -type=A "$3" "$2" || exit 40; '
                        'answer=$(nslookup -type=A peer "$2" 2>&1) && { printf "%s\\n" "$answer" >&2; exit 41; }; '
                        'printf "%s\\n" "$answer" >&2; '
                        'case "$answer" in *NXDOMAIN*) ;; *) exit 42;; esac; '
                        '! wget -T 3 -qO- "$1" && printf G6-EXCLUDED',
                        'isolation', f'http://{peer_ip}:8080/', dns_ip, excluded)
        assert denied.stdout.rstrip().endswith('G6-EXCLUDED') and 'NXDOMAIN' in denied.stderr
        assert re.search(r'^Address:[ \t]*' + re.escape(other_ip) + r'[ \t]*$', denied.stdout, re.MULTILINE), denied.stdout
        with opener.open(url, timeout=10) as response:
            assert response.status == 200 and response.read(32) == b'G6-COMPOSE'
        receipt.update(otherProjectInternal=args.internal_peer, otherProjectIp=other_ip, otherProjectDnsResolvesOwnName=True,
                       otherProjectJoinDenied=True, otherProjectDnsDenied=True, otherProjectDirectHttpDenied=True)
        print('Verified second project cannot join, resolve, or reach the first project', flush=True)

        docker(*compose, 'stop', '-t', '2', 'peer')
        assert inspect_chrix(args, peer_id)['State']['Running'] is False
        assert_port_released(host, port)
        receipt['windowsPortReleased'] = True
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
        print('Verified Windows loopback port can be rebound after stop', flush=True)
    finally:
        cleanup = [docker('rm', '-f', '-v', name, check=False, timeout=70) for name in reversed(resources)]
        cleanup.append(docker(*compose, 'down', '-t', '2', check=False, timeout=100))
        if net_created:
            cleanup.append(docker('network', 'rm', net, check=False, timeout=30))
        if any(result.returncode != 0 for result in cleanup):
            raise RuntimeError('Compose fixture teardown failed; see placement.log')


def run_shares(args, docker):
    project = ('s' + args.scratch.name).lower()
    resources = []
    try:
        for mode, readonly, allowed in (('rw', False, True), ('ro', False, False), ('ro', True, True), ('denied', False, False)):
            name = project + '-' + mode + ('-read' if readonly else '-write')
            resources.append(name)
            path = args.scratch / mode
            mount = f'type=bind,source={path},target=/fixture' + (',readonly' if readonly else '')
            script = 'test "$(cat /fixture/seed)" = "$1" || exit 11; '
            script += ('! (printf denied >/fixture/witness) && printf G6-RO' if readonly else
                       'printf G6-SHARE >/fixture/witness && printf G6-RW')
            receipt = docker('create', '--pull=never', '--name', name, '--label', 'com.docker.compose.project=' + project,
                             '--network', 'none', '--mount', mount, args.image, 'sh', '-c', script, 'share', mode,
                             check=allowed)
            if allowed:
                docker('start', name)
                assert docker('wait', name).stdout.strip() == '0'
                witness = docker('logs', name)
                assert witness.stdout == ('G6-RO' if readonly else 'G6-RW')
            else:
                assert receipt.returncode != 0 and 'could not verify the isolated windows bind' in receipt.stderr.lower()
            assert (path / 'seed').read_text(encoding='ascii') == mode
            if mode == 'rw':
                assert (path / 'witness').read_text(encoding='ascii') == 'G6-SHARE'
            else:
                assert not (path / 'witness').exists()
            if allowed:
                docker('rm', '-f', '-v', name)
                resources.remove(name)
        (args.scratch / 'shares-receipt.json').write_text(json.dumps({'readWrite': True, 'readOnly': True,
            'readOnlyUpgradeDenied': True, 'unapprovedDenied': True}, indent=2) + '\n', encoding='utf-8')
        print('Verified Windows 9P RW, RO, rejected RO upgrade, and unapproved bind denial', flush=True)
    finally:
        cleanup = [docker('rm', '-f', '-v', name, check=False, timeout=70) for name in reversed(resources)]
        if any(result.returncode != 0 for result in cleanup):
            raise RuntimeError('9P fixture teardown failed; see placement.log')


def run_template(args, docker):
    store = args.scratch / 'home/.docker-isolated-v1/resources.json'
    names = []
    receipts = {}
    try:
        for case in ('cold', 'restored', 'different'):
            name = 'g6-template-' + case
            names.append(name)
            key = 'different' if case == 'different' else 'same'
            start = ['--network', 'none', '--name', name, '--env', 'KEY=' + key,
                     '--health-cmd', 'test -f /ready', '--health-interval', '2s', '--health-timeout', '10s',
                     '-v', '/data', args.image, 'sh', '-c',
                     'cat /proc/sys/kernel/random/uuid >/data/boot; touch /ready; exec sleep 600']
            cid = docker('create', '--pull=never', *start).stdout.strip()
            docker('start', name)
            if case == 'cold':
                deadline = time.monotonic() + 110
                while time.monotonic() < deadline:
                    if json.loads(store.read_text(encoding='utf-8'))['Templates']:
                        break
                    time.sleep(0.5)
                else:
                    raise AssertionError('no committed template after first health check')
            view = inspect_chrix(args, name)['Chrix']
            boot = docker('exec', name, 'cat', '/data/boot').stdout.strip()
            receipts[case] = {'container': cid, **view, 'bootMarker': boot}
            assert view['Restored'] == (case == 'restored'), view
            print(case, json.dumps(receipts[case]), flush=True)
        assert receipts['cold']['MachineId'] != receipts['restored']['MachineId']
        assert receipts['cold']['bootMarker'] == receipts['restored']['bootMarker'] != receipts['different']['bootMarker']
        docker('exec', names[1], 'sh', '-c', 'printf child >/data/mutation')
        docker('exec', names[0], 'test', '!', '-e', '/data/mutation')
        (args.scratch / 'template-receipt.json').write_text(json.dumps(receipts, indent=2) + '\n', encoding='utf-8')
    finally:
        for name in reversed(names):
            docker('rm', '-f', '-v', name, check=False, timeout=85)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--docker', type=Path, required=True)
    parser.add_argument('--endpoint', required=True)
    parser.add_argument('--scratch', type=Path, required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--compose', action='store_true')
    parser.add_argument('--internal-peer', action='store_true', help='isolate the second Compose project on an internal bridge')
    parser.add_argument('--template', action='store_true')
    parser.add_argument('--shares', action='store_true')
    args = parser.parse_args()
    if not re.fullmatch(r'npipe:////\./pipe/chrix-docker-S-1-[0-9-]+-G6[a-f0-9]{10}', args.endpoint) or \
       not re.fullmatch(r'busybox@sha256:[a-f0-9]{64}', args.image) or os.name != 'nt' or \
       Path(os.environ.get('DOCKER_CONFIG', '')).resolve() != args.scratch.resolve() / 'docker-config':
        parser.error('requires the private Windows G6 endpoint, pinned image, and per-run Docker config')
    os.environ['DOCKER_API_VERSION'] = '1.48'
    docker = cli(args)
    identity = json.loads(docker('version', '--format', '{{json .Server}}').stdout)
    assert identity['Platform']['Name'] == 'Chrix isolated' and identity['ApiVersion'] == '1.48'
    if args.compose:
        run_compose(args, docker)
    if args.shares:
        run_shares(args, docker)
    if args.template:
        run_template(args, docker)


if __name__ == '__main__':
    main()
