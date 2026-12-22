"""Run a real guest HTTP server and verify daemon-managed port ownership across live branches."""
import argparse
import contextlib
import http.client
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'sdk/python'))
import chrix


def fetch(port):
    deadline = time.monotonic() + 45
    while True:
        try:
            with contextlib.closing(http.client.HTTPConnection('127.0.0.1', port, timeout=4)) as conn:
                conn.request('GET', '/proof')
                reply = conn.getresponse()
                if reply.status != 200:
                    raise AssertionError(f'guest HTTP {reply.status}')
                return reply.read(64)
        except (OSError, http.client.HTTPException):
            if time.monotonic() >= deadline:
                raise
            time.sleep(.25)


def check(client, exe, env):
    parent = 'port-parent'
    client.call('machine.configure', {'name': parent, 'live': True})
    client.call('machine.start', {'name': parent})
    key = uuid.uuid4().hex.encode()
    # The web server belongs to the guest, not to an exec-stream lease. Launch
    # via the ordinary live shell, detach stdio and retain it across capture.
    code = ("mkdir -p /tmp/port-test && cd /tmp/port-test && printf %s " + key.decode() +
            " >proof || exit 1; nohup /usr/bin/python3 -m http.server 18080 "
            "</dev/null >/tmp/port-http.log 2>&1 &")
    subprocess.run([exe, 'live', 'exec', parent, '--id', 'web-start', '--timeout', '45',
                    '--', '/bin/sh', '-c', code], env=env, check=True, timeout=90,
                   stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)

    def publish(machine):
        binding = client.call('port.publish', {'name': machine, 'guestPort': 18080, 'hostPort': 0})
        assert binding['protocol'] == 'tcp' and binding['hostIp'] == '127.0.0.1'
        return binding['hostPort']

    port = publish(parent)
    assert fetch(port) == key
    print('PASS actual guest HTTP through dynamic loopback publication', flush=True)
    client.call('snapshot.fork', {'name': parent, 'kind': 'live', 'target': 'port-fork', 'tag': 'serving'})
    assert not client.call('port.list', {'name': 'port-fork'})['ports']
    second = publish('port-fork')
    assert second != port and fetch(second) == key and fetch(port) == key
    print('PASS fork starts with no inherited listeners and can publish independently', flush=True)
    restored = {'name': parent, 'tag': 'serving', 'target': 'port-restore'}
    try:
        client.call('snapshot.restore', {**restored, 'onPortConflict': 'fail'})
    except chrix.RpcError as error:
        assert error.code == -32005, error
    else:
        raise AssertionError('restore unexpectedly took the active parent listener')
    client.call('snapshot.restore', {**restored, 'onPortConflict': 'allocate'})
    mapped, = client.call('port.list', {'name': 'port-restore'})['ports']
    assert mapped['hostPort'] not in (port, second) and fetch(mapped['hostPort']) == key
    print('PASS explicit conflict and reallocation with a real restored guest', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True, type=Path)
    parser.add_argument('--arch', choices=('amd64', 'arm64'), default='amd64')
    parser.add_argument('--ram', type=int, default=512)
    args = parser.parse_args()
    exe = (args.bundle / 'chrix.exe').resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='chrix-port-test-') as work:
        name = 'chrix-port-test-' + uuid.uuid4().hex
        env = dict(os.environ, CHRIX_PIPE=name, CHRIX_HOME=str(Path(work) / 'home'),
                   CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_NO_WARM_POOL='1')
        for k in ('CHRIX_ASSETS', 'CHRIX_RUNTIME'):
            env.pop(k, None)
        server = subprocess.Popen([exe, 'daemon', '--idle-seconds', '5'], env=env,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            with chrix.connect(name, timeout=180) as client:
                # Only the explicit trusted CLI creation opts into a user-mode NIC.
                # A public machine.create remains offline by default.
                subprocess.run([exe, 'create', 'port-parent', 'trusted', '--arch', args.arch,
                                '--ram', str(args.ram)], env=env, check=True, timeout=120,
                               stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
                try:
                    check(client, exe, env)
                finally:
                    for machine in reversed(client.call('machine.list')['machines']):
                        if machine['state'] != 'stopped':
                            client.call('machine.stop', {'name': machine['name'], 'expectedId': machine['instanceId']})
        finally:
            try:
                server.wait(timeout=16)
            except subprocess.TimeoutExpired:
                server.terminate()
                server.wait(timeout=10)
                raise


if __name__ == '__main__':
    main()
