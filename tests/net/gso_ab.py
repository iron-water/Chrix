#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Four TCP flows over one loopback forward to a real amd64 guest, GSO off vs on.

    python -B -u tests/net/gso_ab.py --runtime .work/dec28/rt5 --out .work/dec28/gso.json

The same four payloads make a round trip in each arm. Each direction has its
own start barrier and wall clock. A deliberate short upload precedes the timed
flows. Only two verified SHM runs with the expected offload state can score.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

FLOWS = 4
GUEST_PORT = 18888
MIB = 1 << 20
PROBE_BYTES = 4096
OFFLOAD_COUNTERS = ('gsoTx', 'gsoTxSegments', 'groRx', 'groRxSegments', 'gsoInvalid')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def read_exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise EOFError(f'TCP disconnected after {len(data)} of {size} bytes')
    return data


def serve_guest(size):
    """Runs only in the guest. No DNS, host-side emulation or remote service."""
    def serve(conn):
        with conn, conn.makefile('rb') as stream:
            conn.settimeout(180)
            n, = struct.unpack('!I', read_exact(stream, 4))
            if not n:
                conn.sendall(b'H')
                stream.read(1)  # Hold an established stream open for network revoke.
                return
            if n == PROBE_BYTES:
                read_exact(stream, n // 2)
                conn.sendall(b'P')
                try:
                    if stream.read(1):
                        raise RuntimeError('abort probe sent excess bytes')
                    observed = 'eof'
                except ConnectionResetError:
                    observed = 'reset'
                Path('/tmp/gso.disconnect').write_text(observed)
                return
            require(n == size, 'unexpected payload length')
            conn.sendall(b'R')
            payload = read_exact(stream, n)
            conn.sendall(hashlib.sha256(payload).digest())
            require(read_exact(stream, 1) == b'D', 'missing download request')
            conn.sendall(payload)

    with socket.socket() as listener:
        # The helper forwards only 127.0.0.1 to this guest-private address.
        listener.bind(('192.168.127.2', GUEST_PORT))
        listener.listen(8)
        Path('/tmp/gso.ready').touch()
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=serve, args=(conn,), daemon=True).start()


def tcp_counters(guest_exec):
    text = guest_exec('cat /proc/net/snmp /proc/net/dev')
    header, data = (line.split() for line in text.splitlines() if line.startswith('Tcp:'))
    values = dict(zip(header, data))
    tcp = {key: int(values[key]) for key in ('InSegs', 'OutSegs', 'RetransSegs', 'InErrs')}
    eth = next(line.split(':')[1].split() for line in text.splitlines() if line.strip().startswith('eth0:'))
    return dict(tcp, rxBytes=int(eth[0]), rxPackets=int(eth[1]), txBytes=int(eth[8]), txPackets=int(eth[9]))


def exercise(port, payloads, guest_exec):
    address = ('127.0.0.1', port)
    with socket.create_connection(address, timeout=15) as sock, sock.makefile('rb') as stream:
        sock.sendall(struct.pack('!I', PROBE_BYTES) + bytes(PROBE_BYTES // 2))
        require(read_exact(stream, 1) == b'P', 'partial upload was not acknowledged')
    observed = guest_exec('for i in $(seq 1 100); do [ -s /tmp/gso.disconnect ] && '
                          'break; sleep 0.1; done; cat /tmp/gso.disconnect').strip()
    require(observed in ('eof', 'reset'), 'guest did not observe the interrupted stream')

    hashes = [hashlib.sha256(p).digest() for p in payloads]
    sockets, streams = [], []
    with ExitStack() as stack, ThreadPoolExecutor(max_workers=FLOWS) as pool:
        for payload in payloads:
            sock = stack.enter_context(socket.create_connection(address, timeout=15))
            sock.settimeout(150)
            stream = stack.enter_context(sock.makefile('rb'))
            sock.sendall(struct.pack('!I', len(payload)))
            require(read_exact(stream, 1) == b'R', 'guest did not acknowledge reconnect')
            sockets.append(sock)
            streams.append(stream)

        def measure(upload):
            start = []
            ready = threading.Barrier(FLOWS, action=lambda: start.append(time.perf_counter()), timeout=15)

            def flow(i):
                ready.wait()
                if upload:
                    sockets[i].sendall(payloads[i])
                    digest = read_exact(streams[i], 32)
                else:
                    sockets[i].sendall(b'D')
                    digest = hashlib.sha256(read_exact(streams[i], len(payloads[i]))).digest()
                elapsed = time.perf_counter() - start[0]
                require(digest == hashes[i], f'flow {i} SHA-256 mismatch')
                return {'seconds': elapsed, 'sha256': digest.hex()}

            flows = list(pool.map(flow, range(FLOWS)))
            return {'seconds': max(f['seconds'] for f in flows), 'flows': flows}

        before = tcp_counters(guest_exec)
        up = measure(True)
        between = tcp_counters(guest_exec)
        down = measure(False)
        for stream in streams:
            require(stream.read(1) == b'', 'unexpected bytes after download')
    after = tcp_counters(guest_exec)
    up['guestDelta'] = {k: between[k] - v for k, v in before.items()}
    down['guestDelta'] = {k: after[k] - v for k, v in between.items()}
    return {'intentionalDisconnect': observed, 'reconnectedFlows': FLOWS,
            'hostToGuest': up, 'guestToHost': down}


def check_revoke(port, revoke):
    address = ('127.0.0.1', port)
    with socket.create_connection(address, timeout=10) as sock:
        sock.sendall(struct.pack('!I', 0))
        require(sock.recv(1) == b'H', 'no active connection before revoke')
        start = time.perf_counter()
        revoke()
        try:
            require(sock.recv(1) == b'', 'traffic after network revoke')
            observed = 'eof'
        except (ConnectionResetError, ConnectionAbortedError):
            observed = 'reset'
        elapsed = time.perf_counter() - start
    try:
        with socket.create_connection(address, timeout=3):
            raise RuntimeError('revoked listener accepted a new connection')
    except ConnectionRefusedError:
        return {'disconnect': observed, 'seconds': elapsed, 'reconnectRefused': True}


# Linux virtio sysfs lists the negotiated bits starting with bit 0. Read this
# while the driver is live, before the shutdown reset clears its registers.
def guest_features(text):
    raw = text.strip()
    require(re.fullmatch('[01]{64,}', raw) and raw[5] == raw[32] == '1',
            f'bad virtio-net feature string {raw!r}')
    return {'raw': raw, 'csum': raw[0] == '1', 'guestCsum': raw[1] == '1',
            'guestTso4': raw[7] == '1', 'hostTso4': raw[11] == '1'}


def collect_log(log, arm):
    for line in log.splitlines():
        if '[broker] appContainer=' in line:
            broker = dict(re.findall(r'(\w+)=(\S+)', line.split('[broker] ', 1)[1]))
            for key in OFFLOAD_COUNTERS:
                if broker.get(key, '').isdecimal():
                    broker[key] = int(broker[key])
            arm['broker'] = broker
        if '[devices] {' in line:
            devices = json.loads(line.split('[devices] ', 1)[1])
            arm['workerExit'] = devices['rc']
            arm['ethernet'] = next((d for d in devices['devices'] if d['Id'] == 1), None)


def run_arm(runtime, home, enabled, payloads, arm, user_mode):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith('CHRIX_')}
    env.update(CHRIX_HOME=str(home), CHRIX_RUNTIME=str(runtime / 'worker'),
               CHRIX_ASSETS=str(runtime / 'assets/amd64/manifest.json'),
               CHRIX_NO_WARM_POOL='1', CHRIX_NO_WINTUN='1', CHRIX_NO_AUTO_DEVDRIVE='1')
    if user_mode:
        env['CHRIX_USER_MODE'] = '1'
    if not enabled:
        env['CHRIX_NO_GSO'] = '1'
    # An existing daemon would reuse one environment across arms. Own each
    # broker directly so --net-fast, CHRIX_NO_GSO and the logs stay together.
    cli = [str(runtime / 'chrix.exe'), '--internal-app']
    name = 'gso'
    start = ['start', name, 'jit', '--init', 'chrix', '--cpus', '2', '--ram', '384', '--net-fast']
    arm.update(start=cli[1:] + start, CHRIX_NO_GSO=env.get('CHRIX_NO_GSO'))

    def run(*args, timeout=120, check=True):
        result = subprocess.run([*cli, *args], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=timeout, text=True,
                                encoding='utf-8', errors='replace')
        if check and result.returncode:
            raise RuntimeError(f'{args[0]} exited {result.returncode}: '
                               f'{result.stdout[-600:]} {result.stderr[-600:]}')
        return result

    def guest_exec(command):
        return run('exec', name, command, '--timeout', '45', timeout=60).stdout

    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
        arm['forward'] = f'127.0.0.1:{port}={GUEST_PORT}'
        run('create', name, 'trusted', '--arch', 'amd64', '--ram', '384', '--cpus', '2',
            '--forward', arm['forward'])

    path = home / 'broker.log'
    with path.open('wb') as output:
        proc = subprocess.Popen([*cli, *start], env=env, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 150
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    r = run('exec', name, 'printf READY', '--timeout', '5', timeout=22, check=False)
                except subprocess.TimeoutExpired:
                    continue
                if r.returncode == 0 and r.stdout.strip() == 'READY':
                    break
                time.sleep(.2)
            else:
                raise RuntimeError('guest never became ready')
            arm['guestFeatures'] = guest_features(guest_exec('cat /sys/class/net/eth0/device/features'))
            arm['guestMtu'] = int(guest_exec('cat /sys/class/net/eth0/mtu'))
            run('put', name, str(Path(__file__).resolve()), '/tmp/gso_ab.py')
            guest_exec(f'nohup python3 -B /tmp/gso_ab.py --guest {len(payloads[0])} '
                       '>/tmp/gso.log 2>&1 </dev/null & '
                       'for i in $(seq 1 120); do [ -f /tmp/gso.ready ] && exit 0; sleep 0.2; done; '
                       'cat /tmp/gso.log; exit 1')
            arm.update(exercise(port, payloads, guest_exec))
            arm['networkRevoke'] = check_revoke(port, lambda: run('revoke', name, 'network', timeout=20))
            require(guest_exec('printf ALIVE') == 'ALIVE', 'guest lost after network revoke')
        finally:
            try:
                if proc.poll() is None:
                    arm['stopExit'] = run('stop', name, timeout=195, check=False).returncode
                proc.wait(timeout=15)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=15)
                output.close()
                arm['brokerExit'] = proc.returncode
                log = path.read_text(encoding='utf-8', errors='replace')
                arm['logTail'] = log[-2500:]
                collect_log(log, arm)
                # The lifetime guardian inherits stderr and waits for the broker's
                # process object. Its last close can race TemporaryDirectory on Windows.
                for _ in range(100):
                    try:
                        path.unlink()
                        break
                    except PermissionError:
                        time.sleep(.05)


def verify(arm, enabled):
    broker = arm.get('broker', {})
    require(arm['brokerExit'] == arm.get('workerExit') == arm.get('stopExit') == 0 and broker.get('exit') == '0',
            'missing shutdown telemetry or unsuccessful guest shutdown')
    require(broker.get('appContainer') == 'true' and broker.get('capabilities') == '0', 'worker isolation')
    require(broker.get('netFast') == 'True' and broker.get('netMode') == 'shm-fast',
            'expected --net-fast shared memory transport')
    require(broker.get('jumbo') == str(enabled), 'unexpected SHM jumbo negotiation or helper fallback')
    require(all(isinstance(broker.get(k), int) for k in OFFLOAD_COUNTERS), 'bad or missing offload counters')
    require(broker['gsoInvalid'] == 0, 'broker rejected an offload frame')
    if enabled:
        require(broker['gsoTxSegments'] > broker['gsoTx'] > 0, 'no multi-segment guest TX GSO')
        require(broker['groRxSegments'] > broker['groRx'] > 0, 'no multi-segment guest RX GRO')
    else:
        require(not any(broker[k] for k in OFFLOAD_COUNTERS), 'offload active in CHRIX_NO_GSO control')
    require(broker.get('lastRevoke') == 'network', 'broker did not confirm network revoke')
    net = arm.get('ethernet')
    require(net and net['Rejects'] == 0 and net['tx'] > 0 and net['rx'] > 0, 'invalid virtio-net statistics')
    features = arm['guestFeatures']
    require(all(features[k] == enabled for k in ('csum', 'guestCsum', 'hostTso4', 'guestTso4')),
            'unexpected negotiated guest offloads')
    require(arm['guestMtu'] == 1500, 'unexpected guest MTU')
    for direction, device in (('hostToGuest', 'rx'), ('guestToHost', 'tx')):
        delta = arm[direction]['guestDelta']
        count = delta[device + 'Packets']
        total = delta[device + 'Bytes']
        require(count > 0 and total > 0 and delta['InSegs'] > 0 and delta['OutSegs'] > 0,
                f'{direction} missing guest TCP traffic')
        require(delta['InErrs'] == 0, f'{direction} guest TCP input errors')
        # Guest packet accounting can include ACKs and software segments. Use the
        # broker's wire counters above, not an average packet size, as proof of GSO.
        arm[direction]['guestMeanPacketBytes'] = round(total / count, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--runtime', required=True, type=Path)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--reverse', action='store_true', help='measure with offload first for alternating A/B pairs')
    parser.add_argument('--user-mode', action='store_true', help='disable admin acceleration on both sides of this comparison')
    parser.add_argument('--payload-mib', type=int, default=4, help='MiB per flow per direction (1-16)')
    args = parser.parse_args()
    if not 1 <= args.payload_mib <= 16:
        parser.error('--payload-mib must be between 1 and 16')
    runtime = args.runtime.resolve(strict=True)
    size = args.payload_mib * MIB
    payloads = [os.urandom(size) for _ in range(FLOWS)]
    report = {'runtime': str(runtime), 'flows': FLOWS, 'bytesPerFlow': size, 'passed': False}
    report['userMode'] = args.user_mode
    pairs = [('off', False), ('on', True)]
    for label, enabled in (reversed(pairs) if args.reverse else pairs):
        arm = report[label] = {}
        try:
            with tempfile.TemporaryDirectory(prefix=f'chrix-gso-{label}-') as home:
                run_arm(runtime, Path(home), enabled, payloads, arm, args.user_mode)
            verify(arm, enabled)
            if args.user_mode:
                require(arm['broker']['largePages'] == 'False' and int(arm['broker']['priority'], 16) == 0x20,
                        'admin-only fast paths still active')
            del arm['logTail']
        except Exception as exc:
            arm['error'] = f'{type(exc).__name__}: {exc}'

    if all('error' not in report[k] for k in ('off', 'on')):
        report['passed'] = True
        report['throughput'] = {}
        for direction in ('hostToGuest', 'guestToHost'):
            off, on = (report[k][direction]['seconds'] for k in ('off', 'on'))
            mib = args.payload_mib * FLOWS
            report['throughput'][direction] = {'offMiBps': round(mib / off, 3),
                                               'onMiBps': round(mib / on, 3),
                                               'speedup': round(off / on, 4)}
    text = json.dumps(report, indent=2)
    print(text, flush=True)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + '\n', encoding='utf-8')
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--guest':
        serve_guest(int(sys.argv[2]))
    else:
        sys.exit(main())
