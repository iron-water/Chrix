# SPDX-License-Identifier: GPL-2.0-or-later
"""Prove native, broker and owner overflow using real guest writes and CPU time.

The fixture's own broker is observed only while its chrixd is stopped. The
read-only raw batch snapshots and deliberate ACKs make the two loss sites
identifiable. No synthetic kernel events, changed queue sizes or test hooks.
"""
import argparse
from base64 import b64decode, b64encode
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import time

from real import Fixture, NAME, _PipeConnection, _encode_frame, denied, require
from chrix import ProtocolError

PREFIX = '/work/p7-overflow'
WRITE_KIND = ['kernel.fileWrite']


class Observer:
    """The test is the only drain consumer while its private daemon is down."""
    def __init__(self, fixture, run):
        self.fixture = fixture
        self.run = run

    def request(self, op, payload=None):
        f = self.fixture
        require(f.client is None and f.daemon is None, 'concurrent drain consumers')
        p = _PipeConnection('chrix-' + f.instance, timeout=3)
        request = {'Op': op, 'Path': self.run, 'Timeout': 5}
        if payload is not None:
            request['Base64'] = b64encode(json.dumps(payload).encode('utf-8')).decode('ascii')
        try:
            p.write_all(_encode_frame(request), timeout=3)
            (size,) = struct.unpack('<I', p.read_exact(4, 8))
            require(0 < size <= 262144, size)
            result = json.loads(p.read_exact(size, 3))
        finally:
            p.close()
        require(result['Exit'] == 0, (op, result['Exit']))
        return json.loads(b64decode(result['Base64'], validate=True))

    def peek(self):
        delivery = self.request('p7-drain', '0')
        require(delivery['runId'] == self.run and not delivery['ended'], delivery)
        require(len(delivery['batches']) <= 24 and len(delivery['reports']) <= 24, 'broker queue cap')
        return delivery

    def ack(self, delivery):
        self.request('p7-ack', delivery['deliveryId'])

    def clear(self):
        for _ in range(12):
            delivery = self.peek()
            require(not any(r['kind'] == 'budget.exceeded' for r in delivery['reports']), 'decision during baseline drain')
            self.ack(delivery)
            if not delivery['batches'] and not delivery['loss']:
                return
        raise AssertionError('broker did not reach the empty kernel baseline')

    def save(self, name, delivery):
        (self.fixture.out / (name + '.json')).write_text(json.dumps(delivery, indent=2) + '\n', encoding='utf-8')


@dataclass
class Batch:
    cpu: int
    revision: str
    first: int
    through: int
    rows: list

    @property
    def native_lost(self):
        return self.through - self.first + 1 - len(self.rows)


def decode(delivery):
    batches = []
    for frame in delivery['batches']:
        b = b64decode(frame['bytes'], validate=True)
        magic, version, header, record, count, cpu, reserved, revision, first, through = struct.unpack_from('<8sHHHHIIQQQ', b)
        require((magic, version, header, record, reserved) == (b'CHRXEVT1', 1, 48, 32, 0), 'kernel frame header')
        require(0 <= count <= 8 and len(b) == 48 + 32 * count and 0 <= cpu < delivery['cpus'], 'kernel frame length')
        require(0 < first <= through and through - first + 1 >= count, 'native watermark range')
        rows = []
        last = first - 1
        for offset in range(48, len(b), 32):
            seq, kind, family, scope, zero, pid, prefix, zero16, zero32, written = struct.unpack_from('<QBBBBIHHIQ', b, offset)
            require(last < seq <= through and pid > 0 and not (zero or zero16 or zero32), 'record sequence')
            rows.append({'seq': seq, 'kind': kind, 'pid': pid, 'written': written, 'prefixIndex': prefix})
            last = seq
        batches.append(Batch(cpu, str(revision), first, through, rows))
    return batches


def same_source(batches, cpu, revision):
    return [b for b in batches if b.cpu == cpu and b.revision == revision]


def writes(batches, pid, size):
    return sum(r['kind'] == 2 and r['pid'] == pid and r['written'] == size for b in batches for r in b.rows)


def source_losses(rows, run, cpu, revision):
    return [int(e['data']['lost']) for e in rows if e['kind'] == 'stream.gap' and e.get('runId') == run and
            e['data']['reason'] == 'sourceLoss' and e['data'].get('vcpuId') == cpu and
            e['data'].get('captureRevision') == revision and 'lost' in e['data']]


def marker(rows, pid, size):
    return any(e['kind'] == 'kernel.fileWrite' and e['data']['pid'] == pid and e['data']['bytesWritten'] == size for e in rows)


def write_work(f, count, size, delay=0.0, final=0):
    # Both workloads identify their actual initial namespace TGID and pin all
    # counted writes (including the recovery marker) to one real guest vCPU.
    # The slow-reader fixture intentionally sleeps between writes. Allow for
    # scheduling delay during setup, before the separate 4.5 s pause deadline.
    setup_seconds = 24 + int(4 * count * delay)
    return json.loads(f.py(f'''
import json, os, time
cpu = min(os.sched_getaffinity(0))
os.sched_setaffinity(0, {{cpu}})
with open({PREFIX!r} + '/records', 'wb', buffering=0) as f:
    for i in range({count}):
        assert f.write(b'x' * {size}) == {size}
        if {delay!r}:
            time.sleep({delay!r})
    if {final}:
        time.sleep(0.3)
        assert f.write(b'x' * {final}) == {final}
print(json.dumps({{'pid': os.getpid(), 'cpu': cpu, 'writes': {count}}}))
''', timeout=setup_seconds))


def fresh_capture(f, observer):
    # Every experiment gets its own capture revision. Finish old delivery
    # before stopping chrixd so baseline ACKs refer to a known source epoch.
    f.client.events_configure(NAME, False)
    f.client.events_configure(NAME, True, write_prefixes=[PREFIX], retention_seconds=3600)
    time.sleep(0.35)
    f.stop_daemon()
    observer.clear()


def native_overflow(f, observer):
    fresh_capture(f, observer)
    burst = write_work(f, 1200, 13, final=51)
    time.sleep(0.5)
    delivery = observer.peek()
    observer.save('native-delivery', delivery)
    revision = delivery['captureRevision']
    cpu, pid = burst['cpu'], burst['pid']
    batches = same_source(decode(delivery), cpu, revision)
    missing = sum(b.native_lost for b in batches)
    retained = writes(batches, pid, 13)
    require(0 < retained < burst['writes'] and missing > 0, {'retained': retained, 'nativeLost': missing, 'batches': len(batches)})
    # A retained batch's own interval is unchanged by broker. Its internal
    # holes are conclusive evidence of loss before broker queue admission.
    tail_pid, tail_size = pid, 51
    if writes(batches, pid, 51) == 0:
        tail_pid, tail_size = write_work(f, 1, 53)['pid'], 53
        time.sleep(0.4)
    # Leave the real delivery unacknowledged. The newly adopted daemon must
    # publish its rows/holes and the next real marker through the public API.
    f.start_daemon()
    rows = f.await_events(lambda r: marker(r, tail_pid, tail_size) and sum(source_losses(r, observer.run, cpu, revision)) >= missing,
                          kinds=WRITE_KIND)
    public_retained = sum(e['kind'] == 'kernel.fileWrite' and e['data']['pid'] == pid and e['data']['bytesWritten'] == 13 for e in rows)
    require(public_retained >= retained, (public_retained, retained))
    f.mark('nativeOverflow', {'writes': burst['writes'], 'cpu': cpu, 'captureRevision': revision,
                             'retainedRawWrites': retained, 'rawBatches': len(batches),
                             'nativeKnownLost': missing, 'zeroRowWatermarks': sum(not b.rows for b in batches),
                             'publicKnownLost': sum(source_losses(rows, observer.run, cpu, revision)),
                             'publicRetainedWrites': public_retained, 'recoveryMarker': tail_size})


def broker_overflow(f, observer):
    fresh_capture(f, observer)
    # 120ms is four worker poll intervals. This fills the 24-batch broker
    # queue with real sealed batches while the native queue can drain.
    paced = write_work(f, 64, 31, delay=0.12)
    time.sleep(0.45)
    full = observer.peek()
    observer.save('broker-full-delivery', full)
    revision = full['captureRevision']
    cpu, pid = paced['cpu'], paced['pid']
    batches = same_source(decode(full), cpu, revision)
    retained = writes(batches, pid, 31)
    require(len(full['batches']) == 24 and 0 < retained < paced['writes'], {'batches': len(full['batches']), 'retained': retained})
    require(all(b.native_lost == 0 for b in batches), 'native holes in the paced retained source')
    for previous, current in zip(batches, batches[1:]):
        require(previous.through + 1 == current.first, 'non-contiguous paced source before queue cap')
    last = batches[-1].through
    observer.ack(full)
    sentinel = write_work(f, 1, 97)
    time.sleep(0.45)
    tail = observer.peek()
    observer.save('broker-recovery-delivery', tail)
    require(sentinel['cpu'] == cpu and tail['captureRevision'] == revision, 'source changed between burst and sentinel')
    bases = {(x['captureRevision'], x['vcpuId']): int(x['through']) for x in tail.get('acknowledgedSources', [])}
    require(bases.get((revision, cpu)) == last, {'acknowledged': bases, 'last': last})
    later = same_source(decode(tail), cpu, revision)
    require(later and writes(later, sentinel['pid'], 97) == 1, 'no recovery marker in broker tail')
    # First > previous Through+1 is an entire sealed-batch discontinuity.
    # The native producer includes all unsealed attempts in the next packet's
    # own First..Through interval. A queue-full broker drops complete packets.
    skipped = later[0].first - last - 1
    require(skipped > 0 and skipped >= paced['writes'] - retained, {'skippedSealedAttempts': skipped, 'retained': retained})
    exact_first_gap = skipped + later[0].native_lost
    f.start_daemon()
    rows = f.await_events(lambda r: marker(r, sentinel['pid'], 97) and exact_first_gap in source_losses(r, observer.run, cpu, revision),
                          kinds=WRITE_KIND)
    require(not any(e['kind'] == 'stream.gap' and e['data']['reason'] == 'sourceLoss' for e in f.events(kinds=['budget.exceeded'])[0]),
            'kernel loss leaked to owner-only query')
    f.mark('brokerOverflow', {'writes': paced['writes'], 'brokerBatches': len(full['batches']), 'cpu': cpu,
                             'captureRevision': revision, 'retainedBeforeAck': retained, 'nativeLostInRetained': 0,
                             'acknowledgedThrough': str(last), 'nextSealedFirst': str(later[0].first),
                             'droppedSealedAttempts': skipped, 'publicGap': exact_first_gap,
                             'publicRecoveryMarker': 97, 'publicKnownLost': sum(source_losses(rows, observer.run, cpu, revision))})


def owner_overflow(f, observer, cpus):
    c = f.client
    c.events_configure(NAME, False)
    # Delay the load until the daemon's idle exit and baseline ACKs have
    # completed; the actual meter and pause remain active on the owner.
    started = f.py('''
import os, time
cpus = sorted(os.sched_getaffinity(0))
for cpu in cpus:
    if os.fork() == 0:
        for fd in (0, 1, 2): os.close(fd)
        os.sched_setaffinity(0, {cpu})
        time.sleep(10)
        end = time.monotonic() + 45
        while time.monotonic() < end and not os.path.exists('/run/p7-overflow-stop'):
            for j in range(16384): j*j
        os._exit(0)
print(len(cpus))
''')
    require(int(started) == cpus, started)
    _, base = f.cpu()
    limit = str(base + 900_000_000)
    policy = c.call('budget.set', {'name': NAME, 'limits': {'cpuTimeNs': limit}, 'action': 'pause'})
    f.stop_daemon()
    observer.clear()
    require(not observer.request('p7-info')['paused'], 'load exceeded its limit before owner-only interval')
    # Reports are generated at most once per second. Thirty seconds leaves a
    # real gap behind the 24-report broker cap, even while vCPUs are parked.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        time.sleep(min(2, deadline - time.monotonic()))
    full = observer.peek()
    observer.save('owner-full-delivery', full)
    decisions = [r for r in full['reports'] if r['kind'] == 'budget.exceeded']
    require(len(full['reports']) == 24 and full['paused'] and len(decisions) == 1, 'owner queue did not retain exactly one actual pause decision')
    decision = decisions[0]['data']
    require(decision['scope'] == 'machine' and decision['action'] == 'pause' and decision['outcome'] == 'applied' and
            decision['budgetRevision'] == policy['budgetRevision'] and decision['limit'] == limit and int(decision['observed']) > int(limit), decision)
    time.sleep(1.5)  # next available report carries the missing sequence range
    c = f.start_daemon()
    rows = f.await_events(lambda r: any(e['kind'] == 'budget.exceeded' for e in r) and
                          any(e['kind'] == 'stream.gap' and e['data']['reason'] == 'ownerLoss' and 'lost' in e['data'] for e in r),
                          kinds=['meter.sample', 'budget.exceeded'])
    loss = sum(int(e['data']['lost']) for e in rows if e['kind'] == 'stream.gap' and e['data']['reason'] == 'ownerLoss' and 'lost' in e['data'])
    require(loss > 0 and sum(e['kind'] == 'budget.exceeded' for e in rows) == 1, 'owner sequence/decision continuity')
    require(not any(e['kind'] == 'stream.gap' and e['data']['reason'] == 'ownerLoss' for e in f.events(kinds=WRITE_KIND)[0]),
            'owner loss leaked to kernel-only query')
    f.wait_paused('paused')
    run, charge = f.cpu()
    require(run == observer.run, 'owner changed on daemon rebind')
    time.sleep(0.45)
    delta = f.parked_charge(run, charge, cpus)
    denied(-32005, lambda: c.call('budget.resume', {'name': NAME}))
    require(c.call('budget.get', {'name': NAME})['budgetRevision'] == policy['budgetRevision'], 'policy lost on rebind')
    require(c.call('budget.clear', {'name': NAME})['removed'], 'policy clear failed')
    require(c.machine_get(NAME)['state'] == 'paused', 'clear unexpectedly resumed owner')
    require(c.call('budget.resume', {'name': NAME})['resumed'], 'resume failed')
    f.wait_paused('running')
    f.py("open('/run/p7-overflow-stop','wb').close()")
    require(f.exec(['/bin/echo', 'owner-resumed']) == 'owner-resumed', 'guest did not resume')
    f.mark('ownerOverflow', {'brokerReports': len(full['reports']), 'ownerKnownLost': loss, 'pausedWithoutDaemon': True,
                            'decision': decision, 'parkedDeltaNs': delta, 'resumed': True})


def read_public_frame(pipe):
    head = pipe.read_exact(4, timeout=4)
    if head is None:
        return None
    (length,) = struct.unpack('<I', head)
    require(0 < length <= 262144, length)
    body = pipe.read_exact(length, timeout=4)
    if body is None:
        raise ProtocolError('truncated frame: EOF before body')
    return json.loads(body)


def slow_reader(f, cpus):
    c = f.client
    c.events_configure(NAME, True, write_prefixes=[PREFIX])
    _, before = f.events()
    burst = write_work(f, 320, 37, delay=0.025, final=113)
    rows = f.await_events(lambda r: marker(r, burst['pid'], 113), after=before, kinds=WRITE_KIND)
    backlog_bytes = 4 * sum(len(_encode_frame({'jsonrpc': '2.0', 'method': 'events.item',
                           'params': {'subscriptionId': 'a' * 32, 'item': row}})) for row in rows)
    require(backlog_bytes >= 200_000, {'filteredItems': len(rows), 'backlogBytes': backlog_bytes})

    pipe = _PipeConnection(f.pipe, timeout=3)
    received = 0
    try:
        pipe.write_all(_encode_frame({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'major': 1}}), timeout=3)
        hello = read_public_frame(pipe)
        require(hello and hello.get('id') == 1 and 'result' in hello, hello)
        params = {'name': NAME, 'kinds': WRITE_KIND, 'after': before}
        pending = set(range(2, 6))
        pipe.write_all(b''.join(_encode_frame({'jsonrpc': '2.0', 'id': i, 'method': 'events.subscribe', 'params': params})
                               for i in sorted(pending)), timeout=3)
        while pending:
            message = read_public_frame(pipe)
            require(message is not None, 'slow client closed during subscribe')
            if message.get('method') == 'events.item':
                received += 1
            else:
                require(message.get('id') in pending and 'result' in message, message)
                pending.remove(message['id'])
        # Withhold all reads for longer than the server's five-second write
        # deadline, and use a separate connection for a real native park.
        stopped_reading = time.monotonic()
        time.sleep(0.6)
        _, before_action = f.events()
        run, charge = f.cpu()
        threshold = str(max(1, charge - 100_000_000))
        policy = c.call('budget.set', {'name': NAME, 'limits': {'cpuTimeNs': threshold}, 'action': 'pause'})
        decision = f.await_events(lambda r: any(e['kind'] == 'budget.exceeded' for e in r),
                                  after=before_action, kinds=['budget.exceeded'], timeout=5)
        event = next(e for e in decision if e['kind'] == 'budget.exceeded')
        f.wait_paused('paused')
        paused_in = time.monotonic() - stopped_reading
        require(paused_in < 4.5 and event['runId'] == run and event['data']['budgetRevision'] == policy['budgetRevision'] and
                event['data']['outcome'] == 'applied', {'seconds': paused_in, 'event': event})
        time.sleep(max(0, 7 - (time.monotonic() - stopped_reading)))
        _, parked = f.cpu()
        time.sleep(0.45)
        delta = f.parked_charge(run, parked, cpus)
        try:
            while (message := read_public_frame(pipe)) is not None:
                require(message.get('method') == 'events.item', message)
                received += 1
                require(received < len(rows) * 4, 'unread connection drained the whole backlog without a deadline')
        except ProtocolError as exc:
            require(str(exc).startswith('truncated frame: EOF'), str(exc))
    finally:
        pipe.close()
    require(c.machine_get(NAME)['state'] == 'paused', 'slow-reader failure changed the actual owner')
    require(c.call('budget.clear', {'name': NAME})['removed'] and c.call('budget.resume', {'name': NAME})['resumed'], 'owner did not resume')
    f.wait_paused('running')
    f.mark('slowSubscriber', {'subscriptions': 4, 'backlogItems': len(rows) * 4, 'estimatedBacklogBytes': backlog_bytes,
                              'receivedBeforeEof': received, 'pausedInSeconds': round(paused_in, 3), 'parkedDeltaNs': delta})


def exercise(f, cpus, check_owner, check_slow_reader):
    c = f.start_daemon()
    machine = c.machine_create(NAME, arch='amd64', cpus=cpus, ram_mib=512, live=True)
    f.instance = machine['instanceId']
    try:
        require(c.machine_start(NAME)['state'] == 'running', 'guest did not start')
        f.mark('kernel', f.exec(['/bin/cat', '/proc/version']))
        f.py(f'import os; os.makedirs({PREFIX!r}, exist_ok=True)')
        run, _ = f.cpu()
        observer = Observer(f, run)
        native_overflow(f, observer)
        broker_overflow(f, observer)
        if check_owner:
            owner_overflow(f, observer, cpus)
        if check_slow_reader:
            slow_reader(f, cpus)
    finally:
        if f.client is None:
            f.start_daemon()
        c = f.client
        if c.machine_get(NAME)['state'] == 'paused':
            c.call('budget.clear', {'name': NAME})
            c.call('budget.resume', {'name': NAME})
        c.machine_stop(NAME)
        c.machine_delete(NAME)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle', type=Path, required=True)
    p.add_argument('--assets', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--cpus', type=int, choices=(1, 2, 4), default=2)
    p.add_argument('--engine', choices=('jit', 'managed'), default='jit')
    p.add_argument('--owner', action='store_true', help='also fill the report queue while a machine budget pauses without chrixd')
    p.add_argument('--slow-reader', action='store_true', help='also verify that a stalled public pipe does not block native pause')
    a = p.parse_args()
    f = Fixture(a.bundle, a.assets, a.out, a.engine)
    try:
        exercise(f, a.cpus, a.owner, a.slow_reader)
        f.report['status'] = 'pass'
    except Exception as exc:
        f.report.update(status='fail', error=str(exc))
        raise
    finally:
        f.save()
        f.stop_daemon(clean=f.report['status'] == 'pass')


if __name__ == '__main__':
    main()
