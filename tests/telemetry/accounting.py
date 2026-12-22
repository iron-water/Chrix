# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify real EXE1 cgroup accounting, budget actions, and guest curl on two vCPUs."""
import argparse
import json
from pathlib import Path
import time

from real import Fixture, MachineClient, NAME, denied, digest, require


PROBE = '/tmp/g8-accounting-probe'


def observe(f, **groups):
    pairs = [value for item in groups.items() for value in item]
    state = json.loads(f.exec([PROBE, 'inspect', *pairs]))
    for group in state.values():
        if group['groupExists']:
            group['members'].sort()
    return state


def sample(f, name):
    data = f.client.metrics_get(NAME, task_id=name)
    value = data['sample']
    require(data['runId'] == f.report['checks']['runId'] and value['scope'] == 'task' and value['taskId'] == name, data)
    required = {'cpuTimeNs', 'memoryBytes'}
    if f.require_task_retired:
        required.add('retiredInstructions')
    require(required <= value['counters'].keys() <= required | {'retiredInstructions'}, value)
    return value


def await_budget(f, cursor, task, identity, metric, limit, action, revision):
    def matching(rows):
        return [row for row in rows if row['kind'] == 'budget.exceeded' and row['data'].get('taskId') == task]

    events = f.await_events(matching, kinds=['budget.exceeded'], after=cursor, timeout=18)
    rows = matching(events)
    require(len(rows) == 1, rows)
    row = rows[0]
    data = row['data']
    require(row['runId'] == f.report['checks']['runId'] and data['scope'] == 'task' and
            data['accountingId'] == identity and data['metric'] == metric and data['limit'] == limit and
            int(data['observed']) > int(limit) and data['action'] == action and data['outcome'] == 'applied' and
            data['budgetRevision'] == revision, row)
    return row


def accounted_curl(f):
    c = f.client
    c.events_configure(NAME, True, expected_id=f.instance)
    _, cursor = f.events()
    code, stdout, stderr = c.exec_run(NAME, [PROBE, 'curl'], task_id='curl', capture_stdout=True, capture_stderr=True,
                                      expected_id=f.instance, timeout_ms=60000)
    require(code == 0 and stdout.strip().isdigit() and not stderr, (code, stdout, stderr))
    pid = int(stdout)
    curl_kinds = ['kernel.exec', 'kernel.connect']

    def matching(rows):
        return [row for row in rows if row['kind'] in curl_kinds and row['data']['pid'] == pid]

    rows = matching(f.await_events(lambda rows: {r['kind'] for r in matching(rows)} == set(curl_kinds),
                                   kinds=curl_kinds, after=cursor))
    require([r['kind'] for r in rows] == curl_kinds and all(r['runId'] == f.report['checks']['runId'] for r in rows), rows)
    require(rows[1]['data']['family'] == 'ipv4' and rows[1]['data']['peerScope'] == 'loopback', rows)
    final = sample(f, 'curl')
    if f.require_task_retired:
        require(int(final['counters']['retiredInstructions']) > 0, final)
    f.mark('accountedCurl', {'pid': pid, 'httpStatus': 200, 'events': rows, 'retiredSample': final})
    c.events_configure(NAME, False, expected_id=f.instance)


def check_groups(f):
    c = f.client
    expected = {'expected_id': f.instance}
    needed = {'name': NAME, 'expectedId': f.instance}
    setup, _, _ = c.exec_run(NAME, ['/bin/sh', '-c', 'umask 0; mkdir /tmp/g8-accounting'], timeout_ms=12000, **expected)
    require(setup == 0, setup)
    policy = c.budget_set(NAME, {'cpuTimeNs': '60000000000'}, 'pause', task_id='a', **expected)
    denied(-32005, lambda: c.call('snapshot.checkpoint', {**needed, 'tag': 'prelaunch-task', 'kind': 'live'}))
    jobs = {}
    for index, name in enumerate(('a', 'b')):
        jobs[name] = c.exec_spawn(NAME, [PROBE, 'work', name, str(index)], task_id=name, timeout_ms=120000, **expected)['executionId']
    groups = {name: sample(f, name)['accountingId'] for name in jobs}
    require(len(set(groups.values())) == 2, groups)
    denied(-32005, lambda: c.exec_spawn(NAME, ['/bin/true'], task_id='a', **expected))
    denied(-32005, lambda: c.call('snapshot.checkpoint', {**needed, 'tag': 'active-task', 'kind': 'live'}))
    until = time.monotonic() + 22
    while True:
        state = observe(f, **groups)
        require(all(state[name]['groupExists'] for name in groups), state)
        if all(len(state[name]['processes']) == 2 for name in groups):
            break
        require(time.monotonic() < until, state)
    for name, identity in groups.items():
        group = state[name]
        procs = group['processes']
        require(group['groupExists'] and group['populated'] == 1 and group['frozen'] == 0 and
                group['members'] == sorted(p['pid'] for p in procs) and
                all(p['uid'] > 0 and p['cgroup'] == f'0::/chrix-exe1/{identity}' for p in procs) and
                len({p['sid'] for p in procs}) == 2, group)
    require(state['a']['cgroupId'] != state['b']['cgroupId'] and
            state['a']['processes'][0]['cpu'] != state['b']['processes'][0]['cpu'], state)
    f.mark('twoVcpuGroups', {'ids': groups, 'executions': jobs, 'groupState': state})

    bound = c.budget_get(NAME, task_id='a', **expected)
    require(bound['accountingId'] == groups['a'] and int(bound['budgetRevision']) > int(policy['budgetRevision']), bound)
    metric, allowance = ('retiredInstructions', 2_000_000) if f.require_task_retired else ('cpuTimeNs', 900_000_000)
    limit = str(int(sample(f, 'a')['counters'][metric]) + allowance)
    with c.subscribe_events(name=NAME, kinds=['budget.exceeded']) as subscription:
        armed = c.budget_set(NAME, {metric: limit}, 'pause', task_id='a', **expected)
        f.exec(['/usr/bin/touch', '/tmp/g8-accounting/start'])
        paused = await_budget(f, subscription.head, 'a', groups['a'], metric, limit, 'pause', armed['budgetRevision'])
        require(subscription.get(timeout=6) == paused, 'task decision notification differs from the journal')
    left = observe(f, **groups)
    active = sample(f, 'a')
    time.sleep(0.5)
    right = observe(f, **groups)
    a_cpu = int(active['counters']['cpuTimeNs'])
    a_mem = int(active['counters']['memoryBytes'])
    require(c.machine_get(NAME)['state'] == 'running', 'task pause parked the whole guest')
    require(left['a']['frozen'] == right['a']['frozen'] == 1 and left['a']['populated'] == right['a']['populated'] == 1 and
            all(l['beat'] == r['beat'] for l, r in zip(left['a']['processes'], right['a']['processes'])) and
            left['a']['cpuTimeNs'] == a_cpu == right['a']['cpuTimeNs'] and
            min(left['a']['memoryBytes'], right['a']['memoryBytes']) <= a_mem <= max(left['a']['memoryBytes'], right['a']['memoryBytes']) and
            a_mem >= 8 * 1024 * 1024, {'left': left, 'sample': active, 'right': right})
    require(right['b']['cpuTimeNs'] > left['b']['cpuTimeNs'] and right['b']['frozen'] == 0 and
            all(r['beat'] > l['beat'] for l, r in zip(left['b']['processes'], right['b']['processes'])), (left, right))
    if f.require_task_retired:
        exact = int(f.exec(['/bin/cat', '/sys/fs/cgroup/chrix-exe1/' + groups['a'] + '/chrix.retired']))
        require(0 < exact == int(active['counters']['retiredInstructions']) ==
                int(sample(f, 'a')['counters']['retiredInstructions']), (exact, active))
        f.mark('frozenInstructionCount', exact)
    marker = 'retiredBudgetPause' if f.require_task_retired else 'cpuBudgetPause'
    f.mark(marker, {'event': paused, 'notified': True, 'confirmed': right, 'comparison': left, 'accounted': active})

    denied(-32005, lambda: c.budget_resume(NAME, task_id='a', **expected))
    require(c.budget_clear(NAME, task_id='a', **expected)['removed'], 'task policy was not cleared')
    require(observe(f, a=groups['a'])['a']['frozen'] == 1, 'clearing policy thawed the group')
    require(c.budget_resume(NAME, task_id='a', **expected)['resumed'], 'explicit task resume failed')
    until = time.monotonic() + 8
    while True:
        thawed = observe(f, a=groups['a'])['a']
        if all(r['beat'] > l['beat'] for l, r in zip(right['a']['processes'], thawed['processes'])):
            require(thawed['frozen'] == 0 and thawed['cpuTimeNs'] > a_cpu, thawed)
            break
        require(time.monotonic() < until, thawed)
    f.mark('clearAndResumeTask', thawed)

    for name, metric in [('b', 'memoryBytes'), ('a', 'cpuTimeNs')]:
        _, cursor = f.events()
        policy = c.budget_set(NAME, {metric: '1'}, 'terminate', task_id=name, **expected)
        killed = await_budget(f, cursor, name, groups[name], metric, '1', 'terminate', policy['budgetRevision'])
        result = c.exec_wait(NAME, jobs[name], timeout_ms=12000, **expected)
        require(result['exit'] == 137, result)
        final = sample(f, name)
        require(final['accountingId'] == groups[name] and int(final['counters']['cpuTimeNs']) >= right[name]['cpuTimeNs'], final)
        retired = observe(f, **{name: groups[name]})[name]
        require(not retired['groupExists'] and len(retired['processes']) == 2 and
                all(p['cgroup'] != '0::/chrix-exe1/' + groups[name] for p in retired['processes']), retired)
        published = f.await_events(lambda rows: any(row['kind'] == 'meter.sample' and row['data'] == final for row in rows),
                                   kinds=['meter.sample'], after=cursor)
        final_event = next(row for row in published if row['kind'] == 'meter.sample' and row['data'] == final)
        f.mark('terminate-' + name, {'event': killed, 'execution': result, 'finalEvent': final_event, 'kernel': retired})
        require(c.budget_clear(NAME, task_id=name, **expected)['removed'], 'retired policy did not clear')
        denied(-32005, lambda: c.budget_resume(NAME, task_id=name, **expected))

    status, stdout, stderr = c.exec_run(NAME, [PROBE, 'credentials'], task_id='a', capture_stdout=True, capture_stderr=True,
                                      timeout_ms=16000, **expected)
    require(status == 0 and not stderr, (status, stdout, stderr))
    final = sample(f, 'a')
    require(final['accountingId'] != groups['a'] and int(final['counters']['cpuTimeNs']) > 0, final)
    f.mark('taskIdReuseAndControlGate', {'retired': final, 'guestCredentials': json.loads(stdout)})


def check_exit_paths(f):
    c = f.client
    expected = {'expected_id': f.instance}
    status, _, _ = c.exec_run(NAME, ['/nonexistent/g8-command'], task_id='missing', timeout_ms=12000, **expected)
    require(status == 127, status)
    missing = sample(f, 'missing')
    require(not observe(f, missing=missing['accountingId'])['missing']['groupExists'], missing)
    f.mark('failedExecRetired', missing)

    with c.pty_open(NAME, 80, 24, argv=['/bin/echo', 'g8-pty'], task_id='terminal', timeout_ms=15000, **expected) as pty:
        require(pty.stdout.read(timeout=10).strip() == b'g8-pty' and pty.wait(timeout_ms=10000)['exit'] == 0,
                'accounted PTY did not deliver output and exit')
    f.mark('ptyRetired', sample(f, 'terminal'))

    other = MachineClient.connect(f.pipe, timeout=20, connect_timeout=5)
    try:
        job = other.exec_spawn(NAME, ['/bin/sleep', '60'], task_id='disconnect', timeout_ms=65000, **expected)
        lost = sample(f, 'disconnect')['accountingId']
    finally:
        other.close()
    until = time.monotonic() + 12
    while True:
        guest = observe(f, disconnect=lost)['disconnect']
        if not guest['groupExists']:
            break
        require(time.monotonic() < until, guest)
        time.sleep(.1)
    final = sample(f, 'disconnect')
    require(final['accountingId'] == lost, final)
    f.mark('disconnectRetired', {'execution': job['executionId'], 'final': final})

    saved = c.budget_set(NAME, {'memoryBytes': '128000000'}, 'terminate', task_id='rebind', **expected)
    f.stop_daemon()
    c = f.start_daemon()
    require(c.budget_get(NAME, task_id='rebind', **expected) == saved and
            c.metrics_get(NAME, **expected)['runId'] == f.report['checks']['runId'], saved)
    require(c.budget_clear(NAME, task_id='rebind', **expected)['removed'], 'could not clear the retained policy')
    f.mark('taskPolicyAcrossDaemonRestart', saved)


def check_machine_memory(f):
    def gauge(predicate):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            latest = f.client.metrics_get(NAME, expected_id=f.instance)
            counters = latest['sample']['counters']
            require(latest['runId'] == f.report['checks']['runId'] and latest['sample']['scope'] == 'machine', latest)
            if 'memoryBytes' in counters:
                value = int(counters['memoryBytes'])
                if 0 < value < 512 * 1024 * 1024 and predicate(value):
                    return value
            time.sleep(0.1)
        raise AssertionError(f'no accounted machine memory gauge satisfying the witness: {latest}')

    target = '/tmp/g8-meter-memory'
    payload = target + '/pages'
    f.exec(['/bin/mkdir', target])
    f.exec(['/bin/mount', '-t', 'tmpfs', '-o', 'size=64m', 'tmpfs', target])
    try:
        before = gauge(lambda value: True)
        f.exec(['/bin/dd', 'if=/dev/zero', 'of=' + payload, 'bs=1M', 'count=32'])
        loaded = gauge(lambda value: value >= before + 24 * 1024 * 1024)
    finally:
        f.exec(['/bin/umount', target])
        f.exec(['/bin/rmdir', target])
    released = gauge(lambda value: value <= loaded - 24 * 1024 * 1024)
    f.mark('machineChargedMemory', {'emptyBytes': before, 'cacheBytes': loaded, 'releasedBytes': released})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle', type=Path, required=True)
    p.add_argument('--assets', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--engine', choices=('jit', 'managed'), default='managed')
    p.add_argument('--probe', type=Path, help='static amd64 accounting-probe built from the adjacent C fixture')
    p.add_argument('--expect-legacy-agent', action='store_true', help='verify unsupported task admission with the original manifest')
    p.add_argument('--require-machine-memory', action='store_true', help='verify the machine gauge with real tmpfs page charges')
    p.add_argument('--require-task-retired', action='store_true', help='exercise instruction budgets with a calibrated kernel and engine')
    args = p.parse_args()
    if not args.expect_legacy_agent and args.probe is None:
        p.error('--probe is required for task accounting')
    if args.expect_legacy_agent and args.require_task_retired:
        p.error('--require-task-retired requires the extended guest agent')
    f = Fixture(args.bundle, args.assets, args.out, args.engine)
    f.require_task_retired = args.require_task_retired
    try:
        c = f.start_daemon()
        machine = c.machine_create(NAME, arch='amd64', cpus=2, ram_mib=512, live=True)
        f.instance = machine['instanceId']
        require(c.machine_start(NAME)['state'] == 'running', 'guest did not boot')
        machine_metrics = c.metrics_get(NAME, expected_id=f.instance)
        require('cpuTimeNs' in machine_metrics['sample']['counters'], machine_metrics)
        f.mark('runId', machine_metrics['runId'])
        denied(-32004, lambda: c.budget_clear(NAME, task_id='no-policy', expected_id=f.instance))
        if args.require_machine_memory:
            check_machine_memory(f)
        release = f.exec(['/bin/cat', '/proc/version'])
        psi = f.exec(['/bin/cat', '/proc/pressure/cpu'])
        require('Linux version' in release and 'some avg10=' in psi and 'full avg10=' in psi, (release, psi))
        f.mark('kernelAndPsi', {'version': release, 'cpuPressure': psi})
        if args.expect_legacy_agent:
            unsupported = {'task_id': 'legacy', 'expected_id': f.instance}
            denied(-32003, lambda: c.budget_set(NAME, {'cpuTimeNs': '1000000'}, 'pause', **unsupported))
            denied(-32003, lambda: c.exec_spawn(NAME, ['/bin/true'], **unsupported))
            status, output, err = c.exec_run(NAME, ['/bin/echo', 'ordinary-exe1'], capture_stdout=True, capture_stderr=True)
            require((status, output, err) == (0, b'ordinary-exe1\n', b''), (status, output, err))
            f.mark('legacyAgent', {'taskAdmission': -32003, 'ordinaryExecExit': status})
        else:
            probe = args.probe.read_bytes()
            c.fs_write(NAME, PROBE, probe, expected_bytes=len(probe), expected_id=f.instance)
            require(f.exec(['/bin/chmod', '0755', PROBE]) == '', 'could not install static fixture')
            f.mark('probeSha256', digest(args.probe))
            for unavailable in ('diskWriteBytes', 'networkRxBytes', 'networkTxBytes'):
                denied(-32003, lambda: c.budget_set(NAME, {unavailable: '1'}, 'pause', task_id='ungrounded'))
            accounted_curl(f)
            check_groups(f)
            check_exit_paths(f)
        f.report['status'] = 'pass'
    except Exception as error:
        f.report.update(status='fail', error=str(error))
        raise
    finally:
        try:
            if f.instance:
                c = f.client or f.start_daemon()
                c.machine_stop(NAME)
                c.machine_delete(NAME)
        finally:
            f.save()
            f.stop_daemon(clean=f.report.get('status') == 'pass')


if __name__ == '__main__':
    main()
