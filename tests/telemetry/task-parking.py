# SPDX-License-Identifier: GPL-2.0-or-later
"""Keep a real accounted process across machine budget stops, with no external network.

python -B -u tests/telemetry/task-parking.py --bundle <bundle> --out .work/parking-1
"""
import argparse
from pathlib import Path
import time
import uuid

from real import Fixture, NAME, RpcError, digest, require


def policy_identity(policy):
    return tuple(policy.get(k) for k in ('name', 'scope', 'taskId', 'accountingId', 'budgetRevision', 'limits', 'action'))


def park(f, index, seconds):
    c = f.client
    task = f'park-{index}'
    job = uuid.uuid4().hex
    blocked = uuid.uuid4().hex
    marker = '/tmp/' + blocked
    guard = {'expected_id': f.instance}
    scoped = dict(guard, task_id=task)
    _, cursor = f.events()
    result = {'requestedParkSeconds': seconds, 'job': job, 'blocked': blocked, 'policyReadsMs': []}
    try:
        result['armed'] = c.budget_set(NAME, {'cpuTimeNs': '60000000000'}, 'terminate', **scoped)
        proc = c.exec_spawn(NAME, ['/bin/sleep', '3'], execution_id=job, timeout_ms=30000, **scoped)
        require(proc['executionId'] == job, proc)
        before = result['before'] = c.metrics_get(NAME, **scoped)
        policy = result['policy'] = c.budget_get(NAME, **scoped)
        require(policy['accountingId'] == before['sample']['accountingId'] and
                int(policy['budgetRevision']) > int(result['armed']['budgetRevision']), policy)
        machine = result['machine'] = c.budget_set(NAME, {'cpuTimeNs': '1'}, 'pause', **guard)
        f.wait_paused('paused')
        started = time.monotonic()

        def read_policy():
            t = time.monotonic()
            answer = c.budget_get(NAME, timeout=3, **scoped)
            elapsed = round((time.monotonic() - t) * 1000, 1)
            result['policyReadsMs'].append(elapsed)
            require(elapsed < 2500 and policy_identity(answer) == policy_identity(policy), (answer, elapsed))

        read_policy()
        try:
            c.exec_spawn(NAME, ['/bin/sh', '-c', f'printf bad > {marker}'], task_id=task + '-blocked',
                         execution_id=blocked, timeout_ms=5000, **guard)
        except RpcError as error:
            require(error.code == -32005, repr(error))
            result['blockedCode'] = error.code
        else:
            raise AssertionError('a launch was admitted while parked')
        time.sleep(max(0, started + seconds - time.monotonic()))
        read_policy()
        require(c.budget_clear(NAME, **guard)['removed'], 'machine clear')
        require(c.machine_get(NAME, **guard)['state'] == 'paused', 'clear resumed the guest')
        require(c.budget_resume(NAME, **guard)['resumed'], 'resume')
        f.wait_paused('running')
        result['wallParkMs'] = round((time.monotonic() - started) * 1000, 1)
        result['exit'] = c.exec_wait(NAME, job, timeout_ms=12000, **guard)['exit']
        require(result['exit'] == 0, result)
        after = result['after'] = c.metrics_get(NAME, **scoped)
        require(before['runId'] == after['runId'] and after['sample']['taskId'] == task and
                before['sample']['accountingId'] == after['sample']['accountingId'], (before, after))
        first, last = before['sample']['counters'], after['sample']['counters']
        require(int(last['cpuTimeNs']) >= int(first['cpuTimeNs']), (first, last))
        if 'retiredInstructions' in first and 'retiredInstructions' in last:
            require(int(last['retiredInstructions']) >= int(first['retiredInstructions']), (first, last))
        retired = result['retiredPolicy'] = c.budget_get(NAME, **scoped)
        require('accountingId' not in retired and retired['budgetRevision'] == policy['budgetRevision'], retired)
        require(c.budget_clear(NAME, **scoped)['removed'], 'task clear')
        require(f.exec(['/bin/sh', '-c', f'test ! -e {marker} && printf absent']) == 'absent', marker)
        rows = f.await_events(lambda entries: any(e['kind'] == 'exec.exited' and e['data']['executionId'] == job
                                                  for e in entries), after=cursor)
        calls = [e for e in rows if e['kind'].startswith('exec.')]
        require([e['kind'] for e in calls] == ['exec.started', 'exec.exited'] and calls[1]['data']['exit'] == 0 and
                all(e['data']['executionId'] == job and e['data']['taskId'] == task for e in calls), calls)
        require(not any(e['kind'] in ('stream.gap', 'budget.unavailable') for e in rows), rows)
        transitions = [e for e in rows if e['kind'] in ('machine.paused', 'machine.resumed')]
        require([e['kind'] for e in transitions] == ['machine.paused', 'machine.resumed'], transitions)
        require(all(e['runId'] == before['runId'] for e in calls + transitions), transitions)
        result['eventParkMs'] = transitions[1]['timeUnixMs'] - transitions[0]['timeUnixMs']
        require(result['eventParkMs'] >= seconds * 1000 - 250, transitions)
        hits = [e['data'] for e in rows if e['kind'] == 'budget.exceeded']
        require(len(hits) == 1 and hits[0]['scope'] == 'machine' and hits[0]['action'] == 'pause' and
                hits[0]['outcome'] == 'applied' and hits[0]['budgetRevision'] == machine['budgetRevision'], hits)
        result['events'] = [e for e in rows if e['kind'] != 'meter.sample']
    except Exception as error:
        result['error'] = repr(error)
        result['history'], _ = f.events(after=cursor)
        raise
    finally:
        f.mark(task, result)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle', type=Path, required=True)
    p.add_argument('--assets', type=Path)
    p.add_argument('--cpus', type=int, choices=[1, 2], default=1)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--seconds', type=float, nargs='+', default=[5.5, 8.0])
    args = p.parse_args()
    require(all(0 < s < 12 for s in args.seconds), args.seconds)
    assets = args.assets or args.bundle / 'assets/amd64/manifest.json'
    f = Fixture(args.bundle, assets, args.out, 'jit')
    f.report.update(cpus=args.cpus, scriptSha256=digest(Path(__file__)))
    try:
        try:
            c = f.start_daemon()
            f.instance = c.machine_create(NAME, arch='amd64', cpus=args.cpus, ram_mib=512, live=True)['instanceId']
            guard = {'expected_id': f.instance}
            try:
                require(c.machine_start(NAME, **guard)['state'] == 'running', 'boot')
                for index, seconds in enumerate(args.seconds):
                    park(f, index, seconds)
            finally:
                if c.machine_get(NAME, **guard)['state'] == 'paused':
                    try:
                        c.budget_clear(NAME, **guard)
                    except RpcError as ex:
                        require(ex.code == -32004, repr(ex))
                    c.budget_resume(NAME, **guard)
                    f.wait_paused('running')
                if c.machine_get(NAME, **guard)['state'] != 'stopped':
                    c.machine_stop(NAME, **guard)
                f.mark('deleted', c.machine_delete(NAME, **guard))
        finally:
            f.stop_daemon()
        f.report['status'] = 'pass'
    except Exception as ex:
        f.report.update(status='fail', error=repr(ex))
        raise
    finally:
        f.save()


if __name__ == '__main__':
    main()
