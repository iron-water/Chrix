# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the Machine API side of provider-v1 vectors 11/12 with real amd64 guests.

Use a new evidence directory under .work or .p7. Both manifests must have the
same root and overlay and different agents. No host grant is issued. The API
cannot select a backend without strict egress enforcement or return timedOut.
"""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import time
import uuid

from real import Fixture, NAME, ROOT, RpcError, digest, require


CPU = 'cpuTimeNs'
EXEC = ('exec.started', 'exec.exited', 'exec.lost')
DECISIONS = ('budget.exceeded', 'budget.unavailable')


def rejection(code, operation):
    try:
        reply = operation()
    except RpcError as error:
        require(error.code == code, repr(error))
        return {'code': error.code, 'message': error.message}
    raise AssertionError(f'expected RPC {code}, received {reply!r}')


def execution_events(f, cursor, execution, *, exit_code, task=None):
    rows, _ = f.events(after=cursor, kinds=list(EXEC))
    require(not any(r['kind'] == 'stream.gap' for r in rows), rows)
    rows = [r for r in rows if r['data']['executionId'] == execution]
    require([r['kind'] for r in rows] == ['exec.started', 'exec.exited'], rows)
    require(all(r['runId'] == f.run_id and r['name'] == NAME and r['data'].get('taskId') == task for r in rows), rows)
    require(rows[-1]['data'].get('exit') == exit_code, rows)
    return rows


def shell(f, command, *, execution=None, exit_code=0, stderr=b''):
    status, out, err = f.client.exec_run(NAME, ['/bin/sh', '-c', command], cwd='/', timeout_ms=20000,
                                         expected_id=f.instance, execution_id=execution,
                                         capture_stdout=True, capture_stderr=True)
    require((status, err) == (exit_code, stderr), (status, out, err))
    return out.decode('utf-8')


def stopped_permissions(f):
    c = f.client
    guard = {'expected_id': f.instance}
    before = c.permissions_get(NAME, **guard)
    require(before['grants'] == [], before)
    # An unissued reference in a fresh private home only tests authorization.
    ref = {'kind': 'egress', 'grantRef': uuid.uuid4().hex}
    refused = rejection(-32005, lambda: c.permissions_configure(NAME, [ref], **guard))
    stopped = c.machine_get(NAME, **guard)
    require(stopped['state'] == 'stopped' and c.permissions_get(NAME, **guard) == before, stopped)
    applied = c.permissions_configure(NAME, [], **guard)
    require(applied == before == c.permissions_get(NAME, **guard), applied)
    f.mark('stoppedPermissions', {'initial': before, 'unissuedRef': refused, 'stateAfterDenial': stopped['state'],
                                  'configured': applied})


def offline(f):
    grants = f.client.permissions_get(NAME, expected_id=f.instance)
    require(grants['grants'] == [], grants)
    # Inspect the guest namespace directly. No DNS, packet send or host networking.
    dev = shell(f, 'cat /proc/net/dev')
    interfaces = [line.split(':', 1)[0].strip() for line in dev.splitlines()[2:] if line.strip()]
    ipv4 = shell(f, 'cat /proc/net/route').splitlines()
    ipv6 = shell(f, 'cat /proc/net/ipv6_route').splitlines()
    require(set(interfaces) in ({'lo'}, {'lo', 'sit0'}) and ipv4 and ipv4[0].split()[0] == 'Iface', (dev, ipv4))
    # Linux may create its fallback SIT tunnel even with no Ethernet device.
    # Check ARPHRD_SIT, IFF_UP and operstate before accepting this interface.
    links = {}
    for name in interfaces:
        fields = shell(f, f'cd /sys/class/net/{name} && cat type flags operstate').splitlines()
        kind, flags, state = fields
        links[name] = {'type': int(kind), 'flags': flags, 'operstate': state}
        if name == 'sit0':
            require(int(kind) == 776 and not int(flags, 0) & 1 and state == 'down', links)
        else:
            require(int(kind) == 772 and int(flags, 0) & 8, links)
    require(all(line.split()[0] == 'lo' for line in ipv4[1:]) and
            all(line.split()[-1] == 'lo' for line in ipv6), (ipv4, ipv6))
    f.mark('empty-egress-is-offline', {'grants': grants['grants'], 'interfaces': links,
                                      'netDev': dev, 'ipv4Routes': ipv4[1:], 'ipv6Routes': ipv6})


def exit_receipts(f):
    for code in (19, 124):
        execution = uuid.uuid4().hex
        _, cursor = f.events()
        output = shell(f, f'printf out-{code}; printf err-{code} >&2; exit {code}', execution=execution,
                       exit_code=code, stderr=f'err-{code}'.encode())
        require(output == f'out-{code}', output)
        receipt = f.client.exec_wait(NAME, execution, timeout_ms=5000, expected_id=f.instance)
        require(receipt['exit'] == code, receipt)
        events = execution_events(f, cursor, execution, exit_code=code)
        f.mark(f'explicitExit{code}', {'execWait': receipt, 'events': events, 'bothStreamsChecked': True})


def legacy(f):
    c = f.client
    guard = {'expected_id': f.instance, 'task_id': 'no-meter'}
    marker = '/tmp/provider-no-meter-' + uuid.uuid4().hex
    require(shell(f, f'mkdir -m 0777 {marker} && test ! -e {marker}/ran') == '', marker)
    _, cursor = f.events()
    denied = {'budget.set': rejection(-32003, lambda: c.budget_set(NAME, {CPU: '600000000'}, 'terminate', **guard))}
    # Probe task admission separately even when a well-behaved provider would
    # have stopped at budget.set. No fallback may run the marked command.
    command = f'printf ran > {marker}/ran'
    ids = {}
    for method, launch in [('exec.run', c.exec_run), ('exec.spawn', c.exec_spawn)]:
        ids[method] = uuid.uuid4().hex
        denied[method] = rejection(-32003, lambda: launch(
            NAME, ['/bin/sh', '-c', command], execution_id=ids[method], timeout_ms=15000, **guard))
    denied['budget.clear'] = rejection(-32004, lambda: c.budget_clear(NAME, **guard))
    control = uuid.uuid4().hex
    output = shell(f, f'test ! -e {marker}/ran && printf ok > {marker}/control && cat {marker}/control',
                   execution=control)
    require(output == 'ok' and shell(f, f'test ! -e {marker}/ran') == '', output)
    positive = execution_events(f, cursor, control, exit_code=0)
    events, head = f.events(after=cursor, kinds=list(EXEC))
    require(all(r['kind'] in EXEC and r['data']['executionId'] not in ids.values() and
                r['data'].get('taskId') != guard['task_id'] for r in events), events)
    f.mark('unsupported-budget-never-starts', {'rejections': denied, 'executionIds': ids, 'markerAbsent': True,
                                              'controlWrite': output, 'controlEvents': positive, 'head': head})


def sample(f, task=None):
    result = f.client.metrics_get(NAME, expected_id=f.instance, task_id=task)
    data = result['sample']
    require(result['runId'] == f.run_id and data['scope'] == ('task' if task else 'machine') and
            data.get('taskId') == task and data['counters'][CPU].isdecimal(), result)
    return data


def check_policy(actual, armed, *, accounting_id=None, binding=False):
    # Scope identity is stable. Binding creates a fresh policy revision once.
    # Ignore future response fields such as current readings and availability.
    require(all(actual.get(k) == armed.get(k) for k in ('name', 'scope', 'taskId', 'action', 'limits')) and
            actual.get('accountingId') == accounting_id, (actual, armed, accounting_id))
    revision = int(actual['budgetRevision'])
    previous = int(armed['budgetRevision'])
    require(revision > previous if binding else revision == previous, (actual, armed))


def check_progress(earlier, later):
    require(all(earlier.get(k) == later.get(k) for k in ('scope', 'taskId', 'accountingId')), (earlier, later))
    require(int(later['elapsedMs']) >= int(earlier['elapsedMs']), (earlier, later))
    # Memory is a gauge. Optional metrics can appear or disappear independently.
    for key in (CPU, 'retiredInstructions', 'diskWriteBytes', 'networkRxBytes', 'networkTxBytes'):
        if key in earlier['counters'] and key in later['counters']:
            require(int(later['counters'][key]) >= int(earlier['counters'][key]), (key, earlier, later))


def wait_state(f, target):
    deadline = time.monotonic() + 7
    while True:
        machine = f.client.machine_get(NAME, expected_id=f.instance)
        if machine['state'] == target:
            return
        require(time.monotonic() < deadline, (target, machine))
        time.sleep(.05)


def dual(f, first):
    c = f.client
    guard = {'expected_id': f.instance}
    task = first + '-first'
    job = uuid.uuid4().hex
    start = '/tmp/' + job + '-go'
    stop = '/tmp/' + job + '-stop'
    # Independent cumulative CPU clocks. Budget the VM above its measured boot
    # charge. Arm the tighter policy first so a last-writer-wins bug cannot pass.
    _, cursor = f.events()
    baseline = int(sample(f)['counters'][CPU])
    loose = baseline + 60_000_000_000
    limits = {'machine': baseline + 1_500_000_000 if first == 'machine' else loose,
              'task': 600_000_000 if first == 'task' else loose}
    armed = {}
    for scope in (first, 'machine' if first == 'task' else 'task'):
        target = task if scope == 'task' else None
        action = 'terminate' if target else 'pause'
        limit = {CPU: str(limits[scope])}
        policy = c.budget_set(NAME, limit, action, task_id=target, **guard)
        require(policy['scope'] == scope and policy.get('taskId') == target and policy['limits'] == limit and
                policy['action'] == action and 'accountingId' not in policy, policy)
        armed[scope] = policy
    command = (f'while [ ! -e {start} ]; do /bin/sleep 0.1; done; '
               f'while [ ! -e {stop} ]; do :; done; exit 19')
    spawn = c.exec_spawn(NAME, ['/bin/sh', '-c', command], task_id=task, execution_id=job,
                         timeout_ms=60000, **guard)
    require(spawn['executionId'] == job, spawn)
    bound = c.budget_get(NAME, task_id=task, **guard)
    before = {'machine': sample(f), 'task': sample(f, task)}
    check_policy(c.budget_get(NAME, **guard), armed['machine'])
    check_policy(bound, armed['task'], accounting_id=before['task']['accountingId'], binding=True)
    require(all(int(reading['counters'][CPU]) < limits[scope] for scope, reading in before.items()), before)
    f.mark(task + '-armed', {'baselineCpuNs': baseline, 'policies': armed, 'boundTask': bound,
                             'samples': before, 'execution': spawn})
    require(shell(f, f': > {start}') == '', start)
    rows = f.await_events(lambda rs: any(r['kind'] in DECISIONS for r in rs), kinds=list(DECISIONS),
                          after=cursor, timeout=25)
    row = rows[0]
    policy = bound if first == 'task' else armed['machine']
    data = row['data']
    require(row['kind'] == 'budget.exceeded' and row['runId'] == f.run_id and row['name'] == NAME and
            all(data.get(k) == policy.get(k) for k in ('scope', 'taskId', 'accountingId', 'budgetRevision', 'action')) and
            data['metric'] == CPU and data['limit'] == str(limits[first]) and
            int(data['observed']) > limits[first] and data['outcome'] == 'applied', row)
    result = {'decision': row}
    if first == 'machine':
        wait_state(f, 'paused')
        parked_sample = sample(f)
        check_progress(before['machine'], parked_sample)
        parked = int(parked_sample['counters'][CPU])
        time.sleep(.35)
        # Same allowance as real.Fixture.parked_charge for two parked vCPU
        # threads. Use guarded CPU samples without requiring AOT counters.
        still_parked = sample(f)
        check_progress(parked_sample, still_parked)
        delta = int(still_parked['counters'][CPU]) - parked
        require(parked >= int(data['observed']) and 0 <= delta <= 2 * 31_250_000, (parked, delta))
        result.update(parkedCpuDeltaNs=delta, parkedSamples=[parked_sample, still_parked])
        result['deniedExec'] = rejection(-32005, lambda: c.exec_spawn(NAME, ['/bin/true'], **guard))
        result['deniedResume'] = rejection(-32005, lambda: c.budget_resume(NAME, **guard))
        require(c.budget_clear(NAME, **guard)['removed'], 'machine policy still present')
        require(c.machine_get(NAME, **guard)['state'] == 'paused', 'clear resumed the VM')
        require(c.budget_resume(NAME, **guard)['resumed'], 'machine resume failed')
        wait_state(f, 'running')
        result['taskPolicyAfterResume'] = c.budget_get(NAME, task_id=task, **guard)
        require(shell(f, f': > {stop}') == '', stop)
    else:
        require(c.machine_get(NAME, **guard)['state'] == 'running', 'task action parked VM')
        check_policy(c.budget_get(NAME, **guard), armed['machine'])
    try:
        receipt = c.exec_wait(NAME, job, timeout_ms=12000, **guard)
    except RpcError as error:
        # Keep the actual history, including ownerLoss, if EXE1 loses the
        # receipt across a machine pause. Do not retry the guest command.
        history, _ = f.events(after=cursor)
        result.update(execWaitError={'code': error.code, 'message': error.message}, history=history)
        try:
            result['postFailureMetrics'] = sample(f, task)
        except RpcError as meter_error:
            result['postFailureMetricsError'] = repr(meter_error)
        f.mark(task, result)
        raise
    code = 137 if first == 'task' else 19
    require(receipt['exit'] == code, receipt)
    result.update(execWait=receipt, executionEvents=execution_events(f, cursor, job, task=task, exit_code=code))
    if first == 'machine':
        check_policy(result['taskPolicyAfterResume'], bound, accounting_id=bound['accountingId'])
    final = sample(f, task)
    check_progress(before['task'], final)
    charged = int(final['counters'][CPU])
    require(charged >= int(data['observed']) if first == 'task' else charged < limits['task'], final)
    result['finalTask'] = final
    result['machineAfter'] = sample(f)
    check_progress(before['machine'] if first == 'task' else still_parked, result['machineAfter'])
    if first == 'task':
        require(int(result['machineAfter']['counters'][CPU]) < limits['machine'], result)
        require(c.budget_clear(NAME, **guard)['removed'], 'machine clear failed')
    require(c.budget_clear(NAME, task_id=task, **guard)['removed'], 'task clear failed')
    decisions, _ = f.events(after=cursor, kinds=list(DECISIONS))
    require(len(decisions) == 1 and decisions[0]['kind'] == 'budget.exceeded' and
            decisions[0]['cursor'] == row['cursor'], decisions)  # no loss or duplicate
    changes, _ = f.events(after=cursor, kinds=['machine.paused', 'machine.resumed'])
    expected = ['machine.paused', 'machine.resumed'] if first == 'machine' else []
    require([r['kind'] for r in changes] == expected and all(r['runId'] == f.run_id for r in changes), changes)
    result['machineEvents'] = changes
    f.mark(task, result)


def trial(f, old):
    c = f.start_daemon()
    require({'hostPermissions', 'execAsync'} <= set(c.capabilities), sorted(c.capabilities))
    machine = c.machine_create(NAME, arch='amd64', cpus=2, ram_mib=512, live=True)
    f.instance = machine['instanceId']
    require(machine['state'] == 'stopped', machine)
    stopped_permissions(f)
    running = c.machine_start(NAME, expected_id=f.instance)
    require(running['state'] == 'running' and running['instanceId'] == f.instance, running)
    metrics = c.metrics_get(NAME, expected_id=f.instance)
    require(int(metrics['sample']['counters'][CPU]) > 0, metrics)
    f.run_id = metrics['runId']
    f.mark('activation', {'machine': running, 'metrics': metrics, 'capabilities': sorted(c.capabilities)})
    offline(f)
    if old:
        legacy(f)
    else:
        exit_receipts(f)
        dual(f, 'task')
        dual(f, 'machine')


def cleanup(f):
    c = f.client
    if f.instance is None:
        return
    guard = {'expected_id': f.instance}
    state = c.machine_get(NAME, **guard)['state']
    if state == 'paused':
        try:
            c.budget_clear(NAME, **guard)
        except RpcError as error:
            require(error.code == -32004, repr(error))
        c.budget_resume(NAME, **guard)
        wait_state(f, 'running')
    if state != 'stopped':
        require(c.machine_stop(NAME, **guard)['state'] == 'stopped', 'machine stop failed')
    removed = c.machine_delete(NAME, **guard)
    require(removed['deleted'] is True, removed)
    f.mark('deleted', removed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--assets', type=Path, help='current amd64 manifest, defaults to bundle assets')
    parser.add_argument('--legacy-assets', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--engine', choices=('jit', 'managed'), default='jit')
    args = parser.parse_args()
    assets = args.assets or args.bundle / 'assets/amd64/manifest.json'
    current, old = [json.loads(path.read_text(encoding='utf-8-sig')) for path in (assets, args.legacy_assets)]
    require(current['Architecture'] == old['Architecture'] == 'amd64' and current['InitrdSha'] != old['InitrdSha'] and
            all(current[key] == old[key] for key in ('RootSha', 'BlankSha')), 'unpaired guest manifests')
    out = args.out.resolve()
    require(any(out.is_relative_to(ROOT / root) for root in ('.work', '.p7')), out)
    out.mkdir(parents=True, exist_ok=False)
    summary = {'status': 'incomplete', 'scope': 'Machine API and guest only', 'scriptSha256': digest(Path(__file__)),
               'rootSha256': current['RootSha'], 'overlaySha256': current['BlankSha'],
               'notExercised': ['FuFuCode host routing', 'strict reference on backend without direct block',
                                'removal of daemon-wide resourceBudgets', 'provider timedOut mapping']}
    try:
        for label, manifest, image in [('legacy', args.legacy_assets, old), ('current', assets, current)]:
            f = Fixture(args.bundle, manifest, out / label, args.engine)
            summary[label] = f.report
            try:
                f.report['initrdSha256'] = digest(manifest.parent / image['Initrd'])
                require(f.report['initrdSha256'] == image['InitrdSha'], manifest)
                with ExitStack() as stack:
                    stack.callback(f.stop_daemon)
                    stack.callback(cleanup, f)
                    trial(f, label == 'legacy')
                f.report['status'] = 'pass'
            except Exception as error:
                f.report.update(status='fail', error=repr(error))
                raise
            finally:
                f.save()
        summary['status'] = 'pass'
    except Exception as error:
        summary.update(status='fail', error=repr(error))
        raise
    finally:
        (out / 'result.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
