#!/usr/bin/env python3
"""Validate a whp_probe JSON report (P0-06).

Structural and HRESULT-honesty checks only: every recorded API call must carry its real
HRESULT, `ok` may only be true when the HRESULT is S_OK, and results must be internally
consistent with the summary. Host-specific outcomes (for example zero-capability
AppContainer denial) are accepted as recorded facts; `--require-whp` additionally insists
that at least one context completed real WHP work on this host.
"""
import argparse
import json
import re
import sys

SCHEMA = 'chrix.whp-probe/1'
HR_RE = re.compile(r'^0x[0-9A-F]{8}$')


class CheckFailure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailure(message)


def check_hr_fields(node, path='$'):
    """Every {hr, ok} must agree with the raw HRESULT; uncalled APIs carry no HRESULT."""
    count = 0
    if isinstance(node, dict):
        if 'called' in node:
            require(isinstance(node['called'], bool), f'{path}.called must be boolean')
        if 'hr' in node:
            hr = node['hr']
            require(isinstance(hr, str) and HR_RE.match(hr), f'{path}.hr malformed: {hr!r}')
            require(node.get('called', True) is True, f'{path}: hr recorded for an uncalled API')
            if 'ok' in node:
                require(isinstance(node['ok'], bool), f'{path}.ok must be boolean')
                require(node['ok'] is (hr == '0x00000000'),
                        f'{path}: ok={node["ok"]} disagrees with hr={hr}')
            count += 1
        elif node.get('called') is False:
            require('ok' not in node, f'{path}: uncalled API must not carry ok')
        for key, value in node.items():
            count += check_hr_fields(value, f'{path}.{key}')
    elif isinstance(node, list):
        for index, value in enumerate(node):
            count += check_hr_fields(value, f'{path}[{index}]')
    return count


def check_identity(context, path):
    require(isinstance(context, dict), f'{path}: identity missing')
    for key in ('elevated', 'appContainer', 'adminGroupEnabled', 'queried'):
        require(isinstance(context.get(key), bool), f'{path}.{key} must be boolean')
    require(isinstance(context.get('capabilityCount'), (int, float)), f'{path}.capabilityCount must be numeric')
    require(isinstance(context.get('integrityRid'), str) and context['integrityRid'].startswith('0x'),
            f'{path}.integrityRid must be a hex string')
    if context['appContainer']:
        require(context['capabilityCount'] == 0, f'{path}: AppContainer child must have zero capabilities')


def check_minimal(name, result):
    minimal = result.get('minimalExecution')
    require(isinstance(minimal, dict), f'{name}: minimalExecution missing')
    status = minimal.get('status')
    require(status in ('ok', 'failed', 'skipped'), f'{name}: invalid minimalExecution.status {status!r}')
    steps = minimal.get('steps')
    require(isinstance(steps, dict), f'{name}: minimalExecution.steps missing')
    for step_name in ('createPartition', 'setProcessorCount', 'setupPartition', 'mapGpaRange',
                      'createVirtualProcessor', 'setRegisters', 'runToIoPort', 'getRegisters',
                      'setRipToHalt', 'runHalt'):
        step = steps.get(step_name)
        require(isinstance(step, dict), f'{name}: step {step_name} missing')
        require(isinstance(step.get('called'), bool), f'{name}: step {step_name}.called missing')
        if step['called']:
            require('hr' in step and 'ok' in step, f'{name}: step {step_name} recorded without hr/ok')
    create_step = steps['createPartition']
    if status == 'skipped':
        require(not create_step['called'], f'{name}: skipped minimalExecution must not call createPartition')
        require(isinstance(minimal.get('reason'), str) and minimal['reason'],
                f'{name}: skipped minimalExecution needs a reason')
    if status == 'failed':
        require(create_step['called'], f'{name}: failed minimalExecution must record the createPartition call')
    if status == 'ok':
        require(minimal.get('ok') is True, f'{name}: ok minimalExecution must set ok=true')
        require(minimal.get('ioPortMatched') is True, f'{name}: ioPortMatched must be true')
        require(minimal.get('guestMemoryWrite', {}).get('ok') is True, f'{name}: guest memory write must match')
        require(minimal.get('registerRead', {}).get('raxMatched') is True, f'{name}: RAX readback must match')
        require(minimal.get('haltMatched') is True, f'{name}: halt exit must match')
        require(minimal.get('ioExit', {}).get('reasonName') == 'IoPortAccess', f'{name}: ioExit reason')
        require(minimal.get('haltExit', {}).get('reasonName') == 'Halt', f'{name}: haltExit reason')
        for step_name, step in steps.items():
            require(step.get('called') is True and step.get('ok') is True,
                    f'{name}: ok minimalExecution has failing step {step_name}')
    else:
        require(minimal.get('ok') is False, f'{name}: non-ok minimalExecution must have ok=false')


def check_cancellation(name, result):
    cancellation = result.get('cancellation')
    require(isinstance(cancellation, dict), f'{name}: cancellation missing')
    status = cancellation.get('status')
    require(status in ('ok', 'failed', 'skipped'), f'{name}: invalid cancellation.status {status!r}')
    if status == 'skipped':
        require(cancellation.get('ok') is False, f'{name}: skipped cancellation must have ok=false')
        require(isinstance(cancellation.get('reason'), str) and cancellation['reason'],
                f'{name}: skipped cancellation needs a reason')
        return
    for key in ('setRipToSpin', 'cancelCall'):
        require(cancellation.get(key, {}).get('called') is True, f'{name}: cancellation.{key} not called')
    run = cancellation.get('run')
    require(isinstance(run, dict) and run.get('called') is True, f'{name}: cancellation run missing')
    require(isinstance(run.get('latencyUs'), (int, float)), f'{name}: cancellation latencyUs missing')
    resume = cancellation.get('resumeAfterCancel')
    require(isinstance(resume, dict) and resume.get('ok') is True, f'{name}: resume after cancel must pass')
    if status == 'ok':
        require(cancellation.get('ok') is True, f'{name}: cancellation ok flag')
        require(cancellation['cancelCall'].get('ok') is True, f'{name}: cancel call must succeed')
        require(run.get('canceled') is True and run.get('timedOut') is False,
                f'{name}: vCPU must report Canceled without timeout')
        require(run.get('cancelReason') == 0, f'{name}: cancel reason must be user (0)')
        require(resume.get('exitReasonName') == 'IoPortAccess' and resume.get('port') == 129,
                f'{name}: resumed guest must reach the 0x81 port exit')
    else:
        require(cancellation.get('ok') is False, f'{name}: failed cancellation must have ok=false')


def check_doorbell(name, result):
    doorbell = result.get('doorbell')
    require(isinstance(doorbell, dict), f'{name}: doorbell missing')
    status = doorbell.get('status')
    require(status in ('ok', 'failed', 'skipped'), f'{name}: invalid doorbell.status {status!r}')
    writes = doorbell.get('writesPerLoop')
    require(writes == 16, f'{name}: doorbell writesPerLoop must be 16')
    if status == 'skipped':
        require(doorbell.get('ok') is False, f'{name}: skipped doorbell must have ok=false')
        require(isinstance(doorbell.get('reason'), str) and doorbell['reason'],
                f'{name}: skipped doorbell needs a reason')
        return
    mmio = doorbell['mmio']
    port = doorbell['notificationPort']
    mismatch = doorbell['mismatchWrite']
    comparison = doorbell['comparison']
    require(mmio['setRip']['called'] is True and port['createPort']['called'] is True,
            f'{name}: doorbell API calls missing')
    if status == 'ok':
        require(doorbell.get('ok') is True and comparison.get('ok') is True, f'{name}: doorbell ok flags')
        require(mmio.get('memoryAccessExits') == writes and mmio.get('haltExits') == 1,
                f'{name}: MMIO path must exit once per write plus halt')
        require(mmio.get('gpaMatched') is True and mmio.get('unmappedMatched') is True
                and mmio.get('writeMatched') is True, f'{name}: MMIO exit fields must match')
        require(port.get('portCreated') is True and port.get('eventClearBeforeMatch') is True,
                f'{name}: notification port setup')
        require(port.get('memoryAccessExits') == 0 and port.get('haltExits') == 1,
                f'{name}: doorbell write must not exit')
        require(port.get('eventSignaled') is True, f'{name}: doorbell event must be signaled')
        require(mismatch.get('eventClearBeforeMismatch') is True, f'{name}: mismatch event pre-state')
        require(mismatch.get('memoryAccessExits') == writes and mismatch.get('haltExits') == 1,
                f'{name}: non-matching write must exit like an unmapped GPA write')
        require(mismatch.get('eventSignaled') is False, f'{name}: non-matching write must not signal')
        require(port.get('deletePort', {}).get('ok') is True, f'{name}: notification port must be deleted')
    else:
        require(doorbell.get('ok') is False, f'{name}: failed doorbell must have ok=false')


def check_reclaim(name, result):
    reclaim = result.get('handleReclaim')
    require(isinstance(reclaim, dict), f'{name}: handleReclaim missing')
    if reclaim.get('skipped') is True:
        require(isinstance(reclaim.get('reason'), str) and reclaim['reason'],
                f'{name}: skipped handleReclaim needs a reason')
        return
    for key in ('iterations', 'before', 'after', 'delta'):
        require(isinstance(reclaim.get(key), (int, float)), f'{name}: handleReclaim.{key} missing')
    require(reclaim['delta'] == reclaim['after'] - reclaim['before'],
            f'{name}: handleReclaim delta must equal after - before')
    expected_leak = bool(reclaim.get('allStepsOk')) and reclaim['delta'] > 0
    require(reclaim.get('leaked') is expected_leak,
            f'{name}: handleReclaim.leaked disagrees with delta/allStepsOk')
    if reclaim.get('allStepsOk') is False:
        require(isinstance(reclaim.get('failedStep'), str) and reclaim['failedStep'],
                f'{name}: failed handleReclaim needs failedStep')
        require(isinstance(reclaim.get('failedHr'), str) and HR_RE.match(reclaim['failedHr']),
                f'{name}: failed handleReclaim needs failedHr')


def check_context_result(name, result, expected_appcontainer=None):
    require(isinstance(result, dict), f'{name}: result is not an object')
    require(result.get('schema') == SCHEMA, f'{name}: nested schema mismatch')
    require(result.get('mode') == 'self', f'{name}: nested mode must be self')
    identity = result.get('context')
    check_identity(identity, f'{name}.context')
    if expected_appcontainer is not None:
        require(identity['appContainer'] is expected_appcontainer,
                f'{name}: AppContainer identity mismatch')

    api = result.get('api')
    require(isinstance(api, dict), f'{name}: api missing')
    require(isinstance(api.get('loaded'), bool), f'{name}: api.loaded must be boolean')
    exports = api.get('exports')
    require(isinstance(exports, dict) and exports, f'{name}: api.exports missing')
    for key, value in exports.items():
        require(isinstance(value, bool), f'{name}: export {key} must be boolean')

    caps = result.get('capabilities')
    require(isinstance(caps, dict), f'{name}: capabilities missing')
    hypervisor = caps.get('hypervisorPresent')
    require(isinstance(hypervisor, dict), f'{name}: capabilities.hypervisorPresent missing')
    if 'hr' in hypervisor:
        require(hypervisor['ok'] is (hypervisor['hr'] == '0x00000000'),
                f'{name}: hypervisorPresent ok/hr mismatch')
        expected_available = bool(api['loaded'] and hypervisor['ok'] and hypervisor.get('value') is True)
    else:
        expected_available = False
    require(result.get('whpAvailable') is expected_available,
            f'{name}: whpAvailable disagrees with capabilities.hypervisorPresent')
    if expected_available:
        for key in ('features', 'processorVendor', 'processorFeatures', 'physicalAddressWidth'):
            capability = caps.get(key)
            require(isinstance(capability, dict) and capability.get('ok') is True,
                    f'{name}: capability {key} should succeed when WHP is available')

    check_minimal(name, result)
    check_cancellation(name, result)
    check_doorbell(name, result)
    check_reclaim(name, result)

    cleanup = result.get('cleanup')
    require(isinstance(cleanup, dict), f'{name}: cleanup missing')
    require(cleanup.get('allReleased') is True, f'{name}: cleanup must release all resources')
    if result['minimalExecution']['steps']['createPartition'].get('called') and \
            result['minimalExecution']['steps']['createPartition'].get('ok'):
        require(cleanup['deletePartition'].get('ok') is True, f'{name}: deletePartition must succeed')
        require(cleanup['deleteVirtualProcessor'].get('ok') is True, f'{name}: deleteVirtualProcessor must succeed')
        require(cleanup['unmapGpaRange'].get('ok') is True, f'{name}: unmapGpaRange must succeed')


def check_launch(name, entry):
    launch = entry.get('launch')
    require(isinstance(launch, dict), f'{name}: spawned context needs launch metadata')
    require(launch.get('attempted') is True and launch.get('spawned') is True,
            f'{name}: launch did not spawn: {launch.get("lastErrorHex")}')
    require(launch.get('timedOut') is False and launch.get('exitCode') == 0,
            f'{name}: child did not exit cleanly')
    require(launch.get('stdoutValidJson') is True, f'{name}: child stdout was not valid JSON')
    require(launch.get('childTokenObserved') is True, f'{name}: child token was not observed')
    check_identity(launch.get('childToken'), f'{name}.launch.childToken')
    if name == 'standard':
        require(launch['childToken']['elevated'] is False, 'standard: child must not be elevated')
        require(launch['childToken']['appContainer'] is False, 'standard: child must not be AppContainer')
        require(launch['childToken']['adminGroupEnabled'] is False, 'standard: admin group must be disabled')
    if name == 'appcontainer':
        require(launch['childToken']['appContainer'] is True, 'appcontainer: child must be AppContainer')
        require(launch['childToken']['elevated'] is False, 'appcontainer: child must not be elevated')
        require(launch['childToken']['capabilityCount'] == 0, 'appcontainer: zero capabilities required')
        profile = launch.get('profile', {})
        require(profile.get('created') is True and profile.get('deleteOk') is True,
                'appcontainer: ephemeral profile must be created and deleted')
        require(launch.get('fixtureRemoved') is True, 'appcontainer: fixture directory must be removed')


def check_summary(report, contexts):
    summary = report.get('summary')
    require(isinstance(summary, dict), 'summary missing')
    run_names = [entry['name'] for entry in contexts if entry['source'] != 'skipped']
    require(summary.get('contextsRun') == run_names,
            f'summary.contextsRun {summary.get("contextsRun")} != {run_names}')
    skipped_names = [entry['name'] for entry in contexts if entry['source'] == 'skipped']
    require([item['name'] for item in summary.get('contextsSkipped', [])] == skipped_names,
            'summary.contextsSkipped mismatch')

    by_name = {entry['name']: entry for entry in contexts}
    for name in ('elevated', 'standard', 'appcontainer'):
        entry = by_name.get(name)
        require(entry is not None, f'context {name} missing from report')
        result = entry.get('result')
        if entry['source'] == 'skipped':
            require(summary['whpApiAccess'][name] is None, f'summary.whpApiAccess.{name} must be null')
            continue
        require(result is not None, f'{name}: result missing')
        require(summary['whpApiAccess'][name] is result['whpAvailable'],
                f'summary.whpApiAccess.{name} mismatch')
        hypervisor = result['capabilities']['hypervisorPresent']
        if 'hr' in hypervisor:
            require(summary['whpApiAccessHr'][name] == hypervisor['hr'],
                    f'summary.whpApiAccessHr.{name} mismatch')
        else:
            require(summary['whpApiAccessHr'][name] is None, f'summary.whpApiAccessHr.{name} must be null')
        create_step = result['minimalExecution']['steps']['createPartition']
        if 'hr' in create_step:
            require(summary['createPartitionHr'][name] == create_step['hr'],
                    f'summary.createPartitionHr.{name} mismatch')
            require(summary['createPartitionOk'][name] is create_step['ok'],
                    f'summary.createPartitionOk.{name} mismatch')
        require(summary['minimalExecutionStatus'][name] == result['minimalExecution']['status'],
                f'summary.minimalExecutionStatus.{name} mismatch')
        reclaim = summary['handleReclaim'][name]
        require(reclaim['delta'] == result['handleReclaim']['delta'],
                f'summary.handleReclaim.{name}.delta mismatch')
        require(reclaim['leaked'] is result['handleReclaim']['leaked'],
                f'summary.handleReclaim.{name}.leaked mismatch')
        if result['minimalExecution']['ok']:
            require(summary['minimalVcpuExecutionOk'][name] is True,
                    f'summary.minimalVcpuExecutionOk.{name} must be true')
            require(summary['cancellationOk'][name] is result['cancellation']['ok'],
                    f'summary.cancellationOk.{name} mismatch')
            require(summary['doorbellOk'][name] is result['doorbell']['ok'],
                    f'summary.doorbellOk.{name} mismatch')


def check_handoff(report):
    handoff = report.get('crossProcessPartitionHandle')
    require(isinstance(handoff, dict), 'crossProcessPartitionHandle missing')
    if not handoff.get('attempted'):
        return
    create = handoff['createPartition']
    require(create.get('called') is True, 'handoff createPartition not called')
    if not create.get('ok'):
        return
    info = handoff['getHandleInformation']
    dup = handoff['duplicateHandle']
    require(info.get('called') is True and dup.get('called') is True, 'handoff calls missing')
    require(isinstance(info.get('win32'), (int, float)) and isinstance(dup.get('win32'), (int, float)),
            'handoff win32 error codes missing')
    if not info['ok']:
        require(info['win32'] != 0, 'handoff: failed GetHandleInformation needs a Win32 error')
    if not dup['ok']:
        require(dup['win32'] != 0, 'handoff: failed DuplicateHandle needs a Win32 error')
    require(handoff['duplicable'] is bool(info['ok'] and dup['ok']),
            'handoff: duplicable disagrees with call results')
    require(handoff['deletePartition'].get('ok') is True, 'handoff: partition must be deleted')


def require_whp(report, contexts):
    worked = []
    for entry in contexts:
        result = entry.get('result')
        if not result:
            continue
        name = entry['name']
        if result['minimalExecution']['ok'] and result['cancellation']['ok'] and result['doorbell']['ok']:
            reclaim = report['summary']['handleReclaim'][name]
            require(reclaim['allStepsOk'] is True and reclaim['leaked'] is False,
                    f'--require-whp: {name} handle reclaim not stable')
            worked.append(name)
    require(worked, '--require-whp: no context completed minimal vCPU, cancellation and doorbell checks')
    return worked


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', help='whp_probe report.json')
    parser.add_argument('--require-whp', action='store_true',
                        help='require at least one context to complete real WHP work with stable handles')
    args = parser.parse_args(argv)
    try:
        text = open(args.report, 'r', encoding='utf-8').read()
        report = json.loads(text)
        require(report.get('schema') == SCHEMA, f'schema must be {SCHEMA}')
        require(report.get('mode') == 'matrix', 'report must come from matrix mode')
        require(isinstance(report.get('host'), dict) and report['host'].get('architecture') == 'x64',
                'host facts missing')
        contexts = report.get('contexts')
        require(isinstance(contexts, list) and len(contexts) == 3,
                'contexts must contain elevated, standard and appcontainer entries')
        hr_count = check_hr_fields(report)
        for entry in contexts:
            name = entry.get('name')
            require(name in ('elevated', 'standard', 'appcontainer'), f'unexpected context name {name!r}')
            require(entry.get('source') in ('self', 'spawned', 'skipped'), f'{name}: invalid source')
            if entry['source'] == 'skipped':
                require(entry.get('skipped') is True and entry.get('reason'),
                        f'{name}: skipped context needs a reason')
                continue
            if entry['source'] == 'spawned':
                check_launch(name, entry)
            expected_ac = True if name == 'appcontainer' else False
            check_context_result(name, entry.get('result'), expected_appcontainer=expected_ac)
        check_summary(report, contexts)
        check_handoff(report)
        lines = []
        for entry in contexts:
            if entry['source'] == 'skipped':
                lines.append(f'{entry["name"]}: skipped ({entry["reason"]})')
                continue
            result = entry['result']
            lines.append(
                f'{entry["name"]}: whp={result["whpAvailable"]} '
                f'minimal={result["minimalExecution"]["status"]} '
                f'cancel={result["cancellation"]["status"]} '
                f'doorbell={result["doorbell"]["status"]} '
                f'handleDelta={result["handleReclaim"].get("delta")}')
        print(f'PASS report: {hr_count} HRESULT fields honest, schema={SCHEMA}, mode=matrix')
        for line in lines:
            print(f'PASS context: {line}')
        if args.require_whp:
            worked = require_whp(report, contexts)
            print(f'PASS require-whp: real WHP execution in {", ".join(worked)}')
        print('PASS all checks')
        return 0
    except (CheckFailure, KeyError, TypeError, ValueError, OSError) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
