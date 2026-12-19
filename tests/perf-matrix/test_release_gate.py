# SPDX-License-Identifier: GPL-2.0-or-later
"""Unit tests for tests/perf-matrix/release_gate.py (synthetic reports only)."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import release_gate as gate
from pair_stats import paired_summary

BINARIES = {name: 'a' * 64 for name in
            ('pm_vec', 'pm_crypto', 'pm_cpu_db', 'pm_mem_io', 'pm_compile', 'cc1')}
_PAIRED_CACHE = {}


def cached_summary(pairs):
    key = json.dumps(pairs, sort_keys=True, separators=(',', ':'))
    if key not in _PAIRED_CACHE:
        _PAIRED_CACHE[key] = paired_summary(pairs)
    return copy.deepcopy(_PAIRED_CACHE[key])


def make_pairs(ratios, digest='deadbeef'):
    pairs = []
    for index, ratio in enumerate(ratios, start=1):
        order = ['wsl2', 'chrix'] if index % 2 else ['chrix', 'wsl2']
        pairs.append({
            'round': index, 'order': order,
            'wsl2': {'ok': True, 'ms': 100.0, 'digest': digest},
            'chrix': {'ok': True, 'ms': 100.0 * ratio, 'digest': digest},
        })
    return pairs


def make_state(ratios, rounds, digest='deadbeef', persistent=False):
    pairs = make_pairs(ratios, digest)
    state = {'status': 'complete', 'pairs': pairs, 'statistics': cached_summary(pairs)}
    if persistent:
        state['session'] = {'kind': 'chrix-live-session', 'boots': 1, 'executions': rounds,
                            'persistentShell': True, 'command': 'cmd'}
    return state


def make_env(commit='1' * 40, cpu='Fake CPU 9000'):
    return {
        'schema': 1, 'collectedAt': '2026-12-20T00:00:00Z', 'commit': commit,
        'gitDirty': False, 'gitDirtyCount': 0, 'gitMissingReason': None,
        'windowsBuild': {'version': '10.0.26300', 'build': 26300, 'release': '11', 'missingReason': None},
        'cpu': {'model': cpu, 'logicalCount': 20, 'processAffinityMask': '0xfffff',
                'processAffinityCount': 20, 'systemAffinityMask': '0xfffff',
                'systemAffinityCount': 20, 'missingReason': None},
        'powerPlan': {'guid': '381b4222-f694-41f0-9685-ff5bb260df2e', 'name': 'Balanced',
                      'source': 'powercfg', 'missingReason': None},
        'clang': {'path': 'C:/clang.exe', 'version': 'clang version 22.0.0', 'missingReason': None},
        'dotnet': {'path': 'C:/dotnet.exe', 'version': '11.0.100', 'missingReason': None},
        'assetsManifest': {'path': 'C:/assets/manifest.json', 'exists': True, 'sha256': 'b' * 64,
                           'missingReason': None},
        'initrd': {'path': 'C:/assets/virtio.cpio', 'exists': True, 'sha256': 'c' * 64,
                   'declaredSha256': 'c' * 64, 'matchesManifest': True, 'missingReason': None},
        'kernel': {'path': 'C:/rt/x64/chrix-kernel.dll', 'exists': True, 'sha256': 'd' * 64,
                   'missingReason': None},
        'aotDll': {'path': 'C:/rt/x64/chrix-aot.dll', 'exists': True, 'sha256': 'e' * 64,
                   'missingReason': None},
        'workerAotDll': {'path': 'C:/rt/worker/chrix-aot.dll', 'exists': True, 'sha256': 'f' * 64,
                         'missingReason': None},
    }


def make_benchmark(bid, family, bench, ratios_by_state, rounds, digest='deadbeef'):
    states = {}
    for name in gate.REQUIRED_STATES:
        ratios = ratios_by_state.get(name, ratios_by_state.get('warm'))
        states[name] = make_state(ratios, rounds, digest, persistent=name in ('persistent', 'io-steady'))
    return {'id': bid, 'category': '1_cpu' if family == 'cpu' else '4_io', 'family': family,
            'bench': bench, 'cpus': 1, 'ramMiB': 512, 'passed': True, 'states': states,
            'expectedDigest': digest, 'jobSha256': '9' * 64}


def make_report(profile='release', rounds=20, cpu_ratios=None, io_ratios=None,
                commit='1' * 40, cpu_model='Fake CPU 9000', binaries=None, digest='deadbeef'):
    cpu_ratios = cpu_ratios or {}
    io_ratios = io_ratios or {'io_ninep_seq_16m': {'warm': [1.5] * rounds}}
    benchmarks = []
    for bid, ratios in cpu_ratios.items():
        benchmarks.append(make_benchmark(bid, 'cpu', bid, ratios, rounds, digest))
    for bid, ratios in io_ratios.items():
        benchmarks.append(make_benchmark(bid, 'io', bid, ratios, rounds, digest))
    report = {
        'schema': 2, 'timestamp': '2026-12-20T00:00:00Z', 'status': 'complete',
        'profile': profile, 'rounds': rounds, 'referenceOnly': False,
        'runtime': 'C:/rt', 'assetsManifest': 'C:/assets/manifest.json',
        'wslDistro': 'Ubuntu-26.04', 'environment': make_env(commit, cpu_model),
        'workloads': {'cpu': list(cpu_ratios), 'io': list(io_ratios), 'npm': [], 'agent': []},
        'benchmarks': benchmarks, 'allPassed': True,
        'g5': {'status': 'unverified', 'targetRatio': 2.0},
        'binariesSha256': dict(binaries or BINARIES), 'gcc': 'gcc 15.2.0',
        'hostCpu': 'Fake CPU 9000', 'wslKernel': '6.18.0-WSL2 x86_64',
        'rootSha256': '7' * 64, 'aotDllSha256': 'e' * 64,
    }
    return report


def make_agent_report(ratios_by_op, profile='release', pairs=20, input_sha='8' * 64):
    rows = []
    paired = {}
    for op, ratios in ratios_by_op.items():
        for rnd in range(0, pairs + 1):
            order = ['chrix', 'wsl2'] if rnd % 2 == 0 else ['wsl2', 'chrix']
            for backend in order:
                ratio = ratios[(rnd - 1) % len(ratios)] if rnd > 0 else ratios[0]
                rows.append({
                    'backend': backend, 'op': op, 'valid': True, 'round': rnd,
                    'pairOrder': order, 'exit': 0, 'sha256': 'a' * 64,
                    'ms': 10.0 if backend == 'wsl2' else 10.0 * ratio,
                })
        records = []
        for index in range(1, pairs + 1):
            ratio = ratios[(index - 1) % len(ratios)]
            records.append({
                'round': index,
                'order': ['wsl2', 'chrix'] if index % 2 else ['chrix', 'wsl2'],
                'wsl2': {'ok': True, 'ms': 10.0, 'digest': 'a' * 64},
                'chrix': {'ok': True, 'ms': 10.0 * ratio, 'digest': 'a' * 64},
            })
        paired[op] = cached_summary(records)
    scenarios = {
        name: {'name': name, 'requested': True, 'status': 'passed',
               'sourcePath': 'C:/scenario/' + name, 'stagingPath': 'C:/scenario/' + name}
        for name in gate.REQUIRED_AGENT_SCENARIOS
    }
    return {
        'schema': 1, 'profile': profile, 'pairs': pairs, 'passed': True, 'complete': True,
        'status': 'pass', 'skipped': {}, 'rows': rows, 'paired': paired,
        'summary': {op: {'valid': True} for op in ratios_by_op},
        'inputSha256': input_sha, 'bundleSha256': 'b' * 64, 'g5Verified': False,
        'g5': {'verified': False, 'status': 'unverified', 'target': 'T_chrix / T_wsl2 <= 2.0'},
        'scenarios': scenarios, 'blocked': {},
    }


def make_npm_report(ratio, profile='release', pairs=10, lockfile='6' * 64,
                    functional_passed=True, passed=True):
    rounds = make_pairs([ratio] * pairs, digest='npmdigest')
    return {
        'profile': profile, 'workload': 'npm-install', 'pairs': pairs, 'passed': passed,
        'functionalPassed': functional_passed, 'lockfileUnchanged': True,
        'lockfileSha256': lockfile, 'rounds': rounds, 'statistics': cached_summary(rounds),
    }


def make_functional(profile='release'):
    return {
        'profile': profile, 'passed': True,
        'lockfileSha256': '6' * 64, 'fileManifestSha256': '5' * 64,
        'oracle': {'lockfileSha256': '6' * 64, 'fileManifestSha256': '5' * 64},
        'workloads': [
            {'id': 'grep-tree', 'exitCode': 0, 'ok': True, 'stdoutSha256': 'a' * 64,
             'expectedStdoutSha256': 'a' * 64},
            {'id': 'npm-install', 'exitCode': 0, 'ok': True, 'stdoutSha256': 'b' * 64,
             'expectedStdoutSha256': 'b' * 64},
        ],
    }


def make_security(profile='release'):
    return {'profile': profile, 'passed': True,
            'checks': {'wx': True, 'appContainer': True, 'proxyFailClosed': True,
                       'lease': True, 'rollback': True, 'cacheDiscard': True}}


def make_proof(profile='release'):
    checks = [
        {'case': 'inc64-equivalence', 'expected': 'unsat', 'result': 'unsat', 'smtSha256': '1' * 64},
        {'case': 'inc64-reject-B', 'expected': 'sat', 'result': 'sat', 'smtSha256': '2' * 64},
        {'case': 'alu64-equivalence', 'expected': 'unsat', 'result': 'unsat', 'smtSha256': '3' * 64},
        {'case': 'single-page-boundary', 'expected': 'sat', 'result': 'sat', 'smtSha256': '4' * 64},
    ]
    doc = {
        'schema': 2, 'profile': profile, 'status': 'pass',
        'ruleId': gate.PROOF_RULE_ID, 'ruleIds': list(gate.PROOF_RULE_IDS),
        'manifestSha256': '4' * 64, 'checks': checks,
        'proofs': 2, 'negativeCases': 2, 'runtimeVerified': False,
        'unknown': 0, 'timeout': 0, 'missing': 0,
    }
    return doc


def make_cache_identity(profile='release'):
    return {
        'profile': profile, 'passed': True,
        'header': {'proofManifestSha256': '4' * 64, 'ruleAbiVersion': 1},
        'checks': {
            'proofManifestSha256': True, 'ruleAbiVersion': True, 'recordIdentity': True,
            'oldCacheRejected': True, 'truncatedRejected': True, 'forgedBuildTagRejected': True,
            'isaFlagsRejected': True, 'vcpuCacheRejected': True, 'discardTelemetry': True,
            'corruptCacheColdBoot': True, 'manifestChangeNoReuse': True,
        },
    }


def valid_inputs():
    cpu_base = {'vec_fma3_ps': {'warm': [2.0] * 20}, 'crypto_sha256': {'warm': [2.0] * 20}}
    cpu_cand = {'vec_fma3_ps': {'warm': [1.8] * 20}, 'crypto_sha256': {'warm': [2.0] * 20}}
    io = {'io_ninep_seq_16m': {'warm': [1.5] * 20}}
    baseline = make_report('release', 20, cpu_base, io, commit='1' * 40)
    candidate = make_report('release', 20, cpu_cand, io, commit='2' * 40)
    agent_ops = {'grep-tree': [4.0] * 20, 'find-count': [3.0] * 20,
                 'python-scan': [5.0] * 20, 'git-status': [2.0] * 20}
    agent_cand_ops = dict(agent_ops, **{'grep-tree': [3.6] * 20})
    agent_base = make_agent_report(agent_ops)
    agent_cand = make_agent_report(agent_cand_ops)
    return {
        'profile': 'release',
        'baseline': baseline,
        'candidate': candidate,
        'agent': {'baseline': agent_base, 'candidate': agent_cand},
        'io': {'baseline': make_report('release', 20, cpu_base, io, commit='1' * 40),
               'candidate': make_report('release', 20, cpu_cand, io, commit='2' * 40)},
        'npm': {'baseline': make_npm_report(1.6), 'candidate': make_npm_report(1.5)},
        'functional': make_functional(),
        'security': make_security(),
        'proof': make_proof(),
        'cacheIdentity': make_cache_identity(),
        'targets': ['vec_fma3_ps'],
        'agentTargets': ['grep-tree'],
    }


class ReleaseGateTests(unittest.TestCase):
    def test_valid_inputs_pass(self):
        result = gate.evaluate_gate(valid_inputs())
        self.assertTrue(result['passed'], result['reasons'])
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(result['reasons'], [])
        self.assertTrue(result['checks']['g5']['ok'])
        self.assertEqual(result['checks']['g5']['ratio'], 1.5)

    def test_non_release_profile_rejected(self):
        inputs = valid_inputs()
        inputs['profile'] = 'candidate'
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('gate_profile_not_release' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['candidate'] = make_report('candidate', 20, {'vec_fma3_ps': {'warm': [1.8] * 20},
                                                           'crypto_sha256': {'warm': [2.0] * 20}},
                                          {'io_ninep_seq_16m': {'warm': [1.5] * 20}}, commit='2' * 40)
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('candidate_profile_not_release' in r for r in result['reasons']))

    def test_missing_data_rejected(self):
        for key in ('baseline', 'candidate', 'agent', 'npm', 'functional', 'security', 'proof', 'cacheIdentity'):
            inputs = valid_inputs()
            inputs[key] = None
            result = gate.evaluate_gate(inputs)
            self.assertFalse(result['passed'], key)
            self.assertEqual(result['status'], 'rejected', key)
            self.assertTrue(any(f'missing_{key}' in r for r in result['reasons']), (key, result['reasons']))
        inputs = valid_inputs()
        inputs['io'] = None
        result = gate.evaluate_gate(inputs)
        self.assertTrue(result['passed'], result['reasons'])  # falls back to io workloads in reports
        inputs = valid_inputs()
        inputs['targets'] = []
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertIn('cpu_targets_missing', result['inputErrors'])

    def test_environment_mismatch_rejected(self):
        inputs = valid_inputs()
        inputs['candidate']['environment']['cpu']['model'] = 'Other CPU'
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('environment_mismatch:cpu.model' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['candidate']['environment']['gitDirty'] = True
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('candidate_git_dirty_or_unknown' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['baseline']['environment']['clang']['version'] = None
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('baseline_clang_version_missing' in r for r in result['reasons']))

    def test_fixed_sample_mismatch_rejected(self):
        inputs = valid_inputs()
        inputs['candidate']['binariesSha256']['pm_vec'] = 'b' * 64
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('binary_sha_mismatch:pm_vec' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][0]['expectedDigest'] = 'changed'
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('fixed_field_mismatch' in r and 'expectedDigest' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][0]['jobSha256'] = '8' * 64
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('jobSha256' in r for r in result['reasons']))

    def test_paired_failures_and_missing_states_rejected(self):
        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][0]['states']['warm']['pairs'][2]['chrix'] = {
            'ok': False, 'ms': None, 'digest': '', 'error': 'timeout'}
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('pair_side_invalid' in r for r in result['reasons']))

        inputs = valid_inputs()
        del inputs['candidate']['benchmarks'][0]['states']['persistent']
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('state_missing' in r and 'persistent' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][0]['states']['persistent']['session']['boots'] = 2
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('state_session_boots' in r for r in result['reasons']))

    def test_cpu_target_improvement_and_ci(self):
        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][0]['states'] = make_benchmark(
            'vec_fma3_ps', 'cpu', 'vec_fma3_ps', {'warm': [1.95] * 20}, 20)['states']
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'fail')
        self.assertTrue(any('cpu_target_improvement_below_5pct' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][0]['states'] = make_benchmark(
            'vec_fma3_ps', 'cpu', 'vec_fma3_ps', {'warm': [2.0] * 20}, 20)['states']
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('cpu_target_ci_crosses_zero' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][1]['states'] = make_benchmark(
            'crypto_sha256', 'cpu', 'crypto_sha256', {'warm': [2.07] * 20}, 20)['states']
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('cpu_regression_above_3pct:crypto_sha256' in r for r in result['reasons']))

        # exactly 3% regression is allowed
        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][1]['states'] = make_benchmark(
            'crypto_sha256', 'cpu', 'crypto_sha256', {'warm': [2.06] * 20}, 20)['states']
        result = gate.evaluate_gate(inputs)
        self.assertTrue(result['passed'], result['reasons'])

    def test_agent_gate_thresholds(self):
        inputs = valid_inputs()
        inputs['agent']['candidate'] = make_agent_report(
            {'grep-tree': [4.0] * 20, 'find-count': [3.1] * 20,
             'python-scan': [5.0] * 20, 'git-status': [2.0] * 20})
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('agent_regression_above_3pct:find-count' in r for r in result['reasons']))
        self.assertTrue(any('agent_target_improvement_below_5pct:grep-tree' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['agent']['candidate'] = make_agent_report(
            {'grep-tree': [3.85] * 20, 'find-count': [3.0] * 20,
             'python-scan': [5.0] * 20, 'git-status': [2.0] * 20})
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('agent_target_improvement_below_5pct:grep-tree' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['agent']['candidate']['skipped'] = {'git-log': 'no git'}
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('skipped_workloads' in r for r in result['reasons']))

    def test_io_gate_thresholds_and_dedicated_report(self):
        inputs = valid_inputs()
        inputs['io']['candidate'] = make_report(
            'release', 20, {'vec_fma3_ps': {'warm': [1.8] * 20}, 'crypto_sha256': {'warm': [2.0] * 20}},
            {'io_ninep_seq_16m': {'warm': [1.56] * 20}}, commit='2' * 40)
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('io_regression_above_3pct:io_ninep_seq_16m' in r for r in result['reasons']))

        def io_doc(ratio):
            stats = cached_summary(make_pairs([ratio] * 10))
            return {'profile': 'release', 'items': [
                {'id': '9p-seq', 'category': '9p', 'statistics': stats},
                {'id': 'virtio-block-seq', 'category': 'virtio-block', 'statistics': stats},
                {'id': 'net-rtt', 'category': 'network', 'statistics': stats},
            ]}
        inputs = valid_inputs()
        inputs['io'] = {'baseline': io_doc(1.2), 'candidate': io_doc(1.2)}
        result = gate.evaluate_gate(inputs)
        self.assertTrue(result['passed'], result['reasons'])

        inputs['io'] = {'baseline': io_doc(1.2), 'candidate': io_doc(1.25)}
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('io_regression_above_3pct:net-rtt' in r for r in result['reasons']))

    def test_npm_gate_thresholds(self):
        inputs = valid_inputs()
        inputs['npm']['candidate'] = make_npm_report(1.7)
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('npm_regression_above_3pct' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['npm'] = {'baseline': make_npm_report(2.1), 'candidate': make_npm_report(2.05)}
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('g5_ratio_above_2.0' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['npm']['candidate'] = make_npm_report(1.5, pairs=9)
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('below_10' in r or 'not_eligible' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['npm']['candidate'] = make_npm_report(1.5, functional_passed=False)
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('functional_not_passed' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['npm']['candidate'] = make_npm_report(1.5, profile='candidate')
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('profile_not_release' in r for r in result['reasons']))

    def test_functional_security_proof_failures(self):
        inputs = valid_inputs()
        inputs['functional']['workloads'][0]['stdoutSha256'] = '0' * 64
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'fail')
        self.assertTrue(any('functional_stdout_mismatch' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['functional']['oracle']['lockfileSha256'] = '0' * 64
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('functional_lockfile_oracle_mismatch' in r for r in result['reasons']))

        inputs = valid_inputs()
        del inputs['security']['checks']['rollback']
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'fail')
        self.assertTrue(any('security_check_missing:rollback' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['security']['checks']['wx'] = False
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('security_check_failed:wx' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['proof']['checks'][1]['result'] = 'unknown'
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'fail')
        self.assertTrue(any('proof_check_result_not_sat_unsat' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['proof']['profile'] = 'diagnostic'
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('proof_profile_not_release' in r for r in result['reasons']))

    def test_proof_schema2_contract(self):
        # A raw schema-2 proof-result.json (no release envelope) is valid evidence.
        inputs = valid_inputs()
        del inputs['proof']['profile']
        self.assertTrue(gate.evaluate_gate(inputs)['passed'])
        self.assertEqual(gate.validate_proof(make_proof()), [])

        def mutated(mutate, expected_status, needle):
            inputs = valid_inputs()
            mutate(inputs['proof'])
            result = gate.evaluate_gate(inputs)
            self.assertFalse(result['passed'], needle)
            self.assertEqual(result['status'], expected_status, needle)
            self.assertTrue(any(needle in r for r in result['reasons']), result['reasons'])

        mutated(lambda p: p.update(schema=1), 'rejected', 'proof_schema_not_2')
        mutated(lambda p: p.pop('schema'), 'rejected', 'proof_schema_not_2')
        mutated(lambda p: p.update(ruleId='x64.incdec-reg.jcc.dead.v1'), 'rejected',
                'proof_rule_id_not_chrix_dynjit_v2')
        mutated(lambda p: p.pop('ruleIds'), 'rejected', 'proof_rule_ids_missing')
        mutated(lambda p: p['ruleIds'].pop(), 'rejected', 'proof_rule_ids_mismatch')
        mutated(lambda p: p['ruleIds'].__setitem__(1, 'x64.other.v1'), 'rejected', 'proof_rule_ids_mismatch')
        mutated(lambda p: p.pop('manifestSha256'), 'rejected', 'proof_manifest_sha_missing')
        mutated(lambda p: p.update(manifestSha256='0' * 64), 'rejected', 'proof_manifest_sha_missing')
        mutated(lambda p: p.pop('runtimeVerified'), 'rejected', 'proof_runtime_verified_missing')
        mutated(lambda p: p.update(runtimeVerified=True), 'rejected', 'proof_runtime_verified_not_false')
        mutated(lambda p: p.pop('checks'), 'rejected', 'proof_checks_missing')
        mutated(lambda p: p.update(checks=[]), 'rejected', 'proof_checks_empty')
        mutated(lambda p: p.pop('proofs'), 'rejected', 'proof_proofs_missing')
        mutated(lambda p: p.pop('negativeCases'), 'rejected', 'proof_negative_cases_missing')
        mutated(lambda p: p.update(status='fail'), 'fail', 'proof_status_not_pass')
        mutated(lambda p: p.update(proofs=3), 'fail', 'proof_proofs_mismatch')
        mutated(lambda p: p.update(negativeCases=1), 'fail', 'proof_negative_cases_mismatch')
        mutated(lambda p: p['checks'][1].update(result='unsat'), 'fail', 'proof_check_result_mismatch')
        mutated(lambda p: p['checks'][0].update(result='unsat', expected='sat'), 'fail',
                'proof_check_result_mismatch')
        mutated(lambda p: p['checks'][0].update(result='unknown'), 'fail', 'proof_check_result_not_sat_unsat')
        mutated(lambda p: p.update(unknown=1), 'fail', 'proof_unknown_present')
        mutated(lambda p: p.update(timeout=2), 'fail', 'proof_timeout_present')
        mutated(lambda p: p.update(missing=1), 'fail', 'proof_missing_present')

        # Per-rule nested checks are understood without trusting counters blindly.
        nested = make_proof()
        del nested['profile']
        nested['checks'] = {
            gate.PROOF_RULE_IDS[0]: [
                {'case': 'inc64-equivalence', 'expected': 'unsat', 'result': 'unsat'},
                {'case': 'inc64-reject-B', 'expected': 'sat', 'result': 'sat'},
            ]
        }
        nested['proofs'] = 1
        nested['negativeCases'] = 1
        self.assertEqual(gate.validate_proof(nested), [])

    def test_cache_identity_gate(self):
        inputs = valid_inputs()
        self.assertTrue(gate.evaluate_gate(inputs)['checks']['cacheIdentity']['ok'])

        inputs = valid_inputs()
        inputs['cacheIdentity']['profile'] = 'candidate'
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('cacheIdentity_profile_not_release' in r for r in result['reasons']))

        inputs = valid_inputs()
        del inputs['cacheIdentity']['checks']['oldCacheRejected']
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'fail')
        self.assertTrue(any('cache_identity_check_missing:oldCacheRejected' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['cacheIdentity']['checks']['vcpuCacheRejected'] = False
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('cache_identity_check_failed:vcpuCacheRejected' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['cacheIdentity']['passed'] = False
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('cache_identity_not_passed' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['cacheIdentity']['header']['proofManifestSha256'] = 'not-a-sha'
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('cache_identity_header_proof_sha_missing' in r for r in result['reasons']))

        # Items-style documents are accepted like the security gate.
        items_doc = {'profile': 'release', 'passed': True,
                     'items': [{'id': name, 'passed': True}
                               for name, _tokens in gate.REQUIRED_CACHE_IDENTITY]}
        self.assertEqual(gate.validate_cache_identity(items_doc), [])

    def test_g5_requires_real_npm_evidence_and_unverified_claims_rejected(self):
        inputs = valid_inputs()
        inputs['npm'] = None
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertFalse(result['checks']['g5']['ok'])
        self.assertIsNone(result['checks']['g5']['ratio'])

        inputs = valid_inputs()
        inputs['candidate']['g5'] = {'status': 'verified', 'targetRatio': 2.0}
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('candidate_g5_status_not_unverified' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['agent']['candidate']['g5Verified'] = True
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('agent_candidate_g5_verified_not_false' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['agent']['candidate']['g5']['verified'] = True
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('agent_candidate_g5_claimed_verified' in r for r in result['reasons']))

    def test_agent_gate_requires_real_npm_typescript_fui_scenarios(self):
        inputs = valid_inputs()
        del inputs['agent']['candidate']['scenarios']
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('agent_candidate_scenarios_missing' in r for r in result['reasons']))

        for name in gate.REQUIRED_AGENT_SCENARIOS:
            inputs = valid_inputs()
            inputs['agent']['candidate']['scenarios'][name] = {
                'name': name, 'requested': True, 'status': 'blocked',
                'reason': 'missing explicit local path'}
            result = gate.evaluate_gate(inputs)
            self.assertFalse(result['passed'], name)
            self.assertTrue(any(f'scenario_not_passed:{name}' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['agent']['candidate']['scenarios']['typescript']['requested'] = False
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertTrue(any('scenario_not_requested:typescript' in r for r in result['reasons']))

    def test_statistics_must_come_from_the_real_pairs(self):
        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][0]['states']['warm']['statistics']['ratioMedian'] = 1.0
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('state_statistics_mismatch' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['agent']['candidate']['paired']['grep-tree']['ratioMedian'] = 1.0
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('paired_statistics_mismatch:grep-tree:ratioMedian' in r
                            for r in result['reasons']))

    def test_cli_writes_result_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inputs = valid_inputs()
            files = {}
            def dump(name, obj):
                p = root / name
                p.write_text(json.dumps(obj), encoding='utf-8')
                files[name] = p
                return str(p)
            base = dump('base.json', inputs['baseline'])
            cand = dump('cand.json', inputs['candidate'])
            agent = dump('agent.json', inputs['agent'])
            io = dump('io.json', inputs['io'])
            npm = dump('npm.json', inputs['npm'])
            functional = dump('functional.json', inputs['functional'])
            security = dump('security.json', inputs['security'])
            proof = dump('proof.json', inputs['proof'])
            cache_identity = dump('cache-identity.json', inputs['cacheIdentity'])
            out = root / 'gate.json'
            argv = ['--baseline', base, '--candidate', cand, '--agent', agent, '--io', io,
                    '--npm', npm, '--functional', functional, '--security', security,
                    '--proof', proof, '--cache-identity', cache_identity,
                    '--targets', 'vec_fma3_ps', '--agent-targets', 'grep-tree',
                    '--out', str(out)]
            self.assertEqual(gate.main(argv), 0)
            result = json.loads(out.read_text(encoding='utf-8'))
            self.assertTrue(result['passed'])
            self.assertEqual(result['status'], 'pass')
            self.assertIn('inputs', result)

            # non-release profile rejected with exit 2
            self.assertEqual(gate.main(argv + ['--profile', 'candidate']), 2)
            # missing file rejected with exit 2
            missing_argv = list(argv)
            missing_argv[missing_argv.index('--security') + 1] = str(root / 'missing.json')
            self.assertEqual(gate.main(missing_argv), 2)
            # threshold failure exits 1
            bad = copy.deepcopy(inputs)
            bad['candidate']['benchmarks'][0]['states'] = make_benchmark(
                'vec_fma3_ps', 'cpu', 'vec_fma3_ps', {'warm': [2.0] * 20}, 20)['states']
            bad_cand = dump('bad-cand.json', bad['candidate'])
            bad_argv = list(argv)
            bad_argv[bad_argv.index('--candidate') + 1] = bad_cand
            self.assertEqual(gate.main(bad_argv), 1)


if __name__ == '__main__':
    unittest.main()
