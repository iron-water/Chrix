# SPDX-License-Identifier: GPL-2.0-or-later
"""Unit tests for tests/perf-matrix/release_gate.py (synthetic reports only)."""
import copy
import hashlib
import json
import math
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


def make_execution_telemetry():
    return {
        'x64Stats': {'steps': 1000, 'aot': 600, 'block': 300, 'il': 120, 'dynSteps': 400},
        'execution': {
            'instructionCounts': {'total': 1000, 'aot': 600, 'dynjit': 400,
                                  'block': 300, 'il': 120, 'one': 100},
            'exitReasonCounts': {'smc': 2, 'markcode': 3, 'fallback': 4,
                                 'fault': 1, 'syscall': 10, 'budget': 20},
            'aotSyncContext': 7,
            'smcByPage': {'total': 3, 'pageCount': 2,
                          'pages': {'0x1000': 1, '0x2000': 2}},
        },
    }


def add_telemetry(report):
    for benchmark in report['benchmarks']:
        benchmark['telemetryCold'] = {'ok': True, 'telemetry': make_execution_telemetry()}
        benchmark['telemetryWarm'] = {'ok': True, 'telemetry': make_execution_telemetry()}
    return report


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


# ---------------------------------------------------------------------------
# W0 unproven rule-candidate differential reports (synthetic, dynjit shapes)
# ---------------------------------------------------------------------------
DIFF_CAND_SHA = 'c' * 64
DIFF_BASE_SHA = 'b' * 64
DIFF_CAND_BUILD = '0123456789abcdef'
DIFF_BASE_BUILD = 'fedcba9876543210'
DIFF_PROOF_FILE_SHA = 'e' * 64


def _diff_rules_sha():
    sha = gate.rules_sha256()
    if not sha:
        raise RuntimeError('tools/aot/formal/rules.json is missing')
    return sha


def _counter_totals(candidate_rule=None, baseline_rule=None, candidate_incdec=None,
                    baseline_incdec=None, steps=1000):
    def group(keys, overrides):
        values = {key: 0 for key in keys}
        values.update(overrides or {})
        return values

    def dynjit():
        return {'compiles': 10, 'steps': steps, 'bytes': 4096, 'flushes': 0}

    return {
        'candidate': {
            'rule': group(gate.DIFFERENTIAL_RULE_STAT_KEYS, candidate_rule),
            'incdec': group(gate.DIFFERENTIAL_INCDEC_KEYS, candidate_incdec),
            'dynjit': dynjit(),
        },
        'baseline': {
            'rule': group(gate.DIFFERENTIAL_RULE_STAT_KEYS, baseline_rule),
            'incdec': group(gate.DIFFERENTIAL_INCDEC_KEYS, baseline_incdec),
            'dynjit': dynjit(),
        },
    }


def _dll_record(sha, build_id, enabled):
    flags = {flag: enabled for flag in gate.DIFFERENTIAL_RULE_FLAGS}
    features = gate.DIFFERENTIAL_FEATURE_STATS
    for flag in gate.DIFFERENTIAL_RULE_FLAGS:
        if flags[flag]:
            features |= gate.DIFFERENTIAL_FEATURE_BITS[flag]
    return {
        'dllSha256': sha, 'dllBytes': 578048 if enabled else 566784,
        'buildId': build_id, 'ruleAbi': 1, 'features': features, 'solver': 0,
        'flags': flags, 'manifestSha256': gate.DIFFERENTIAL_UNPROVEN_DIGEST,
    }


def _unproven_header(suite, rule_id):
    return {
        'schema': 2, 'suite': suite, 'ruleId': rule_id, 'status': 'pass',
        'proof': {'ruleId': gate.PROOF_RULE_ID, 'ruleIds': list(gate.PROOF_RULE_IDS),
                  'manifestSha256': None},
        'manifestSha256': None, 'proofFileSha256': None,
        'unprovenRulesSha256': _diff_rules_sha(),
        'candidateSha256': DIFF_CAND_SHA, 'baselineSha256': DIFF_BASE_SHA,
        'dlls': {'candidate': _dll_record(DIFF_CAND_SHA, DIFF_CAND_BUILD, True),
                 'baseline': _dll_record(DIFF_BASE_SHA, DIFF_BASE_BUILD, False)},
        'error': None, 'failure': None, 'replay': None,
    }


def _seal_memory_report(report):
    report.pop('reportSha256', None)
    report['reportSha256'] = hashlib.sha256(
        gate._canonical_json_bytes(report)).hexdigest()
    return report


def make_alu_report():
    report = _unproven_header('alu-jcc', 'x64.alu-reg.jcc.v1')
    report.update({
        'cases': 2104, 'negativeCases': 72, 'hits': 2032,
        'randomized': {'seed': 20261220, 'cases': 4096, 'failures': 0},
        'corpusSha256': '1' * 64, 'observationsSha256': '2' * 64,
        'decoded': {'fragments': 2103, 'instructions': 10544, 'sha256': '3' * 64},
        'outcomes': {'taken': 1086, 'fall': 1018, 'fallback': 1964, 'budget': 140,
                     'dead': 958, 'live': 930, 'mixed': 216, 'hits': 908,
                     'liveHits': 1124, 'rejects': 68},
        'counters': _counter_totals(
            candidate_rule={'aluHit': 908, 'aluLive': 1124, 'aluReject': 68,
                            'lahf': 2152, 'seto': 1524, 'updateFlags': 2152},
            baseline_rule={'lahf': 3060, 'seto': 1944, 'updateFlags': 3060},
            steps=5166),
    })
    return report


def make_incdec_report():
    report = _unproven_header('incdec', 'x64.incdec-reg.jcc.dead.v1')
    report.update({
        'hits': 152,
        'randomized': {'seed': 50689, 'cases': 135168, 'failures': 0},
        'reference': {
            'scope': ['C# One()', 'native x86-64 SETcc', 'Python'],
            'cases': 135168, 'seed': 50689,
            'corpusSha256': '7' * 64, 'observationSha256': '8' * 64,
            'outcomes': {'taken': 67584, 'fallthrough': 67584, 'cfDependent': 33792},
        },
        'dynjit': {
            'cases': 253, 'hits': 152, 'negativeCases': 77, 'probeCases': 104,
            'corpusSha256': '9' * 64, 'observationsSha256': 'a' * 64,
            'decoded': {'ok': True, 'rows': 168},
            'outcomes': {'hit': 152, 'budget': 24, 'reject': 77, 'taken': 92,
                         'fall': 84, 'decodedRows': 168},
        },
        'counters': _counter_totals(
            candidate_incdec={'hit': 152, 'live': 16, 'carry': 32, 'high8': 8,
                              'memory': 8, 'page': 2, 'restart': 8, 'budget': 16},
            baseline_incdec={'disabled': 226, 'budget': 16},
            baseline_rule={'lahf': 453, 'seto': 453, 'updateFlags': 453},
            steps=693),
        'sources': {'proof': None, 'dynjit.py': 'b' * 64},
    })
    return report


def make_memory_report():
    report = _unproven_header('single-page-memory', 'x64.memory.single-page.v1')
    report.update({
        'scope': 'single-page-scalar-memory',
        'candidateRule': True, 'baselineRule': False,
        'cases': 89, 'negativeCases': 48, 'hits': 41,
        'randomized': {'seed': 89, 'cases': 1024, 'failures': 0},
        'corpusSha256': '4' * 64, 'observationsSha256': '5' * 64,
        'outcomes': {'retired': 66, 'fault': 21, 'smc': 2},
        'counters': _counter_totals(candidate_rule={'pageRead': 22, 'pageWrite': 19},
                                    steps=138),
        'sources': {'tests/aot/incdec/memory_diff.py': '6' * 64},
    })
    return _seal_memory_report(report)


def make_differential_reports():
    return [make_alu_report(), make_incdec_report(), make_memory_report()]


def make_proven_reports(digest, proof_file_sha=DIFF_PROOF_FILE_SHA):
    reports = make_differential_reports()
    for report in reports:
        report['manifestSha256'] = digest
        report['proofFileSha256'] = proof_file_sha
        report['proof']['manifestSha256'] = digest
        report.pop('unprovenRulesSha256', None)
        for role in ('candidate', 'baseline'):
            report['dlls'][role]['solver'] = 328960
            report['dlls'][role]['manifestSha256'] = digest
        if report['suite'] == 'incdec':
            report['sources']['proof'] = digest
        if report['suite'] == 'single-page-memory':
            _seal_memory_report(report)
    return reports


def retarget_dlls(reports, candidate_sha, candidate_bytes, baseline_sha, baseline_bytes):
    """Re-pin every suite to a concrete candidate/baseline DLL pair."""
    for report in reports:
        report['candidateSha256'] = candidate_sha
        report['baselineSha256'] = baseline_sha
        report['dlls']['candidate'].update(dllSha256=candidate_sha, dllBytes=candidate_bytes)
        report['dlls']['baseline'].update(dllSha256=baseline_sha, dllBytes=baseline_bytes)
        if report['suite'] == 'single-page-memory':
            _seal_memory_report(report)
    return reports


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
    proof = make_proof()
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
        'proof': proof,
        'differential': make_proven_reports(proof['manifestSha256']),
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
        for key in ('baseline', 'candidate', 'agent', 'npm', 'functional', 'security',
                    'differential', 'cacheIdentity'):
            inputs = valid_inputs()
            inputs[key] = None
            result = gate.evaluate_gate(inputs)
            self.assertFalse(result['passed'], key)
            self.assertEqual(result['status'], 'rejected', key)
            self.assertTrue(any(f'missing_{key}' in r for r in result['reasons']), (key, result['reasons']))
        # differential is required: a proof manifest alone cannot replace it.
        inputs = valid_inputs()
        inputs['differential'] = None
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('missing_differential' in r for r in result['reasons']))
        self.assertTrue(result['checks']['proof']['ok'])  # the proof itself is valid
        # proof is an optional supplement: proven differential pins it.
        inputs = valid_inputs()
        inputs['proof'] = None
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_unproven_manifest_present' in r
                            for r in result['reasons']))
        self.assertNotIn('missing_proof', result['reasons'])
        # an unproven differential bundle passes without any proof manifest.
        inputs = valid_inputs()
        inputs['proof'] = None
        inputs['differential'] = make_differential_reports()
        result = gate.evaluate_gate(inputs)
        self.assertTrue(result['passed'], result['reasons'])
        self.assertEqual(result['checks']['proof']['mode'], 'differential')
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

        # G5 is a ladder, not a single npm <= 2.0 switch: 2.05 sits on tier3
        # (<= 5x) and only the top <= 2.0x rung is missed.
        inputs = valid_inputs()
        inputs['npm'] = {'baseline': make_npm_report(2.1), 'candidate': make_npm_report(2.05)}
        result = gate.evaluate_gate(inputs)
        self.assertTrue(result['passed'], result['reasons'])
        g5 = result['checks']['g5']
        self.assertTrue(g5['ok'])
        self.assertEqual(g5['ratio'], 2.05)
        self.assertEqual(g5['achievedTier'], 'tier3')
        self.assertTrue(g5['tiers']['tier1']['ok'])
        self.assertTrue(g5['tiers']['tier2']['ok'])
        self.assertTrue(g5['tiers']['tier3']['ok'])
        self.assertFalse(g5['tiers']['target']['ok'])
        self.assertEqual(result['thresholds']['g5Ladder'],
                         {'tier1': 29.0, 'tier2': 10.0, 'tier3': 5.0, 'target': 2.0})

        inputs = valid_inputs()
        inputs['npm'] = {'baseline': make_npm_report(31.0), 'candidate': make_npm_report(30.0)}
        result = gate.evaluate_gate(inputs)
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'fail')
        self.assertTrue(any('g5_below_first_tier' in r for r in result['reasons']))
        self.assertFalse(result['checks']['g5']['ok'])
        self.assertIsNone(result['checks']['g5']['achievedTier'])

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

    def test_telemetry_execution_evidence_validated_when_present(self):
        inputs = valid_inputs()
        add_telemetry(inputs['baseline'])
        add_telemetry(inputs['candidate'])
        result = gate.evaluate_gate(inputs)
        self.assertTrue(result['passed'], result['reasons'])
        self.assertTrue(result['checks']['telemetry']['ok'])
        # Legacy reports that carry no telemetry samples stay accepted.
        legacy = gate.evaluate_gate(valid_inputs())
        self.assertTrue(legacy['passed'], legacy['reasons'])
        self.assertTrue(legacy['checks']['telemetry']['ok'])

        def rejected(mutate, needle):
            inputs = valid_inputs()
            add_telemetry(inputs['candidate'])
            mutate(inputs['candidate']['benchmarks'][0]['telemetryWarm'])
            result = gate.evaluate_gate(inputs)
            self.assertFalse(result['passed'], needle)
            self.assertEqual(result['status'], 'rejected', (needle, result['reasons']))
            self.assertTrue(any(needle in r for r in result['reasons']), (needle, result['reasons']))

        rejected(lambda s: s['telemetry']['execution']['instructionCounts'].update(one=101),
                 'telemetry_instruction_counts_sum_mismatch')
        rejected(lambda s: s['telemetry']['execution']['exitReasonCounts'].pop('budget'),
                 'telemetry_exit_reason_counts_missing')
        rejected(lambda s: s['telemetry']['execution']['smcByPage'].update(total=99),
                 'telemetry_smc_by_page_total_mismatch')
        rejected(lambda s: s['telemetry']['execution'].update(aotSyncContext=-1),
                 'telemetry_aot_sync_context_invalid')
        rejected(lambda s: s['telemetry'].pop('x64Stats'), 'x64_stats_missing')
        rejected(lambda s: s.update(ok=False), 'telemetry_sample_not_ok')

    def test_g5_ladder_agent_geomean_and_non_npm_no_regression(self):
        result = gate.evaluate_gate(valid_inputs())
        self.assertTrue(result['passed'], result['reasons'])
        g5 = result['checks']['g5']
        self.assertEqual(g5['achievedTier'], 'target')
        self.assertTrue(all(g5['tiers'][name]['ok']
                            for name in ('tier1', 'tier2', 'tier3', 'target')))
        self.assertTrue(g5['nonNpmNoRegression'])
        self.assertEqual(g5['nonNpmRegressions'], [])
        candidate_geo = math.exp(sum(math.log(v) for v in (3.6, 3.0, 5.0, 2.0)) / 4)
        self.assertAlmostEqual(g5['agentGeomeanP50Ratio'], candidate_geo, places=5)
        self.assertEqual(g5['agentGeomeanP50RatioSource'], 'paired')
        self.assertIsNotNone(g5['agentBaselineGeomeanP50Ratio'])

        # result.geomeanP50Ratio is accepted when it matches the retained rows.
        inputs = valid_inputs()
        inputs['agent']['candidate']['result'] = {
            'measuredOps': 4, 'geomeanP50Ratio': candidate_geo}
        result = gate.evaluate_gate(inputs)
        self.assertTrue(result['passed'], result['reasons'])
        self.assertAlmostEqual(result['checks']['g5']['agentGeomeanP50Ratio'],
                               candidate_geo, places=5)

        # A self-reported geomean that contradicts the rows is fake evidence.
        inputs = valid_inputs()
        inputs['agent']['candidate']['result'] = {'geomeanP50Ratio': 0.5}
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('agent_geomean_mismatch' in r for r in result['reasons']),
                        result['reasons'])

        # g5.agentGeomeanP50Ratio in the Agent report must agree with evidence.
        inputs = valid_inputs()
        inputs['agent']['candidate']['g5']['agentGeomeanP50Ratio'] = 0.9
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('g5_agent_geomean_mismatch' in r for r in result['reasons']))
        inputs = valid_inputs()
        inputs['agent']['candidate']['g5']['agentGeomeanP50Ratio'] = candidate_geo
        self.assertTrue(gate.evaluate_gate(inputs)['passed'])

        # Optional ladder declarations must match the canonical thresholds.
        inputs = valid_inputs()
        inputs['candidate']['g5']['ladder'] = dict(gate.G5_LADDER)
        inputs['agent']['candidate']['g5']['ladder'] = dict(gate.G5_LADDER)
        self.assertTrue(gate.evaluate_gate(inputs)['passed'])
        inputs = valid_inputs()
        inputs['candidate']['g5']['ladder'] = {'tier1': 30.0, 'tier2': 10.0,
                                              'tier3': 5.0, 'target': 2.0}
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('candidate_g5_ladder_invalid' in r for r in result['reasons']))
        inputs = valid_inputs()
        inputs['agent']['candidate']['g5']['ladder'] = {'tier1': 29.0}
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('agent_candidate_g5_ladder_invalid' in r for r in result['reasons']))

        # Non-npm regressions fail G5 even when the npm ladder rung is met.
        inputs = valid_inputs()
        inputs['candidate']['benchmarks'][1]['states'] = make_benchmark(
            'crypto_sha256', 'cpu', 'crypto_sha256', {'warm': [2.07] * 20}, 20)['states']
        result = gate.evaluate_gate(inputs)
        g5 = result['checks']['g5']
        self.assertFalse(g5['nonNpmNoRegression'])
        self.assertFalse(g5['ok'])
        self.assertTrue(any('cpu_regression_above_3pct:crypto_sha256' in r
                            for r in g5['nonNpmRegressions']))

        inputs = valid_inputs()
        inputs['agent']['candidate'] = make_agent_report(
            {'grep-tree': [3.6] * 20, 'find-count': [3.1] * 20,
             'python-scan': [5.0] * 20, 'git-status': [2.0] * 20})
        result = gate.evaluate_gate(inputs)
        g5 = result['checks']['g5']
        self.assertFalse(g5['nonNpmNoRegression'])
        self.assertFalse(g5['ok'])
        self.assertTrue(any('agent_regression_above_3pct:find-count' in r
                            for r in g5['nonNpmRegressions']))

    def test_g5_legacy_inputs_still_fall_back_to_real_evidence(self):
        inputs = valid_inputs()
        for side in ('baseline', 'candidate'):
            g5 = inputs[side]['g5']
            self.assertNotIn('ladder', g5)
        for side in ('baseline', 'candidate'):
            doc = inputs['agent'][side]
            doc.pop('result', None)
            doc['g5'].pop('ladder', None)
            doc['g5'].pop('agentGeomeanP50Ratio', None)
        result = gate.evaluate_gate(inputs)
        self.assertTrue(result['passed'], result['reasons'])
        g5 = result['checks']['g5']
        self.assertEqual(g5['agentGeomeanP50RatioSource'], 'paired')
        self.assertIsNotNone(g5['agentGeomeanP50Ratio'])
        self.assertTrue(g5['nonNpmNoRegression'])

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
            proof_sha = hashlib.sha256(files['proof.json'].read_bytes()).hexdigest()
            reports = make_proven_reports(inputs['proof']['manifestSha256'], proof_sha)
            diff_paths = [dump(f'{report["suite"]}.json', report) for report in reports]
            cache_identity = dump('cache-identity.json', inputs['cacheIdentity'])
            out = root / 'gate.json'
            argv = ['--baseline', base, '--candidate', cand, '--agent', agent, '--io', io,
                    '--npm', npm, '--functional', functional, '--security', security,
                    '--proof', proof, '--differential', *diff_paths,
                    '--cache-identity', cache_identity,
                    '--targets', 'vec_fma3_ps', '--agent-targets', 'grep-tree',
                    '--out', str(out)]
            self.assertEqual(gate.main(argv), 0)
            result = json.loads(out.read_text(encoding='utf-8'))
            self.assertTrue(result['passed'])
            self.assertEqual(result['status'], 'pass')
            self.assertIn('inputs', result)

            # differential is required; --proof alone is rejected with exit 2
            no_diff = list(argv)
            idx = no_diff.index('--differential')
            del no_diff[idx:idx + 1 + len(diff_paths)]
            self.assertEqual(gate.main(no_diff), 2)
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


class DifferentialGateTests(unittest.TestCase):
    """W0 unproven rule-candidate differential evidence wired into the proof gate."""

    def inputs(self, reports=None):
        inputs = valid_inputs()
        inputs['proof'] = None
        inputs['differential'] = (make_differential_reports() if reports is None
                                  else reports)
        return inputs

    def assert_rejected(self, mutate, status, needle):
        reports = make_differential_reports()
        mutate(reports)
        result = gate.evaluate_gate(self.inputs(reports))
        self.assertFalse(result['passed'], needle)
        self.assertEqual(result['status'], status, (needle, result['reasons']))
        self.assertTrue(any(needle in r for r in result['reasons']),
                        (needle, result['reasons']))

    def test_unproven_differential_satisfies_proof_gate(self):
        result = gate.evaluate_gate(self.inputs())
        self.assertTrue(result['passed'], result['reasons'])
        self.assertEqual(result['status'], 'pass')
        self.assertTrue(result['checks']['differential']['ok'])
        self.assertEqual(result['checks']['differential']['mode'], 'unproven')
        self.assertTrue(result['checks']['proof']['ok'])
        self.assertEqual(result['checks']['proof']['mode'], 'differential')
        self.assertEqual(gate.validate_differential(make_differential_reports()), [])

    def test_bundle_shapes_and_missing_reports_rejected(self):
        reports = make_differential_reports()
        keyed = {report['suite']: report for report in reports}
        self.assertTrue(gate.evaluate_gate(self.inputs(keyed))['passed'])
        self.assertTrue(gate.evaluate_gate(self.inputs({'reports': reports}))['passed'])
        self.assertEqual(gate.validate_differential(None), ['differential_invalid'])
        self.assertEqual(gate.validate_differential([]), ['differential_missing_reports'])
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(gate.rules_sha256(tmp))
            self.assertEqual(gate.validate_differential(make_differential_reports(), root=tmp),
                             ['differential_rules_sha_unavailable'])

        for index, suite in enumerate(('alu-jcc', 'incdec', 'single-page-memory')):
            with self.subTest(f'missing-{suite}'):
                incomplete = make_differential_reports()
                incomplete.pop(index)
                result = gate.evaluate_gate(self.inputs(incomplete))
                self.assertFalse(result['passed'])
                self.assertEqual(result['status'], 'rejected')
                self.assertTrue(any(f'differential_suite_missing:{suite}' in r
                                    for r in result['reasons']), result['reasons'])

        duplicate = make_differential_reports() + [make_alu_report()]
        result = gate.evaluate_gate(self.inputs(duplicate))
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_suite_duplicate:alu-jcc' in r
                            for r in result['reasons']))

        unknown = make_differential_reports()
        unknown[0]['suite'] = 'other-suite'
        result = gate.evaluate_gate(self.inputs(unknown))
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_suite_unknown' in r for r in result['reasons']))
        self.assertTrue(any('differential_suite_missing:alu-jcc' in r
                            for r in result['reasons']))

        non_dict = make_differential_reports() + [42]
        result = gate.evaluate_gate(self.inputs(non_dict))
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_report_invalid:3' in r for r in result['reasons']))

        # Neither proof nor differential is rejected: differential is required.
        inputs = valid_inputs()
        inputs['proof'] = None
        inputs['differential'] = None
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('missing_differential' in r for r in result['reasons']))
        # A proof manifest alone cannot substitute for the differential bundle.
        inputs = valid_inputs()
        inputs['differential'] = None
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('missing_differential' in r for r in result['reasons']))
        self.assertFalse(result['checks']['differential']['ok'])

    def test_randomized_evidence_is_required_per_suite(self):
        for index, (suite, _rule) in enumerate(gate.DIFFERENTIAL_SUITES):
            with self.subTest(f'missing-{suite}'):
                reports = make_differential_reports()
                reports[index].pop('randomized')
                if suite == 'single-page-memory':
                    _seal_memory_report(reports[index])
                if suite == 'incdec':
                    # Legacy equivalent evidence: reference.seed/reference.cases.
                    self.assertEqual(gate.validate_differential(reports), [])
                    result = gate.evaluate_gate(self.inputs(reports))
                    self.assertTrue(result['passed'], result['reasons'])
                    continue
                result = gate.evaluate_gate(self.inputs(reports))
                self.assertFalse(result['passed'])
                self.assertEqual(result['status'], 'rejected')
                self.assertTrue(any(f'differential_randomized_missing:{suite}' in r
                                    for r in result['reasons']), result['reasons'])

        def mutated(index, mutate, status, needle):
            reports = make_differential_reports()
            mutate(reports[index])
            if reports[index]['suite'] == 'single-page-memory':
                _seal_memory_report(reports[index])
            result = gate.evaluate_gate(self.inputs(reports))
            self.assertFalse(result['passed'], needle)
            self.assertEqual(result['status'], status, (needle, result['reasons']))
            self.assertTrue(any(needle in r for r in result['reasons']),
                            (needle, result['reasons']))

        mutations = {
            'not-object': (lambda r: r.update(randomized=[]),
                           'rejected', 'differential_randomized_invalid:alu-jcc'),
            'seed-negative': (lambda r: r['randomized'].update(seed=-1),
                              'rejected', 'differential_randomized_invalid:alu-jcc:seed'),
            'seed-bool': (lambda r: r['randomized'].update(seed=True),
                          'rejected', 'differential_randomized_invalid:alu-jcc:seed'),
            'seed-string': (lambda r: r['randomized'].update(seed='42'),
                            'rejected', 'differential_randomized_invalid:alu-jcc:seed'),
            'cases-zero': (lambda r: r['randomized'].update(cases=0),
                           'rejected', 'differential_randomized_invalid:alu-jcc:cases'),
            'cases-bool': (lambda r: r['randomized'].update(cases=True),
                           'rejected', 'differential_randomized_invalid:alu-jcc:cases'),
            'failures-nonzero': (lambda r: r['randomized'].update(failures=1),
                                 'fail', 'differential_randomized_failures:alu-jcc:1'),
            'failures-negative': (lambda r: r['randomized'].update(failures=-1),
                                  'rejected', 'differential_randomized_invalid:alu-jcc:failures'),
            'memory-seed': (lambda r: r['randomized'].update(seed=-2),
                            'rejected', 'differential_randomized_invalid:single-page-memory:seed'),
            'incdec-cases': (lambda r: r['randomized'].update(cases=0),
                             'rejected', 'differential_randomized_invalid:incdec:cases'),
        }
        for label, (mutate, status, needle) in mutations.items():
            with self.subTest(label):
                index = 2 if 'memory' in label else (1 if 'incdec' in label else 0)
                mutated(index, mutate, status, needle)

        # Legacy incdec reference evidence must still be valid on its own.
        reports = make_differential_reports()
        reports[1].pop('randomized')
        reports[1]['reference']['seed'] = -1
        result = gate.evaluate_gate(self.inputs(reports))
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_randomized_invalid:incdec:seed' in r
                            for r in result['reasons']), result['reasons'])
        # Fixed vectors are not replaced by randomized counts.
        reports = make_differential_reports()
        reports[0]['cases'] = 10
        reports[0]['randomized']['cases'] = 100000
        result = gate.evaluate_gate(self.inputs(reports))
        self.assertEqual(result['status'], 'fail')
        self.assertTrue(any('differential_coverage_cases_below_min:alu-jcc:10' in r
                            for r in result['reasons']), result['reasons'])

    def _dll_sidecar(self, role, unproven=True, proof_digest=None, **overrides):
        candidate = role == 'candidate'
        doc = {
            'dllSha256': DIFF_CAND_SHA if candidate else DIFF_BASE_SHA,
            'dllBytes': 578048 if candidate else 566784,
            'buildId': DIFF_CAND_BUILD if candidate else DIFF_BASE_BUILD,
            'ruleAbi': 1,
            'incdecJcc': candidate, 'aluJcc': candidate, 'singlePage': candidate,
            'ruleStats': True,
            'arithmeticProof': None if unproven else {
                'ruleId': gate.PROOF_RULE_ID, 'ruleIds': list(gate.PROOF_RULE_IDS),
                'manifestSha256': proof_digest},
        }
        if unproven:
            doc['rulesSha256'] = _diff_rules_sha()
        doc.update(overrides)
        return doc

    def _dll_evidence(self, unproven=True, proof_digest=None, **side_overrides):
        candidate = self._dll_sidecar('candidate', unproven, proof_digest,
                                      **side_overrides.get('candidate', {}))
        baseline = self._dll_sidecar('baseline', unproven, proof_digest,
                                     **side_overrides.get('baseline', {}))
        return {
            'candidate': {'sha256': DIFF_CAND_SHA, 'bytes': 578048, 'sidecar': candidate},
            'baseline': {'sha256': DIFF_BASE_SHA, 'bytes': 566784, 'sidecar': baseline},
        }

    def test_differential_dll_sha_matches_actual_file_or_trusted_evidence(self):
        evidence = {
            'candidate': {'sha256': DIFF_CAND_SHA, 'bytes': 578048},
            'baseline': {'sha256': DIFF_BASE_SHA, 'bytes': 566784},
        }
        self.assertEqual(gate.validate_differential(make_differential_reports(),
                                                   dll_files=evidence), [])
        # Sidecar evidence (existing trusted candidate evidence) matches.
        side_evidence = self._dll_evidence()
        self.assertEqual(gate.validate_differential(make_differential_reports(),
                                                   dll_files=side_evidence), [])
        # Proven mode sidecar carries the proof manifest identity.
        proof = make_proof()
        proven_evidence = self._dll_evidence(unproven=False,
                                             proof_digest=proof['manifestSha256'])
        self.assertEqual(gate.validate_differential(
            make_proven_reports(proof['manifestSha256']), proof=proof,
            proof_file_sha=DIFF_PROOF_FILE_SHA, dll_files=proven_evidence), [])

        def check(evidence_value, needle, *, proof_doc=None, reports_value=None):
            errors = gate.validate_differential(
                make_differential_reports() if reports_value is None else reports_value,
                proof=proof_doc,
                proof_file_sha=DIFF_PROOF_FILE_SHA if proof_doc is not None else None,
                dll_files=evidence_value)
            self.assertTrue(any(needle in e for e in errors), (needle, errors))

        bad = copy.deepcopy(evidence)
        bad['candidate']['sha256'] = 'd' * 64
        check(bad, 'differential_dll_file_sha_mismatch:alu-jcc:candidate')
        bad = copy.deepcopy(evidence)
        bad['baseline']['bytes'] = 1
        check(bad, 'differential_dll_file_bytes_mismatch:alu-jcc:baseline')
        bad = copy.deepcopy(side_evidence)
        bad['candidate']['sidecar']['dllSha256'] = 'd' * 64
        check(bad, 'differential_dll_sidecar_sha_mismatch:alu-jcc:candidate')
        bad = copy.deepcopy(side_evidence)
        bad['baseline']['sidecar']['dllBytes'] = 1
        check(bad, 'differential_dll_sidecar_bytes_mismatch:alu-jcc:baseline')
        for field, value, needle in (
                ('buildId', '1111111111111111',
                 'differential_dll_sidecar_mismatch:alu-jcc:candidate:buildId'),
                ('ruleAbi', 2, 'differential_dll_sidecar_mismatch:alu-jcc:candidate:ruleAbi'),
                ('aluJcc', False, 'differential_dll_sidecar_mismatch:alu-jcc:candidate:aluJcc'),
                ('ruleStats', False, 'differential_dll_sidecar_mismatch:alu-jcc:candidate:ruleStats')):
            bad = copy.deepcopy(side_evidence)
            bad['candidate']['sidecar'][field] = value
            check(bad, needle)
        bad = copy.deepcopy(side_evidence)
        bad['candidate']['sidecar']['arithmeticProof'] = {'ruleId': gate.PROOF_RULE_ID}
        check(bad, 'differential_dll_sidecar_mismatch:alu-jcc:candidate:arithmeticProof')
        bad = copy.deepcopy(side_evidence)
        bad['candidate']['sidecar'].pop('rulesSha256')
        check(bad, 'differential_dll_sidecar_mismatch:alu-jcc:candidate:rulesSha256')
        bad = copy.deepcopy(side_evidence)
        bad['candidate']['sidecar']['rulesSha256'] = 'f' * 64
        check(bad, 'differential_dll_sidecar_rules_sha_mismatch:alu-jcc:candidate')
        bad = copy.deepcopy(proven_evidence)
        bad['candidate']['sidecar']['arithmeticProof']['manifestSha256'] = 'f' * 64
        check(bad, 'differential_dll_sidecar_manifest_mismatch:alu-jcc:candidate',
              proof_doc=proof, reports_value=make_proven_reports(proof['manifestSha256']))
        bad = copy.deepcopy(proven_evidence)
        bad['baseline']['sidecar']['arithmeticProof'] = None
        check(bad, 'differential_dll_sidecar_mismatch:alu-jcc:baseline:arithmeticProof',
              proof_doc=proof, reports_value=make_proven_reports(proof['manifestSha256']))
        check({'candidate': {'sha256': 'not-a-sha'}},
              'differential_dll_evidence_invalid:candidate:sha256')

        # evaluate_gate wires inputs['dllFiles'] through to the differential gate.
        inputs = valid_inputs()
        inputs['proof'] = None
        inputs['differential'] = make_differential_reports()
        inputs['dllFiles'] = copy.deepcopy(evidence)
        self.assertTrue(gate.evaluate_gate(inputs)['passed'])
        inputs['dllFiles'] = {'candidate': {'sha256': 'd' * 64, 'bytes': 578048}}
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_dll_file_sha_mismatch' in r
                            for r in result['reasons']), result['reasons'])

    def test_differential_identity_and_rules_hash_are_strict(self):
        rules_sha = _diff_rules_sha()
        mutations = {
            'no-dlls': (lambda r: r[0].pop('dlls'),
                        'differential_identity_dlls_missing:alu-jcc'),
            'no-candidate-dll': (lambda r: r[0]['dlls'].pop('candidate'),
                                 'differential_identity_dll_missing:alu-jcc:candidate'),
            'no-candidate-sha': (lambda r: r[0].pop('candidateSha256'),
                                 'differential_identity_candidate_sha_invalid:alu-jcc'),
            'dll-sha-mismatch': (lambda r: r[0]['dlls']['candidate'].update(
                dllSha256='d' * 64),
                'differential_identity_dll_sha_mismatch:alu-jcc:candidate'),
            'zero-dll-sha': (lambda r: r[0]['dlls']['candidate'].update(
                dllSha256='0' * 64),
                'differential_identity_dll_sha_invalid:alu-jcc:candidate'),
            'upper-dll-sha': (lambda r: r[0]['dlls']['candidate'].update(
                dllSha256=DIFF_CAND_SHA.upper()),
                'differential_identity_dll_sha_invalid:alu-jcc:candidate'),
            'dll-bytes': (lambda r: r[0]['dlls']['candidate'].update(dllBytes=0),
                          'differential_identity_dll_bytes_invalid:alu-jcc:candidate'),
            'build-id-missing': (lambda r: r[0]['dlls']['candidate'].pop('buildId'),
                                 'differential_build_id_invalid:alu-jcc:candidate'),
            'build-id-short': (lambda r: r[0]['dlls']['candidate'].update(buildId='abc'),
                               'differential_build_id_invalid:alu-jcc:candidate'),
            'build-id-upper': (lambda r: r[0]['dlls']['candidate'].update(
                buildId=DIFF_CAND_BUILD.upper()),
                'differential_build_id_invalid:alu-jcc:candidate'),
            'build-id-equal': (lambda r: r[0]['dlls']['candidate'].update(
                buildId=DIFF_BASE_BUILD),
                'differential_identity_build_id_equal:alu-jcc'),
            'rule-abi': (lambda r: r[0]['dlls']['candidate'].update(ruleAbi=2),
                         'differential_identity_rule_abi_invalid:alu-jcc:candidate'),
            'flags-not-bool': (lambda r: r[0]['dlls']['candidate']['flags'].update(aluJcc=1),
                               'differential_identity_flags_invalid:alu-jcc:candidate'),
            'candidate-flag-off': (lambda r: r[0]['dlls']['candidate']['flags'].update(
                singlePage=False), 'differential_identity_candidate_flags_disabled:alu-jcc'),
            'baseline-flag-on': (lambda r: r[0]['dlls']['baseline']['flags'].update(
                aluJcc=True), 'differential_identity_baseline_flags_enabled:alu-jcc'),
            'features': (lambda r: r[0]['dlls']['candidate'].update(features=2),
                         'differential_identity_features_mismatch:alu-jcc:candidate'),
            'solver': (lambda r: r[0]['dlls']['candidate'].update(solver=1),
                       'differential_unproven_solver_nonzero:alu-jcc:candidate'),
            'digest': (lambda r: r[0]['dlls']['candidate'].update(manifestSha256='f' * 64),
                       'differential_unproven_digest_not_zero:alu-jcc:candidate'),
            'manifest-present': (lambda r: r[0].update(manifestSha256='a' * 64),
                                 'differential_unproven_manifest_present:alu-jcc'),
            'proof-file-present': (lambda r: r[0].update(proofFileSha256='a' * 64),
                                   'differential_unproven_proof_file_present:alu-jcc'),
            'proof-manifest-present': (lambda r: r[0]['proof'].update(
                manifestSha256='a' * 64),
                'differential_unproven_proof_manifest_present:alu-jcc'),
            'proof-missing': (lambda r: r[0].pop('proof'),
                              'differential_proof_missing:alu-jcc'),
            'proof-rule-id': (lambda r: r[0]['proof'].update(
                ruleId='x64.alu-reg.jcc.v1'), 'differential_proof_rule_id_mismatch:alu-jcc'),
            'proof-rule-ids': (lambda r: r[0]['proof'].update(
                ruleIds=list(gate.PROOF_RULE_IDS[:2])),
                'differential_proof_rule_ids_mismatch:alu-jcc'),
            'rules-missing': (lambda r: r[0].pop('unprovenRulesSha256'),
                              'differential_rules_sha_missing:alu-jcc'),
            'rules-upper': (lambda r: r[0].update(unprovenRulesSha256=rules_sha.upper()),
                            'differential_rules_sha_missing:alu-jcc'),
            'rules-wrong': (lambda r: r[0].update(unprovenRulesSha256='f' * 64),
                            'differential_rules_sha_mismatch:alu-jcc'),
            'schema': (lambda r: r[0].update(schema=1), 'differential_schema_not_2:alu-jcc'),
            'rule-id': (lambda r: r[0].update(ruleId='x64.other.v1'),
                        'differential_rule_id_mismatch:alu-jcc'),
            'memory-report-sha': (lambda r: r[2].update(reportSha256='f' * 64),
                                  'differential_report_sha_mismatch:single-page-memory'),
            'memory-report-sha-missing': (lambda r: r[2].pop('reportSha256'),
                                          'differential_report_sha_missing:single-page-memory'),
            'cross-suite-dll': (lambda r: (
                r[0].update(candidateSha256='d' * 64),
                r[0]['dlls']['candidate'].update(dllSha256='d' * 64)),
                'differential_identity_cross_suite_mismatch:candidateSha256'),
            'cross-suite-build': (lambda r: r[0]['dlls']['candidate'].update(
                buildId='1111111111111111'),
                'differential_identity_cross_suite_mismatch:candidateBuildId'),
            'memory-rule-flag': (lambda r: r[2].update(candidateRule=False),
                                 'differential_identity_rule_flags_mismatch:single-page-memory'),
        }
        for label, (mutate, needle) in mutations.items():
            with self.subTest(label):
                self.assert_rejected(mutate, 'rejected', needle)

    def test_differential_coverage_hits_and_positive_negative_cases(self):
        def memory(mutate):
            def apply(reports):
                mutate(reports[2])
                _seal_memory_report(reports[2])
            return apply

        mutations = {
            'alu-hits-zero': (lambda r: r[0].update(hits=0),
                              'differential_hits_zero:alu-jcc'),
            'alu-hits-invalid': (lambda r: r[0].update(hits='many'),
                                 'differential_hits_invalid:alu-jcc'),
            'alu-cases-low': (lambda r: r[0].update(cases=10),
                              'differential_coverage_cases_below_min:alu-jcc:10'),
            'alu-negative-zero': (lambda r: r[0].update(negativeCases=0),
                                  'differential_negative_cases_invalid:alu-jcc'),
            'alu-rejects-zero': (lambda r: r[0]['outcomes'].update(rejects=0),
                                 'differential_negative_cases_unexercised:alu-jcc'),
            'alu-outcome-taken-zero': (lambda r: r[0]['outcomes'].update(taken=0),
                                       'differential_outcomes_incomplete:alu-jcc:taken'),
            'alu-outcome-mismatch': (lambda r: r[0]['outcomes'].update(taken=1085),
                                     'differential_outcomes_mismatch:alu-jcc:taken_fall'),
            'alu-counter-mismatch': (lambda r: r[0]['counters']['candidate']['rule'].update(
                aluHit=0), 'differential_counters_hits_mismatch:alu-jcc'),
            'alu-baseline-active': (lambda r: r[0]['counters']['baseline']['rule'].update(
                aluHit=1), 'differential_counters_baseline_rule_active:alu-jcc:aluHit'),
            'alu-corpus-hash': (lambda r: r[0].pop('corpusSha256'),
                                'differential_hashes_invalid:alu-jcc:corpusSha256'),
            'alu-observations-hash': (lambda r: r[0].update(observationsSha256='zz'),
                                      'differential_hashes_invalid:alu-jcc:observationsSha256'),
            'alu-decoded-missing': (lambda r: r[0].pop('decoded'),
                                    'differential_decoded_missing:alu-jcc'),
            'alu-decoded-hash': (lambda r: r[0]['decoded'].update(sha256='0' * 64),
                                 'differential_decoded_invalid:alu-jcc:sha256'),
            'alu-status-fail': (lambda r: r[0].update(status='fail'),
                                'differential_status_not_pass:alu-jcc:fail'),
            'alu-error': (lambda r: r[0].update(error='boom'),
                          'differential_error_present:alu-jcc'),
            'alu-replay': (lambda r: r[0].update(replay={'mode': 'replay'}),
                           'differential_replay_not_full:alu-jcc'),
            'incdec-ref-cases': (lambda r: r[1]['reference'].update(cases=1),
                                 'differential_reference_coverage_invalid:incdec'),
            'incdec-ref-outcomes': (lambda r: r[1]['reference']['outcomes'].update(taken=0),
                                    'differential_reference_outcomes_incomplete:incdec'),
            'incdec-ref-outcomes-mismatch': (lambda r: r[1]['reference']['outcomes'].update(
                taken=1), 'differential_reference_outcomes_mismatch:incdec'),
            'incdec-ref-hash': (lambda r: r[1]['reference'].pop('corpusSha256'),
                                'differential_reference_hashes_invalid:incdec:corpusSha256'),
            'incdec-ref-seed': (lambda r: r[1]['reference'].update(seed='x'),
                                'differential_reference_seed_invalid:incdec'),
            'incdec-dynjit-cases': (lambda r: r[1]['dynjit'].update(cases=1),
                                    'differential_coverage_cases_below_min:incdec:dynjit'),
            'incdec-dynjit-hits': (lambda r: r[1]['dynjit'].update(hits=0),
                                   'differential_hits_mismatch:incdec'),
            'incdec-dynjit-negative': (lambda r: r[1]['dynjit'].update(negativeCases=0),
                                       'differential_negative_cases_invalid:incdec'),
            'incdec-dynjit-probe': (lambda r: r[1]['dynjit'].update(probeCases=0),
                                    'differential_coverage_probe_missing:incdec'),
            'incdec-dynjit-decoded': (lambda r: r[1]['dynjit']['decoded'].update(ok=False),
                                      'differential_decoded_missing:incdec'),
            'incdec-dynjit-outcomes': (lambda r: r[1]['dynjit']['outcomes'].update(taken=0),
                                       'differential_outcomes_incomplete:incdec:taken'),
            'incdec-counter': (lambda r: r[1]['counters']['candidate']['incdec'].update(
                hit=0), 'differential_counters_hits_mismatch:incdec'),
            'incdec-baseline': (lambda r: r[1]['counters']['baseline']['incdec'].update(
                hit=1), 'differential_counters_baseline_incdec_active:incdec:hit'),
            'incdec-steps': (lambda r: r[1]['counters']['candidate']['dynjit'].update(
                steps=0), 'differential_counters_steps_zero:incdec'),
            'memory-hits-zero': (memory(lambda m: m.update(hits=0)),
                                 'differential_hits_zero:single-page-memory'),
            'memory-cases-low': (memory(lambda m: m.update(cases=10)),
                                 'differential_coverage_cases_below_min:single-page-memory:10'),
            'memory-negative': (memory(lambda m: m.update(negativeCases=0)),
                                'differential_negative_cases_invalid:single-page-memory'),
            'memory-negative-mismatch': (memory(lambda m: m.update(negativeCases=47)),
                                         'differential_negative_cases_mismatch:single-page-memory'),
            'memory-outcomes': (memory(lambda m: m['outcomes'].update(fault=0, retired=87)),
                                'differential_outcomes_incomplete:single-page-memory'),
            'memory-outcomes-mismatch': (memory(lambda m: m['outcomes'].update(retired=67)),
                                         'differential_outcomes_mismatch:single-page-memory'),
            'memory-counter': (memory(lambda m: m['counters']['candidate']['rule'].update(
                pageRead=0, pageWrite=0)), 'differential_counters_hits_mismatch:single-page-memory'),
            'memory-baseline-active': (memory(lambda m: m['counters']['baseline']['rule'].update(
                pageRead=1)), 'differential_counters_baseline_rule_active:single-page-memory:pageRead'),
            'memory-corpus-hash': (memory(lambda m: m.pop('corpusSha256')),
                                   'differential_hashes_invalid:single-page-memory:corpusSha256'),
        }
        for label, (mutate, needle) in mutations.items():
            with self.subTest(label):
                self.assert_rejected(mutate, 'fail', needle)

    def test_explicit_proof_and_proven_differential_reports(self):
        proof = make_proof()
        digest = proof['manifestSha256']
        inputs = valid_inputs()
        inputs['differential'] = make_proven_reports(digest)
        inputs['proofFileSha256'] = DIFF_PROOF_FILE_SHA
        result = gate.evaluate_gate(inputs)
        self.assertTrue(result['passed'], result['reasons'])
        self.assertTrue(result['checks']['proof']['ok'])
        self.assertTrue(result['checks']['differential']['ok'])
        self.assertEqual(result['checks']['differential']['mode'], 'proven')

        inputs = valid_inputs()
        inputs['differential'] = make_proven_reports(digest)
        self.assertTrue(gate.evaluate_gate(inputs)['passed'])

        inputs = valid_inputs()
        inputs['differential'] = make_proven_reports(digest)
        inputs['proofFileSha256'] = 'f' * 64
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_proof_file_sha_mismatch' in r
                            for r in result['reasons']))

        inputs = valid_inputs()
        inputs['differential'] = make_proven_reports('9' * 64)
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_manifest_mismatch' in r for r in result['reasons']))

        inputs = valid_inputs()
        inputs['proof']['runtimeVerified'] = True
        inputs['differential'] = make_proven_reports(digest)
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('proof_runtime_verified_not_false' in r for r in result['reasons']))

        # Proven reports cannot satisfy the gate without the explicit manifest.
        inputs = valid_inputs()
        inputs['proof'] = None
        inputs['differential'] = make_proven_reports(digest)
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_unproven_manifest_present' in r
                            for r in result['reasons']))

        # Unproven reports cannot stand in for an explicit proof manifest.
        inputs = valid_inputs()
        inputs['differential'] = make_differential_reports()
        result = gate.evaluate_gate(inputs)
        self.assertEqual(result['status'], 'rejected')
        self.assertTrue(any('differential_manifest_missing' in r for r in result['reasons']))

    def test_cli_differential_without_proof(self):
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
            cache_identity = dump('cache-identity.json', inputs['cacheIdentity'])
            diff_paths = [dump(f'{report["suite"]}.json', report)
                          for report in make_differential_reports()]
            out = root / 'gate.json'
            argv = ['--baseline', base, '--candidate', cand, '--agent', agent, '--io', io,
                    '--npm', npm, '--functional', functional, '--security', security,
                    '--differential', *diff_paths, '--cache-identity', cache_identity,
                    '--targets', 'vec_fma3_ps', '--agent-targets', 'grep-tree',
                    '--out', str(out)]
            self.assertEqual(gate.main(argv), 0)
            result = json.loads(out.read_text(encoding='utf-8'))
            self.assertTrue(result['passed'], result['reasons'])
            self.assertEqual(result['checks']['differential']['mode'], 'unproven')
            self.assertEqual(result['checks']['proof']['mode'], 'differential')
            self.assertIn('differential0', result['inputs'])

            missing = list(argv)
            missing[missing.index('--differential') + 1] = str(root / 'missing.json')
            self.assertEqual(gate.main(missing), 2)

            incomplete = ['--baseline', base, '--candidate', cand, '--agent', agent, '--io', io,
                          '--npm', npm, '--functional', functional, '--security', security,
                          '--differential', diff_paths[0], diff_paths[1],
                          '--cache-identity', cache_identity,
                          '--targets', 'vec_fma3_ps', '--agent-targets', 'grep-tree',
                          '--out', str(out)]
            self.assertEqual(gate.main(incomplete), 2)

    def test_cli_candidate_and_baseline_dll_evidence(self):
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
            cache_identity = dump('cache-identity.json', inputs['cacheIdentity'])
            cand_bytes = b'candidate-dll-bytes'
            base_bytes = b'baseline-dll-bytes'
            cand_path = root / 'chrix-aot-on.dll'
            base_path = root / 'chrix-aot-off.dll'
            cand_path.write_bytes(cand_bytes)
            base_path.write_bytes(base_bytes)
            cand_sha = hashlib.sha256(cand_bytes).hexdigest()
            base_sha = hashlib.sha256(base_bytes).hexdigest()
            reports = retarget_dlls(make_differential_reports(),
                                    cand_sha, len(cand_bytes), base_sha, len(base_bytes))
            diff_paths = [dump(f'{report["suite"]}.json', report) for report in reports]
            out = root / 'gate.json'
            argv = ['--baseline', base, '--candidate', cand, '--agent', agent, '--io', io,
                    '--npm', npm, '--functional', functional, '--security', security,
                    '--differential', *diff_paths, '--cache-identity', cache_identity,
                    '--candidate-dll', str(cand_path), '--baseline-dll', str(base_path),
                    '--targets', 'vec_fma3_ps', '--agent-targets', 'grep-tree',
                    '--out', str(out)]
            self.assertEqual(gate.main(argv), 0)
            result = json.loads(out.read_text(encoding='utf-8'))
            self.assertTrue(result['passed'], result['reasons'])
            self.assertIn('candidateDll', result['inputs'])
            self.assertIn('baselineDll', result['inputs'])

            # Existing trusted sidecar JSON evidence is accepted in place of files.
            rules_sha = _diff_rules_sha()
            cand_side = {
                'arithmeticProof': None, 'rulesSha256': rules_sha, 'abiVersion': 1,
                'ruleAbi': 1, 'incdecJcc': True, 'aluJcc': True, 'singlePage': True,
                'ruleStats': True, 'buildId': DIFF_CAND_BUILD,
                'dllSha256': cand_sha, 'dllBytes': len(cand_bytes),
            }
            base_side = {
                'arithmeticProof': None, 'rulesSha256': rules_sha, 'abiVersion': 1,
                'ruleAbi': 1, 'incdecJcc': False, 'aluJcc': False, 'singlePage': False,
                'ruleStats': True, 'buildId': DIFF_BASE_BUILD,
                'dllSha256': base_sha, 'dllBytes': len(base_bytes),
            }
            cand_sidecar = dump('candidate-sidecar.json', cand_side)
            base_sidecar = dump('baseline-sidecar.json', base_side)
            side_argv = list(argv)
            side_argv[side_argv.index('--candidate-dll') + 1] = cand_sidecar
            side_argv[side_argv.index('--baseline-dll') + 1] = base_sidecar
            self.assertEqual(gate.main(side_argv), 0)

            # A real DLL whose SHA-256 disagrees with the reports is rejected.
            wrong = root / 'wrong.dll'
            wrong.write_bytes(b'wrong-dll-bytes')
            bad_argv = list(argv)
            bad_argv[bad_argv.index('--candidate-dll') + 1] = str(wrong)
            self.assertEqual(gate.main(bad_argv), 2)

            # Missing DLL evidence is rejected too.
            missing_argv = list(argv)
            missing_argv[missing_argv.index('--baseline-dll') + 1] = str(root / 'missing.dll')
            self.assertEqual(gate.main(missing_argv), 2)


if __name__ == '__main__':
    unittest.main()
