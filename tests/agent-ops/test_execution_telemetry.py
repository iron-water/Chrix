# SPDX-License-Identifier: GPL-2.0-or-later
"""Fast checks for W0 [x64-execution] telemetry collection in tests/agent-ops.

No guest, WSL distribution or package is started here: these tests feed real
log shapes into the parser/storage helpers and assert that evidence is reused
from tests/perf-matrix/telemetry.py, saved per sample, and never fabricated.
"""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('agent_ops_run_telemetry', HERE / 'run.py')
run = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run)


EXECUTION_JSON = ('{"instructionCounts":{"total":1000,"aot":600,"dynjit":400,'
                  '"block":300,"il":120,"one":100},"exitReasonCounts":{"smc":2,'
                  '"markcode":3,"fallback":4,"fault":1,"syscall":10,"budget":20},'
                  '"aotSyncContext":7,"smcByPage":{"total":3,"pageCount":2,'
                  '"pages":{"0x1000":1,"0x2000":2}}}')
NEW_LOG = (
    '[x64-stats] steps=1000 block=300 il=120 aot=600 aotPosFb=2 aotZeroFb=3 '
    'dynJit=1 dynSteps=400 writesToCode=3\n'
    '[x64-execution] ' + EXECUTION_JSON + '\n'
)
LEGACY_LOG = (
    '[x64-stats] steps=1000 block=300 il=120 aot=600 dynJit=1 dynSteps=400 '
    'aotPosFb=2 aotZeroFb=3\n'
)


class TelemetryModuleTests(unittest.TestCase):
    def test_reuses_perf_matrix_telemetry_module(self):
        self.assertEqual(Path(run.telemetry.__file__).resolve(),
                         (HERE.parent / 'perf-matrix' / 'telemetry.py').resolve())
        self.assertIs(run.parse_chrix_telemetry, run.telemetry.parse_chrix_telemetry)
        self.assertIs(run.validate_execution_telemetry, run.telemetry.validate_telemetry)

    def test_guest_env_actively_requests_stats_and_strips_inherited_flags(self):
        env = run.guest_env({'PATH': 'p', 'CHRIX_HOME': 'old', 'CHRIX_RUNTIME': 'r',
                             'DOTNET_ROOT': 'd', 'CHRIX_DEV_CMDLINE': 'chrix.x64-hotpages=1'},
                            '/tmp/home')
        self.assertEqual(env['CHRIX_HOME'], '/tmp/home')
        self.assertEqual(env['CHRIX_DEV_CMDLINE'], run.X64_STATS_FLAG)
        self.assertEqual(run.X64_STATS_FLAG, 'chrix.x64-stats=1')
        self.assertEqual(env['PATH'], 'p')
        for key in ('CHRIX_RUNTIME', 'DOTNET_ROOT'):
            self.assertNotIn(key, env)


class MeasurementOwnerTests(unittest.TestCase):
    def test_private_daemon_requires_handshake_clean_retirement_and_telemetry(self):
        for owner, valid, expected in [({'major': 1, 'exit': 0}, True, True),
                                       ({'major': 1, 'exit': 0}, False, False),
                                       ({'major': 1}, True, False),
                                       ({'major': 1, 'exit': 1}, True, False),
                                       ({'major': 2, 'exit': 0}, True, False)]:
            with self.subTest(owner=owner, valid=valid):
                report = {'privateDaemon': owner, 'telemetry': {'ok': valid}, 'passed': True, 'status': 'pass'}
                run.check_measurement_owner(report)
                self.assertEqual(report['passed'], expected)
                self.assertEqual(report['status'], 'pass' if expected else 'fail')

    def test_legacy_exam_and_existing_failure_are_preserved(self):
        report = {'passed': True, 'status': 'pass', 'telemetry': {'ok': False}}
        run.check_measurement_owner(report)
        self.assertTrue(report['passed'])
        report.update(privateDaemon={}, passed=False, status='fail', error='fixture drift')
        run.check_measurement_owner(report)
        self.assertEqual(report['error'], 'fixture drift')


class ExecutionSampleTests(unittest.TestCase):
    def test_real_execution_json_is_collected_and_validated(self):
        sample = run.execution_sample(NEW_LOG, '1-start.log')
        self.assertTrue(sample['ok'], sample.get('reason'))
        self.assertEqual(sample['kind'], 'x64-execution')
        self.assertEqual(sample['source'], '1-start.log')
        self.assertEqual(sample['validation'], [])
        self.assertEqual(sample['executionLines'], [EXECUTION_JSON])
        execution = sample['telemetry']['execution']
        self.assertEqual(execution['instructionCounts'], {
            'total': 1000, 'aot': 600, 'dynjit': 400,
            'block': 300, 'il': 120, 'one': 100})
        self.assertEqual(execution['exitReasonCounts'], {
            'smc': 2, 'markcode': 3, 'fallback': 4,
            'fault': 1, 'syscall': 10, 'budget': 20})
        self.assertEqual(execution['aotSyncContext'], 7)
        self.assertEqual(execution['smcByPage'], {
            'total': 3, 'pageCount': 2, 'pages': {'0x1000': 1, '0x2000': 2}})

    def test_legacy_x64_stats_log_stays_accepted(self):
        sample = run.execution_sample(LEGACY_LOG, '1-start.log')
        self.assertTrue(sample['ok'])
        self.assertEqual(sample['kind'], 'x64-stats-derived')
        self.assertEqual(sample['validation'], [])
        execution = sample['telemetry']['execution']
        self.assertEqual(execution['instructionCounts'], {
            'total': 1000, 'aot': 600, 'dynjit': 400,
            'block': 300, 'il': 120, 'one': 100})
        self.assertNotIn('exitReasonCounts', execution)
        self.assertNotIn('aotSyncContext', execution)
        self.assertNotIn('smcByPage', execution)
        self.assertNotIn('executionLines', sample)

    def test_missing_telemetry_is_explicit_and_never_filled_with_zero(self):
        sample = run.execution_sample('[devices] {"rc":0}\n[worker-stats] totalMs=1.0\n',
                                      '1-start.log')
        self.assertFalse(sample['ok'])
        self.assertEqual(sample['kind'], 'missing')
        self.assertIn('no [x64-execution] or [x64-stats]', sample['reason'])
        self.assertNotIn('x64Stats', sample['telemetry'])
        self.assertNotIn('execution', sample['telemetry'])
        self.assertNotIn('instructionCounts', json.dumps(sample))

    def test_incomplete_legacy_stats_are_not_invented(self):
        sample = run.execution_sample('[x64-stats] steps=10 block=3\n')
        self.assertFalse(sample['ok'])
        self.assertEqual(sample['kind'], 'x64-stats')
        self.assertIn('lacks derivable instruction layer counts', sample['reason'])
        self.assertNotIn('execution', sample['telemetry'])

    def test_malformed_execution_json_is_kept_as_invalid_evidence(self):
        log = ('[x64-stats] steps=100 block=30 il=10 aot=60 dynJit=1 dynSteps=40\n'
               '[x64-execution] {not json}\n')
        sample = run.execution_sample(log, '1-start.log')
        self.assertFalse(sample['ok'])
        self.assertEqual(sample['kind'], 'x64-execution')
        self.assertEqual(sample['executionLines'], ['{not json}'])
        self.assertIn('execution_line_bad_json', sample['validation'])
        self.assertIn('invalid', sample['reason'])


class SampleStorageTests(unittest.TestCase):
    def test_sample_is_saved_per_sample_and_reported(self):
        sample = run.execution_sample(NEW_LOG, '1-start.log')
        sample['logSha256'] = 'a' * 64
        with tempfile.TemporaryDirectory() as td:
            entry = run.store_telemetry_sample(Path(td), 'guest-worker', sample)
            path = Path(td) / 'telemetry' / 'guest-worker.json'
            self.assertTrue(path.is_file())
            self.assertEqual(entry['file'], 'telemetry/guest-worker.json')
            self.assertEqual(entry['sha256'], run.sha(path.read_bytes()))
            saved = json.loads(path.read_text(encoding='utf-8'))
            self.assertEqual(saved['schema'], run.TELEMETRY_SCHEMA)
            self.assertEqual(saved['name'], 'guest-worker')
            self.assertEqual(saved['kind'], 'x64-execution')
            self.assertEqual(saved['executionLines'], [EXECUTION_JSON])
            report = run.telemetry_report([entry])
            self.assertTrue(report['ok'])
            self.assertEqual(report['status'], 'valid')
            self.assertEqual(report['flag'], run.X64_STATS_FLAG)
            self.assertEqual(report['samples'], [entry])

    def test_missing_sample_is_reported_missing_not_zero(self):
        sample = run.execution_sample('', '1-start.log')
        with tempfile.TemporaryDirectory() as td:
            entry = run.store_telemetry_sample(Path(td), 'guest-worker', sample)
        report = run.telemetry_report([entry])
        self.assertFalse(report['ok'])
        self.assertEqual(report['status'], 'missing')
        self.assertTrue(report['reasons'])
        self.assertIn('guest-worker', report['reason'])
        self.assertNotIn('instructionCounts', json.dumps(report))

    def test_empty_or_unrequested_report_is_explicit(self):
        report = run.telemetry_report([])
        self.assertFalse(report['ok'])
        self.assertEqual(report['status'], 'missing')
        self.assertIn('no telemetry samples collected', report['reason'])
        unrequested = run.telemetry_report([], requested=False)
        self.assertFalse(unrequested['ok'])
        self.assertEqual(unrequested['status'], 'not-requested')
        self.assertNotIn('reason', unrequested)

    def test_sample_name_is_validated(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                run.store_telemetry_sample(Path(td), '../escape', {'ok': True})


if __name__ == '__main__':
    unittest.main()
