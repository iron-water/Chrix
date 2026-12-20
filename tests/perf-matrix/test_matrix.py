# SPDX-License-Identifier: GPL-2.0-or-later
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('perf_matrix', HERE / 'run.py')
matrix = importlib.util.module_from_spec(spec)
with patch.object(sys, 'path', [str(HERE), *sys.path]):
    spec.loader.exec_module(matrix)


def result(ms=2.0, digest='abcd'):
    return dict(ok=True, digest=digest, ms=ms, rate=1, unit='ops', rc=0)


def pm_line(spec, ms=2.5, digest='abcd'):
    return f"PM_RESULT bench={spec['bench']} ms={ms} rate=1 unit=ops digest={digest}"


def x64_telemetry(steps=123):
    return {
        'x64Stats': {'steps': steps, 'aot': 100, 'block': 20, 'il': 5, 'dynSteps': 50},
        'execution': {
            'instructionCounts': {'total': steps, 'aot': 100, 'dynjit': 50,
                                  'block': 20, 'il': 5, 'one': steps - 120},
            'exitReasonCounts': {'smc': 0, 'markcode': 0, 'fallback': 1,
                                 'fault': 0, 'syscall': 2, 'budget': 3},
            'aotSyncContext': 4,
            'smcByPage': {'total': 1, 'pageCount': 1, 'pages': {'0x1000': 1}},
        },
    }


class FakeWslLive:
    instances = []

    def __init__(self, args, spec, artifacts, share, command, expected_digest=None):
        self.spec = spec
        self.command = command
        self.executions = 0
        self.closed = False
        FakeWslLive.instances.append(self)

    def start(self):
        return self

    def exec(self, command, timeout=180):
        self.executions += 1
        return {'ok': True, 'rc': 0, 'ms': 2.0, 'hostMs': 2.0,
                'output': pm_line(self.spec, 2.0)}

    def evidence(self):
        return {'kind': 'wsl2-live-bash', 'boots': 0, 'executions': self.executions,
                'persistentShell': True}

    def close(self):
        self.closed = True


class FakeChrixLive:
    instances = []
    fail_at = None

    def __init__(self, args, artifacts, manifest, spec, work, share, command, expected_digest=None):
        self.spec = spec
        self.command = command
        self.executions = 0
        self.boots = 1
        self.closed = False
        FakeChrixLive.instances.append(self)

    def start(self):
        return self

    def exec(self, command, timeout=120):
        self.executions += 1
        if FakeChrixLive.fail_at == self.executions:
            return {'ok': False, 'rc': 1, 'ms': 2.5, 'error': 'exit 1', 'output': ''}
        return {'ok': True, 'rc': 0, 'ms': 2.5, 'hostMs': 2.5,
                'output': pm_line(self.spec, 2.5)}

    def evidence(self):
        return {'kind': 'chrix-live-session', 'boots': self.boots,
                'executions': self.executions, 'persistentShell': True,
                'guestName': 'fake', 'command': self.command}

    def close(self):
        self.closed = True


class Matrix(unittest.TestCase):
    def setUp(self):
        FakeWslLive.instances = []
        FakeChrixLive.instances = []
        FakeChrixLive.fail_at = None

    def test_parse_chrix_telemetry_exposes_execution_layers(self):
        log = "[x64-stats] steps=10 block=4 il=2 aot=4 dynJit=1 dynSteps=3"
        tel = matrix.parse_chrix_telemetry(log)
        self.assertEqual(tel['execution']['instructionCounts'], {
            'total': 10, 'aot': 4, 'dynjit': 3, 'block': 4, 'il': 2, 'one': 2})
        self.assertEqual(matrix.validate_execution_telemetry(tel), [])
        self.assertIn('execution_not_object',
                      matrix.validate_execution_telemetry({'execution': []}))

    def test_telemetry_problem_accepts_new_evidence_and_rejects_bad(self):
        self.assertIsNone(matrix.telemetry_problem(
            {'ok': True, 'telemetry': x64_telemetry()}))
        self.assertIn('x64 stats missing', matrix.telemetry_problem(
            {'ok': True, 'telemetry': {}}))
        self.assertIn('telemetry boot failed', matrix.telemetry_problem(
            {'ok': False, 'telemetry': x64_telemetry()}))
        bad = x64_telemetry()
        bad['execution']['smcByPage']['total'] = 9
        self.assertIn('smc_by_page_total_mismatch',
                      matrix.telemetry_problem({'ok': True, 'telemetry': bad}))
        bad = x64_telemetry()
        bad['execution']['exitReasonCounts'].pop('budget')
        self.assertIn('exit_reason_counts_missing',
                      matrix.telemetry_problem({'ok': True, 'telemetry': bad}))

    def test_parse(self):
        line = 'PM_RESULT bench=a ms=2.0 unit=ops rate=1 digest=abcd'
        self.assertEqual(matrix.parse_pm_result(line, 'a')['digest'], 'abcd')
        for bad in ('ms=nan', 'ms=0', 'ms=-1', 'ms=inf', 'ms=bad', ''):
            self.assertIsNone(matrix.parse_pm_result(line.replace('ms=2.0', bad), 'a'))
        self.assertIsNone(matrix.parse_pm_result(line.split(' digest')[0], 'a'))
        self.assertIsNone(matrix.parse_pm_result(line, 'b'))

    def test_pairs_do_not_retry_or_hide_failure(self):
        order, state = [], {}
        def wsl():
            order.append('w')
            if len(order) == 4:
                raise subprocess.TimeoutExpired('probe', 1, stderr=b'partial')
            return result()
        def guest():
            order.append('g')
            return result(digest='changed' if len(order) == 2 else 'abcd')
        ref, run = matrix.collect_mode(state, 10, wsl, guest, 'abcd', lambda: None)
        self.assertEqual(''.join(order), 'wggw' * 5)
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(ref['failedSamples'][0]['stderr'], 'partial')
        self.assertEqual(run['failedSamples'][0]['digest'], 'changed')
        self.assertEqual(state['statistics']['validPairs'], 8)
        self.assertIsNone(state['statistics']['ratioMedian'])

    def test_live_command_expansion_and_translation(self):
        spec = {'id': 'io_ninep_seq_16m', 'bench': 'ninep_seq_16m', 'guest_cmd': '/opt/pm/pm_mem_io ninep_seq_16m /mnt/host', 'share_rw': True}
        cmd = matrix.expand_live_command('{guest_cmd} # {bench} {id}', spec)
        self.assertEqual(cmd, '/opt/pm/pm_mem_io ninep_seq_16m /mnt/host # ninep_seq_16m io_ninep_seq_16m')
        wsl = matrix.translate_wsl_command(cmd, spec, {'wsl_native_opt': '/opt/wsl'}, Path('C:/work/share'))
        self.assertIn('/opt/wsl/pm_mem_io ninep_seq_16m', wsl)
        self.assertIn('mkdir -p "$HOME/.cache/chrix_p41_io_ref"', wsl)
        live = matrix.chrix_live_command(cmd, spec, Path('C:/work/share'))
        self.assertIn('/mnt/c', live)

    def test_state_completeness_rejects_single_sample_and_missing_session(self):
        state = {'status': 'complete', 'pairs': [{'round': 1}], 'statistics': {
            'validPairs': 1, 'invalidRounds': [], 'totalRounds': 1, 'eligible': False,
            'ratioMedian': None, 'ratioP95': None, 'ratioCI95': None}}
        reasons = matrix.state_completeness(state, 1, 'diagnostic', 'persistent')
        self.assertIn('single_sample_not_allowed', reasons)
        self.assertIn('session_evidence_missing', reasons)
        reasons = matrix.state_completeness(state, 2, 'diagnostic', 'persistent')
        self.assertIn('pairs=1 expected=2', reasons)
        self.assertIn('session_evidence_missing', reasons)

    def test_end_to_end_profiles_and_early_failure(self):
        with tempfile.TemporaryDirectory() as td, patch.object(matrix, 'collect_environment', return_value={}), \
                contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            root = Path(td)
            output = root / 'report.json'
            args = ['--only', 'cpu_int_branch', '--runtime', td, '--work-dir', td,
                    '--assets', str(root / 'manifest.json'), '--out', str(output)]
            self.assertEqual(matrix.main(args), 2)
            blocked = json.loads(output.read_bytes())
            self.assertTrue(blocked['missing'])
            self.assertEqual(blocked['status'], 'blocked')
            self.assertEqual(blocked['rounds'], 3)
            for profile, bad in [('candidate', '9'), ('release', '19')]:
                with self.assertRaises(SystemExit):
                    matrix.main(args + ['--profile', profile, '--rounds', bad])
            for name in ('worker', 'x64'):
                (root / name).mkdir()
            for name in ('chrix.exe', 'x64/chrix-aot.dll', 'ro', 'init', 'overlay'):
                (root / name).write_bytes(b'fixture')
            (root / 'manifest.json').write_text(json.dumps(dict(Root='ro', Initrd='init', RootSha='a' * 64)))
            binaries = dict.fromkeys(('pm_vec', 'pm_crypto', 'pm_cpu_db', 'pm_mem_io', 'pm_compile', 'cc1'), 'b' * 64)
            artifacts = dict(binaries=binaries, gcc_info='fixture', overlay=root / 'overlay')
            calls = []
            def boot(*pos):
                mode, cache, stats = pos[9:12]
                calls.append((mode, stats))
                if cache:
                    cache.mkdir(exist_ok=True)
                    (cache / 'one.bin').write_bytes(b'cache')
                return dict(result(4.0 if mode == 'cold' else 3.0), telemetry=x64_telemetry())
            with patch.object(matrix, 'build_artifacts', return_value=artifacts), \
                    patch.object(matrix, 'run_wsl', return_value=subprocess.CompletedProcess([], 0, 'fixture')), \
                    patch.object(matrix, 'wsl_sample', side_effect=lambda *args: result()), \
                    patch.object(matrix, 'run_chrix_single_boot', side_effect=boot), \
                    patch.object(matrix, 'WslLiveSession', FakeWslLive), \
                    patch.object(matrix, 'ChrixLiveSession', FakeChrixLive):
                self.assertEqual(matrix.main(args + ['--profile', 'candidate']), 0)
                report = json.loads(output.read_bytes())
                states = report['benchmarks'][0]['states']
                self.assertEqual(report['g5']['status'], 'unverified')
                self.assertEqual(report['g5']['ladder'], matrix.G5_LADDER)
                self.assertTrue(report['allPassed'])
                self.assertEqual(len(calls), 24)
                for mode, ratio in [('cold', 2), ('warm', 1.5)]:
                    self.assertEqual(states[mode]['statistics']['ratioMedian'], ratio)
                    self.assertEqual(len(states[mode]['pairs']), 10)
                for mode in ('persistent', 'io-steady'):
                    self.assertEqual(states[mode]['status'], 'complete')
                    self.assertEqual(len(states[mode]['pairs']), 10)
                    self.assertEqual(states[mode]['statistics']['ratioMedian'], 1.25)
                    self.assertEqual(states[mode]['session']['boots'], 1)
                    self.assertGreaterEqual(states[mode]['session']['executions'], 10)
                self.assertTrue(all(v['ok'] for v in report['benchmarks'][0]['completeness'].values()))
                self.assertTrue(all(x.closed for x in FakeWslLive.instances + FakeChrixLive.instances))
                calls.clear()
                self.assertEqual(matrix.main(args + ['--reference-only']), 0)
                ref = json.loads(output.read_bytes())
                self.assertFalse(calls)
                self.assertFalse(ref['allPassed'])
                self.assertEqual(ref['status'], 'reference-only')
                self.assertEqual(ref['benchmarks'][0]['wsl2']['okCount'], 3)
                try:
                    import jsonschema
                except ImportError:
                    return
                schema = json.loads((HERE / 'schema.v2.json').read_bytes())
                for data in (blocked, ref, report):
                    jsonschema.validate(data, schema)

    def test_live_states_reject_single_sample_and_keep_failures(self):
        with tempfile.TemporaryDirectory() as td, patch.object(matrix, 'collect_environment', return_value={}), \
                contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            root = Path(td)
            output = root / 'report.json'
            args = ['--only', 'cpu_int_branch', '--runtime', td, '--work-dir', td,
                    '--assets', str(root / 'manifest.json'), '--out', str(output)]
            for name in ('worker', 'x64'):
                (root / name).mkdir()
            for name in ('chrix.exe', 'x64/chrix-aot.dll', 'ro', 'init', 'overlay'):
                (root / name).write_bytes(b'fixture')
            (root / 'manifest.json').write_text(json.dumps(dict(Root='ro', Initrd='init', RootSha='a' * 64)))
            binaries = dict.fromkeys(('pm_vec', 'pm_crypto', 'pm_cpu_db', 'pm_mem_io', 'pm_compile', 'cc1'), 'b' * 64)
            artifacts = dict(binaries=binaries, gcc_info='fixture', overlay=root / 'overlay')

            def boot(*pos):
                mode, cache, stats = pos[9:12]
                if cache:
                    cache.mkdir(exist_ok=True)
                    (cache / 'one.bin').write_bytes(b'cache')
                return dict(result(4.0 if mode == 'cold' else 3.0), telemetry=x64_telemetry())

            with patch.object(matrix, 'build_artifacts', return_value=artifacts), \
                    patch.object(matrix, 'run_wsl', return_value=subprocess.CompletedProcess([], 0, 'fixture')), \
                    patch.object(matrix, 'wsl_sample', side_effect=lambda *args: result()), \
                    patch.object(matrix, 'run_chrix_single_boot', side_effect=boot), \
                    patch.object(matrix, 'WslLiveSession', FakeWslLive), \
                    patch.object(matrix, 'ChrixLiveSession', FakeChrixLive):
                # One round cannot be passed off as persistent/io-steady evidence.
                self.assertEqual(matrix.main(args + ['--rounds', '1']), 1)
                report = json.loads(output.read_bytes())
                states = report['benchmarks'][0]['states']
                for mode in ('persistent', 'io-steady'):
                    self.assertEqual(states[mode]['status'], 'failed')
                    self.assertIn('at least 2', states[mode]['error'])
                self.assertFalse(report['benchmarks'][0]['passed'])
                self.assertFalse(report['allPassed'])
                self.assertEqual(len(FakeChrixLive.instances), 0)

                # A real failure in one repeated sample is retained, never retried or hidden.
                FakeChrixLive.fail_at = 3
                self.assertEqual(matrix.main(args + ['--profile', 'candidate']), 1)
                report = json.loads(output.read_bytes())
                states = report['benchmarks'][0]['states']
                for mode in ('persistent', 'io-steady'):
                    self.assertEqual(states[mode]['status'], 'failed')
                    self.assertEqual(states[mode]['statistics']['validPairs'], 9)
                    self.assertEqual(states[mode]['statistics']['invalidRounds'][0]['index'], 2)
                self.assertFalse(report['benchmarks'][0]['passed'])


if __name__ == '__main__':
    unittest.main()
