# SPDX-License-Identifier: GPL-2.0-or-later
"""Hermetic tests for tools/aot/formal/solver_cli.py, the optional Z3 CLI adapter.

No real z3 binary is required: a fake CLI written in Python is launched through
``[sys.executable, script]`` and driven by ``FAKE_Z3_*`` environment variables.
The tests assert that every unusable CLI behaviour (wrong version, non-zero
exit, extra stdout/stderr, unknown, wall clock timeout, unparseable answer) is
rejected instead of being accepted as a proof answer, and that SMT-LIB 2 is
delivered verbatim through stdin without any shell interpolation.

Run: python -B tests/aot/test_solver_cli.py
"""
import contextlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.aot.formal import solver_cli

SETTINGS = {'name': 'z3', 'version': '5.5.0', 'timeoutMs': 5000, 'randomSeed': 0}
SOLVE_ARGV = ['-in', '-smt2', '-t:5000', 'smt.random_seed=0']
SMT = '(set-logic QF_BV)\n(assert true)\n(check-sat)\n'

FAKE_SOLVER = r'''
import json, os, sys, time
args = sys.argv[1:]
log = os.environ.get('FAKE_Z3_LOG')
if log:
    with open(log, 'a', encoding='utf-8') as fh:
        fh.write(json.dumps(args) + '\n')
if '-version' in args:
    mode = os.environ.get('FAKE_Z3_VERSION', 'ok')
    if mode == 'hang':
        time.sleep(30)
    if mode == 'exit':
        sys.stderr.write('version boom\n')
        sys.exit(3)
    if mode == 'garbage':
        sys.stdout.write('Z3 5.5.0\n')
        sys.exit(0)
    if mode == 'wrong':
        sys.stdout.write('Z3 version 5.5.1 - 64 bit\n')
        sys.exit(0)
    if mode == 'old':
        sys.stdout.write('Z3 version 4.13.0 - 64 bit\n')
        sys.exit(0)
    if mode == 'suffix-junk':
        sys.stdout.write('Z3 version 5.5.0.1 - 64 bit\n')
        sys.exit(0)
    if mode == 'build-hash':
        sys.stdout.write('Z3 version 5.5.0 - 64 bit - build hashcode a73b5d76aeb833b3e5a7cc4be0d5d4a300994b6c\n')
        sys.exit(0)
    if mode == 'hash-junk':
        sys.stdout.write('Z3 version 5.5.0 - 64 bit - build hashcode zz\n')
        sys.exit(0)
    if mode == 'extra-line':
        sys.stdout.write('Z3 version 5.5.0 - 64 bit\nextra\n')
        sys.exit(0)
    if mode == 'stderr':
        sys.stdout.write('Z3 version 5.5.0 - 64 bit\n')
        sys.stderr.write('warning: version\n')
        sys.exit(0)
    if mode == 'empty':
        sys.exit(0)
    if mode == 'bad-utf8':
        sys.stdout.buffer.write(b'\xff\xfe\n')
        sys.exit(0)
    if mode == 'crlf':
        sys.stdout.buffer.write(b'Z3 version 5.5.0 - 64 bit\r\n')
        sys.exit(0)
    if mode == 'no-suffix':
        sys.stdout.write('Z3 version 5.5.0\n')
        sys.exit(0)
    sys.stdout.write('Z3 version 5.5.0 - 64 bit\n')
    sys.exit(0)
data = sys.stdin.buffer.read()
stdin_path = os.environ.get('FAKE_Z3_STDIN')
if stdin_path:
    with open(stdin_path, 'wb') as fh:
        fh.write(data)
mode = os.environ.get('FAKE_Z3_SOLVE', 'ok')
answer = os.environ.get('FAKE_Z3_ANSWER', 'sat')
if mode == 'exit':
    sys.stdout.write('sat\n')
    sys.stderr.write('solve boom\n')
    sys.exit(2)
if mode == 'exit-silent':
    sys.exit(4)
if mode == 'stderr':
    sys.stdout.write(answer + '\n')
    sys.stderr.write('warning: ignored\n')
    sys.exit(0)
if mode == 'stderr-only':
    sys.stderr.write('only stderr\n')
    sys.exit(0)
if mode == 'extra-line':
    sys.stdout.write(answer + '\nextra\n')
    sys.exit(0)
if mode == 'double':
    sys.stdout.write(answer + '\n' + answer + '\n')
    sys.exit(0)
if mode == 'model':
    sys.stdout.write('sat\n(model)\n')
    sys.exit(0)
if mode == 'unknown':
    sys.stdout.write('unknown\n')
    sys.exit(0)
if mode == 'garbage':
    sys.stdout.write('hello\n')
    sys.exit(0)
if mode == 'parse-error':
    sys.stdout.write('(error "line 1 column 5: unknown command")\n')
    sys.exit(0)
if mode == 'empty':
    sys.exit(0)
if mode == 'bad-utf8':
    sys.stdout.buffer.write(b'\xff\xfe\n')
    sys.exit(0)
if mode == 'trailing-space':
    sys.stdout.write(answer + ' \n')
    sys.exit(0)
if mode == 'success':
    sys.stdout.write('success\n')
    sys.exit(0)
if mode == 'crlf':
    sys.stdout.buffer.write((answer + '\r\n').encode())
    sys.exit(0)
if mode == 'no-newline':
    sys.stdout.write(answer)
    sys.exit(0)
if mode == 'sleep':
    time.sleep(30)
    sys.stdout.write(answer + '\n')
    sys.exit(0)
if mode == 'sleep-after-answer':
    sys.stdout.write(answer + '\n')
    sys.stdout.flush()
    time.sleep(30)
    sys.exit(0)
sys.stdout.write(answer + '\n')
sys.exit(0)
'''.lstrip()


class SolverCliTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.script = self.dir / 'fake & z3.py'
        self.script.write_text(FAKE_SOLVER, encoding='utf-8')
        self.argv_log = self.dir / 'argv.log'
        self.stdin_path = self.dir / 'stdin.bin'
        self.exe = [sys.executable, str(self.script)]

    @contextlib.contextmanager
    def env(self, version='ok', solve='ok', answer='sat'):
        values = {
            'FAKE_Z3_VERSION': version,
            'FAKE_Z3_SOLVE': solve,
            'FAKE_Z3_ANSWER': answer,
            'FAKE_Z3_LOG': str(self.argv_log),
            'FAKE_Z3_STDIN': str(self.stdin_path),
        }
        with patch.dict(os.environ, values):
            yield

    def solver(self, settings=SETTINGS, exe=None, **kwargs):
        return solver_cli.make_solver(self.exe if exe is None else exe, settings, **kwargs)

    def argv_logged(self):
        if not self.argv_log.exists():
            return []
        return [json.loads(line) for line in self.argv_log.read_text(encoding='utf-8').splitlines()]

    def reset_log(self):
        self.argv_log.unlink(missing_ok=True)
        self.stdin_path.unlink(missing_ok=True)

    def test_accepts_pinned_cli_and_returns_exact_answers(self):
        with self.env():
            solve = self.solver()
            self.assertEqual(solve(SMT), 'sat')
            self.assertEqual(self.stdin_path.read_bytes(), SMT.encode('utf-8'))
            second = '(set-logic QF_BV)\n(assert false)\n(check-sat)\n'
            self.assertEqual(solve(second), 'sat')
            self.assertEqual(self.stdin_path.read_bytes(), second.encode('utf-8'))
        with self.env(answer='unsat'):
            solve = self.solver()
            self.assertEqual(solve(SMT), 'unsat')
        self.assertEqual(self.argv_logged(),
                         [['-version'], SOLVE_ARGV, SOLVE_ARGV, ['-version'], SOLVE_ARGV])

    def test_version_probed_once_per_solver(self):
        with self.env():
            solve = self.solver()
            solve(SMT)
            solve(SMT)
        logged = self.argv_logged()
        self.assertEqual(logged.count(['-version']), 1)
        self.assertEqual(len(logged), 3)

    def test_accepts_banner_variants_without_extra_output(self):
        for mode in ('ok', 'no-suffix', 'crlf', 'build-hash'):
            with self.subTest(mode), self.env(version=mode):
                self.assertEqual(solver_cli.check_version(self.exe, SETTINGS), '5.5.0')

    def test_rejects_wrong_or_unclean_version_banner(self):
        cases = {
            'wrong': 'unpinned Z3 CLI version 5.5.1',
            'old': 'unpinned Z3 CLI version 4.13.0',
            'suffix-junk': 'unrecognized Z3 CLI version output',
            'hash-junk': 'unrecognized Z3 CLI version output',
            'extra-line': 'extra output',
            'stderr': 'extra stderr output',
            'exit': 'exited with code 3',
            'garbage': 'unrecognized Z3 CLI version output',
            'empty': 'produced no output',
            'bad-utf8': 'not valid UTF-8',
        }
        for mode, fragment in cases.items():
            with self.subTest(mode), self.env(version=mode):
                self.reset_log()
                with self.assertRaises(solver_cli.SolverCliError) as caught:
                    self.solver()
                self.assertIn(fragment, str(caught.exception))
                self.assertEqual(self.argv_logged(), [['-version']])

    def test_pinned_version_comes_from_settings(self):
        with self.env():
            with self.assertRaisesRegex(solver_cli.SolverCliError, r'need 5\.4\.0'):
                self.solver(dict(SETTINGS, version='5.4.0'))

    def test_rejects_unusable_solver_answers(self):
        cases = {
            'exit': 'exited with code 2',
            'exit-silent': 'exited with code 4',
            'stderr': 'extra stderr output',
            'stderr-only': 'extra stderr output',
            'extra-line': 'extra output',
            'double': 'extra output',
            'model': 'extra output',
            'unknown': 'returned unknown',
            'garbage': 'cannot parse',
            'parse-error': 'cannot parse',
            'empty': 'produced no output',
            'bad-utf8': 'not valid UTF-8',
            'trailing-space': 'cannot parse',
            'success': 'cannot parse',
        }
        for mode, fragment in cases.items():
            with self.subTest(mode), self.env(solve=mode):
                solve = self.solver()
                with self.assertRaises(solver_cli.SolverCliError) as caught:
                    solve(SMT)
                self.assertIn(fragment, str(caught.exception))

    def test_accepts_crlf_and_missing_trailing_newline(self):
        with self.env(solve='crlf'):
            self.assertEqual(self.solver()(SMT), 'sat')
        with self.env(solve='no-newline', answer='unsat'):
            self.assertEqual(self.solver()(SMT), 'unsat')

    def test_rejects_wall_clock_timeouts(self):
        fast = dict(SETTINGS, timeoutMs=100)
        with self.env(solve='sleep'):
            solve = self.solver(fast, grace_seconds=0.2)
            start = time.monotonic()
            with self.assertRaisesRegex(solver_cli.SolverCliError, 'timed out'):
                solve(SMT)
            self.assertLess(time.monotonic() - start, 5.0)
        with self.env(solve='sleep-after-answer'):
            solve = self.solver(fast, grace_seconds=0.2)
            with self.assertRaisesRegex(solver_cli.SolverCliError, 'timed out'):
                solve(SMT)
        with self.env(version='hang'):
            start = time.monotonic()
            with self.assertRaisesRegex(solver_cli.SolverCliError, 'timed out'):
                solver_cli.check_version(self.exe, SETTINGS, timeout_seconds=0.2)
            self.assertLess(time.monotonic() - start, 5.0)

    def test_rejects_bad_input_before_spawning(self):
        with self.env():
            solve = self.solver()
            self.reset_log()
            for bad in (None, b'(check-sat)\n', 42, '', '   \n\t', '(check-sat)\x00\n'):
                with self.subTest(repr(bad)):
                    with self.assertRaises(solver_cli.SolverCliError):
                        solve(bad)
            self.assertEqual(self.argv_logged(), [])
            self.assertFalse(self.stdin_path.exists())

    def test_smt2_goes_only_to_stdin_without_shell_expansion(self):
        marker = self.dir / 'shell-marker'
        text = ('(set-logic QF_BV)\n'
                f'; $(echo pwned > "{marker.as_posix()}") & echo hi | cat\n'
                '(assert true)\n(check-sat)\n')
        with self.env(answer='unsat'):
            solve = self.solver()
            self.assertEqual(solve(text), 'unsat')
        self.assertEqual(self.stdin_path.read_bytes(), text.encode('utf-8'))
        self.assertFalse(marker.exists())
        for argv in self.argv_logged():
            self.assertIn(argv, (['-version'], SOLVE_ARGV))

    def test_appends_missing_trailing_newline(self):
        with self.env():
            self.assertEqual(self.solver()('(check-sat)'), 'sat')
        self.assertEqual(self.stdin_path.read_bytes(), b'(check-sat)\n')

    def test_settings_control_arguments_and_are_snapshotted(self):
        custom = {'name': 'z3', 'version': '5.5.0', 'timeoutMs': 1234, 'randomSeed': 7}
        with self.env():
            solve = self.solver(custom)
            custom['timeoutMs'] = 9999
            custom['randomSeed'] = 99
            solve(SMT)
            solve(SMT)
        self.assertEqual(self.argv_logged(),
                         [['-version'], ['-in', '-smt2', '-t:1234', 'smt.random_seed=7'],
                          ['-in', '-smt2', '-t:1234', 'smt.random_seed=7']])

    def test_rejects_invalid_settings_and_commands(self):
        bad_settings = [
            None, [], 'z3',
            {'name': 'z3'},
            dict(SETTINGS, name='cvc5'),
            dict(SETTINGS, version='latest'),
            dict(SETTINGS, version=5.5),
            dict(SETTINGS, timeoutMs=0),
            dict(SETTINGS, timeoutMs=True),
            dict(SETTINGS, timeoutMs=5.5),
            dict(SETTINGS, randomSeed='0'),
            dict(SETTINGS, randomSeed=False),
            dict(SETTINGS, extra=1),
        ]
        with self.env():
            for bad in bad_settings:
                with self.subTest(settings=bad):
                    with self.assertRaises(solver_cli.SolverCliError):
                        self.solver(bad)
            for bad_exe in ('z3-missing-xyz', '', [], [''], [sys.executable, ''], 42, b'z3',
                            str(self.dir / 'nope.exe')):
                with self.subTest(exe=bad_exe):
                    with self.assertRaises(solver_cli.SolverCliError):
                        self.solver(exe=bad_exe)
            for bad_grace in (0, -1, float('nan'), float('inf'), True, '2'):
                with self.subTest(grace=bad_grace):
                    with self.assertRaises(solver_cli.SolverCliError):
                        self.solver(grace_seconds=bad_grace)
            for bad_probe in (0, -1, float('inf'), False):
                with self.subTest(probe=bad_probe):
                    with self.assertRaises(solver_cli.SolverCliError):
                        self.solver(probe_seconds=bad_probe)
            self.assertEqual(self.argv_logged(), [])

    def test_error_names_are_manifest_safe(self):
        error = solver_cli.SolverCliError('bad')
        self.assertIsInstance(error, RuntimeError)
        self.assertRegex(f'{type(error).__name__}: {error}', r'^[A-Za-z_][A-Za-z0-9_]*: ')
        self.assertEqual(solver_cli.DEFAULT_SETTINGS, SETTINGS)

    def test_runner_solver_for_delegates_to_the_pinned_adapter(self):
        from tools.aot.formal import run
        self.assertEqual(run.SOLVER, SETTINGS)
        with self.env(version='wrong'):
            with self.assertRaisesRegex(solver_cli.SolverCliError,
                                        r'unpinned Z3 CLI version 5\.5\.1'):
                run.solver_for(self.exe)
        with self.env(version='ok', answer='unsat'):
            self.assertEqual(run.solver_for(self.exe)(SMT), 'unsat')
        with self.env(version='ok', answer='sat'):
            self.assertEqual(run.solver_for(self.exe)(SMT), 'sat')
        with patch.object(run.solver_cli, 'make_solver', return_value='sentinel') as factory:
            self.assertEqual(run.solver_for(r'C:\tools\z3.exe'), 'sentinel')
        factory.assert_called_once_with(r'C:\tools\z3.exe', SETTINGS)
        with patch.object(run.shutil, 'which', return_value=r'C:\bin\z3.exe'), \
                patch.object(run.solver_cli, 'make_solver', return_value='sentinel') as factory:
            self.assertEqual(run.solver_for('auto'), 'sentinel')
        factory.assert_called_once_with('z3', SETTINGS)


if __name__ == '__main__':
    unittest.main()
