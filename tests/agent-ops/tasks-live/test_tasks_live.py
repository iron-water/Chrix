# SPDX-License-Identifier: GPL-2.0-or-later
"""Fast checks for tests/agent-ops/tasks-live (no long real run).

The real end-to-end run is ``run_live.py`` (see README.md).  These tests only
cover the fixture oracle, the adapter CLI contract and the generated three-group
config; they skip when the sibling scorer or the built CLI is unavailable.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import adapter as live  # noqa: E402
import make_config  # noqa: E402

FIXTURE = HERE / 'fixture' / 'scenarios.json'


def _scorer():
    return make_config.find_scorer()


def _cli():
    path = make_config.default_cli()
    return path if path.is_file() else None


class ExpectedOutputTests(unittest.TestCase):
    def test_expected_output_is_deterministic_and_matches_the_fixture(self):
        fx = live.load_fixture(FIXTURE)
        for case in live.CASES:
            out = live.expected_output(fx, case)
            self.assertEqual(live.canonical_json(out), live.canonical_json(live.expected_output(fx, case)))
            self.assertRegex(live.expected_output_sha256(fx, case), r'^[0-9a-f]{64}$')
        orders = live.expected_output(fx, 'orders-compare')
        self.assertEqual(orders['eligible'], ['S1'])
        self.assertEqual(orders['trials'][0]['observed'], [100, 75])
        self.assertEqual(orders['trials'][1]['observed'], [None, 75])
        self.assertEqual(orders['artifact']['sha256'], live.sha256_text(fx['sources']['S1']))
        self.assertEqual(orders['artifact']['baseSha256'], live.sha256_text(fx['sources']['S0']))
        self.assertEqual(orders['negativeControls']['backfill'],
                         {'baseline': 'notReproduced', 'capture': 'notReproduced'})
        self.assertEqual(orders['negativeControls']['swapped']['eligible'], ['S2'])
        self.assertEqual(orders['negativeControls']['swapped']['firstSourceDigest'],
                         live.sha256_text(fx['sources']['S1']))
        handover = live.expected_output(fx, 'handover')
        self.assertEqual(handover['leaseEpoch'], 2)
        self.assertEqual(handover['oldToken'], 'accessDenied')
        self.assertEqual(handover['staleLease'], 'leaseChanged')

    def test_fixture_classes_match_scenarios(self):
        fx = live.load_fixture(FIXTURE)
        for case in live.CASES:
            self.assertEqual(fx['scenarios'][case]['class'], live.CASE_CLASSES[case])
            self.assertEqual(fx['scenarios'][case]['expectVerdict'], 'pass')

    def test_bad_fixture_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / 'bad.json'
            bad.write_text('{"schema": 1}', encoding='utf-8')
            with self.assertRaises(live.AdapterFailure):
                live.load_fixture(bad)


class AdapterCliTests(unittest.TestCase):
    def test_docker_groups_are_refused_by_the_adapter(self):
        proc = subprocess.run(
            [sys.executable, '-B', str(HERE / 'adapter.py'), '--group', 'docker-regular',
             '--case', 'orders-compare', '--class', 'failure-to-deliverable-patch',
             '--input', str(FIXTURE), '--round', '0'],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(proc.stdout.strip(), '')
        self.assertIn('no Docker Sandboxes adapter', proc.stderr)

    def test_version_probe(self):
        proc = subprocess.run([sys.executable, '-B', str(HERE / 'adapter.py'), '--version'],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), live.VERSION_TEXT)


class ConfigTests(unittest.TestCase):
    @unittest.skipUnless(_scorer() is not None, 'paired_bench.py not found next to tasks-live')
    def test_three_group_config_normalizes_and_never_marks_docker_ready(self):
        scorer = make_config.load_scorer(_scorer())
        cli = _cli()
        if cli is None:
            self.skipTest('chrix-tasks.dll not built')
        with tempfile.TemporaryDirectory(prefix='tasks-live-test-') as tmp:
            out = Path(tmp) / 'config.json'
            cfg = make_config.build_config(out_path=out, runtime='host-fixture', pairs=1, min_pairs=1,
                                           cli_path=cli, audit_dir=Path(tmp) / 'audit')
            normalized = scorer.normalize_config(cfg)
            self.assertEqual([g['id'] for g in normalized['groups']],
                             ['docker-regular', 'docker-task', 'chrix-rebuild'])
            self.assertEqual(normalized['baseline'], 'docker-regular')
            self.assertEqual(normalized['requiredClasses'],
                             ['failure-to-deliverable-patch', 'disconnect-to-first-diagnosis'])
            fx = live.load_fixture(FIXTURE)
            for case in cfg['cases']:
                self.assertEqual(case['expect']['outputSha256'], live.expected_output_sha256(fx, case['id']))
            self.assertEqual(cfg['input']['sha256'], scorer.hash_path(FIXTURE))
            probe = scorer.probe_bench(normalized, Path(tmp))
            self.assertEqual(probe['groups']['chrix-rebuild']['status'], 'ready')
            self.assertTrue(probe['input']['pinMatched'])
            self.assertEqual(probe['frontend']['status'], 'ready')
            self.assertEqual(probe['host']['status'], 'ready')
            for gid in ('docker-regular', 'docker-task'):
                self.assertNotEqual(probe['groups'][gid]['status'], 'ready')
                self.assertIn(probe['groups'][gid]['status'], ('missing', 'blocked'))
            if shutil.which('docker') is None:
                self.assertEqual(probe['groups']['docker-regular']['status'], 'missing')
                self.assertEqual(probe['groups']['docker-regular']['reason'], 'command_not_found: docker')
                self.assertEqual(sorted(probe['missing']), ['docker-regular', 'docker-task'])

    def test_fixture_hash_matches_scorer(self):
        if _scorer() is None:
            self.skipTest('paired_bench.py not found next to tasks-live')
        scorer = make_config.load_scorer(_scorer())
        self.assertEqual(make_config.hash_path(FIXTURE), scorer.hash_path(FIXTURE))


if __name__ == '__main__':
    unittest.main(verbosity=2)
