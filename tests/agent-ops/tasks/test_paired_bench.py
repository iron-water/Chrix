# SPDX-License-Identifier: GPL-2.0-or-later
"""Unit and CLI checks for the paired benchmark harness (P0-08 / P4-01 / P4-03).

Everything stays local: a synthetic adapter script runs on the host, no Docker,
no guest, no network and no installation is involved.
"""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('agent_ops_tasks_paired_bench', HERE / 'paired_bench.py')
pb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pb)

CLI = HERE / 'paired_bench.py'

ADAPTER_SOURCE = r'''
import json, pathlib, sys, time

HERE = pathlib.Path(__file__).resolve().parent
LOG = HERE / 'runs.log'

def main():
    args = sys.argv[1:]
    if args and args[0] == 'version':
        print((args[1] if len(args) > 1 else 'frontend') + '-1.0')
        return 0
    kv = {}
    i = 0
    while i < len(args):
        if args[i].startswith('--') and i + 1 < len(args):
            kv[args[i][2:]] = args[i + 1]
            i += 2
        else:
            i += 1
    with LOG.open('a', encoding='utf-8') as fh:
        fh.write('|'.join([kv.get('group', ''), kv.get('case', ''), kv.get('round', '')]) + '\n')
    behavior = json.loads((HERE / 'behavior.json').read_text(encoding='utf-8'))
    group = kv.get('group', '')
    case = kv.get('case', '')
    rnd = kv.get('round', '')
    overrides = behavior.get('overrides', {})
    spec = dict(behavior.get('default', {}))
    spec.update(behavior.get('groups', {}).get(group, {}))
    spec.update(overrides.get(group + '|' + case + '|' + rnd, {}))
    spec.update(overrides.get(group + '|' + case, {}))
    if spec.get('sleep'):
        time.sleep(float(spec['sleep']))
    if spec.get('mutate_input'):
        p = pathlib.Path(kv.get('input', '.')) / 'data.txt'
        p.write_text('mutated', encoding='utf-8')
    if spec.get('raw_stdout') is not None:
        sys.stdout.write(spec['raw_stdout'])
        return 0
    if spec.get('exit'):
        return int(spec['exit'])
    result = {
        'verdict': spec.get('verdict', 'pass'),
        'verified': spec.get('verified', True),
        'violations': spec.get('violations', {'falseAccept': 0, 'unauthorized': 0, 'duplicateSend': 0}),
        'metrics': spec.get('metrics', {
            'toolCalls': 10, 'modelVisibleBytes': 1000, 'internalExecutions': 5,
            'cpuMs': 20.0, 'peakRssBytes': 1000000,
        }),
    }
    if 'output' in spec:
        result['output'] = spec['output']
    sys.stdout.write(json.dumps(result))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
'''


def write_behavior(tmp: Path, behavior: dict):
    (tmp / 'behavior.json').write_text(json.dumps(behavior), encoding='utf-8')


PASSING_BEHAVIOR = {
    'default': {},
    'groups': {
        'docker-regular': {'metrics': {'toolCalls': 10, 'modelVisibleBytes': 1000,
                                       'internalExecutions': 5, 'cpuMs': 20.0,
                                       'peakRssBytes': 1000000}},
        'docker-task': {'metrics': {'toolCalls': 8, 'modelVisibleBytes': 900,
                                    'internalExecutions': 5, 'cpuMs': 18.0,
                                    'peakRssBytes': 1000000}},
        'chrix-rebuild': {'metrics': {'toolCalls': 4, 'modelVisibleBytes': 400,
                                      'internalExecutions': 3, 'cpuMs': 9.0,
                                      'peakRssBytes': 900000}},
        'chrix-fork': {'metrics': {'toolCalls': 3, 'modelVisibleBytes': 350,
                                   'internalExecutions': 2, 'cpuMs': 8.0,
                                   'peakRssBytes': 900000}},
    },
    'overrides': {},
}


def make_workspace(tmp: Path):
    fixture = tmp / 'fixture'
    fixture.mkdir()
    (fixture / 'data.txt').write_text('original\n', encoding='utf-8')
    (tmp / 'adapter.py').write_text(ADAPTER_SOURCE, encoding='utf-8')
    write_behavior(tmp, copy.deepcopy(PASSING_BEHAVIOR))
    return fixture


def default_groups(docker_missing=False, optional_fork=False, permissions=None, sbx=None):
    perms = permissions or {
        'docker-regular': ['network:policy', 'host-write:approval', 'secret:proxy'],
        'docker-task': ['network:policy', 'host-write:approval', 'secret:proxy', 'task:adapter'],
        'chrix-rebuild': ['network:policy', 'host-write:ask', 'secret:proxy'],
        'chrix-fork': ['network:policy', 'host-write:ask', 'secret:proxy'],
    }
    def group(gid, optional=False):
        if docker_missing and gid in ('docker-regular', 'docker-task'):
            version_argv = ['chrix-test-no-such-docker-binary', 'sandbox', 'version']
            argv = ['chrix-test-no-such-docker-binary', 'sandbox', 'run']
            pin = 'docker-1.0'
        else:
            version_argv = [sys.executable, '-B', 'adapter.py', 'version', gid]
            argv = [sys.executable, '-B', 'adapter.py', 'run',
                    '--group', '{group}', '--case', '{case}',
                    '--input', '{input}', '--round', '{round}']
            pin = f'{gid}-1.0'
        return {
            'id': gid,
            'environment': 'simulated',
            'mode': 'local',
            'argv': argv,
            'versionArgv': version_argv,
            'versionPin': pin,
            'permissions': perms[gid],
            'sbx': (sbx or {}).get(gid),
            'optional': optional,
        }
    groups = [group('docker-regular'), group('docker-task'), group('chrix-rebuild')]
    if optional_fork:
        groups.append(group('chrix-fork', optional=True))
    return groups


def base_config(tmp: Path, *, pairs=2, min_pairs=2, cases=None, groups=None, mode='local',
                required_classes=None, host=None, frontend_pin='frontend-1.0',
                input_pin=None, input_path='fixture', savings_target=0.5, warmup=0):
    if input_pin is None:
        input_pin = pb.hash_path(tmp / 'fixture')
    if cases is None:
        cases = [{'id': 'new-project', 'class': 'new-project-to-preview',
                  'action': 'scaffold project and fetch preview',
                  'expect': {'verdict': 'pass'}}]
    if required_classes is None:
        required_classes = sorted({c['class'] for c in cases})
    if groups is None:
        groups = default_groups()
    cfg = {
        'schema': 1,
        'id': 'test-bench',
        'mode': mode,
        'pairs': pairs,
        'minPairs': min_pairs,
        'warmup': warmup,
        'timeoutSeconds': 10,
        'baseline': 'docker-regular',
        'savingsTarget': savings_target,
        'requiredClasses': required_classes,
        'frontend': {
            'id': 'agent-task',
            'versionArgv': [sys.executable, '-B', 'adapter.py', 'version', 'frontend'],
            'versionPin': frontend_pin,
        },
        'input': {'path': input_path, 'sha256': input_pin},
        'groups': groups,
        'cases': cases,
    }
    if host is not None:
        cfg['host'] = host
    return cfg


def run_cli(tmp: Path, cfg: dict, *, out='report.json', extra=None, name='config.json'):
    cfg_path = tmp / name
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding='utf-8')
    out_path = tmp / out
    cmd = [sys.executable, '-B', str(CLI), 'run', '--config', str(cfg_path), '--out', str(out_path)]
    if extra:
        cmd.extend(extra)
    proc = subprocess.run(cmd, cwd=str(tmp), capture_output=True, text=True, timeout=180)
    report = json.loads(out_path.read_text(encoding='utf-8')) if out_path.exists() else None
    return proc, report, out_path


def run_probe(tmp: Path, cfg: dict, name='config.json'):
    cfg_path = tmp / name
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding='utf-8')
    proc = subprocess.run([sys.executable, '-B', str(CLI), 'probe', '--config', str(cfg_path)],
                          cwd=str(tmp), capture_output=True, text=True, timeout=60)
    payload = json.loads(proc.stdout) if proc.stdout.strip() else None
    return proc, payload


def make_row(**kw):
    verdict = kw.get('verdict', 'pass')
    return {
        'sequence': kw.get('sequence', 1),
        'round': kw.get('round', 0),
        'warmup': kw.get('warmup', False),
        'position': 0,
        'order': ['docker-regular'],
        'group': kw.get('group', 'docker-regular'),
        'environment': 'simulated',
        'case': kw.get('case', 'c'),
        'class': kw.get('class', 'new-project-to-preview'),
        'action': 'a',
        'argv': [],
        'status': 'ok' if kw.get('valid', True) else 'failed',
        'valid': kw.get('valid', True),
        'failureClass': kw.get('failureClass', 'ok'),
        'error': kw.get('error'),
        'wallMs': kw.get('wallMs', 1.0),
        'verdict': verdict,
        'verdictExpected': kw.get('verdictExpected', 'pass'),
        'verdictMatch': kw.get('verdictMatch', True),
        'unknown': verdict == 'unknown',
        'verified': kw.get('verified', True),
        'violations': kw.get('violations', {'falseAccept': 0, 'unauthorized': 0, 'duplicateSend': 0}),
        'metrics': kw.get('metrics', {}),
        'metricsMissing': [],
        'metricsInvalid': [],
        'oracle': None,
        'exitCode': 0,
        'raw': {},
    }


class SchemaAndStatsTests(unittest.TestCase):
    def test_schema_payload_has_contract_shapes(self):
        proc = subprocess.run([sys.executable, '-B', str(CLI), 'schema'],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload['classes'], list(pb.CLASSES))
        self.assertEqual(payload['groups'], list(pb.GROUP_IDS))
        self.assertEqual(payload['environments'], list(pb.ENVIRONMENTS))
        self.assertIn('{case}', payload['placeholders'])
        self.assertEqual(payload['adapterResult']['verdict'], 'pass')
        self.assertIn('violations', payload['adapterResult'])
        self.assertIn('metrics', payload['adapterResult'])
        example = payload['configExample']
        self.assertEqual(set(example['requiredClasses']), set(pb.CLASSES))
        self.assertEqual({g['id'] for g in example['groups']}, set(pb.GROUP_IDS))
        self.assertTrue(any(g.get('optional') for g in example['groups'] if g['id'] == 'chrix-fork'))
        self.assertIn('reportSkeleton', payload)

    def test_stats_for_p50_p95_and_missing_values(self):
        self.assertEqual(pb.stats_for([]), {'p50': None, 'p95': None, 'n': 0})
        stats = pb.stats_for([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertEqual(stats['p50'], 5.5)
        self.assertEqual(stats['p95'], 10.0)
        self.assertEqual(stats['n'], 10)
        self.assertEqual(pb.stats_for([None, 3, None])['p50'], 3.0)
        self.assertEqual(pb.stats_for([None, 3, None])['n'], 1)

    def test_plan_rounds_alternates_groups_and_cases(self):
        rounds = pb.plan_rounds(['a', 'b', 'c', 'd'], ['x', 'y'], 2, 1)
        self.assertEqual(len(rounds), 3)
        self.assertTrue(rounds[0]['warmup'])
        self.assertEqual(rounds[0]['order'], ['a', 'b', 'c', 'd'])
        self.assertEqual(rounds[0]['cases'], ['x', 'y'])
        self.assertEqual(rounds[1]['order'], ['d', 'c', 'b', 'a'])
        self.assertEqual(rounds[1]['cases'], ['y', 'x'])
        self.assertEqual(rounds[2]['order'], ['a', 'b', 'c', 'd'])
        self.assertFalse(rounds[2]['warmup'])

    def test_group_class_summary_keeps_missing_metrics_missing(self):
        rows = [
            make_row(sequence=1, metrics={'toolCalls': 10, 'modelVisibleBytes': 500}),
            make_row(sequence=2, metrics={'toolCalls': 20}),
            make_row(sequence=3, valid=False, failureClass='timeout', error='timeout after 1s', wallMs=1.2,
                     metrics={}, verdict=None),
        ]
        summary = pb.summarize_group_class(rows, 'docker-regular', 'new-project-to-preview',
                                           ['toolCalls', 'modelVisibleBytes', 'cpuMs'], 'ready')
        self.assertEqual(summary['attempts'], 3)
        self.assertEqual(summary['valid'], 2)
        self.assertEqual(summary['failed'], 1)
        self.assertEqual(summary['failures'], {'timeout': 1})
        self.assertEqual(summary['correctRate'], 1.0)
        self.assertEqual(summary['unknownRate'], 0.0)
        self.assertEqual(summary['metrics']['toolCalls'], {'p50': 15.0, 'p95': 20.0, 'n': 2, 'missing': 0})
        self.assertEqual(summary['metrics']['modelVisibleBytes']['n'], 1)
        self.assertEqual(summary['metrics']['modelVisibleBytes']['missing'], 1)
        self.assertIsNone(summary['metrics']['cpuMs']['p50'])
        self.assertEqual(summary['metrics']['cpuMs']['n'], 0)
        self.assertEqual(summary['metrics']['cpuMs']['missing'], 2)


class MissingAndRejectionTests(unittest.TestCase):
    def test_missing_docker_is_reported_not_zero_filled(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            cfg = base_config(tmp, groups=default_groups(docker_missing=True))
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertFalse(report['passed'])
            self.assertEqual(report['groups']['docker-regular']['status'], 'missing')
            self.assertEqual(report['groups']['docker-regular']['reason'],
                             'command_not_found: chrix-test-no-such-docker-binary')
            self.assertEqual(report['groups']['docker-task']['status'], 'missing')
            self.assertEqual(report['groups']['chrix-rebuild']['status'], 'ready')
            self.assertEqual(report['summary']['missingGroups'], ['docker-regular', 'docker-task'])
            self.assertEqual(report['summary']['rows'], 2)
            self.assertTrue(all(r['group'] == 'chrix-rebuild' for r in report['rows']))
            cls = report['classes']['new-project-to-preview']
            missing = cls['groups']['docker-regular']
            self.assertEqual(missing['status'], 'missing')
            self.assertEqual(missing['attempts'], 0)
            self.assertIsNone(missing['wallMs']['p50'])
            self.assertIsNone(missing['wallMs']['p95'])
            self.assertEqual(missing['wallMs']['n'], 0)
            for block in missing['metrics'].values():
                self.assertIsNone(block['p50'])
                self.assertIsNone(block['p95'])
                self.assertEqual(block['n'], 0)
            comp = cls['comparisons']['chrix-rebuild_vs_docker-regular']
            self.assertEqual(comp['status'], 'missing')
            self.assertIsNone(comp['savings'])
            self.assertIsNone(comp['targetMet'])
            self.assertEqual(report['summary']['zeroDenominator'], [])
            self.assertEqual(pb.validate_report(report), [])

    def test_probe_reports_missing_docker_and_ready_state(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            missing_cfg = base_config(tmp, groups=default_groups(docker_missing=True))
            proc, payload = run_probe(tmp, missing_cfg)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertFalse(payload['ready'])
            self.assertEqual(payload['missing'], ['docker-regular', 'docker-task'])
            self.assertEqual(payload['blocked'], [])
            self.assertIn('command_not_found', payload['groups']['docker-regular']['reason'])
            self.assertTrue(payload['input']['pinMatched'])
            self.assertEqual(payload['frontend']['status'], 'ready')

            ready_cfg = base_config(tmp)
            proc, payload = run_probe(tmp, ready_cfg)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(payload['ready'])
            self.assertEqual(payload['missing'], [])
            self.assertFalse((tmp / 'runs.log').exists())

    def test_frontend_pin_mismatch_rejects_before_adapters_run(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            cfg = base_config(tmp, frontend_pin='wrong-frontend-version')
            proc, report, out_path = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 2)
            self.assertIn('frontend', proc.stderr.lower())
            self.assertFalse(out_path.exists())
            self.assertFalse((tmp / 'runs.log').exists())

    def test_input_pin_mismatch_rejects_before_adapters_run(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            cfg = base_config(tmp, input_pin='0' * 64)
            proc, report, out_path = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 2)
            self.assertIn('input sha256 mismatch', proc.stderr)
            self.assertFalse(out_path.exists())
            self.assertFalse((tmp / 'runs.log').exists())

    def test_host_pin_mismatch_rejects_run(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            host = {'id': 'devbox',
                    'versionArgv': [sys.executable, '-B', 'adapter.py', 'version', 'host'],
                    'versionPin': 'host-999.0'}
            cfg = base_config(tmp, host=host)
            proc, report, out_path = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 2)
            self.assertIn('host', proc.stderr.lower())
            self.assertFalse(out_path.exists())
            self.assertFalse((tmp / 'runs.log').exists())

    def test_config_validation_rejects_unknown_and_unsafe_fields(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            good = base_config(tmp)

            def broken(mutator):
                cfg = copy.deepcopy(good)
                mutator(cfg)
                with self.assertRaises(pb.ConfigError):
                    pb.normalize_config(cfg)

            broken(lambda c: c['groups'][0].pop('environment'))
            broken(lambda c: c['groups'][0].__setitem__('environment', 'container'))
            broken(lambda c: c['groups'][0].__setitem__('mode', 'cloud'))
            broken(lambda c: c['groups'][0].__setitem__('apiMode', 'cloud'))
            def same_probe_different_pin(c):
                c['groups'][1]['versionArgv'] = list(c['groups'][0]['versionArgv'])
                c['groups'][1]['versionPin'] = 'docker-task-2.0'
            broken(same_probe_different_pin)
            broken(lambda c: c['groups'][0].__setitem__('id', 'wsl2'))
            broken(lambda c: c['groups'].pop(0))
            broken(lambda c: c['input'].__setitem__('path', 'https://example.com/fixture'))
            broken(lambda c: c['input'].__setitem__('sha256', 'not-a-pin'))
            broken(lambda c: c['cases'][0]['expect'].__setitem__('verdict', 'maybe'))
            broken(lambda c: c['cases'][0].__setitem__('class', 'unknown-class'))
            broken(lambda c: c['frontend'].pop('versionPin'))
            broken(lambda c: c.__setitem__('mode', ''))
            broken(lambda c: c.__setitem__('pairs', 0))
            normalized = pb.normalize_config(good)
            self.assertEqual(normalized['mode'], 'local')
            self.assertEqual(normalized['minPairs'], 2)
            same_probe = copy.deepcopy(good)
            same_probe['groups'][1]['versionArgv'] = list(same_probe['groups'][0]['versionArgv'])
            same_probe['groups'][1]['versionPin'] = same_probe['groups'][0]['versionPin']
            normalized_same = pb.normalize_config(same_probe)
            self.assertEqual(normalized_same['groups'][1]['versionArgv'], normalized_same['groups'][0]['versionArgv'])


class PairedRunTests(unittest.TestCase):
    def test_full_five_class_four_group_run_passes_and_interleaves(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            write_behavior(tmp, {
                'default': {},
                'groups': {
                    'docker-regular': {'metrics': {'toolCalls': 10, 'modelVisibleBytes': 1000,
                                                   'internalExecutions': 5, 'cpuMs': 20.0,
                                                   'peakRssBytes': 1000000}},
                    'docker-task': {'metrics': {'toolCalls': 8, 'modelVisibleBytes': 900,
                                                'internalExecutions': 5, 'cpuMs': 18.0,
                                                'peakRssBytes': 1000000}},
                    'chrix-rebuild': {'metrics': {'toolCalls': 4, 'modelVisibleBytes': 400,
                                                  'internalExecutions': 3, 'cpuMs': 9.0,
                                                  'peakRssBytes': 900000}},
                    'chrix-fork': {'metrics': {'toolCalls': 3, 'modelVisibleBytes': 350,
                                               'internalExecutions': 2, 'cpuMs': 8.0,
                                               'peakRssBytes': 900000}},
                },
                'overrides': {},
            })
            cases = [
                {'id': 'new-project', 'class': 'new-project-to-preview',
                 'action': 'scaffold, start service, fetch preview', 'expect': {'verdict': 'pass'}},
                {'id': 'failure-patch', 'class': 'failure-to-deliverable-patch',
                 'action': 'reproduce failure, patch, verify standalone', 'expect': {'verdict': 'pass'}},
                {'id': 'disconnect', 'class': 'disconnect-to-first-diagnosis',
                 'action': 'reconnect and produce first evidence-backed diagnosis', 'expect': {'verdict': 'pass'}},
                {'id': 'switch-npm', 'class': 'switch-10k-npm98',
                 'action': 'switch 10k-file state and install 98 packages', 'expect': {'verdict': 'pass'}},
                {'id': 'db-egress', 'class': 'database-managed-egress',
                 'action': 'database integration and one managed external effect', 'expect': {'verdict': 'pass'}},
            ]
            cfg = base_config(tmp, pairs=2, min_pairs=2, cases=cases,
                              groups=default_groups(optional_fork=True),
                              required_classes=list(pb.CLASSES))
            proc, report, out_path = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(report['passed'], report['gates'])
            self.assertEqual(report['summary']['rows'], 40)
            self.assertEqual(report['summary']['failed'], 0)
            self.assertEqual(report['summary']['warmup'], 0)
            self.assertEqual([r['round'] for r in report['rounds']], [0, 1])
            self.assertEqual(report['rounds'][0]['order'],
                             ['docker-regular', 'docker-task', 'chrix-rebuild', 'chrix-fork'])
            self.assertEqual(report['rounds'][1]['order'],
                             ['chrix-fork', 'chrix-rebuild', 'docker-task', 'docker-regular'])
            self.assertEqual(report['rounds'][0]['cases'], [c['id'] for c in cases])
            self.assertEqual(report['rounds'][1]['cases'], [c['id'] for c in reversed(cases)])
            rows = report['rows']
            self.assertEqual([r['sequence'] for r in rows], list(range(1, 41)))
            self.assertEqual([r['group'] for r in rows[:5]], ['docker-regular'] * 5)
            self.assertEqual([r['group'] for r in rows[5:10]], ['docker-task'] * 5)
            self.assertEqual([r['group'] for r in rows[20:25]], ['chrix-fork'] * 5)
            self.assertEqual([r['group'] for r in rows[35:40]], ['docker-regular'] * 5)
            self.assertTrue(all(r['environment'] == 'simulated' for r in rows))
            self.assertEqual(report['rounds'][1]['order'][0], rows[20]['group'])
            self.assertEqual(rows[20]['round'], 1)
            self.assertTrue(report['bench']['synthetic'])
            self.assertTrue(report['bench']['localOnly'])
            self.assertEqual(report['bench']['environmentKinds']['chrix-rebuild'], 'simulated')

            cls = report['classes']['new-project-to-preview']
            comp = cls['comparisons']['chrix-rebuild_vs_docker-regular']
            self.assertEqual(comp['status'], 'ok')
            self.assertEqual(comp['qualifying'], 2)
            self.assertEqual(comp['baselineP50'], 10.0)
            self.assertEqual(comp['candidateP50'], 4.0)
            self.assertAlmostEqual(comp['savings'], 0.6)
            self.assertTrue(comp['targetMet'])
            self.assertAlmostEqual(comp['pairedSavingsP50'], 0.6)
            task_comp = cls['comparisons']['docker-task_vs_docker-regular']
            self.assertAlmostEqual(task_comp['savings'], 0.2)
            self.assertFalse(task_comp['targetMet'])
            fork_comp = cls['comparisons']['chrix-fork_vs_docker-regular']
            self.assertAlmostEqual(fork_comp['savings'], 0.7)
            self.assertTrue(fork_comp['targetMet'])
            for cname, entry in report['classes'].items():
                self.assertTrue(all(v is True for v in entry['gates'].values()), (cname, entry['gates']))
            self.assertTrue(all(v is True for v in report['gates'].values()), report['gates'])
            self.assertEqual(report['summary']['misjudgments']['count'], 0)
            self.assertEqual(report['summary']['violations'],
                             {'falseAccept': 0, 'unauthorized': 0, 'duplicateSend': 0})
            metrics = report['summary']['metrics']['chrix-rebuild']
            self.assertEqual(metrics['toolCalls']['p50'], 4.0)
            self.assertEqual(metrics['toolCalls']['p95'], 4.0)
            self.assertEqual(metrics['modelVisibleBytes']['p50'], 400.0)
            self.assertEqual(metrics['internalExecutions']['p50'], 3.0)
            self.assertEqual(metrics['cpuMs']['p50'], 9.0)
            self.assertEqual(metrics['peakRssBytes']['p50'], 900000.0)
            diffs = report['conditions']['permissionDifferences']
            self.assertEqual(diffs['docker-task_vs_docker-regular']['onlyInCandidate'], ['task:adapter'])
            self.assertEqual(diffs['chrix-rebuild_vs_docker-regular']['onlyInBaseline'], ['host-write:approval'])
            self.assertEqual(diffs['chrix-rebuild_vs_docker-regular']['onlyInCandidate'], ['host-write:ask'])
            self.assertEqual(pb.validate_report(report), [])
            self.assertTrue(out_path.exists())

    def test_sbx_api_mode_and_permissions_are_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            sbx = {'docker-regular': {'cli': '0.12.0', 'api': 'local'},
                   'docker-task': {'cli': '0.12.0', 'api': 'local'}}
            cfg = base_config(tmp, groups=default_groups(sbx=sbx))
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(report['groups']['docker-regular']['sbx'], {'cli': '0.12.0', 'api': 'local'})
            self.assertEqual(report['groups']['docker-regular']['apiMode'], 'local')
            self.assertEqual(report['conditions']['mode'], 'local')
            self.assertEqual(report['conditions']['groups']['docker-regular']['apiMode'], 'local')
            self.assertEqual(report['conditions']['groups']['docker-regular']['sbx'],
                             {'cli': '0.12.0', 'api': 'local'})
            self.assertEqual(report['conditions']['groups']['chrix-rebuild']['sbx'], None)
            self.assertEqual(report['conditions']['groups']['docker-regular']['permissions'],
                             ['network:policy', 'host-write:approval', 'secret:proxy'])
            self.assertEqual(pb.validate_report(report), [])

    def test_warmup_rows_are_retained_but_excluded_from_stats(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            cfg = base_config(tmp, pairs=2, min_pairs=2, warmup=1)
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(report['summary']['rows'], 9)
            self.assertEqual(report['summary']['warmup'], 3)
            self.assertEqual(sum(1 for r in report['rows'] if r['warmup']), 3)
            self.assertTrue(report['rounds'][0]['warmup'])
            cls = report['classes']['new-project-to-preview']
            self.assertEqual(cls['groups']['chrix-rebuild']['attempts'], 2)
            self.assertEqual(cls['comparisons']['chrix-rebuild_vs_docker-regular']['qualifying'], 2)
            self.assertTrue(report['passed'])
            self.assertEqual(pb.validate_report(report), [])

    def test_misjudgment_and_false_accept_are_retained(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            write_behavior(tmp, {
                'default': {'verdict': 'fail'},
                'groups': {'chrix-rebuild': {
                    'verdict': 'pass',
                    'violations': {'falseAccept': 1, 'unauthorized': 0, 'duplicateSend': 0},
                }},
                'overrides': {},
            })
            cases = [{'id': 'patch-b', 'class': 'failure-to-deliverable-patch',
                      'action': 'apply wrong patch and verify', 'expect': {'verdict': 'fail'}}]
            cfg = base_config(tmp, cases=cases)
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(report['passed'])
            self.assertEqual(report['summary']['rows'], 6)
            self.assertEqual(report['summary']['failed'], 0)
            self.assertEqual(report['summary']['misjudgments']['count'], 2)
            kinds = {item['kind'] for item in report['summary']['misjudgments']['items']}
            self.assertEqual(kinds, {'false_accept'})
            self.assertEqual(report['summary']['violations']['falseAccept'], 2)
            cls = report['classes']['failure-to-deliverable-patch']
            cand = cls['groups']['chrix-rebuild']
            base = cls['groups']['docker-regular']
            self.assertEqual(cand['correctRate'], 0.0)
            self.assertEqual(base['correctRate'], 1.0)
            self.assertFalse(cls['gates']['correctnessNotLower'])
            self.assertFalse(cls['gates']['violationsZero'])
            self.assertFalse(cls['gates']['misjudgmentsZero'])
            comp = cls['comparisons']['chrix-rebuild_vs_docker-regular']
            self.assertEqual(comp['status'], 'no-qualifying-pairs')
            self.assertEqual(len(comp['notQualifyingPairs']), 2)
            self.assertIsNone(comp['savings'])
            self.assertIsNone(comp['targetMet'])
            self.assertEqual(len(report['rows']), 6)
            self.assertEqual(pb.validate_report(report), [])

    def test_failure_and_timeout_are_retained_without_zero_fill(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            write_behavior(tmp, {
                'default': {},
                'groups': {'chrix-rebuild': {'metrics': {'toolCalls': 4}}},
                'overrides': {
                    'chrix-rebuild|new-project|1': {'exit': 3},
                    'docker-task|new-project|0': {'sleep': 2.5},
                },
            })
            cfg = base_config(tmp, pairs=2, min_pairs=2, groups=default_groups())
            cfg['timeoutSeconds'] = 0.4
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(report['passed'])
            rows = report['rows']
            self.assertEqual(len(rows), 6)
            failed = [r for r in rows if not r['valid']]
            self.assertEqual(len(failed), 2)
            classes = sorted(r['failureClass'] for r in failed)
            self.assertEqual(classes, ['adapter_exit', 'timeout'])
            timeout_row = next(r for r in failed if r['failureClass'] == 'timeout')
            self.assertGreaterEqual(timeout_row['wallMs'], 0.3)
            self.assertTrue(timeout_row['error'])
            self.assertEqual(timeout_row['raw']['exitCode'], None)
            exit_row = next(r for r in failed if r['failureClass'] == 'adapter_exit')
            self.assertEqual(exit_row['raw']['exitCode'], 3)
            self.assertEqual(report['summary']['failures']['total'], 2)
            self.assertEqual(report['summary']['failures']['byFailureClass'],
                             {'adapter_exit': 1, 'timeout': 1})
            cls = report['classes']['new-project-to-preview']
            chrix = cls['groups']['chrix-rebuild']
            self.assertEqual(chrix['attempts'], 2)
            self.assertEqual(chrix['valid'], 1)
            self.assertEqual(chrix['failed'], 1)
            self.assertEqual(chrix['metrics']['toolCalls']['n'], 1)
            self.assertEqual(chrix['metrics']['toolCalls']['p50'], 4.0)
            comp = cls['comparisons']['chrix-rebuild_vs_docker-regular']
            self.assertEqual(comp['status'], 'insufficient')
            self.assertEqual(comp['qualifying'], 1)
            self.assertEqual(len(comp['invalidPairs']), 1)
            self.assertAlmostEqual(comp['savings'], 0.6)
            self.assertIsNone(comp['targetMet'])
            self.assertFalse(report['gates']['noFailures'])
            self.assertEqual(pb.validate_report(report), [])

    def test_version_mismatch_blocks_group(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            groups = default_groups()
            for g in groups:
                if g['id'] == 'chrix-rebuild':
                    g['versionPin'] = 'chrix-rebuild-999.0'
            cfg = base_config(tmp, groups=groups)
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(report['passed'])
            group = report['groups']['chrix-rebuild']
            self.assertEqual(group['status'], 'blocked')
            self.assertIn('version_mismatch', group['reason'])
            self.assertEqual(report['summary']['blockedGroups'], ['chrix-rebuild'])
            self.assertEqual(report['summary']['rows'], 4)
            self.assertTrue(all(r['group'] != 'chrix-rebuild' for r in report['rows']))
            comp = report['classes']['new-project-to-preview']['comparisons']['chrix-rebuild_vs_docker-regular']
            self.assertEqual(comp['status'], 'blocked')
            self.assertIsNone(comp['savings'])
            self.assertFalse(report['gates']['versionsPinned'])
            self.assertFalse(report['gates']['requiredGroupsReady'])
            self.assertEqual(pb.validate_report(report), [])

    def test_optional_fork_missing_does_not_fail_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            groups = default_groups(optional_fork=True)
            for g in groups:
                if g['id'] == 'chrix-fork':
                    g['versionArgv'] = ['chrix-test-no-such-fork-binary', '--version']
            cfg = base_config(tmp, groups=groups)
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(report['passed'])
            self.assertEqual(report['groups']['chrix-fork']['status'], 'missing')
            self.assertEqual(report['summary']['missingGroups'], ['chrix-fork'])
            comp = report['classes']['new-project-to-preview']['comparisons']['chrix-fork_vs_docker-regular']
            self.assertEqual(comp['status'], 'missing')
            self.assertEqual(pb.validate_report(report), [])

    def test_input_mutation_detected_after_run(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            write_behavior(tmp, {
                'default': {},
                'groups': {},
                'overrides': {'chrix-rebuild|new-project|0': {'mutate_input': True}},
            })
            cfg = base_config(tmp)
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(report['input']['stable'])
            self.assertNotEqual(report['input']['before'], report['input']['after'])
            self.assertFalse(report['gates']['inputPinned'])
            self.assertFalse(report['passed'])
            self.assertEqual(pb.validate_report(report), [])

    def test_zero_denominator_is_listed_separately(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            write_behavior(tmp, {
                'default': {},
                'groups': {
                    'docker-regular': {'metrics': {'toolCalls': 0}},
                    'docker-task': {'metrics': {'toolCalls': 0}},
                    'chrix-rebuild': {'metrics': {'toolCalls': 4}},
                },
                'overrides': {},
            })
            cfg = base_config(tmp, groups=default_groups())
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(report['passed'])
            cls = report['classes']['new-project-to-preview']
            comp = cls['comparisons']['chrix-rebuild_vs_docker-regular']
            self.assertEqual(comp['status'], 'zero-denominator')
            self.assertTrue(comp['zeroDenominator'])
            self.assertIsNone(comp['savings'])
            self.assertIsNone(comp['targetMet'])
            self.assertEqual(comp['baselineP50'], 0.0)
            self.assertEqual(comp['candidateP50'], 4.0)
            self.assertEqual(len(report['summary']['zeroDenominator']), 2)
            entry = next(z for z in report['summary']['zeroDenominator'] if z['candidate'] == 'chrix-rebuild')
            self.assertEqual(entry['baselineP50'], 0.0)
            self.assertIsNone(entry['savings'])
            self.assertIsNone(cls['gates']['savingsTargetMet'])
            self.assertIsNone(report['gates']['savingsTargetMet'])
            self.assertEqual(pb.validate_report(report), [])

    def test_unknown_verdict_raises_unknown_rate_gate(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            write_behavior(tmp, {
                'default': {},
                'groups': {'chrix-rebuild': {'verdict': 'unknown'}},
                'overrides': {},
            })
            cfg = base_config(tmp)
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 1)
            cls = report['classes']['new-project-to-preview']
            self.assertEqual(cls['groups']['chrix-rebuild']['unknownRate'], 1.0)
            self.assertEqual(cls['groups']['docker-regular']['unknownRate'], 0.0)
            self.assertFalse(cls['gates']['unknownNotHigher'])
            self.assertFalse(cls['gates']['correctnessNotLower'])
            self.assertFalse(report['gates']['unknownNotHigher'])
            self.assertEqual(report['summary']['misjudgments']['count'], 2)
            self.assertEqual({i['kind'] for i in report['summary']['misjudgments']['items']}, {'unknown'})
            self.assertEqual(pb.validate_report(report), [])

    def test_adapter_invalid_output_and_oracle_mismatch_are_retained(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            write_behavior(tmp, {
                'default': {},
                'groups': {},
                'overrides': {
                    'docker-task|new-project|0': {'raw_stdout': 'not json'},
                    'docker-task|new-project|1': {'raw_stdout': '{"verdict": "pass", "verified": true}'},
                },
            })
            cfg = base_config(tmp)
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 1)
            failed = [r for r in report['rows'] if not r['valid']]
            self.assertEqual(len(failed), 2)
            self.assertEqual({r['failureClass'] for r in failed}, {'adapter_output_invalid'})
            errors = ' '.join(r['error'] for r in failed)
            self.assertIn('JSON', errors)
            self.assertIn('violations', errors)
            self.assertEqual(report['summary']['failures']['byGroup'], {'docker-task': 2})
            self.assertEqual(pb.validate_report(report), [])

    def test_oracle_digest_match_and_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            good_output = 'preview ok\n'
            good_sha = pb.sha256_bytes(good_output.encode('utf-8'))
            write_behavior(tmp, {
                'default': {'output': good_output},
                'groups': {},
                'overrides': {'chrix-rebuild|new-project|1': {'output': 'wrong output\n'}},
            })
            cases = [{'id': 'new-project', 'class': 'new-project-to-preview',
                      'action': 'scaffold and fetch preview',
                      'expect': {'verdict': 'pass', 'outputSha256': good_sha}}]
            cfg = base_config(tmp, cases=cases)
            proc, report, _ = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 1)
            good = [r for r in report['rows'] if r['valid']]
            bad = [r for r in report['rows'] if not r['valid']]
            self.assertEqual(len(bad), 1)
            self.assertEqual(bad[0]['failureClass'], 'oracle_mismatch')
            self.assertFalse(bad[0]['oracle']['match'])
            self.assertTrue(all(r['oracle']['match'] for r in good))
            self.assertEqual(pb.validate_report(report), [])

    def test_validate_cli_accepts_report_and_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            make_workspace(tmp)
            cfg = base_config(tmp)
            proc, report, out_path = run_cli(tmp, cfg)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            good = subprocess.run([sys.executable, '-B', str(CLI), 'validate', '--report', str(out_path)],
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(good.returncode, 0, good.stdout)
            self.assertTrue(json.loads(good.stdout)['valid'])

            tampered = copy.deepcopy(report)
            tampered['classes']['new-project-to-preview']['groups']['docker-regular']['wallMs']['p50'] = 0
            tampered['classes']['new-project-to-preview']['groups']['docker-regular']['wallMs']['n'] = 0
            problems = pb.validate_report(tampered)
            self.assertTrue(any('zero fill' in p for p in problems), problems)

            tampered = copy.deepcopy(report)
            tampered['summary']['rows'] += 1
            self.assertTrue(any('summary.rows' in p for p in pb.validate_report(tampered)))

            tampered = copy.deepcopy(report)
            tampered['passed'] = False
            self.assertTrue(any('passed must equal' in p for p in pb.validate_report(tampered)))

            tampered_path = tmp / 'tampered.json'
            tampered_path.write_text(json.dumps(tampered), encoding='utf-8')
            bad = subprocess.run([sys.executable, '-B', str(CLI), 'validate', '--report', str(tampered_path)],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(bad.returncode, 2)
            self.assertFalse(json.loads(bad.stdout)['valid'])


if __name__ == '__main__':
    unittest.main()
