#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Low-cost real run of the tasks-live benchmark on the host fixture.

One command: generate the three-group config, probe it with the real scorer
(``tests/agent-ops/tasks/paired_bench.py``), run it (default ``--pairs 1`` so the
two scenarios run once each), validate the report and print a compact summary
with the counts, the honest missing-group list and the audit files.

The Docker Sandboxes groups stay ``missing`` on this host (no ``docker`` on
PATH); they are reported, never fabricated.  The harness therefore writes a
valid report with ``passed: false`` (``requiredGroupsReady`` /
``versionsPinned`` are false because the required Docker groups are missing).
This script exits ``0`` when the run was honest and the measured
``chrix-rebuild`` rows are all valid, correctly judged, verified and
violation-free; otherwise ``1``.

Usage::

    python -B tests/agent-ops/tasks-live/run_live.py \\
        --scorer tests/agent-ops/tasks/paired_bench.py \\
        --cli native/whp/worker/bin/Release/net11.0/chrix-tasks.dll \\
        --assets .work/whp-assets \\
        --out-dir runs/host-fixture --pairs 1
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import make_config  # noqa: E402  (same directory, stdlib only)

DOCKER_GROUPS = set(make_config.DOCKER_GROUPS)


def _run(argv, timeout):
    return subprocess.run(argv, capture_output=True, text=True, encoding='utf-8',
                          errors='replace', timeout=timeout)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Low-cost real run of tasks-live on host-fixture')
    parser.add_argument('--out-dir', dest='out_dir', default=None)
    parser.add_argument('--runtime', default='host-fixture', choices=('host-fixture', 'chrix-linux'))
    parser.add_argument('--pairs', type=int, default=1)
    parser.add_argument('--min-pairs', dest='min_pairs', type=int, default=None)
    parser.add_argument('--warmup', type=int, default=0)
    parser.add_argument('--timeout-seconds', dest='timeout_seconds', type=float, default=300.0)
    parser.add_argument('--savings-target', dest='savings_target', type=float, default=0.5)
    parser.add_argument('--fixture', default=None)
    parser.add_argument('--scorer', default=None)
    parser.add_argument('--cli', default=None)
    parser.add_argument('--assets', default=None)
    parser.add_argument('--contract', default=None)
    parser.add_argument('--python', dest='python_exe', default=None)
    args = parser.parse_args(argv)

    scorer = make_config.find_scorer(args.scorer)
    if scorer is None:
        print('run_live: paired_bench.py not found (pass --scorer)', file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir).resolve() if args.out_dir else (HERE / 'runs' / args.runtime)
    out_dir.mkdir(parents=True, exist_ok=True)
    config_path = out_dir / 'config.json'
    report_path = out_dir / 'report.json'
    audit_dir = out_dir / 'audit'

    try:
        cfg = make_config.build_config(
            out_path=config_path, runtime=args.runtime, pairs=args.pairs, min_pairs=args.min_pairs,
            warmup=args.warmup, timeout_seconds=args.timeout_seconds,
            savings_target=args.savings_target, fixture_path=args.fixture,
            cli_path=args.cli, assets_path=args.assets, audit_dir=audit_dir,
            python_exe=args.python_exe, contract_path=args.contract)
        make_config.load_scorer(scorer).normalize_config(cfg)
        make_config.write_config(cfg, config_path)
    except (make_config.ConfigBuildError, ValueError, OSError) as exc:
        print(f'run_live: {exc}', file=sys.stderr)
        return 2

    py = sys.executable
    probe_proc = _run([py, '-B', str(scorer), 'probe', '--config', str(config_path)], 120)
    try:
        probe = json.loads(probe_proc.stdout) if probe_proc.stdout.strip() else None
    except ValueError:
        probe = None
    if probe is None:
        print('run_live: probe did not return JSON: ' + probe_proc.stderr.strip()[:400], file=sys.stderr)
        return 2

    run_timeout = max(300, args.pairs * 2 * 60 + 60)
    run_proc = _run([py, '-B', str(scorer), 'run', '--config', str(config_path),
                     '--out', str(report_path)], run_timeout)
    if not report_path.is_file():
        print('run_live: scorer did not write a report: ' + (run_proc.stderr.strip()[:400]
                                                              or run_proc.stdout.strip()[:400]), file=sys.stderr)
        return 2
    report = json.loads(report_path.read_text(encoding='utf-8'))

    validate_proc = _run([py, '-B', str(scorer), 'validate', '--report', str(report_path)], 120)
    try:
        validation = json.loads(validate_proc.stdout)
    except ValueError:
        validation = {'valid': False, 'problems': ['validate did not return JSON']}

    rows = report.get('rows', [])
    ready_groups = [gid for gid, g in report['groups'].items() if g['status'] == 'ready']
    unready = {gid: {'status': g['status'], 'reason': g['reason']}
               for gid, g in report['groups'].items() if g['status'] != 'ready'}
    rows_ok = bool(rows) and all(
        r.get('valid') is True and r.get('verdictMatch') is True and r.get('verified') is True
        and all(v == 0 for v in r.get('violations', {}).values())
        for r in rows)
    honest = validation.get('valid') is True and 'chrix-rebuild' in ready_groups and rows_ok \
        and set(unready) <= DOCKER_GROUPS
    audit_files = sorted(p.name for p in audit_dir.glob('*.json')) if audit_dir.is_dir() else []

    summary = {
        'config': str(config_path),
        'report': str(report_path),
        'auditDir': str(audit_dir),
        'runtime': args.runtime,
        'pairs': cfg['pairs'],
        'minPairs': cfg['minPairs'],
        'probe': {'ready': probe.get('ready'), 'missing': probe.get('missing'),
                  'blocked': probe.get('blocked')},
        'harness': {
            'exitCode': run_proc.returncode,
            'passed': report.get('passed'),
            'gates': report.get('gates'),
            'missingGroups': report['summary']['missingGroups'],
            'blockedGroups': report['summary']['blockedGroups'],
            'rows': report['summary']['rows'],
            'valid': report['summary']['valid'],
            'failed': report['summary']['failed'],
            'misjudgments': report['summary']['misjudgments']['count'],
            'violations': report['summary']['violations'],
            'failures': report['summary']['failures'],
        },
        'validate': validation,
        'measured': {
            gid: {
                'status': report['groups'][gid]['status'],
                'attempts': report['groups'][gid]['attempts'],
                'valid': report['groups'][gid]['valid'],
                'failed': report['groups'][gid]['failed'],
                'metrics': report['summary']['metrics'].get(gid, {}),
            }
            for gid in ready_groups
        },
        'unmeasured': unready,
        'classes': {
            cls: {gid: {
                'attempts': stats['attempts'], 'valid': stats['valid'], 'correctRate': stats['correctRate'],
                'verified': stats['verified'], 'misjudged': stats['misjudged'],
                'violations': stats['violations'], 'wallMs': stats['wallMs'],
            } for gid, stats in entry['groups'].items() if stats['status'] == 'ready'}
            for cls, entry in report['classes'].items()
        },
        'rows': [{
            'sequence': r['sequence'], 'group': r['group'], 'case': r['case'], 'class': r['class'],
            'valid': r['valid'], 'verdict': r['verdict'], 'verdictMatch': r['verdictMatch'],
            'verified': r['verified'], 'violations': r['violations'],
            'oracleMatch': (r.get('oracle') or {}).get('match'),
            'wallMs': r['wallMs'], 'metrics': r['metrics'],
        } for r in rows],
        'auditFiles': audit_files,
        'expectedOutcomeSatisfied': bool(honest),
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if honest else 1


if __name__ == '__main__':
    raise SystemExit(main())
