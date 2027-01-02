#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the complete three-group paired-benchmark config for tasks-live.

The config always contains the three required groups of
``tests/agent-ops/tasks/paired_bench.py``:

* ``docker-regular``  -- Docker Sandboxes regular flow   (not measured here)
* ``docker-task``     -- the same task layer on Docker   (not measured here)
* ``chrix-rebuild``   -- the real ``chrix-tasks`` CLI driven by ``adapter.py``

The two Docker Sandboxes groups are declared with the Docker CLI probes and a
sentinel version pin.  When ``docker`` is not on PATH the harness records them
as ``missing`` (``command_not_found: docker``); when a ``docker`` command exists
but no real Docker adapter/version was supplied the pin cannot match and the
groups are recorded as ``blocked``.  Either way they produce no rows and every
statistic for them stays ``null``: nothing is ever fabricated or zero-filled.

The two cases are the live scenarios of ``adapter.py`` (orders comparison and
handover); their ``expect.outputSha256`` is the pinned oracle digest of the
deterministic observed outcome derived from ``fixture/scenarios.json``.

Usage::

    python -B tests/agent-ops/tasks-live/make_config.py --out runs/host-fixture/config.json
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import adapter as live  # noqa: E402  (same directory, stdlib only)

SCHEMA = 1
MODE = 'local'
ID = 'tasks-live-orders-handover'
PAIRS = 30
TIMEOUT_SECONDS = 300.0
SAVINGS_TARGET = 0.5
METRICS = ['toolCalls', 'auditCalls', 'modelVisibleBytes', 'internalExecutions', 'cpuMs', 'peakRssBytes']
DOCKER_GROUPS = ('docker-regular', 'docker-task')
CHRIX_GROUP = 'chrix-rebuild'
DOCKER_VERSION_ARGV = ['docker', 'sandbox', 'version']
# Never matches real `docker sandbox version` output: the Docker groups stay
# unmeasured until a real Docker adapter and its observed version are wired in.
DOCKER_VERSION_PIN = 'unmeasured-docker-sandboxes/no-adapter'
DOCKER_PERMISSIONS = {
    'docker-regular': ['network:policy', 'host-write:approval', 'secret:proxy'],
    'docker-task': ['network:policy', 'host-write:approval', 'secret:proxy', 'task:adapter'],
}
CHRIX_PERMISSIONS = ['network:policy', 'host-write:ask', 'secret:proxy']
HOST_PROBE = 'import platform; print(platform.system(), platform.release(), platform.machine())'
DEFAULT_FIXTURE = HERE / 'fixture' / 'scenarios.json'


class ConfigBuildError(ValueError):
    """The config could not be built from the local inputs."""


def sha256_file(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def hash_path(path) -> str:
    """Same manifest hash as paired_bench.hash_path (file sha256 / dir manifest)."""
    p = Path(path)
    if p.is_file():
        return sha256_file(p)
    if p.is_dir():
        digest = hashlib.sha256()
        files = sorted((f for f in p.rglob('*') if f.is_file()),
                       key=lambda f: f.relative_to(p).as_posix())
        for f in files:
            digest.update(f.relative_to(p).as_posix().encode('utf-8'))
            digest.update(b'\0')
            digest.update(sha256_file(f).encode('ascii'))
            digest.update(b'\n')
        return digest.hexdigest()
    raise ConfigBuildError(f'input path not found: {p}')


def find_scorer(explicit=None):
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    env = os.environ.get('CHRIX_PAIRED_BENCH')
    if env:
        candidates.append(Path(env))
    candidates.append(HERE.parent / 'tasks' / 'paired_bench.py')
    candidates.append(Path.cwd() / 'tests' / 'agent-ops' / 'tasks' / 'paired_bench.py')
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def load_scorer(path):
    spec = importlib.util.spec_from_file_location('tasks_live_paired_bench', str(path))
    if spec is None or spec.loader is None:
        raise ConfigBuildError(f'cannot import scorer: {path}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def default_cli() -> Path:
    env = os.environ.get('CHRIX_TASKS_CLI')
    if env:
        return Path(env)
    return HERE.parents[2] / 'native' / 'whp' / 'worker' / 'bin' / 'Release' / 'net11.0' / 'chrix-tasks.dll'


def default_assets() -> Path:
    env = os.environ.get('CHRIX_TASK_ASSETS')
    if env:
        return Path(env)
    return HERE.parents[2] / '.work' / 'whp-assets'


def probe_stdout(argv, cwd) -> str:
    """Run a read-only version probe the same way paired_bench.probe_version does."""
    exe = argv[0]
    if not (os.sep in exe or '/' in exe or Path(exe).is_file()):
        exe = shutil.which(exe) or exe
    try:
        proc = subprocess.run([exe, *argv[1:]], cwd=str(cwd), stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=60)
    except OSError as exc:
        raise ConfigBuildError(f'version probe failed to start: {argv[0]} ({exc})')
    if proc.returncode != 0:
        detail = proc.stderr.decode('utf-8', errors='replace').strip()[:160]
        raise ConfigBuildError(f'version probe {argv[0]} exited {proc.returncode}: {detail}')
    return proc.stdout.decode('utf-8', errors='replace').strip()


def build_config(*, out_path, runtime='host-fixture', pairs=PAIRS, min_pairs=None, warmup=0,
                 timeout_seconds=TIMEOUT_SECONDS, savings_target=SAVINGS_TARGET, config_id=ID,
                 fixture_path=None, cli_path=None, assets_path=None, audit_dir=None,
                 python_exe=None, contract_path=None) -> dict:
    """Return the normalized-by-construction config dict (also validates pins)."""
    if runtime not in live.RUNTIMES:
        raise ConfigBuildError(f'runtime must be one of {live.RUNTIMES}')
    out_path = Path(out_path).resolve()
    out_dir = out_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)

    fixture = Path(fixture_path).resolve() if fixture_path else DEFAULT_FIXTURE
    if not fixture.is_file():
        raise ConfigBuildError(f'fixture not found: {fixture}')
    fixture_data = live.load_fixture(fixture)
    fixture_sha = hash_path(fixture)
    if fixture_sha != sha256_file(fixture):
        raise ConfigBuildError('fixture hash mismatch between hash_path and file sha256')

    cli = Path(cli_path).resolve() if cli_path else default_cli().resolve()
    if not cli.is_file():
        raise ConfigBuildError(f'chrix-tasks CLI not found: {cli} (pass --cli)')
    assets = Path(assets_path).resolve() if assets_path else default_assets()
    assets_arg = str(assets) if assets.is_dir() else None
    if runtime == 'chrix-linux' and assets_arg is None:
        raise ConfigBuildError(f'chrix-linux runtime needs CHRIX_TASK_ASSETS directory (missing: {assets})')
    python = str(Path(python_exe).resolve()) if python_exe else sys.executable
    adapter_path = HERE / 'adapter.py'
    audit = Path(audit_dir).resolve() if audit_dir else (out_dir / 'audit')

    if min_pairs is None:
        min_pairs = pairs
    if not isinstance(pairs, int) or pairs < 1:
        raise ConfigBuildError('pairs must be an integer >= 1')
    if not isinstance(min_pairs, int) or min_pairs < 1:
        raise ConfigBuildError('min_pairs must be an integer >= 1')
    if not isinstance(warmup, int) or warmup < 0:
        raise ConfigBuildError('warmup must be an integer >= 0')

    frontend_argv = [python, '-B', str(adapter_path), '--version']
    frontend_pin = probe_stdout(frontend_argv, out_dir)
    if frontend_pin != live.VERSION_TEXT:
        raise ConfigBuildError(f'adapter version mismatch: {frontend_pin!r} != {live.VERSION_TEXT!r}')

    chrix_version_argv = (['dotnet'] if cli.suffix.lower() == '.dll' else []) + [str(cli), 'task', 'version']
    chrix_version_pin = probe_stdout(chrix_version_argv, out_dir)

    host_argv = [python, '-c', HOST_PROBE]
    host_pin = probe_stdout(host_argv, out_dir)

    docker_argv = ['docker', 'sandbox', 'run', '--', python, '-B', str(adapter_path),
                   '--group', '{group}', '--case', '{case}', '--class', '{class}',
                   '--input', '{input}', '--round', '{round}']
    chrix_argv = [python, '-B', str(adapter_path),
                  '--group', '{group}', '--case', '{case}', '--class', '{class}',
                  '--input', '{input}', '--round', '{round}',
                  '--runtime', runtime, '--cli', str(cli), '--audit-dir', str(audit)]
    if assets_arg:
        chrix_argv.extend(['--assets', assets_arg])
    if contract_path:
        chrix_argv.extend(['--contract', str(Path(contract_path).resolve())])

    groups = []
    for gid in DOCKER_GROUPS:
        groups.append({
            'id': gid,
            'environment': 'guest',
            'mode': MODE,
            'apiMode': MODE,
            'argv': list(docker_argv),
            'versionArgv': list(DOCKER_VERSION_ARGV),
            'versionPin': DOCKER_VERSION_PIN,
            'permissions': list(DOCKER_PERMISSIONS[gid]),
            'sbx': {'cli': None, 'api': None, 'measured': False},
            'optional': False,
        })
    groups.append({
        'id': CHRIX_GROUP,
        'environment': 'host' if runtime == 'host-fixture' else 'guest',
        'mode': MODE,
        'apiMode': MODE,
        'argv': chrix_argv,
        'versionArgv': chrix_version_argv,
        'versionPin': chrix_version_pin,
        'permissions': list(CHRIX_PERMISSIONS),
        'sbx': None,
        'optional': False,
    })

    cases = [
        {
            'id': 'orders-compare',
            'class': live.CASE_CLASSES['orders-compare'],
            'action': ('reproduce the null-discount order failure on original data, capture the case, '
                       'compare candidate SQL patches S1/S2, take the passing patch artifact, release the task'),
            'expect': {'verdict': 'pass',
                       'outputSha256': live.expected_output_sha256(fixture_data, 'orders-compare')},
        },
        {
            'id': 'handover',
            'class': live.CASE_CLASSES['handover'],
            'action': ('hand a running task to a fresh token without conversation, reject the old token, '
                       'observe the task state, run the independent comparison and take the verified artifact'),
            'expect': {'verdict': 'pass',
                       'outputSha256': live.expected_output_sha256(fixture_data, 'handover')},
        },
    ]

    cfg = {
        'schema': SCHEMA,
        'id': config_id,
        'mode': MODE,
        'pairs': pairs,
        'minPairs': min_pairs,
        'warmup': warmup,
        'timeoutSeconds': float(timeout_seconds),
        'baseline': 'docker-regular',
        'savingsTarget': float(savings_target),
        'metrics': list(METRICS),
        'requiredClasses': [live.CASE_CLASSES['orders-compare'], live.CASE_CLASSES['handover']],
        'frontend': {
            'id': live.ADAPTER_ID,
            'versionArgv': frontend_argv,
            'versionPin': frontend_pin,
        },
        'host': {
            'id': 'windows-host',
            'versionArgv': host_argv,
            'versionPin': host_pin,
        },
        'input': {'path': str(fixture), 'sha256': fixture_sha},
        'groups': groups,
        'cases': cases,
    }
    return cfg


def write_config(cfg: dict, out_path) -> Path:
    out_path = Path(out_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    return out_path


def probe_summary(cfg: dict, config_dir, scorer_module) -> dict:
    """Probe the config with the real scorer (if importable) and summarize."""
    if scorer_module is None:
        return {'available': False, 'reason': 'paired_bench.py not found'}
    normalized = scorer_module.normalize_config(cfg)
    payload = scorer_module.probe_bench(normalized, Path(config_dir))
    return {
        'available': True,
        'ready': bool(payload['ready']),
        'missing': list(payload['missing']),
        'blocked': list(payload['blocked']),
        'groups': {
            gid: {'status': probe['status'], 'reason': probe['reason'], 'observed': probe['observed']}
            for gid, probe in payload['groups'].items()
        },
        'input': {'pinMatched': bool(payload['input']['pinMatched']),
                  'sha256': payload['input'].get('observed')},
        'frontend': {'status': payload['frontend']['status'], 'pinMatched': payload['frontend']['pinMatched']},
        'host': {'status': payload['host']['status'], 'pinMatched': payload['host']['pinMatched']},
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Generate the three-group tasks-live paired-bench config')
    parser.add_argument('--out', required=True, help='path of the config JSON to write')
    parser.add_argument('--id', default=ID)
    parser.add_argument('--runtime', default='host-fixture', choices=live.RUNTIMES)
    parser.add_argument('--pairs', type=int, default=PAIRS)
    parser.add_argument('--min-pairs', dest='min_pairs', type=int, default=None)
    parser.add_argument('--warmup', type=int, default=0)
    parser.add_argument('--timeout-seconds', dest='timeout_seconds', type=float, default=TIMEOUT_SECONDS)
    parser.add_argument('--savings-target', dest='savings_target', type=float, default=SAVINGS_TARGET)
    parser.add_argument('--fixture', default=None)
    parser.add_argument('--cli', default=None)
    parser.add_argument('--assets', default=None)
    parser.add_argument('--contract', default=None)
    parser.add_argument('--audit-dir', dest='audit_dir', default=None)
    parser.add_argument('--python', dest='python_exe', default=None)
    parser.add_argument('--scorer', default=None, help='path to paired_bench.py (default: sibling tasks/)')
    parser.add_argument('--no-probe', action='store_true')
    args = parser.parse_args(argv)

    try:
        cfg = build_config(
            out_path=args.out, runtime=args.runtime, pairs=args.pairs, min_pairs=args.min_pairs,
            warmup=args.warmup, timeout_seconds=args.timeout_seconds,
            savings_target=args.savings_target, config_id=args.id, fixture_path=args.fixture,
            cli_path=args.cli, assets_path=args.assets, audit_dir=args.audit_dir,
            python_exe=args.python_exe, contract_path=args.contract)
        scorer_path = find_scorer(args.scorer)
        scorer_module = load_scorer(scorer_path) if scorer_path else None
        if scorer_module is not None:
            scorer_module.normalize_config(cfg)  # raises on any schema/condition violation
        out = write_config(cfg, args.out)
        summary = {
            'config': str(out),
            'id': cfg['id'],
            'mode': cfg['mode'],
            'pairs': cfg['pairs'],
            'minPairs': cfg['minPairs'],
            'input': cfg['input'],
            'groups': {
                g['id']: {'environment': g['environment'], 'versionArgv': g['versionArgv'],
                          'versionPin': g['versionPin'], 'optional': g['optional']}
                for g in cfg['groups']
            },
            'cases': [{'id': c['id'], 'class': c['class'], 'expect': c['expect']} for c in cfg['cases']],
            'scorer': str(scorer_path) if scorer_path else None,
        }
        if scorer_module is not None and not args.no_probe:
            summary['probe'] = probe_summary(cfg, out.parent, scorer_module)
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0
    except (ConfigBuildError, live.AdapterFailure, ValueError, OSError) as exc:
        print(f'make_config: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
