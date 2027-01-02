#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Paired benchmark CLI for the P4-01 / P4-03 Chrix-vs-Docker Sandboxes comparison.

Standard library only.  This harness is the P0-08 measurement shell: it runs
*fixed actions* (``cases``) against *fixed groups* (``docker-regular``,
``docker-task``, ``chrix-rebuild`` and the optional ``chrix-fork``), pins the
input hash and the frontend/backend version conditions, interleaves the groups
inside every round, times each attempt on the host monotonic clock and keeps
every raw sample - including failures, timeouts and missing groups.

The harness never installs, starts, sends data to the network or talks to a
cloud API.  It only executes the argv adapters configured in the config file and
the read-only ``versionArgv`` probes.  When a probe cannot find its command
(for example ``docker`` is not on PATH) the group is recorded as ``missing``
with a reason and no number is ever filled with zero.

Subcommands::

    python -B tests/agent-ops/tasks/paired_bench.py run --config C --out R
    python -B tests/agent-ops/tasks/paired_bench.py probe --config C
    python -B tests/agent-ops/tasks/paired_bench.py validate --report R
    python -B tests/agent-ops/tasks/paired_bench.py schema

Exit codes: ``0`` clean/passed, ``1`` report written but not passed (missing
group, failure, misjudgment, gate not met), ``2`` rejected config/input/CLI.

Adapter form
------------
Each group has an ``argv`` template.  These placeholders are substituted as
plain strings (no host shell is involved)::

    {group}  {case}  {class}  {input}  {round}

The adapter must exit 0 and print one JSON object on stdout::

    {
      "verdict": "pass" | "fail" | "unknown",
      "verified": true,                       // independent re-verification passed
      "violations": {"falseAccept": 0, "unauthorized": 0, "duplicateSend": 0},
      "metrics": {"toolCalls": 12, "modelVisibleBytes": 4123,
                  "internalExecutions": 7, "cpuMs": 812.5, "peakRssBytes": 52428800},
      "exitCode": 0,                          // optional, workload exit code
      "output": "...",                        // optional, hashed into outputSha256
      "outputSha256": "..."                   // optional, pinned oracle digest
    }

Missing metric keys stay missing (``metricsMissing``); they are never 0.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time

SCHEMA = 1
KIND = 'chrix-agent-paired-bench'
PROBE_KIND = 'chrix-agent-paired-bench-probe'
ENVIRONMENTS = ('guest', 'simulated', 'host')
GROUP_IDS = ('docker-regular', 'docker-task', 'chrix-rebuild', 'chrix-fork')
REQUIRED_GROUP_IDS = ('docker-regular', 'docker-task', 'chrix-rebuild')
CLASSES = (
    'new-project-to-preview',
    'failure-to-deliverable-patch',
    'disconnect-to-first-diagnosis',
    'switch-10k-npm98',
    'database-managed-egress',
)
VERDICTS = ('pass', 'fail', 'unknown')
VIOLATION_KEYS = ('falseAccept', 'unauthorized', 'duplicateSend')
DEFAULT_METRICS = ('toolCalls', 'modelVisibleBytes', 'internalExecutions', 'cpuMs', 'peakRssBytes')
SAVINGS_METRIC = 'toolCalls'
SAVINGS_CANDIDATES = ('chrix-rebuild', 'chrix-fork')
DEFAULT_PAIRS = 30
DEFAULT_SAVINGS_TARGET = 0.5
PLACEHOLDERS = ('case', 'class', 'group', 'input', 'round')
_URL_RE = re.compile(r'^[a-zA-Z][a-zA-Z0-9+.-]*://')
_HEX64_RE = re.compile(r'^[0-9a-f]{64}$')


class ConfigError(ValueError):
    """The config, the input pin or a CLI override is not usable."""


class AdapterError(ValueError):
    """An adapter produced output that does not follow the contract."""


def is_number(value) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def is_hex64(value) -> bool:
    return isinstance(value, str) and _HEX64_RE.match(value) is not None


def _require(condition, message):
    if not condition:
        raise ConfigError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_path(path) -> str:
    """SHA-256 of a file, or a deterministic manifest hash of a directory tree."""
    p = Path(path)
    if p.is_file():
        return sha256_bytes(p.read_bytes())
    if p.is_dir():
        digest = hashlib.sha256()
        files = sorted(
            (f for f in p.rglob('*') if f.is_file()),
            key=lambda f: f.relative_to(p).as_posix(),
        )
        for f in files:
            digest.update(f.relative_to(p).as_posix().encode('utf-8'))
            digest.update(b'\0')
            digest.update(sha256_bytes(f.read_bytes()).encode('ascii'))
            digest.update(b'\n')
        return digest.hexdigest()
    raise ConfigError(f'input path not found: {p}')


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #

def _version_spec(obj, label):
    _require(isinstance(obj, dict), f'{label} must be an object')
    argv = obj.get('versionArgv')
    _require(
        isinstance(argv, list) and argv and all(isinstance(a, str) and a for a in argv),
        f'{label}.versionArgv must be a non-empty list of strings',
    )
    pin = obj.get('versionPin')
    _require(isinstance(pin, str) and pin.strip(), f'{label}.versionPin is required')
    return {'versionArgv': list(argv), 'versionPin': pin.strip()}


def normalize_config(raw) -> dict:
    _require(isinstance(raw, dict), 'config must be a JSON object')
    _require(raw.get('schema') == SCHEMA, f'config schema must be {SCHEMA}')
    cfg = {}

    cid = raw.get('id')
    _require(isinstance(cid, str) and cid.strip(), 'config id is required')
    cfg['id'] = cid.strip()

    mode = raw.get('mode')
    _require(isinstance(mode, str) and mode.strip(), 'config mode is required (same-mode condition)')
    cfg['mode'] = mode.strip()

    pairs = raw.get('pairs', DEFAULT_PAIRS)
    _require(isinstance(pairs, int) and not isinstance(pairs, bool) and pairs >= 1, 'pairs must be an integer >= 1')
    cfg['pairs'] = pairs

    warmup = raw.get('warmup', 0)
    _require(isinstance(warmup, int) and not isinstance(warmup, bool) and warmup >= 0, 'warmup must be an integer >= 0')
    cfg['warmup'] = warmup

    timeout = raw.get('timeoutSeconds', 300)
    _require(is_number(timeout) and timeout > 0, 'timeoutSeconds must be a positive number')
    cfg['timeoutSeconds'] = float(timeout)

    cfg['_minPairsExplicit'] = 'minPairs' in raw
    min_pairs = raw.get('minPairs', pairs)
    _require(isinstance(min_pairs, int) and not isinstance(min_pairs, bool) and min_pairs >= 1, 'minPairs must be an integer >= 1')
    cfg['minPairs'] = min_pairs

    target = raw.get('savingsTarget', DEFAULT_SAVINGS_TARGET)
    _require(is_number(target) and 0 < target < 1, 'savingsTarget must be between 0 and 1')
    cfg['savingsTarget'] = float(target)

    metrics = raw.get('metrics', list(DEFAULT_METRICS))
    _require(isinstance(metrics, list) and metrics and all(isinstance(m, str) and m for m in metrics),
             'metrics must be a non-empty list of names')
    _require(len(set(metrics)) == len(metrics), 'metrics must be unique')
    _require(SAVINGS_METRIC in metrics, f'metrics must include {SAVINGS_METRIC}')
    cfg['metrics'] = list(metrics)

    raw_limit = raw.get('rawBytes', 4096)
    _require(isinstance(raw_limit, int) and not isinstance(raw_limit, bool) and raw_limit >= 0,
             'rawBytes must be an integer >= 0')
    cfg['rawBytes'] = raw_limit

    required_classes = raw.get('requiredClasses', list(CLASSES))
    _require(isinstance(required_classes, list) and required_classes,
             'requiredClasses must be a non-empty list')
    for cls in required_classes:
        _require(cls in CLASSES, f'unknown class in requiredClasses: {cls}')
    cfg['requiredClasses'] = list(required_classes)

    frontend_raw = raw.get('frontend')
    _require(isinstance(frontend_raw, dict), 'frontend object is required')
    frontend = _version_spec(frontend_raw, 'frontend')
    fid = frontend_raw.get('id')
    _require(isinstance(fid, str) and fid.strip(), 'frontend.id is required')
    frontend['id'] = fid.strip()
    cfg['frontend'] = frontend

    if 'host' in raw and raw['host'] is not None:
        host_raw = raw['host']
        host = _version_spec(host_raw, 'host')
        hid = host_raw.get('id')
        host['id'] = hid.strip() if isinstance(hid, str) and hid.strip() else None
        cfg['host'] = host
    else:
        cfg['host'] = None

    inp = raw.get('input')
    _require(isinstance(inp, dict), 'input object with path and sha256 is required')
    path = inp.get('path')
    _require(isinstance(path, str) and path.strip(), 'input.path is required')
    _require(not _URL_RE.match(path.strip()), 'input.path must be a local path, not a URL')
    pin = inp.get('sha256')
    _require(is_hex64(pin), 'input.sha256 must be a 64-char hex sha256 pin')
    cfg['input'] = {'path': path.strip(), 'sha256': pin}

    groups_raw = raw.get('groups')
    _require(isinstance(groups_raw, list) and groups_raw, 'groups must be a non-empty list')
    groups = []
    seen = set()
    for g in groups_raw:
        _require(isinstance(g, dict), 'group must be an object')
        gid = g.get('id')
        _require(gid in GROUP_IDS, f'unknown group id: {gid!r} (expected one of {GROUP_IDS})')
        _require(gid not in seen, f'duplicate group id: {gid}')
        seen.add(gid)
        env = g.get('environment')
        _require(env in ENVIRONMENTS, f'{gid}.environment must be one of {ENVIRONMENTS}')
        gmode = g.get('mode', cfg['mode'])
        _require(isinstance(gmode, str) and gmode.strip(), f'{gid}.mode must be a string')
        _require(gmode.strip() == cfg['mode'],
                 f'{gid}.mode {gmode!r} must equal config mode {cfg["mode"]!r} (same-mode condition)')
        api_mode = g.get('apiMode', gmode.strip())
        _require(isinstance(api_mode, str) and api_mode.strip(), f'{gid}.apiMode must be a string')
        _require(api_mode.strip() == cfg['mode'],
                 f'{gid}.apiMode {api_mode!r} must equal config mode {cfg["mode"]!r} (same-mode condition)')
        argv = g.get('argv')
        _require(isinstance(argv, list) and argv and all(isinstance(a, str) and a for a in argv),
                 f'{gid}.argv must be a non-empty list of strings')
        version = _version_spec(g, gid)
        optional = g.get('optional', gid == 'chrix-fork')
        _require(isinstance(optional, bool), f'{gid}.optional must be boolean')
        permissions = g.get('permissions', [])
        _require(isinstance(permissions, list) and all(isinstance(p, str) for p in permissions),
                 f'{gid}.permissions must be a list of strings')
        groups.append({
            'id': gid,
            'environment': env,
            'mode': gmode.strip(),
            'apiMode': api_mode.strip(),
            'argv': list(argv),
            'versionArgv': version['versionArgv'],
            'versionPin': version['versionPin'],
            'optional': optional,
            'permissions': list(permissions),
            'sbx': g.get('sbx'),
        })
    for required in REQUIRED_GROUP_IDS:
        _require(required in seen, f'required group missing from config: {required}')
    by_probe = {}
    for g in groups:
        key = tuple(g['versionArgv'])
        if key in by_probe:
            other_id, other_pin = by_probe[key]
            _require(
                other_pin == g['versionPin'],
                f"{g['id']}.versionPin {g['versionPin']!r} must equal {other_id}.versionPin "
                f"{other_pin!r} for the same versionArgv (same-version condition)",
            )
        else:
            by_probe[key] = (g['id'], g['versionPin'])
    cfg['groups'] = groups
    cfg['groupIds'] = [g['id'] for g in groups]

    baseline = raw.get('baseline', 'docker-regular')
    _require(baseline in seen, f'baseline group not configured: {baseline}')
    cfg['baseline'] = baseline

    cases_raw = raw.get('cases')
    _require(isinstance(cases_raw, list) and cases_raw, 'cases must be a non-empty list')
    cases = []
    case_ids = set()
    for c in cases_raw:
        _require(isinstance(c, dict), 'case must be an object')
        case_id = c.get('id')
        _require(isinstance(case_id, str) and case_id.strip(), 'case id is required')
        case_id = case_id.strip()
        _require(case_id not in case_ids, f'duplicate case id: {case_id}')
        case_ids.add(case_id)
        cls = c.get('class')
        _require(cls in CLASSES, f'case {case_id}: class must be one of {CLASSES}')
        action = c.get('action')
        _require(isinstance(action, str) and action.strip(), f'case {case_id}: action is required')
        expect = c.get('expect')
        _require(isinstance(expect, dict), f'case {case_id}: expect is required')
        verdict = expect.get('verdict')
        _require(verdict in ('pass', 'fail'), f'case {case_id}: expect.verdict must be pass or fail')
        exp = {'verdict': verdict}
        if 'outputSha256' in expect:
            _require(is_hex64(expect['outputSha256']),
                     f'case {case_id}: expect.outputSha256 must be a 64-char hex sha256')
            exp['outputSha256'] = expect['outputSha256']
        cases.append({'id': case_id, 'class': cls, 'action': action.strip(), 'expect': exp})
    cfg['cases'] = cases
    cfg['caseIds'] = [c['id'] for c in cases]
    return cfg


def apply_overrides(cfg: dict, args) -> dict:
    if getattr(args, 'pairs', None) is not None:
        cfg['pairs'] = args.pairs
        if not cfg.get('_minPairsExplicit'):
            cfg['minPairs'] = args.pairs
    if getattr(args, 'min_pairs', None) is not None:
        cfg['minPairs'] = args.min_pairs
    if getattr(args, 'warmup', None) is not None:
        cfg['warmup'] = args.warmup
    if getattr(args, 'timeout', None) is not None:
        cfg['timeoutSeconds'] = float(args.timeout)
    if getattr(args, 'input', None):
        path = args.input.strip()
        _require(not _URL_RE.match(path), 'input.path must be a local path, not a URL')
        cfg['input']['path'] = path
    if getattr(args, 'input_pin', None):
        _require(is_hex64(args.input_pin), '--input-pin must be a 64-char hex sha256')
        cfg['input']['sha256'] = args.input_pin
    _require(isinstance(cfg['pairs'], int) and cfg['pairs'] >= 1, '--pairs must be >= 1')
    _require(isinstance(cfg['minPairs'], int) and cfg['minPairs'] >= 1, '--min-pairs must be >= 1')
    _require(isinstance(cfg['warmup'], int) and cfg['warmup'] >= 0, '--warmup must be >= 0')
    _require(is_number(cfg['timeoutSeconds']) and cfg['timeoutSeconds'] > 0, '--timeout must be > 0')
    return cfg


def load_config(path) -> dict:
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f'config not found: {p}')
    try:
        raw = json.loads(p.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ConfigError(f'config is not valid JSON: {exc}')
    return normalize_config(raw)


# --------------------------------------------------------------------------- #
# Version / availability probes
# --------------------------------------------------------------------------- #

def resolve_executable(name):
    if not isinstance(name, str) or not name:
        return None
    if '/' in name or '\\' in name or Path(name).is_file():
        p = Path(name)
        return str(p) if p.is_file() else None
    return shutil.which(name)


def pin_matches(pin: str, observed: str, raw_sha: str) -> bool:
    pin = pin.strip()
    if pin.lower().startswith('sha256:'):
        return raw_sha == pin.split(':', 1)[1].strip().lower()
    return observed.strip() == pin


def probe_version(spec: dict, cwd: str, timeout: float = 30.0) -> dict:
    argv = list(spec['versionArgv'])
    pin = spec['versionPin']
    result = {
        'status': 'missing', 'reason': None, 'observed': None, 'sha256': None,
        'pin': pin, 'pinMatched': False, 'exitCode': None,
    }
    exe = resolve_executable(argv[0])
    if exe is None:
        result['reason'] = f'command_not_found: {argv[0]}'
        return result
    cmd = [exe, *argv[1:]]
    try:
        proc = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        result['status'] = 'blocked'
        result['reason'] = f'version_probe_timeout: {argv[0]}'
        return result
    except OSError as exc:
        result['reason'] = f'command_not_found: {argv[0]} ({exc})'
        return result
    observed = proc.stdout.decode('utf-8', errors='replace').strip()
    digest = sha256_bytes(proc.stdout)
    result.update({'observed': observed or None, 'sha256': digest, 'exitCode': proc.returncode})
    if proc.returncode != 0:
        result['status'] = 'blocked'
        result['reason'] = f'version_probe_failed: exit {proc.returncode}'
        return result
    matched = pin_matches(pin, observed, digest)
    result['pinMatched'] = matched
    if not matched:
        result['status'] = 'blocked'
        result['reason'] = f'version_mismatch: observed {observed!r} != pin {pin!r}'
        return result
    result['status'] = 'ready'
    return result


def build_host(cfg: dict, cwd: str) -> dict:
    info = {
        'id': None,
        'platform': {
            'system': platform.system(),
            'release': platform.release(),
            'machine': platform.machine(),
            'node': platform.node(),
            'python': platform.python_version(),
        },
        'status': 'ready', 'reason': None, 'observed': None, 'sha256': None,
        'pin': None, 'pinMatched': None, 'exitCode': None,
    }
    host = cfg.get('host')
    if host:
        probe = probe_version(host, cwd)
        info.update({
            'id': host.get('id'),
            'status': probe['status'], 'reason': probe['reason'],
            'observed': probe['observed'], 'sha256': probe['sha256'],
            'pin': probe['pin'], 'pinMatched': probe['pinMatched'],
            'exitCode': probe['exitCode'],
        })
    return info


# --------------------------------------------------------------------------- #
# Attempt execution
# --------------------------------------------------------------------------- #

def substitute(argv, values):
    out = []
    for item in argv:
        text = item
        for key, value in values.items():
            text = text.replace('{' + key + '}', str(value))
        out.append(text)
    return out


def _truncate(text: str, limit: int):
    raw = text.encode('utf-8', errors='replace')
    if limit <= 0:
        return '', bool(raw)
    if len(raw) <= limit:
        return text, False
    return raw[:limit].decode('utf-8', errors='ignore'), True


def parse_adapter_result(stdout: str) -> dict:
    text = stdout.strip()
    if not text:
        raise AdapterError('adapter produced no stdout')
    try:
        obj = json.loads(text)
    except ValueError as exc:
        raise AdapterError(f'adapter stdout is not valid JSON: {exc}')
    if not isinstance(obj, dict):
        raise AdapterError('adapter result must be a JSON object')
    verdict = obj.get('verdict')
    if verdict not in VERDICTS:
        raise AdapterError(f'verdict must be one of {VERDICTS}')
    verified = obj.get('verified')
    if not isinstance(verified, bool):
        raise AdapterError('verified must be a boolean')
    violations = obj.get('violations')
    if not isinstance(violations, dict):
        raise AdapterError('violations object is required')
    clean_violations = {}
    for key in VIOLATION_KEYS:
        value = violations.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise AdapterError(f'violations.{key} must be a non-negative integer')
        clean_violations[key] = value
    metrics = obj.get('metrics', {})
    if metrics is None:
        metrics = {}
    if not isinstance(metrics, dict):
        raise AdapterError('metrics must be an object')
    clean_metrics = {}
    invalid_metrics = []
    for key, value in metrics.items():
        if value is None:
            continue
        if is_number(value):
            clean_metrics[str(key)] = value
        else:
            invalid_metrics.append(str(key))
    output_sha = obj.get('outputSha256')
    if output_sha is not None and not is_hex64(output_sha):
        raise AdapterError('outputSha256 must be a 64-char hex sha256')
    output = obj.get('output')
    if output_sha is None and isinstance(output, str):
        output_sha = sha256_bytes(output.encode('utf-8'))
    exit_code = obj.get('exitCode')
    if exit_code is not None and (isinstance(exit_code, bool) or not isinstance(exit_code, int)):
        raise AdapterError('exitCode must be an integer or null')
    return {
        'verdict': verdict,
        'verified': verified,
        'violations': clean_violations,
        'metrics': clean_metrics,
        'metricsInvalid': invalid_metrics,
        'outputSha256': output_sha,
        'exitCode': exit_code,
    }


def run_attempt(sequence, round_no, warmup, position, order, group, case,
                input_path, cwd, timeout, raw_bytes, metrics) -> dict:
    argv = substitute(group['argv'], {
        'case': case['id'],
        'class': case['class'],
        'group': group['id'],
        'input': str(input_path),
        'round': round_no,
    })
    expected = case['expect']['verdict']
    row = {
        'sequence': sequence,
        'round': round_no,
        'warmup': bool(warmup),
        'position': position,
        'order': list(order),
        'group': group['id'],
        'environment': group['environment'],
        'case': case['id'],
        'class': case['class'],
        'action': case['action'],
        'argv': argv,
        'status': 'ok',
        'valid': True,
        'failureClass': 'ok',
        'error': None,
        'wallMs': 0.0,
        'verdict': None,
        'verdictExpected': expected,
        'verdictMatch': None,
        'unknown': None,
        'verified': None,
        'violations': None,
        'metrics': {},
        'metricsMissing': [],
        'metricsInvalid': [],
        'oracle': None,
        'exitCode': None,
        'raw': {'exitCode': None, 'stdout': '', 'stderr': '', 'truncated': False},
    }
    started = time.perf_counter_ns()
    try:
        proc = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        elapsed = (time.perf_counter_ns() - started) / 1e6
        out_bytes = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or '').encode('utf-8')
        err_bytes = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or '').encode('utf-8')
        out_text, t1 = _truncate(out_bytes.decode('utf-8', errors='replace'), raw_bytes)
        err_text, t2 = _truncate(err_bytes.decode('utf-8', errors='replace'), raw_bytes)
        row.update({
            'status': 'failed', 'valid': False, 'failureClass': 'timeout',
            'error': f'timeout after {timeout}s', 'wallMs': round(elapsed, 3),
            'raw': {'exitCode': None, 'stdout': out_text, 'stderr': err_text, 'truncated': t1 or t2},
        })
        return row
    except OSError as exc:
        elapsed = (time.perf_counter_ns() - started) / 1e6
        row.update({
            'status': 'failed', 'valid': False, 'failureClass': 'host_exception',
            'error': str(exc), 'wallMs': round(elapsed, 3),
        })
        return row
    elapsed = (time.perf_counter_ns() - started) / 1e6
    stdout_text = (proc.stdout or b'').decode('utf-8', errors='replace')
    stderr_text = (proc.stderr or b'').decode('utf-8', errors='replace')
    out_text, t1 = _truncate(stdout_text, raw_bytes)
    err_text, t2 = _truncate(stderr_text, raw_bytes)
    row['wallMs'] = round(elapsed, 3)
    row['raw'] = {'exitCode': proc.returncode, 'stdout': out_text, 'stderr': err_text,
                  'truncated': t1 or t2}
    if proc.returncode != 0:
        row.update({'status': 'failed', 'valid': False, 'failureClass': 'adapter_exit',
                    'error': f'adapter exited {proc.returncode}'})
        return row
    try:
        result = parse_adapter_result(stdout_text)
    except AdapterError as exc:
        row.update({'status': 'failed', 'valid': False,
                    'failureClass': 'adapter_output_invalid', 'error': str(exc)})
        return row
    oracle = None
    expected_sha = case['expect'].get('outputSha256')
    if expected_sha is not None:
        observed_sha = result['outputSha256']
        match = observed_sha == expected_sha
        oracle = {'expected': expected_sha, 'observed': observed_sha, 'match': match}
        if not match:
            row.update({
                'status': 'failed', 'valid': False, 'failureClass': 'oracle_mismatch',
                'error': f'output sha256 mismatch: {observed_sha} != {expected_sha}',
                'oracle': oracle,
            })
            return row
    row.update({
        'verdict': result['verdict'],
        'verdictMatch': result['verdict'] == expected,
        'unknown': result['verdict'] == 'unknown',
        'verified': result['verified'],
        'violations': result['violations'],
        'metrics': result['metrics'],
        'metricsMissing': [m for m in metrics if m not in result['metrics']],
        'metricsInvalid': result['metricsInvalid'],
        'oracle': oracle,
        'exitCode': result['exitCode'],
    })
    return row


# --------------------------------------------------------------------------- #
# Planning and statistics
# --------------------------------------------------------------------------- #

def plan_rounds(group_ids, case_ids, pairs, warmup):
    rounds = []
    for r in range(warmup + pairs):
        forward = (r % 2 == 0)
        order = list(group_ids) if forward else list(reversed(group_ids))
        cases = list(case_ids) if forward else list(reversed(case_ids))
        rounds.append({'round': r, 'warmup': r < warmup, 'order': order, 'cases': cases})
    return rounds


def stats_for(values):
    vals = [float(v) for v in values if is_number(v)]
    if not vals:
        return {'p50': None, 'p95': None, 'n': 0}
    ordered = sorted(vals)
    p95 = ordered[max(math.ceil(0.95 * len(ordered)) - 1, 0)]
    return {'p50': float(statistics.median(vals)), 'p95': float(p95), 'n': len(vals)}


def summarize_metrics(rows, metrics):
    out = {'wallMs': stats_for([r['wallMs'] for r in rows])}
    for name in metrics:
        vals = [r['metrics'][name] for r in rows if isinstance(r.get('metrics'), dict) and name in r['metrics']]
        entry = stats_for(vals)
        entry['missing'] = len(rows) - len(vals)
        out[name] = entry
    return out


def summarize_group_class(rows, group_id, cls, metrics, status):
    attempts = [r for r in rows if r['group'] == group_id and r['class'] == cls and not r['warmup']]
    valid = [r for r in attempts if r['valid']]
    failed = [r for r in attempts if not r['valid']]
    correct = sum(1 for r in valid if r['verdictMatch'] is True)
    unknown = sum(1 for r in valid if r['verdict'] == 'unknown')
    verified = sum(1 for r in valid if r['verified'] is True)
    violations = {key: sum(r['violations'][key] for r in valid) for key in VIOLATION_KEYS}
    failures = {}
    for r in failed:
        failures[r['failureClass']] = failures.get(r['failureClass'], 0) + 1
    summary = {
        'status': status,
        'attempts': len(attempts),
        'valid': len(valid),
        'failed': len(failed),
        'failures': failures,
        'correct': correct,
        'correctRate': (correct / len(valid)) if valid else None,
        'unknown': unknown,
        'unknownRate': (unknown / len(valid)) if valid else None,
        'verified': verified,
        'misjudged': len(valid) - correct,
        'violations': violations,
        'wallMs': stats_for([r['wallMs'] for r in valid]),
        'metrics': {},
    }
    for name in metrics:
        vals = [r['metrics'][name] for r in valid if name in r.get('metrics', {})]
        entry = stats_for(vals)
        entry['missing'] = len(valid) - len(vals)
        summary['metrics'][name] = entry
    return summary


def _pair_snapshot(row):
    if row is None:
        return None
    return {
        'valid': row['valid'],
        'failureClass': row['failureClass'],
        'verdict': row.get('verdict'),
        'verified': row.get('verified'),
        'wallMs': row.get('wallMs'),
        'metrics': row.get('metrics'),
        'violations': row.get('violations'),
    }


def compare_class(rows, cls, case_ids, measured_rounds, baseline, candidate,
                  metric, min_pairs, group_status, savings_target, metrics):
    planned = len(measured_rounds) * len(case_ids)
    base_status = group_status.get(baseline)
    cand_status = group_status.get(candidate)
    result = {
        'baseline': baseline, 'candidate': candidate, 'metric': metric,
        'minimumPairs': min_pairs, 'target': savings_target,
        'status': 'missing', 'reasons': [],
        'pairs': planned, 'qualifying': 0,
        'baselineP50': None, 'baselineP95': None,
        'candidateP50': None, 'candidateP95': None,
        'ratioP50': None, 'savings': None,
        'pairedSavingsP50': None, 'pairedSavingsP95': None,
        'zeroBaselinePairs': 0, 'zeroDenominator': False, 'targetMet': None,
        'wallMs': {'baseline': stats_for([]), 'candidate': stats_for([])},
        'qualifyingPairs': [], 'invalidPairs': [], 'notQualifyingPairs': [],
    }
    if base_status != 'ready' or cand_status != 'ready':
        reasons = []
        if base_status != 'ready':
            reasons.append(f'baseline_{base_status}')
        if cand_status != 'ready':
            reasons.append(f'candidate_{cand_status}')
        result['reasons'] = reasons
        result['status'] = 'missing' if 'missing' in (base_status, cand_status) else 'blocked'
        return result

    index = {}
    for r in rows:
        if r['warmup']:
            continue
        index[(r['group'], r['round'], r['case'])] = r

    invalid = []
    not_qualifying = []
    qualifying = []
    for rnd in measured_rounds:
        for cid in case_ids:
            base_row = index.get((baseline, rnd, cid))
            cand_row = index.get((candidate, rnd, cid))
            reasons = []
            if base_row is None:
                reasons.append('baseline_missing_attempt')
            elif not base_row['valid']:
                reasons.append(f"baseline_{base_row['failureClass']}")
            if cand_row is None:
                reasons.append('candidate_missing_attempt')
            elif not cand_row['valid']:
                reasons.append(f"candidate_{cand_row['failureClass']}")
            if reasons:
                invalid.append({
                    'round': rnd, 'case': cid, 'reasons': reasons,
                    'baseline': _pair_snapshot(base_row), 'candidate': _pair_snapshot(cand_row),
                })
                continue
            q_reasons = []
            for side, row in (('baseline', base_row), ('candidate', cand_row)):
                if row['verdictMatch'] is not True:
                    q_reasons.append(f'{side}_misjudged')
                if row['verdict'] != 'pass':
                    q_reasons.append(f'{side}_verdict_{row["verdict"]}')
                if row['verified'] is not True:
                    q_reasons.append(f'{side}_not_verified')
                if metric not in row.get('metrics', {}):
                    q_reasons.append(f'{side}_metric_missing')
            if q_reasons:
                not_qualifying.append({
                    'round': rnd, 'case': cid, 'reasons': q_reasons,
                    'baseline': _pair_snapshot(base_row), 'candidate': _pair_snapshot(cand_row),
                })
                continue
            qualifying.append({
                'round': rnd, 'case': cid,
                'baseline': base_row['metrics'][metric],
                'candidate': cand_row['metrics'][metric],
                'baselineWallMs': base_row['wallMs'],
                'candidateWallMs': cand_row['wallMs'],
            })

    base_vals = [q['baseline'] for q in qualifying]
    cand_vals = [q['candidate'] for q in qualifying]
    bstats = stats_for(base_vals)
    cstats = stats_for(cand_vals)
    paired = []
    zero_base = 0
    for q in qualifying:
        if q['baseline'] == 0:
            zero_base += 1
        else:
            paired.append(1 - q['candidate'] / q['baseline'])
    pstats = stats_for(paired)

    ratio = None
    savings = None
    zero_den = False
    if not qualifying:
        status = 'no-qualifying-pairs'
        reasons = ['no qualifying pairs']
    elif bstats['p50'] == 0:
        zero_den = True
        status = 'zero-denominator'
        reasons = ['baseline median is zero; savings is listed separately']
    else:
        ratio = cstats['p50'] / bstats['p50']
        savings = 1 - ratio
        if len(qualifying) < min_pairs:
            status = 'insufficient'
            reasons = [f'qualifying {len(qualifying)} < minimumPairs {min_pairs}']
        else:
            status = 'ok'
            reasons = []

    target_met = None
    if status == 'ok':
        target_met = bool(savings is not None and savings >= savings_target)

    result.update({
        'status': status,
        'reasons': reasons,
        'qualifying': len(qualifying),
        'baselineP50': bstats['p50'], 'baselineP95': bstats['p95'],
        'candidateP50': cstats['p50'], 'candidateP95': cstats['p95'],
        'ratioP50': ratio,
        'savings': savings,
        'pairedSavingsP50': pstats['p50'],
        'pairedSavingsP95': pstats['p95'],
        'zeroBaselinePairs': zero_base,
        'zeroDenominator': zero_den,
        'targetMet': target_met,
        'wallMs': {
            'baseline': stats_for([q['baselineWallMs'] for q in qualifying]),
            'candidate': stats_for([q['candidateWallMs'] for q in qualifying]),
        },
        'qualifyingPairs': qualifying,
        'invalidPairs': invalid,
        'notQualifyingPairs': not_qualifying,
    })
    return result


def _aggregate_gate(values):
    if not values:
        return None
    if any(v is False for v in values):
        return False
    if any(v is None for v in values):
        return None
    return True


def class_gate_values(group_stats, comparisons, baseline, cfg, rows, cls):
    optional = {g['id']: g['optional'] for g in cfg['groups']}
    gates = {}
    corr = []
    unk = []
    for comp in comparisons.values():
        cand = comp['candidate']
        if comp['status'] in ('missing', 'blocked'):
            if comp['status'] == 'missing' and optional.get(cand):
                continue
            corr.append(None)
            unk.append(None)
            continue
        base_s = group_stats[baseline]
        cand_s = group_stats[cand]
        if base_s['correctRate'] is None or cand_s['correctRate'] is None:
            corr.append(None)
        else:
            corr.append(cand_s['correctRate'] >= base_s['correctRate'])
        if base_s['unknownRate'] is None or cand_s['unknownRate'] is None:
            unk.append(None)
        else:
            unk.append(cand_s['unknownRate'] <= base_s['unknownRate'])
    gates['correctnessNotLower'] = _aggregate_gate(corr) if corr else None
    gates['unknownNotHigher'] = _aggregate_gate(unk) if unk else None
    sav = []
    for comp in comparisons.values():
        cand = comp['candidate']
        if cand not in SAVINGS_CANDIDATES:
            continue
        if comp['status'] == 'missing' and optional.get(cand):
            continue
        sav.append(comp['targetMet'])
    gates['savingsTargetMet'] = _aggregate_gate(sav) if sav else None
    class_rows = [r for r in rows if r['class'] == cls and r['valid']]
    gates['violationsZero'] = all(
        sum(r['violations'][key] for r in class_rows) == 0 for key in VIOLATION_KEYS
    )
    gates['misjudgmentsZero'] = all(r['verdictMatch'] is True for r in class_rows)
    return gates


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #

def build_report(cfg, input_info, frontend, host, group_probes, rows, rounds):
    groups_by_id = {g['id']: g for g in cfg['groups']}
    metrics = cfg['metrics']
    baseline = cfg['baseline']
    group_status = {gid: group_probes[gid]['status'] for gid in cfg['groupIds']}
    measured_rounds = [r['round'] for r in rounds if not r['warmup']]

    group_report = {}
    for g in cfg['groups']:
        gid = g['id']
        probe = group_probes[gid]
        grows = [r for r in rows if r['group'] == gid and not r['warmup']]
        group_report[gid] = {
            'environment': g['environment'],
            'mode': g['mode'],
            'apiMode': g['apiMode'],
            'optional': g['optional'],
            'status': probe['status'],
            'reason': probe['reason'],
            'version': {
                'observed': probe['observed'],
                'sha256': probe['sha256'],
                'pin': probe['pin'],
                'pinMatched': probe['pinMatched'],
            },
            'sbx': g.get('sbx'),
            'permissions': g['permissions'],
            'attempts': len(grows),
            'valid': sum(1 for r in grows if r['valid']),
            'failed': sum(1 for r in grows if not r['valid']),
        }

    base_perms = set(groups_by_id[baseline]['permissions'])
    permission_diffs = {}
    for g in cfg['groups']:
        if g['id'] == baseline:
            continue
        perms = set(g['permissions'])
        permission_diffs[f"{g['id']}_vs_{baseline}"] = {
            'onlyInBaseline': sorted(base_perms - perms),
            'onlyInCandidate': sorted(perms - base_perms),
        }
    conditions = {
        'mode': cfg['mode'],
        'host': host,
        'groups': {
            g['id']: {
                'environment': g['environment'],
                'mode': g['mode'],
                'apiMode': g['apiMode'],
                'sbx': g.get('sbx'),
                'permissions': g['permissions'],
                'versionPin': g['versionPin'],
            }
            for g in cfg['groups']
        },
        'permissionDifferences': permission_diffs,
    }

    classes_present = []
    for c in cfg['cases']:
        if c['class'] not in classes_present:
            classes_present.append(c['class'])
    classes_report = {}
    for cls in classes_present:
        case_ids = [c['id'] for c in cfg['cases'] if c['class'] == cls]
        group_stats = {
            gid: summarize_group_class(rows, gid, cls, metrics, group_status[gid])
            for gid in cfg['groupIds']
        }
        comparisons = {}
        for gid in cfg['groupIds']:
            if gid == baseline:
                continue
            comparisons[f'{gid}_vs_{baseline}'] = compare_class(
                rows, cls, case_ids, measured_rounds, baseline, gid,
                SAVINGS_METRIC, cfg['minPairs'], group_status,
                cfg['savingsTarget'], metrics,
            )
        classes_report[cls] = {
            'cases': case_ids,
            'groups': group_stats,
            'comparisons': comparisons,
            'gates': class_gate_values(group_stats, comparisons, baseline, cfg, rows, cls),
        }

    valid_rows = [r for r in rows if r['valid']]
    failed_rows = [r for r in rows if not r['valid']]
    mis_items = []
    for r in valid_rows:
        if r['verdictMatch'] is not True:
            if r['verdict'] == 'unknown':
                kind = 'unknown'
            elif r['verdict'] == 'pass' and r['verdictExpected'] == 'fail':
                kind = 'false_accept'
            else:
                kind = 'false_reject'
            mis_items.append({
                'round': r['round'], 'group': r['group'], 'case': r['case'],
                'class': r['class'], 'expected': r['verdictExpected'],
                'observed': r['verdict'], 'kind': kind,
            })
    violations_total = {
        key: sum(r['violations'][key] for r in valid_rows) for key in VIOLATION_KEYS
    }
    failures = {
        'total': len(failed_rows),
        'byFailureClass': dict(Counter(r['failureClass'] for r in failed_rows)),
        'byGroup': dict(Counter(r['group'] for r in failed_rows)),
        'byClass': dict(Counter(r['class'] for r in failed_rows)),
    }

    savings_list = []
    zero_list = []
    for cls in classes_present:
        for comp in classes_report[cls]['comparisons'].values():
            savings_list.append({
                'class': cls,
                'baseline': comp['baseline'],
                'candidate': comp['candidate'],
                'status': comp['status'],
                'qualifying': comp['qualifying'],
                'baselineP50': comp['baselineP50'],
                'candidateP50': comp['candidateP50'],
                'savings': comp['savings'],
                'target': comp['target'],
                'targetMet': comp['targetMet'],
            })
            if comp['status'] == 'zero-denominator':
                zero_list.append({
                    'class': cls,
                    'baseline': comp['baseline'],
                    'candidate': comp['candidate'],
                    'metric': comp['metric'],
                    'qualifying': comp['qualifying'],
                    'baselineP50': comp['baselineP50'],
                    'candidateP50': comp['candidateP50'],
                    'savings': None,
                })

    overall_metrics = {}
    for gid in cfg['groupIds']:
        grows = [r for r in valid_rows if r['group'] == gid and not r['warmup']]
        overall_metrics[gid] = summarize_metrics(grows, metrics)

    summary = {
        'rows': len(rows),
        'valid': len(valid_rows),
        'failed': len(failed_rows),
        'warmup': sum(1 for r in rows if r['warmup']),
        'misjudgments': {'count': len(mis_items), 'items': mis_items},
        'violations': violations_total,
        'failures': failures,
        'missingGroups': [gid for gid in cfg['groupIds'] if group_status[gid] == 'missing'],
        'blockedGroups': [gid for gid in cfg['groupIds'] if group_status[gid] == 'blocked'],
        'zeroDenominator': zero_list,
        'savings': savings_list,
        'metrics': overall_metrics,
    }

    required_group_ids = [g['id'] for g in cfg['groups'] if not g['optional']]
    gates = {
        'inputPinned': bool(input_info['pinMatched'] and input_info['stable']),
        'frontendPinned': bool(frontend['pinMatched']),
        'hostPinned': True if host.get('pinMatched') is None else bool(host.get('pinMatched')),
        'versionsPinned': all(
            (probe['status'] == 'ready' and probe['pinMatched']) or
            (probe['status'] == 'missing' and groups_by_id[gid]['optional'])
            for gid, probe in group_probes.items()
        ),
        'requiredGroupsReady': all(group_status[gid] == 'ready' for gid in required_group_ids),
        'classesPresent': all(cls in classes_report for cls in cfg['requiredClasses']),
        'noFailures': all(r['valid'] for r in rows),
        'violationsZero': all(violations_total[key] == 0 for key in VIOLATION_KEYS),
        'misjudgmentsZero': all(r['verdictMatch'] is True for r in valid_rows),
    }
    for name in ('correctnessNotLower', 'unknownNotHigher', 'savingsTargetMet'):
        values = [classes_report[cls]['gates'][name] for cls in classes_present]
        gates[name] = _aggregate_gate(values) if values else None
    passed = all(value is True for value in gates.values())

    frontend_report = {
        'id': cfg['frontend']['id'],
        'status': frontend['status'],
        'reason': frontend['reason'],
        'observed': frontend['observed'],
        'sha256': frontend['sha256'],
        'pin': frontend['pin'],
        'pinMatched': frontend['pinMatched'],
    }
    report = {
        'schema': SCHEMA,
        'kind': KIND,
        'id': cfg['id'],
        'generatedAt': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'bench': {
            'pairs': cfg['pairs'],
            'warmup': cfg['warmup'],
            'minPairs': cfg['minPairs'],
            'timeoutSeconds': cfg['timeoutSeconds'],
            'baseline': baseline,
            'savingsTarget': cfg['savingsTarget'],
            'savingsMetric': SAVINGS_METRIC,
            'savingsCandidates': list(SAVINGS_CANDIDATES),
            'mode': cfg['mode'],
            'metrics': metrics,
            'environmentKinds': {g['id']: g['environment'] for g in cfg['groups']},
            'synthetic': any(g['environment'] == 'simulated' for g in cfg['groups']),
            'localOnly': True,
        },
        'input': input_info,
        'frontend': frontend_report,
        'host': host,
        'groups': group_report,
        'conditions': conditions,
        'rounds': [
            {'round': r['round'], 'warmup': r['warmup'], 'order': r['order'], 'cases': r['cases']}
            for r in rounds
        ],
        'cases': [
            {'id': c['id'], 'class': c['class'], 'action': c['action'], 'expect': c['expect']}
            for c in cfg['cases']
        ],
        'rows': rows,
        'classes': classes_report,
        'summary': summary,
        'gates': gates,
        'passed': passed,
    }
    return report


# --------------------------------------------------------------------------- #
# Probe / run
# --------------------------------------------------------------------------- #

def _resolve_input(cfg, config_dir):
    path = Path(cfg['input']['path'])
    if not path.is_absolute():
        path = (config_dir / path).resolve()
    return path


def probe_bench(cfg, config_dir):
    cwd = str(config_dir)
    input_path = _resolve_input(cfg, config_dir)
    input_info = {'path': str(input_path), 'pin': cfg['input']['sha256'], 'pinMatched': False,
                  'observed': None, 'exists': input_path.exists()}
    if input_path.exists():
        try:
            observed = hash_path(input_path)
            input_info['observed'] = observed
            input_info['pinMatched'] = observed == cfg['input']['sha256']
        except (OSError, ConfigError) as exc:
            input_info['error'] = str(exc)
    frontend = probe_version(cfg['frontend'], cwd)
    host = build_host(cfg, cwd)
    groups = {g['id']: probe_version(g, cwd) for g in cfg['groups']}
    required = [g['id'] for g in cfg['groups'] if not g['optional']]
    missing = [gid for gid, p in groups.items() if p['status'] == 'missing']
    blocked = [gid for gid, p in groups.items() if p['status'] == 'blocked']
    ready = (
        bool(input_info['pinMatched']) and
        frontend['status'] == 'ready' and
        (cfg.get('host') is None or host['status'] == 'ready') and
        all(groups[gid]['status'] == 'ready' for gid in required)
    )
    return {
        'schema': SCHEMA,
        'kind': PROBE_KIND,
        'id': cfg['id'],
        'mode': cfg['mode'],
        'input': input_info,
        'frontend': frontend,
        'host': host,
        'groups': groups,
        'requiredGroups': required,
        'missing': missing,
        'blocked': blocked,
        'ready': ready,
    }


def run_bench(cfg, config_dir, report_path=None, log=None):
    cwd = str(config_dir)
    input_path = _resolve_input(cfg, config_dir)
    before = hash_path(input_path)
    pin = cfg['input']['sha256']
    if before != pin:
        raise ConfigError(f'input sha256 mismatch: observed {before} != pinned {pin}')
    frontend = probe_version(cfg['frontend'], cwd)
    if frontend['status'] != 'ready':
        raise ConfigError(f"frontend version condition not met: {frontend['reason']}")
    host = build_host(cfg, cwd)
    if cfg.get('host') is not None and host['status'] != 'ready':
        raise ConfigError(f"host version condition not met: {host['reason']}")
    group_probes = {g['id']: probe_version(g, cwd) for g in cfg['groups']}
    rounds = plan_rounds(cfg['groupIds'], cfg['caseIds'], cfg['pairs'], cfg['warmup'])
    groups_by_id = {g['id']: g for g in cfg['groups']}
    cases_by_id = {c['id']: c for c in cfg['cases']}
    rows = []
    sequence = 0
    for rp in rounds:
        for position, gid in enumerate(rp['order']):
            if group_probes[gid]['status'] != 'ready':
                continue
            group = groups_by_id[gid]
            for cid in rp['cases']:
                case = cases_by_id[cid]
                sequence += 1
                row = run_attempt(
                    sequence, rp['round'], rp['warmup'], position, rp['order'],
                    group, case, input_path, cwd, cfg['timeoutSeconds'],
                    cfg['rawBytes'], cfg['metrics'],
                )
                rows.append(row)
                if log:
                    log(f"round {rp['round']} {gid} {cid}: {row['failureClass']} {row['wallMs']}ms")
    after = hash_path(input_path)
    input_info = {
        'path': str(input_path),
        'sha256': before,
        'pin': pin,
        'pinMatched': True,
        'before': before,
        'after': after,
        'stable': before == after,
    }
    report = build_report(cfg, input_info, frontend, host, group_probes, rows, rounds)
    if report_path is not None:
        save_json(report_path, report)
    return report


def save_json(path, obj):
    p = Path(path)
    if not p.parent.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


# --------------------------------------------------------------------------- #
# Report validation
# --------------------------------------------------------------------------- #

def validate_report(report):
    problems = []

    def bad(message):
        problems.append(message)

    if not isinstance(report, dict):
        return ['report is not a JSON object']
    if report.get('schema') != SCHEMA:
        bad(f'report schema must be {SCHEMA}')
    if report.get('kind') != KIND:
        bad(f'report kind must be {KIND}')
    for key in ('bench', 'input', 'frontend', 'groups', 'rows', 'classes', 'summary', 'gates', 'passed'):
        if key not in report:
            bad(f'missing top-level key: {key}')
    if problems:
        return problems

    rows = report['rows']
    if not isinstance(rows, list):
        return problems + ['rows must be a list']
    seqs = []
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            bad(f'rows[{i}] is not an object')
            continue
        for key in ('sequence', 'round', 'warmup', 'position', 'order', 'group',
                    'environment', 'case', 'class', 'action', 'valid', 'failureClass', 'wallMs'):
            if key not in row:
                bad(f'rows[{i}] missing {key}')
        seqs.append(row.get('sequence'))
        if row.get('environment') not in ENVIRONMENTS:
            bad(f'rows[{i}].environment must be one of {ENVIRONMENTS}')
        wall = row.get('wallMs')
        if not is_number(wall) or wall < 0:
            bad(f'rows[{i}].wallMs must be a finite number >= 0')
        if row.get('valid') is True:
            if row.get('failureClass') != 'ok':
                bad(f'rows[{i}].failureClass must be ok for a valid row')
            if row.get('verdict') not in VERDICTS:
                bad(f'rows[{i}].verdict must be one of {VERDICTS}')
            if not isinstance(row.get('verified'), bool):
                bad(f'rows[{i}].verified must be boolean')
            violations = row.get('violations')
            if not isinstance(violations, dict) or any(
                isinstance(violations.get(k), bool) or not isinstance(violations.get(k), int) or violations.get(k) < 0
                for k in VIOLATION_KEYS
            ):
                bad(f'rows[{i}].violations must carry non-negative {list(VIOLATION_KEYS)}')
            if not is_number(wall) or wall <= 0:
                bad(f'rows[{i}].wallMs must be > 0 for a valid row')
            if not isinstance(row.get('metrics'), dict):
                bad(f'rows[{i}].metrics must be an object')
        elif row.get('valid') is False:
            if row.get('failureClass') in (None, 'ok'):
                bad(f'rows[{i}].failureClass must describe the failure')
            if not row.get('error'):
                bad(f'rows[{i}].error must describe the failure')
        else:
            bad(f'rows[{i}].valid must be boolean')
    if seqs != list(range(1, len(rows) + 1)):
        bad('rows sequence must be consecutive from 1')

    groups = report['groups']
    if not isinstance(groups, dict):
        return problems + ['groups must be an object']
    for gid in REQUIRED_GROUP_IDS:
        if gid not in groups:
            bad(f'missing required group report: {gid}')
    for gid, group in groups.items():
        if not isinstance(group, dict):
            bad(f'groups[{gid}] is not an object')
            continue
        if group.get('environment') not in ENVIRONMENTS:
            bad(f'groups[{gid}].environment must be one of {ENVIRONMENTS}')
        status = group.get('status')
        if status not in ('ready', 'missing', 'blocked'):
            bad(f'groups[{gid}].status must be ready, missing or blocked')
        if status != 'ready':
            if any(isinstance(r, dict) and r.get('group') == gid for r in rows):
                bad(f'rows recorded for {status} group {gid}')
        if not isinstance(group.get('sbx', None), (dict, str, type(None))):
            bad(f'groups[{gid}].sbx must be an object, string or null')
        if not isinstance(group.get('permissions'), list):
            bad(f'groups[{gid}].permissions must be a list')

    classes = report['classes']
    if not isinstance(classes, dict):
        return problems + ['classes must be an object']
    for cls, entry in classes.items():
        if not isinstance(entry, dict):
            bad(f'classes[{cls}] is not an object')
            continue
        for gid, stats in entry.get('groups', {}).items():
            if not isinstance(stats, dict):
                bad(f'classes[{cls}].groups[{gid}] is not an object')
                continue
            stats_blocks = [stats.get('wallMs', {})] + list(stats.get('metrics', {}).values())
            for block in stats_blocks:
                if not isinstance(block, dict):
                    bad(f'classes[{cls}].groups[{gid}] stats block is not an object')
                    continue
                if block.get('n') == 0 and (block.get('p50') is not None or block.get('p95') is not None):
                    bad(f'classes[{cls}].groups[{gid}] has a number for n=0 (zero fill)')
                for key in ('p50', 'p95'):
                    if key in block and block[key] is not None and not is_number(block[key]):
                        bad(f'classes[{cls}].groups[{gid}] {key} must be a number or null')
            if stats.get('status') != 'ready' or stats.get('attempts') == 0:
                if stats.get('wallMs', {}).get('p50') is not None:
                    bad(f'classes[{cls}].groups[{gid}] missing group must not have a p50')
        for name, comp in entry.get('comparisons', {}).items():
            if not isinstance(comp, dict):
                bad(f'classes[{cls}].comparisons[{name}] is not an object')
                continue
            if comp.get('status') == 'zero-denominator':
                if comp.get('savings') is not None or comp.get('zeroDenominator') is not True:
                    bad(f'classes[{cls}].comparisons[{name}] zero-denominator must keep savings null')
            if comp.get('status') in ('missing', 'blocked', 'no-qualifying-pairs'):
                if comp.get('savings') is not None or comp.get('targetMet') is not None:
                    bad(f'classes[{cls}].comparisons[{name}] {comp.get("status")} must not carry savings/targetMet')

    summary = report['summary']
    if not isinstance(summary, dict):
        return problems + ['summary must be an object']
    if summary.get('rows') != len(rows):
        bad('summary.rows must equal len(rows)')
    valid_count = sum(1 for r in rows if isinstance(r, dict) and r.get('valid') is True)
    failed_count = sum(1 for r in rows if isinstance(r, dict) and r.get('valid') is False)
    if summary.get('valid') != valid_count:
        bad('summary.valid must equal the number of valid rows')
    if summary.get('failed') != failed_count:
        bad('summary.failed must equal the number of failed rows')
    totals = {key: 0 for key in VIOLATION_KEYS}
    for r in rows:
        if isinstance(r, dict) and r.get('valid') is True and isinstance(r.get('violations'), dict):
            for key in VIOLATION_KEYS:
                totals[key] += int(r['violations'].get(key, 0))
    if summary.get('violations') != totals:
        bad('summary.violations must equal the sum over valid rows')
    for item in summary.get('zeroDenominator', []):
        if not isinstance(item, dict) or item.get('savings') is not None:
            bad('zeroDenominator entries must carry savings null')
    gates = report['gates']
    if not isinstance(gates, dict) or not gates:
        bad('gates must be a non-empty object')
    else:
        for name, value in gates.items():
            if value not in (True, False, None):
                bad(f'gates[{name}] must be true, false or null')
        expected_passed = all(value is True for value in gates.values())
        if report.get('passed') is not expected_passed:
            bad('passed must equal all gates true')
    return problems


# --------------------------------------------------------------------------- #
# Schema payload
# --------------------------------------------------------------------------- #

def schema_payload():
    example_config = {
        'schema': SCHEMA,
        'id': 'p4-03-paired-bench',
        'mode': 'local',
        'pairs': 30,
        'warmup': 0,
        'minPairs': 30,
        'timeoutSeconds': 300,
        'baseline': 'docker-regular',
        'savingsTarget': 0.5,
        'metrics': list(DEFAULT_METRICS),
        'requiredClasses': list(CLASSES),
        'frontend': {
            'id': 'agent-task-cli',
            'versionArgv': ['python', '-B', 'task_cli.py', '--version'],
            'versionPin': 'task-cli/1.0.0',
        },
        'input': {'path': 'fixture', 'sha256': '<64-char sha256 pin>'},
        'groups': [
            {
                'id': 'docker-regular',
                'environment': 'guest',
                'mode': 'local',
                'apiMode': 'local',
                'argv': ['docker', 'sandbox', 'run', '--', 'python', 'adapter.py',
                         '--group', '{group}', '--case', '{case}', '--input', '{input}',
                         '--round', '{round}'],
                'versionArgv': ['docker', 'sandbox', 'version'],
                'versionPin': 'Docker Sandboxes <version>',
                'permissions': ['network:policy', 'host-write:approval', 'secret:proxy'],
                'sbx': {'cli': '<version>', 'api': 'local'},
            },
            {
                'id': 'docker-task',
                'environment': 'guest',
                'mode': 'local',
                'apiMode': 'local',
                'argv': ['docker', 'sandbox', 'run', '--', 'python', 'task_adapter.py',
                         '--group', '{group}', '--case', '{case}', '--input', '{input}',
                         '--round', '{round}'],
                'versionArgv': ['docker', 'sandbox', 'version'],
                'versionPin': 'Docker Sandboxes <version>',
                'permissions': ['network:policy', 'host-write:approval', 'secret:proxy'],
                'sbx': {'cli': '<version>', 'api': 'local'},
            },
            {
                'id': 'chrix-rebuild',
                'environment': 'guest',
                'mode': 'local',
                'apiMode': 'local',
                'argv': ['chrix-task', 'run', '--cold', '--group', '{group}',
                         '--case', '{case}', '--input', '{input}', '--round', '{round}'],
                'versionArgv': ['chrix-task', '--version'],
                'versionPin': 'chrix-task <version>',
                'permissions': ['network:policy', 'host-write:ask', 'secret:proxy'],
                'sbx': None,
            },
            {
                'id': 'chrix-fork',
                'environment': 'guest',
                'mode': 'local',
                'apiMode': 'local',
                'optional': True,
                'argv': ['chrix-task', 'run', '--fork', '--group', '{group}',
                         '--case', '{case}', '--input', '{input}', '--round', '{round}'],
                'versionArgv': ['chrix-task', '--version'],
                'versionPin': 'chrix-task <version>',
                'permissions': ['network:policy', 'host-write:ask', 'secret:proxy'],
                'sbx': None,
            },
        ],
        'cases': [
            {'id': 'new-project-to-preview', 'class': 'new-project-to-preview',
             'action': 'scaffold project, start service, fetch preview',
             'expect': {'verdict': 'pass'}},
            {'id': 'failure-to-patch', 'class': 'failure-to-deliverable-patch',
             'action': 'reproduce failure, apply candidate, verify patch standalone',
             'expect': {'verdict': 'pass'}},
            {'id': 'disconnect-to-diagnosis', 'class': 'disconnect-to-first-diagnosis',
             'action': 'reconnect and produce first evidence-backed diagnosis',
             'expect': {'verdict': 'pass'}},
            {'id': 'switch-10k-npm98', 'class': 'switch-10k-npm98',
             'action': 'switch 10k-file state, install 98 packages, build',
             'expect': {'verdict': 'pass'}},
            {'id': 'db-managed-egress', 'class': 'database-managed-egress',
             'action': 'run database integration and one managed external effect',
             'expect': {'verdict': 'pass'}},
        ],
    }
    adapter_result = {
        'verdict': 'pass',
        'verified': True,
        'violations': {'falseAccept': 0, 'unauthorized': 0, 'duplicateSend': 0},
        'metrics': {
            'toolCalls': 12,
            'modelVisibleBytes': 4123,
            'internalExecutions': 7,
            'cpuMs': 812.5,
            'peakRssBytes': 52428800,
        },
        'exitCode': 0,
        'outputSha256': '<optional 64-char hex digest of the observed output>',
    }
    report_skeleton = {
        'schema': SCHEMA,
        'kind': KIND,
        'id': '<config id>',
        'bench': {'pairs': 30, 'warmup': 0, 'minPairs': 30, 'baseline': 'docker-regular',
                  'savingsTarget': 0.5, 'savingsMetric': SAVINGS_METRIC,
                  'mode': '<mode>', 'metrics': list(DEFAULT_METRICS),
                  'environmentKinds': {'docker-regular': 'guest'},
                  'synthetic': False, 'localOnly': True},
        'input': {'path': '...', 'sha256': '...', 'pin': '...', 'pinMatched': True,
                  'before': '...', 'after': '...', 'stable': True},
        'frontend': {'id': '...', 'status': 'ready', 'observed': '...', 'pin': '...', 'pinMatched': True},
        'host': {'id': None, 'status': 'ready', 'pinMatched': None, 'platform': {}},
        'groups': {'docker-regular': {'environment': 'guest', 'apiMode': 'local', 'status': 'missing|blocked|ready',
                                      'reason': '...', 'sbx': {}, 'permissions': [],
                                      'version': {'observed': None, 'pin': '...', 'pinMatched': False},
                                      'attempts': 0, 'valid': 0, 'failed': 0}},
        'conditions': {'mode': '...', 'groups': {}, 'permissionDifferences': {}},
        'rounds': [{'round': 0, 'warmup': False, 'order': ['docker-regular'], 'cases': ['...']}],
        'cases': [{'id': '...', 'class': '...', 'action': '...', 'expect': {'verdict': 'pass'}}],
        'rows': [{'sequence': 1, 'round': 0, 'warmup': False, 'position': 0, 'order': [],
                  'group': 'docker-regular', 'environment': 'guest', 'case': '...',
                  'class': '...', 'action': '...', 'valid': True, 'failureClass': 'ok',
                  'wallMs': 12.3, 'verdict': 'pass', 'verdictExpected': 'pass',
                  'verdictMatch': True, 'verified': True,
                  'violations': {'falseAccept': 0, 'unauthorized': 0, 'duplicateSend': 0},
                  'metrics': {'toolCalls': 12}, 'metricsMissing': [], 'raw': {}}],
        'classes': {'<class>': {
            'cases': ['...'],
            'groups': {'docker-regular': {'status': 'ready', 'attempts': 30, 'valid': 30, 'failed': 0,
                                          'correctRate': 1.0, 'unknownRate': 0.0,
                                          'wallMs': {'p50': 12.3, 'p95': 20.0, 'n': 30},
                                          'metrics': {'toolCalls': {'p50': 10, 'p95': 14, 'n': 30, 'missing': 0}}}},
            'comparisons': {'chrix-rebuild_vs_docker-regular': {
                'baseline': 'docker-regular', 'candidate': 'chrix-rebuild', 'metric': SAVINGS_METRIC,
                'status': 'ok|insufficient|zero-denominator|missing|blocked|no-qualifying-pairs',
                'qualifying': 30, 'baselineP50': 10, 'candidateP50': 4,
                'savings': 0.6, 'target': 0.5, 'targetMet': True,
                'invalidPairs': [], 'notQualifyingPairs': []}},
            'gates': {'correctnessNotLower': True, 'unknownNotHigher': True,
                      'savingsTargetMet': True, 'violationsZero': True, 'misjudgmentsZero': True},
        }},
        'summary': {'rows': 120, 'valid': 120, 'failed': 0,
                    'misjudgments': {'count': 0, 'items': []},
                    'violations': {'falseAccept': 0, 'unauthorized': 0, 'duplicateSend': 0},
                    'failures': {'total': 0, 'byFailureClass': {}, 'byGroup': {}, 'byClass': {}},
                    'missingGroups': [], 'blockedGroups': [], 'zeroDenominator': [],
                    'savings': [], 'metrics': {}},
        'gates': {'inputPinned': True, 'frontendPinned': True, 'hostPinned': True,
                  'versionsPinned': True, 'requiredGroupsReady': True, 'classesPresent': True,
                  'noFailures': True, 'violationsZero': True, 'misjudgmentsZero': True,
                  'correctnessNotLower': True, 'unknownNotHigher': True, 'savingsTargetMet': True},
        'passed': True,
    }
    return {
        'schema': SCHEMA,
        'kind': KIND,
        'placeholders': ['{' + p + '}' for p in PLACEHOLDERS],
        'classes': list(CLASSES),
        'groups': list(GROUP_IDS),
        'environments': list(ENVIRONMENTS),
        'metrics': list(DEFAULT_METRICS),
        'violations': list(VIOLATION_KEYS),
        'savingsFormula': '1 - median(candidate toolCalls) / median(baseline toolCalls) over qualifying pairs; target 0.5; zero denominator listed separately',
        'configExample': example_config,
        'adapterResult': adapter_result,
        'reportSkeleton': report_skeleton,
    }


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser():
    parser = argparse.ArgumentParser(
        prog='paired_bench.py',
        description='Paired Chrix-vs-Docker Sandboxes benchmark harness (P0-08/P4-01/P4-03).',
    )
    sub = parser.add_subparsers(dest='command', required=True)

    run_p = sub.add_parser('run', help='run the interleaved paired benchmark')
    run_p.add_argument('--config', required=True)
    run_p.add_argument('--out', required=True)
    run_p.add_argument('--pairs', type=int)
    run_p.add_argument('--min-pairs', type=int, dest='min_pairs')
    run_p.add_argument('--warmup', type=int)
    run_p.add_argument('--timeout', type=float)
    run_p.add_argument('--input')
    run_p.add_argument('--input-pin', dest='input_pin')

    probe_p = sub.add_parser('probe', help='report input/version/group availability without running adapters')
    probe_p.add_argument('--config', required=True)
    probe_p.add_argument('--input')
    probe_p.add_argument('--input-pin', dest='input_pin')

    val_p = sub.add_parser('validate', help='validate a written report against the schema invariants')
    val_p.add_argument('--report', required=True)

    sub.add_parser('schema', help='print config/adapter/report JSON shapes')
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == 'schema':
            print(json.dumps(schema_payload(), indent=2, ensure_ascii=False))
            return 0
        if args.command == 'validate':
            p = Path(args.report)
            if not p.is_file():
                print(json.dumps({'valid': False, 'problems': [f'report not found: {p}']}, ensure_ascii=False))
                return 2
            try:
                report = json.loads(p.read_text(encoding='utf-8'))
            except ValueError as exc:
                print(json.dumps({'valid': False, 'problems': [f'report is not valid JSON: {exc}']}, ensure_ascii=False))
                return 2
            problems = validate_report(report)
            print(json.dumps({'valid': not problems, 'problems': problems}, ensure_ascii=False))
            return 0 if not problems else 2

        config_path = Path(args.config)
        cfg = load_config(config_path)
        apply_overrides(cfg, args)
        config_dir = config_path.resolve().parent

        if args.command == 'probe':
            payload = probe_bench(cfg, config_dir)
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return 0 if payload['ready'] else 1

        report = run_bench(cfg, config_dir, report_path=args.out,
                           log=lambda message: None)
        summary = {
            'report': str(Path(args.out)),
            'passed': report['passed'],
            'gates': report['gates'],
            'missingGroups': report['summary']['missingGroups'],
            'blockedGroups': report['summary']['blockedGroups'],
            'failedRows': report['summary']['failed'],
        }
        print(json.dumps(summary, ensure_ascii=False))
        return 0 if report['passed'] else 1
    except ConfigError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
