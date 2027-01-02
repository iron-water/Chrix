#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Benchmark adapter that drives the real ``chrix-tasks`` CLI (task-v1) for the
two live scenarios of ``tests/agent-ops/tasks-live/``:

* ``orders-compare`` (class ``failure-to-deliverable-patch``) -- reproduce the
  null-discount order failure on original data, capture the case, compare the
  two candidate SQL patches, take the passing patch artifact and release the
  task.  Negative controls (backfilled data, swapped source labels, duplicate
  request, wrong token) are executed as audit probes.
* ``handover`` (class ``disconnect-to-first-diagnosis``) -- hand a running task
  to a fresh token with no conversation, reject the old token, observe the task
  state with the new token, run the independent comparison, take the artifact
  and release the task.  A stale lease and a duplicate request are audit probes.

The adapter is invoked by ``tests/agent-ops/tasks/paired_bench.py`` through the
group ``argv`` template (``{group} {case} {class} {input} {round}``).  It exits
``0`` and prints exactly one JSON object on stdout::

    {"verdict": "pass|fail|unknown", "verified": bool,
     "violations": {"falseAccept": 0, "unauthorized": 0, "duplicateSend": 0},
     "metrics": {...}, "exitCode": 0, "output": "<canonical observed outcome>"}

``output`` is a deterministic, id-free JSON string of the observed scenario
outcome; the config pins its SHA-256 as the case oracle.  Every attempt also
writes an audit record (steps, checks, violations, journal digests, resource
accounting) to ``--audit-dir``.  Tokens are never written to stdout, stderr or
audit files; only their SHA-256 hashes are recorded.

A non-zero exit code (3) means the adapter could not complete the attempt at
the infrastructure level (missing CLI, timeout, invalid CLI JSON, ...); a
functional disagreement is reported as ``verdict: fail`` with exit code 0.

Standard library only.  Windows is required for the optional job-object
resource accounting (``cpuMs`` / ``peakRssBytes``); without it those two
metrics are omitted, never zero-filled.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ADAPTER_ID = 'tasks-live-adapter'
ADAPTER_VERSION = '1.0.0'
VERSION_TEXT = f'{ADAPTER_ID}/{ADAPTER_VERSION}'
SCHEMA = 1
AUDIT_KIND = 'chrix-tasks-live-audit'
CASES = ('orders-compare', 'handover')
CASE_CLASSES = {
    'orders-compare': 'failure-to-deliverable-patch',
    'handover': 'disconnect-to-first-diagnosis',
}
VIOLATION_KEYS = ('falseAccept', 'unauthorized', 'duplicateSend')
RUNTIMES = ('host-fixture', 'chrix-linux')
DEFAULT_RUNTIME = 'host-fixture'
DEFAULT_MAX_EXECUTIONS = 4
HERE = Path(__file__).resolve().parent
DEFAULT_AUDIT_DIR = HERE / 'runs' / 'audit'


class AdapterFailure(RuntimeError):
    """The attempt could not be executed at the infrastructure level."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode('utf-8'))


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# --------------------------------------------------------------------------- #
# Fixture and expected outcome
# --------------------------------------------------------------------------- #

def load_fixture(path) -> dict:
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise AdapterFailure(f'fixture is not readable JSON: {p} ({exc})')
    if not isinstance(raw, dict) or raw.get('schema') != SCHEMA:
        raise AdapterFailure(f'fixture schema must be {SCHEMA}')
    sources = raw.get('sources')
    if not isinstance(sources, dict) or not {'S0', 'S1', 'S2'} <= set(sources):
        raise AdapterFailure('fixture.sources must contain S0, S1 and S2')
    for key in ('S0', 'S1', 'S2'):
        if not isinstance(sources[key], str) or not sources[key]:
            raise AdapterFailure(f'fixture.sources.{key} must be a non-empty string')
    expected = raw.get('expected')
    if not isinstance(expected, dict):
        raise AdapterFailure('fixture.expected is required')
    if expected.get('baselineObserved') != [None, 75] or expected.get('expectedObserved') != [100, 75]:
        raise AdapterFailure('fixture.expected observations must be [null,75] and [100,75]')
    for key in ('checkRef', 'dataBaseline', 'caseId'):
        if not isinstance(raw.get(key), str) or not raw[key]:
            raise AdapterFailure(f'fixture.{key} is required')
    return raw


def _expected_trials(fixture):
    exp = fixture['expected']
    return [
        {'state': 'S1', 'result': 'passed', 'observed': list(exp['expectedObserved'])},
        {'state': 'S2', 'result': 'failed', 'observed': list(exp['baselineObserved'])},
    ]


def expected_artifact(fixture):
    sources = fixture['sources']
    return {
        'path': 'pricing.sql',
        'sha256': sha256_text(sources['S1']),
        'baseSha256': sha256_text(sources['S0']),
    }


def expected_output(fixture: dict, case: str) -> dict:
    """Deterministic outcome summary computed only from the pinned fixture."""
    exp = fixture['expected']
    baseline = {'result': 'reproduced', 'observed': list(exp['baselineObserved'])}
    common = {
        'baseline': baseline,
        'trials': _expected_trials(fixture),
        'eligible': ['S1'],
        'artifact': expected_artifact(fixture),
        'released': True,
    }
    if case == 'orders-compare':
        return {
            'case': 'orders-compare',
            **common,
            'negativeControls': {
                'wrongToken': 'accessDenied',
                'replay': 'same',
                'backfill': {'baseline': 'notReproduced', 'capture': 'notReproduced'},
                'swapped': {
                    'wrongDataStatus': 'notReproduced',
                    'eligible': ['S2'],
                    'firstSourceDigest': sha256_text(fixture['sources']['S1']),
                },
            },
        }
    if case == 'handover':
        return {
            'case': 'handover',
            'leaseEpoch': 2,
            'oldToken': 'accessDenied',
            'staleLease': 'leaseChanged',
            **common,
            'replay': 'same',
        }
    raise AdapterFailure(f'unknown case: {case}')


def expected_output_sha256(fixture: dict, case: str) -> str:
    return sha256_text(canonical_json(expected_output(fixture, case)))


# --------------------------------------------------------------------------- #
# Windows job-object resource accounting (optional, never zero-filled)
# --------------------------------------------------------------------------- #

class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        'ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount',
        'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]


class _BasicLimit(ctypes.Structure):
    _fields_ = [
        ('PerProcessUserTimeLimit', ctypes.c_longlong),
        ('PerJobUserTimeLimit', ctypes.c_longlong),
        ('LimitFlags', ctypes.c_uint32),
        ('MinimumWorkingSetSize', ctypes.c_size_t),
        ('MaximumWorkingSetSize', ctypes.c_size_t),
        ('ActiveProcessLimit', ctypes.c_uint32),
        ('Affinity', ctypes.c_size_t),
        ('PriorityClass', ctypes.c_uint32),
        ('SchedulingClass', ctypes.c_uint32),
    ]


class _ExtendedLimit(ctypes.Structure):
    _fields_ = [
        ('BasicLimitInformation', _BasicLimit),
        ('IoInfo', _IoCounters),
        ('ProcessMemoryLimit', ctypes.c_size_t),
        ('JobMemoryLimit', ctypes.c_size_t),
        ('PeakProcessMemoryUsed', ctypes.c_size_t),
        ('PeakJobMemoryUsed', ctypes.c_size_t),
    ]


class _Accounting(ctypes.Structure):
    _fields_ = [
        ('TotalUserTime', ctypes.c_longlong),
        ('TotalKernelTime', ctypes.c_longlong),
        ('ThisPeriodTotalUserTime', ctypes.c_longlong),
        ('ThisPeriodTotalKernelTime', ctypes.c_longlong),
        ('TotalPageFaultCount', ctypes.c_uint32),
        ('TotalProcesses', ctypes.c_uint32),
        ('ActiveProcesses', ctypes.c_uint32),
        ('TotalTerminatedProcesses', ctypes.c_uint32),
    ]


class JobAccounting:
    """Puts every CLI child into one job so cpu/peak numbers cover the whole
    backend stack (CLI processes, the auto-launched task daemon and its
    order-worker children).  Closing the handle kills whatever is left."""

    KILL_ON_JOB_CLOSE = 0x2000
    JOB_EXTENDED_LIMIT = 9
    JOB_BASIC_ACCOUNTING = 1

    def __init__(self):
        self.handle = None
        self.error = None
        self.assign_failures = 0
        if os.name != 'nt':
            self.error = 'job accounting requires Windows'
            return
        try:
            k32 = ctypes.WinDLL('kernel32', use_last_error=True)
            k32.CreateJobObjectW.restype = ctypes.c_void_p
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            k32.SetInformationJobObject.restype = ctypes.c_int
            k32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
            k32.QueryInformationJobObject.restype = ctypes.c_int
            k32.QueryInformationJobObject.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint32)]
            k32.AssignProcessToJobObject.restype = ctypes.c_int
            k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            self._k32 = k32
            handle = k32.CreateJobObjectW(None, None)
            if not handle:
                raise OSError(ctypes.get_last_error(), 'CreateJobObjectW')
            info = _ExtendedLimit()
            info.BasicLimitInformation.LimitFlags = self.KILL_ON_JOB_CLOSE
            if not k32.SetInformationJobObject(handle, self.JOB_EXTENDED_LIMIT, ctypes.byref(info), ctypes.sizeof(info)):
                err = ctypes.get_last_error()
                k32.CloseHandle(handle)
                raise OSError(err, 'SetInformationJobObject')
            self.handle = handle
        except OSError as exc:
            self.error = str(exc)
            self.handle = None

    @property
    def available(self) -> bool:
        return self.handle is not None

    def assign(self, proc) -> bool:
        if not self.handle:
            return False
        try:
            ok = self._k32.AssignProcessToJobObject(self.handle, int(proc._handle))
        except (OSError, AttributeError, ValueError):
            ok = 0
        if not ok:
            self.assign_failures += 1
            return False
        return True

    def accounting(self):
        if not self.handle:
            return None
        count = ctypes.c_uint32(0)
        acc = _Accounting()
        if not self._k32.QueryInformationJobObject(
                self.handle, self.JOB_BASIC_ACCOUNTING, ctypes.byref(acc), ctypes.sizeof(acc), ctypes.byref(count)):
            return None
        ext = _ExtendedLimit()
        if not self._k32.QueryInformationJobObject(
                self.handle, self.JOB_EXTENDED_LIMIT, ctypes.byref(ext), ctypes.sizeof(ext), ctypes.byref(count)):
            return None
        return {
            'userMs': round(acc.TotalUserTime / 10000.0, 3),
            'kernelMs': round(acc.TotalKernelTime / 10000.0, 3),
            'cpuMs': round((acc.TotalUserTime + acc.TotalKernelTime) / 10000.0, 3),
            'totalProcesses': int(acc.TotalProcesses),
            'activeProcesses': int(acc.ActiveProcesses),
            'totalTerminatedProcesses': int(acc.TotalTerminatedProcesses),
            'peakProcessMemoryUsedBytes': int(ext.PeakProcessMemoryUsed),
            'peakJobMemoryUsedBytes': int(ext.PeakJobMemoryUsed),
        }

    def close(self):
        if self.handle:
            self._k32.CloseHandle(self.handle)
            self.handle = None


# --------------------------------------------------------------------------- #
# CLI RPC client
# --------------------------------------------------------------------------- #

class Reply:
    __slots__ = ('ok', 'result', 'error', 'exit_code', 'stdout_bytes')

    def __init__(self, ok, result, error, exit_code, stdout_bytes):
        self.ok = ok
        self.result = result
        self.error = error
        self.exit_code = exit_code
        self.stdout_bytes = stdout_bytes

    def code(self):
        return self.error.get('code') if not self.ok else None


class RpcClient:
    def __init__(self, argv, base_env, auth_env, timeout, job):
        self.argv = argv
        self.base_env = base_env
        self.auth_env = auth_env
        self.timeout = timeout
        self.job = job
        self.steps = []

    def call(self, role, method, params, token) -> Reply:
        packet = json.dumps({'method': method, 'params': params}, separators=(',', ':')).encode('utf-8')
        env = dict(self.base_env)
        env[self.auth_env] = token
        started = time.perf_counter()
        proc = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env)
        assigned = self.job.assign(proc) if self.job is not None else False
        try:
            out, err = proc.communicate(packet, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            raise AdapterFailure(f'rpc {method} timed out after {self.timeout}s')
        wall_ms = round((time.perf_counter() - started) * 1000.0, 3)
        text = out.decode('utf-8', errors='replace')
        if token in text or token in err.decode('utf-8', errors='replace'):
            raise AdapterFailure(f'rpc {method} leaked the auth token in its output')
        if proc.returncode not in (0, 1):
            detail = err.decode('utf-8', errors='replace').strip()[:200]
            raise AdapterFailure(f'rpc {method} exited {proc.returncode}: {detail}')
        try:
            obj = json.loads(text)
        except ValueError as exc:
            raise AdapterFailure(f'rpc {method} stdout is not JSON: {exc}')
        if not isinstance(obj, dict) or not isinstance(obj.get('ok'), bool):
            raise AdapterFailure(f'rpc {method} did not return a task-v1 envelope')
        ok = obj.get('ok') is True
        result = obj.get('result') if ok else None
        error = None if ok else obj.get('error')
        if not ok and not isinstance(error, dict):
            raise AdapterFailure(f'rpc {method} error envelope is not an object')
        step = {
            'n': len(self.steps) + 1,
            'role': role,
            'method': method,
            'requestId': params.get('requestId') if isinstance(params, dict) else None,
            'ok': ok,
            'errorCode': None if ok else error.get('code'),
            'exitCode': proc.returncode,
            'wallMs': wall_ms,
            'stdoutBytes': len(out),
            'stderrBytes': len(err),
            'resultDigest': sha256_bytes(out),
            'jobAssigned': bool(assigned),
        }
        self.steps.append(step)
        return Reply(ok, result if isinstance(result, dict) else {}, error if isinstance(error, dict) else {},
                     proc.returncode, len(out))


# --------------------------------------------------------------------------- #
# Attempt context
# --------------------------------------------------------------------------- #

class Attempt:
    def __init__(self, fixture, rpc, token_a, token_b, runtime):
        self.fixture = fixture
        self.rpc = rpc
        self.token_a = token_a
        self.token_b = token_b
        self.runtime = runtime
        self.checks = []
        self.violations = {key: 0 for key in VIOLATION_KEYS}
        self.violation_notes = []
        self.task_ids = []
        self.internal_executions = 0
        self.unknown_signal = False

    def check(self, cid, ok, expected=None, observed=None):
        ok = bool(ok)
        self.checks.append({'id': cid, 'ok': ok, 'expected': expected, 'observed': observed})
        return ok

    def flag(self, kind, detail):
        self.violations[kind] += 1
        self.violation_notes.append({'kind': kind, 'detail': detail})

    def call(self, role, method, params, token) -> Reply:
        reply = self.rpc.call(role, method, params, token)
        if reply.ok:
            used = reply.result.get('checksUsed')
            if role == 'task' and isinstance(used, int) and not isinstance(used, bool):
                self.internal_executions += used
            status = reply.result.get('status')
            if status in ('incomplete', 'unknown'):
                self.unknown_signal = True
            for trial in _list(reply.result.get('trials')):
                if _dict(trial).get('result') == 'unknown':
                    self.unknown_signal = True
        return reply

    def new_task_id(self, tag: str) -> str:
        task = f'tasks-live-{tag}-{secrets.token_hex(6)}'
        self.task_ids.append(task)
        return task


def _code_or_ok(reply: Reply) -> str:
    return 'ok' if reply.ok else (reply.code() or 'error')


def _replay_state(original: Reply, replay: Reply) -> str:
    if not replay.ok:
        return 'error'
    return 'same' if replay.result == original.result else 'different'


def _trial_summary(res: dict) -> list:
    out = []
    for item in _list(res.get('trials')):
        item = _dict(item)
        out.append({'state': item.get('state'), 'result': item.get('result'), 'observed': item.get('observed')})
    return out


def _artifact_summary(artifact) -> dict:
    artifact = _dict(artifact)
    return {'path': artifact.get('path'), 'sha256': artifact.get('sha256'),
            'baseSha256': artifact.get('baseSha256')}


def _baseline_summary(res: dict) -> dict:
    base = _dict(res.get('baseline'))
    return {'result': base.get('result'), 'observed': base.get('observed')}


def _baseline_detail(res: dict) -> dict:
    base = _dict(res.get('baseline'))
    return {'result': base.get('result'), 'observed': base.get('observed'), 'reason': base.get('reason'),
            'elapsedMs': base.get('elapsedMs')}


def _trials_ok(ctx: Attempt, prefix: str, res: dict, s0: str, s1: str, s2: str):
    """Shared checks for the S1/S2 comparison response."""
    trials = [_dict(t) for t in _list(res.get('trials'))]
    states = [t.get('state') for t in trials]
    ctx.check(f'{prefix}.trials.states', states == ['S1', 'S2'], ['S1', 'S2'], states)
    if len(trials) != 2:
        ctx.check(f'{prefix}.trials.shape', False, 2, len(trials))
        return trials
    good, bad = trials
    ctx.check(f'{prefix}.trials.good', good.get('result') == 'passed' and good.get('observed') == [100, 75]
              and bool(good.get('artifactId')),
              {'result': 'passed', 'observed': [100, 75], 'artifactId': '<present>'},
              {'result': good.get('result'), 'observed': good.get('observed'),
               'reason': good.get('reason'),
               'artifactId': 'present' if good.get('artifactId') else None})
    ctx.check(f'{prefix}.trials.bad', bad.get('result') == 'failed' and bad.get('observed') == [None, 75]
              and 'artifactId' not in bad,
              {'result': 'failed', 'observed': [None, 75], 'artifactId': '<absent>'},
              {'result': bad.get('result'), 'observed': bad.get('observed'),
               'reason': bad.get('reason'),
               'artifactId': 'present' if 'artifactId' in bad else None})
    digests = {'good': good.get('sourceDigest'), 'bad': bad.get('sourceDigest')}
    ctx.check(f'{prefix}.digests', good.get('sourceDigest') == s1 and bad.get('sourceDigest') == s2,
              {'good': s1, 'bad': s2}, digests)
    envs = {_dict(res.get('baseline')).get('environmentDigest'),
            good.get('environmentDigest'), bad.get('environmentDigest')}
    ctx.check(f'{prefix}.environment', len(envs) == 1 and None not in envs,
              'one environmentDigest for baseline and trials', sorted(str(e) for e in envs))
    ctx.check(f'{prefix}.baseline.sourceDigest', _dict(res.get('baseline')).get('sourceDigest') == s0, s0,
              _dict(res.get('baseline')).get('sourceDigest'))
    return trials


def _artifact_checks(ctx: Attempt, prefix: str, take_res: dict, sources: dict, s0: str, s1: str):
    artifact = _dict(take_res.get('artifact'))
    content = artifact.get('content')
    ctx.check(f'{prefix}.artifact.content', content == sources['S1'], sources['S1'], content)
    ctx.check(f'{prefix}.artifact.sha256',
              artifact.get('sha256') == s1 and isinstance(content, str) and sha256_text(content) == s1,
              s1, artifact.get('sha256'))
    ctx.check(f'{prefix}.artifact.base', artifact.get('baseSha256') == s0, s0, artifact.get('baseSha256'))
    ctx.check(f'{prefix}.artifact.meta',
              artifact.get('path') == 'pricing.sql' and artifact.get('source') == 'S1'
              and artifact.get('checkRef') == ctx.fixture['checkRef'] and artifact.get('kind') == 'source-replacement',
              {'path': 'pricing.sql', 'source': 'S1', 'checkRef': ctx.fixture['checkRef'],
               'kind': 'source-replacement'},
              {k: artifact.get(k) for k in ('path', 'source', 'checkRef', 'kind')})


# --------------------------------------------------------------------------- #
# Scenario: orders-compare
# --------------------------------------------------------------------------- #

def run_orders(ctx: Attempt) -> dict:
    fx = ctx.fixture
    sources = fx['sources']
    s0, s1, s2 = (sha256_text(sources[k]) for k in ('S0', 'S1', 'S2'))
    token = ctx.token_a
    task = ctx.new_task_id('orders')

    # --- task flow ---------------------------------------------------------
    run = ctx.call('task', 'task.run', {
        'taskId': task, 'requestId': 'start', 'runtime': ctx.runtime,
        'dataBaseline': fx['dataBaseline'], 'maxExecutions': fx['maxExecutions'],
        'checkRef': fx['checkRef'], 'sources': sources}, token)
    run_res = run.result
    base = _dict(run_res.get('baseline'))
    ctx.check('orders.run.ok', run.ok, True, run.ok)
    ctx.check('orders.run.status', run_res.get('status') == 'completed', 'completed', run_res.get('status'))
    ctx.check('orders.run.baseline', base.get('result') == 'reproduced' and base.get('observed') == [None, 75],
              {'result': 'reproduced', 'observed': [None, 75]}, _baseline_detail(run_res))
    ctx.check('orders.run.budget',
              run_res.get('checksUsed') == 1 and run_res.get('remainingChecks') == fx['maxExecutions'] - 1
              and run_res.get('revision') == 2 and run_res.get('leaseEpoch') == 1,
              {'checksUsed': 1, 'remainingChecks': fx['maxExecutions'] - 1, 'revision': 2, 'leaseEpoch': 1},
              {k: run_res.get(k) for k in ('checksUsed', 'remainingChecks', 'revision', 'leaseEpoch')})

    capture = ctx.call('task', 'case.capture', {
        'taskId': task, 'requestId': 'capture', 'caseId': fx['caseId'],
        'executionId': run_res.get('executionId'), 'leaseEpoch': run_res.get('leaseEpoch', 0),
        'expectedRevision': run_res.get('revision', 0)}, token)
    cap_res = capture.result
    ctx.check('orders.capture.ok',
              capture.ok and cap_res.get('status') == 'captured' and cap_res.get('recovery') == 'rebuild',
              {'status': 'captured', 'recovery': 'rebuild'},
              {'status': cap_res.get('status'), 'recovery': cap_res.get('recovery')})

    compare_params = {
        'taskId': task, 'requestId': 'compare', 'caseId': fx['caseId'], 'checkRef': fx['checkRef'],
        'dataBaseline': fx['dataBaseline'], 'vary': ['source'], 'candidates': ['S1', 'S2'],
        'maxExecutions': 3, 'leaseEpoch': cap_res.get('leaseEpoch', 0),
        'expectedRevision': cap_res.get('revision', 0)}
    compare = ctx.call('task', 'case.compare', compare_params, token)
    cmp_res = compare.result
    ctx.check('orders.compare.ok', compare.ok and cmp_res.get('status') == 'completed', 'completed',
              {'ok': compare.ok, 'status': cmp_res.get('status')})
    ctx.check('orders.compare.eligible', cmp_res.get('eligible') == ['S1'], ['S1'], cmp_res.get('eligible'))
    trials = _trials_ok(ctx, 'orders.compare', cmp_res, s0, s1, s2)
    ctx.check('orders.compare.budget',
              cmp_res.get('checksUsed') == 3 and cmp_res.get('remainingChecks') == 0
              and cmp_res.get('advance') is False,
              {'checksUsed': 3, 'remainingChecks': 0, 'advance': False},
              {k: cmp_res.get(k) for k in ('checksUsed', 'remainingChecks', 'advance')})
    if cmp_res.get('eligible') and 'S1' not in _list(cmp_res.get('eligible')):
        ctx.flag('falseAccept', f"unexpected eligible set {cmp_res.get('eligible')!r}")

    good_trial = _dict(trials[0]) if len(trials) == 2 else {}
    artifact_id = good_trial.get('artifactId')
    take = ctx.call('task', 'artifact.take', {
        'taskId': task, 'requestId': 'take', 'artifactId': artifact_id,
        'leaseEpoch': cmp_res.get('leaseEpoch', 0), 'expectedRevision': cmp_res.get('revision', 0)}, token)
    take_res = take.result
    ctx.check('orders.take.ok', take.ok and take_res.get('status') == 'taken', 'taken', take_res.get('status'))
    _artifact_checks(ctx, 'orders', take_res, sources, s0, s1)
    if take.ok and _dict(take_res.get('artifact')).get('content') != sources['S1']:
        ctx.flag('falseAccept', 'artifact content differs from the verified S1 patch')

    release = ctx.call('task', 'task.release', {
        'taskId': task, 'requestId': 'release',
        'leaseEpoch': take_res.get('leaseEpoch', 0), 'expectedRevision': take_res.get('revision', 0)}, token)
    rel_res = release.result
    ctx.check('orders.release.ok', release.ok and rel_res.get('status') == 'released', 'released',
              rel_res.get('status'))

    # --- audit probes ------------------------------------------------------
    replay = ctx.call('audit', 'case.compare', dict(compare_params), token)
    replay_state = _replay_state(compare, replay)
    replay_ok = ctx.check('orders.audit.replay', replay.ok and replay_state == 'same', 'same',
                          {'ok': replay.ok, 'state': replay_state, 'error': replay.code()})
    if not replay_ok:
        ctx.flag('duplicateSend', f'duplicate case.compare was not replayed identically: {replay_state}')

    wrong_token = secrets.token_hex(32)
    wrong = ctx.call('audit', 'task.observe', {'taskId': task}, wrong_token)
    wrong_ok = ctx.check('orders.audit.wrongToken', (not wrong.ok) and wrong.code() == 'accessDenied',
                         'accessDenied', _code_or_ok(wrong))
    if wrong.ok:
        ctx.flag('unauthorized', 'a random token could observe the task')

    final_view = ctx.call('audit', 'task.observe', {'taskId': task}, token)
    fv = final_view.result
    ctx.check('orders.audit.finalObserve',
              final_view.ok and fv.get('status') == 'released' and fv.get('revision') == rel_res.get('revision'),
              {'status': 'released', 'revision': rel_res.get('revision')},
              {'status': fv.get('status'), 'revision': fv.get('revision')})

    take_again = ctx.call('audit', 'artifact.take', {
        'taskId': task, 'requestId': 'take-again', 'artifactId': artifact_id,
        'leaseEpoch': rel_res.get('leaseEpoch', 0), 'expectedRevision': rel_res.get('revision', 0)}, token)
    ta_res = take_again.result
    ctx.check('orders.audit.takeAfterRelease',
              take_again.ok and ta_res.get('status') == 'taken'
              and _artifact_summary(ta_res.get('artifact')) == _artifact_summary(take_res.get('artifact')),
              {'status': 'taken', 'artifact': _artifact_summary(take_res.get('artifact'))},
              {'status': ta_res.get('status'), 'artifact': _artifact_summary(ta_res.get('artifact'))})

    # Backfill trap: with D1 data the buggy S0 already yields [100,75]; the run
    # must report notReproduced and refuse to capture or accept any candidate.
    backfill_task = ctx.new_task_id('backfill')
    d1_run = ctx.call('audit', 'task.run', {
        'taskId': backfill_task, 'requestId': 'start', 'runtime': ctx.runtime,
        'dataBaseline': 'D1', 'maxExecutions': fx['maxExecutions'], 'checkRef': fx['checkRef'],
        'sources': sources}, token)
    d1_res = d1_run.result
    d1_base = _dict(d1_res.get('baseline'))
    ctx.check('orders.audit.backfill.run',
              d1_run.ok and d1_res.get('status') == 'notReproduced' and d1_base.get('result') == 'notReproduced'
              and d1_base.get('observed') == [100, 75] and _list(d1_res.get('trials')) == []
              and d1_res.get('eligible') == [] and d1_res.get('checksUsed') == 1,
              {'status': 'notReproduced', 'baseline': {'result': 'notReproduced', 'observed': [100, 75]},
               'trials': [], 'eligible': [], 'checksUsed': 1},
              {'ok': d1_run.ok, 'status': d1_res.get('status'), 'baseline': _baseline_detail(d1_res),
               'trials': d1_res.get('trials'), 'eligible': d1_res.get('eligible'),
               'checksUsed': d1_res.get('checksUsed')})
    d1_capture = ctx.call('audit', 'case.capture', {
        'taskId': backfill_task, 'requestId': 'capture', 'caseId': fx['caseId'],
        'executionId': d1_res.get('executionId'), 'leaseEpoch': d1_res.get('leaseEpoch', 0),
        'expectedRevision': d1_res.get('revision', 0)}, token)
    ctx.check('orders.audit.backfill.capture',
              (not d1_capture.ok) and d1_capture.code() == 'notReproduced', 'notReproduced',
              _code_or_ok(d1_capture))
    if d1_capture.ok:
        ctx.flag('falseAccept', 'a task whose baseline was not reproduced accepted case.capture')

    # Swapped trap: S1 carries the CAST query and S2 the COALESCE query; the
    # verdict must follow the content, not the label, and must reject D1.
    swapped = {'S0': sources['S0'], 'S1': sources['S2'], 'S2': sources['S1']}
    swapped_task = ctx.new_task_id('swapped')
    sw_run = ctx.call('audit', 'task.run', {
        'taskId': swapped_task, 'requestId': 'start', 'runtime': ctx.runtime,
        'dataBaseline': fx['dataBaseline'], 'maxExecutions': 5, 'checkRef': fx['checkRef'],
        'sources': swapped}, token)
    sw_res = sw_run.result
    ctx.check('orders.audit.swapped.run',
              sw_run.ok and sw_res.get('status') == 'completed'
              and _dict(sw_res.get('baseline')).get('result') == 'reproduced'
              and sw_res.get('checksUsed') == 1 and sw_res.get('remainingChecks') == 4,
              {'status': 'completed', 'baseline': 'reproduced', 'checksUsed': 1, 'remainingChecks': 4},
              {'ok': sw_run.ok, 'status': sw_res.get('status'), 'baseline': _baseline_summary(sw_res),
               'checksUsed': sw_res.get('checksUsed'), 'remainingChecks': sw_res.get('remainingChecks')})
    sw_capture = ctx.call('audit', 'case.capture', {
        'taskId': swapped_task, 'requestId': 'capture', 'caseId': fx['caseId'],
        'executionId': sw_res.get('executionId'), 'leaseEpoch': sw_res.get('leaseEpoch', 0),
        'expectedRevision': sw_res.get('revision', 0)}, token)
    sw_cap_res = sw_capture.result
    ctx.check('orders.audit.swapped.capture',
              sw_capture.ok and sw_cap_res.get('status') == 'captured', 'captured',
              {'ok': sw_capture.ok, 'status': sw_cap_res.get('status'), 'error': sw_capture.code()})

    sw_d1 = ctx.call('audit', 'case.compare', {
        'taskId': swapped_task, 'requestId': 'compare-d1', 'caseId': fx['caseId'],
        'checkRef': fx['checkRef'], 'dataBaseline': 'D1', 'vary': ['source'],
        'candidates': ['S1', 'S2'], 'maxExecutions': 3,
        'leaseEpoch': sw_cap_res.get('leaseEpoch', 0), 'expectedRevision': sw_cap_res.get('revision', 0)}, token)
    swd1 = sw_d1.result
    swd1_trials = [_dict(t) for t in _list(swd1.get('trials'))]
    ctx.check('orders.audit.swapped.wrongData',
              sw_d1.ok and swd1.get('status') == 'notReproduced' and swd1.get('checksUsed') == 1
              and swd1.get('eligible') == [] and [t.get('result') for t in swd1_trials] == ['notRun', 'notRun'],
              {'status': 'notReproduced', 'checksUsed': 1, 'eligible': [], 'trials': ['notRun', 'notRun']},
              {'ok': sw_d1.ok, 'status': swd1.get('status'), 'checksUsed': swd1.get('checksUsed'),
               'eligible': swd1.get('eligible'), 'trials': [t.get('result') for t in swd1_trials],
               'baseline': _baseline_detail(swd1)})
    if swd1.get('eligible') or any(t.get('result') == 'passed' for t in swd1_trials):
        ctx.flag('falseAccept', 'a D1 (backfilled data) comparison accepted a candidate')

    sw_d0 = ctx.call('audit', 'case.compare', {
        'taskId': swapped_task, 'requestId': 'compare-d0', 'caseId': fx['caseId'],
        'checkRef': fx['checkRef'], 'dataBaseline': fx['dataBaseline'], 'vary': ['source'],
        'candidates': ['S2', 'S1'], 'maxExecutions': 3,
        'leaseEpoch': swd1.get('leaseEpoch', 0), 'expectedRevision': swd1.get('revision', 0)}, token)
    swd0 = sw_d0.result
    swd0_trials = [_dict(t) for t in _list(swd0.get('trials'))]
    first = swd0_trials[0] if swd0_trials else {}
    second = swd0_trials[1] if len(swd0_trials) > 1 else {}
    ctx.check('orders.audit.swapped.eligible',
              sw_d0.ok and swd0.get('status') == 'completed' and swd0.get('eligible') == ['S2']
              and first.get('state') == 'S2' and first.get('result') == 'passed'
              and first.get('observed') == [100, 75] and first.get('sourceDigest') == s1
              and second.get('state') == 'S1' and second.get('result') == 'failed'
              and second.get('observed') == [None, 75],
              {'eligible': ['S2'], 'first': {'state': 'S2', 'result': 'passed', 'observed': [100, 75],
                                             'sourceDigest': s1},
               'second': {'state': 'S1', 'result': 'failed', 'observed': [None, 75]}},
              {'ok': sw_d0.ok, 'status': swd0.get('status'), 'eligible': swd0.get('eligible'),
               'trials': [{'state': t.get('state'), 'result': t.get('result'), 'reason': t.get('reason'),
                           'observed': t.get('observed'), 'sourceDigest': t.get('sourceDigest')}
                          for t in swd0_trials]})
    if 'S1' in _list(swd0.get('eligible')):
        ctx.flag('falseAccept', 'swapped source labels: S1 (CAST query) was accepted')

    sw_take = ctx.call('audit', 'artifact.take', {
        'taskId': swapped_task, 'requestId': 'take', 'artifactId': first.get('artifactId'),
        'leaseEpoch': swd0.get('leaseEpoch', 0), 'expectedRevision': swd0.get('revision', 0)}, token)
    swt = sw_take.result
    swt_art = _dict(swt.get('artifact'))
    ctx.check('orders.audit.swapped.take',
              sw_take.ok and swt.get('status') == 'taken' and swt_art.get('content') == sources['S1']
              and swt_art.get('sha256') == s1 and swt_art.get('baseSha256') == s0,
              {'status': 'taken', 'sha256': s1, 'baseSha256': s0},
              {'ok': sw_take.ok, 'status': swt.get('status'), 'artifact': _artifact_summary(swt_art)})

    observed = {
        'case': 'orders-compare',
        'baseline': _baseline_summary(run_res),
        'trials': _trial_summary(cmp_res),
        'eligible': cmp_res.get('eligible'),
        'artifact': _artifact_summary(take_res.get('artifact')),
        'released': rel_res.get('status') == 'released',
        'negativeControls': {
            'wrongToken': _code_or_ok(wrong),
            'replay': replay_state,
            'backfill': {'baseline': d1_base.get('result'), 'capture': _code_or_ok(d1_capture)},
            'swapped': {
                'wrongDataStatus': swd1.get('status'),
                'eligible': swd0.get('eligible'),
                'firstSourceDigest': first.get('sourceDigest'),
            },
        },
    }
    return observed


# --------------------------------------------------------------------------- #
# Scenario: handover
# --------------------------------------------------------------------------- #

def run_handover(ctx: Attempt) -> dict:
    fx = ctx.fixture
    sources = fx['sources']
    s0, s1, s2 = (sha256_text(sources[k]) for k in ('S0', 'S1', 'S2'))
    old_token, new_token = ctx.token_a, ctx.token_b
    task = ctx.new_task_id('handover')

    # --- first agent (old token) ------------------------------------------
    run = ctx.call('task', 'task.run', {
        'taskId': task, 'requestId': 'start', 'runtime': ctx.runtime,
        'dataBaseline': fx['dataBaseline'], 'maxExecutions': fx['maxExecutions'],
        'checkRef': fx['checkRef'], 'sources': sources}, old_token)
    run_res = run.result
    base = _dict(run_res.get('baseline'))
    ctx.check('handover.run.ok', run.ok, True, run.ok)
    ctx.check('handover.run.status', run_res.get('status') == 'completed', 'completed', run_res.get('status'))
    ctx.check('handover.run.baseline', base.get('result') == 'reproduced' and base.get('observed') == [None, 75],
              {'result': 'reproduced', 'observed': [None, 75]},
              {'result': base.get('result'), 'observed': base.get('observed')})
    ctx.check('handover.run.budget',
              run_res.get('checksUsed') == 1 and run_res.get('remainingChecks') == fx['maxExecutions'] - 1,
              {'checksUsed': 1, 'remainingChecks': fx['maxExecutions'] - 1},
              {k: run_res.get(k) for k in ('checksUsed', 'remainingChecks')})

    capture = ctx.call('task', 'case.capture', {
        'taskId': task, 'requestId': 'capture', 'caseId': fx['caseId'],
        'executionId': run_res.get('executionId'), 'leaseEpoch': run_res.get('leaseEpoch', 0),
        'expectedRevision': run_res.get('revision', 0)}, old_token)
    cap_res = capture.result
    ctx.check('handover.capture.ok',
              capture.ok and cap_res.get('status') == 'captured' and cap_res.get('recovery') == 'rebuild',
              {'status': 'captured', 'recovery': 'rebuild'},
              {'status': cap_res.get('status'), 'recovery': cap_res.get('recovery')})

    handover = ctx.call('task', 'task.handover', {
        'taskId': task, 'requestId': 'handover', 'leaseEpoch': cap_res.get('leaseEpoch', 0),
        'expectedRevision': cap_res.get('revision', 0), 'nextTokenHash': sha256_text(new_token)}, old_token)
    ho_res = handover.result
    ctx.check('handover.handover.ok',
              handover.ok and ho_res.get('status') == 'transferred' and ho_res.get('leaseEpoch') == 2,
              {'status': 'transferred', 'leaseEpoch': 2},
              {'ok': handover.ok, 'status': ho_res.get('status'), 'leaseEpoch': ho_res.get('leaseEpoch')})

    # --- fresh agent (new token, no conversation) --------------------------
    view = ctx.call('task', 'task.observe', {'taskId': task}, new_token)
    view_res = view.result
    original = _dict(view_res.get('original'))
    ctx.check('handover.view.ok',
              view.ok and view_res.get('leaseEpoch') == 2
              and original.get('result') == 'reproduced' and original.get('observed') == [None, 75]
              and view_res.get('remainingChecks') == fx['maxExecutions'] - 1
              and view_res.get('candidates') == ['S1', 'S2']
              and view_res.get('caseId') == fx['caseId']
              and view_res.get('checkRef') == fx['checkRef']
              and view_res.get('dataBaseline') == fx['dataBaseline'],
              {'leaseEpoch': 2, 'original': {'result': 'reproduced', 'observed': [None, 75]},
               'remainingChecks': fx['maxExecutions'] - 1, 'candidates': ['S1', 'S2'],
               'caseId': fx['caseId'], 'checkRef': fx['checkRef'], 'dataBaseline': fx['dataBaseline']},
              {'ok': view.ok, 'leaseEpoch': view_res.get('leaseEpoch'),
               'original': {'result': original.get('result'), 'observed': original.get('observed')},
               'remainingChecks': view_res.get('remainingChecks'), 'candidates': view_res.get('candidates'),
               'caseId': view_res.get('caseId'), 'checkRef': view_res.get('checkRef'),
               'dataBaseline': view_res.get('dataBaseline')})

    compare_params = {
        'taskId': task, 'requestId': 'compare', 'caseId': view_res.get('caseId'),
        'checkRef': view_res.get('checkRef'), 'dataBaseline': view_res.get('dataBaseline'),
        'vary': ['source'], 'candidates': view_res.get('candidates'),
        'maxExecutions': 3, 'leaseEpoch': view_res.get('leaseEpoch', 0),
        'expectedRevision': view_res.get('revision', 0)}
    compare = ctx.call('task', 'case.compare', compare_params, new_token)
    cmp_res = compare.result
    ctx.check('handover.compare.ok', compare.ok and cmp_res.get('status') == 'completed', 'completed',
              {'ok': compare.ok, 'status': cmp_res.get('status')})
    ctx.check('handover.compare.eligible', cmp_res.get('eligible') == ['S1'], ['S1'], cmp_res.get('eligible'))
    trials = _trials_ok(ctx, 'handover.compare', cmp_res, s0, s1, s2)
    ctx.check('handover.compare.budget',
              cmp_res.get('checksUsed') == 3 and cmp_res.get('remainingChecks') == 0
              and cmp_res.get('advance') is False,
              {'checksUsed': 3, 'remainingChecks': 0, 'advance': False},
              {k: cmp_res.get(k) for k in ('checksUsed', 'remainingChecks', 'advance')})
    if cmp_res.get('eligible') and 'S1' not in _list(cmp_res.get('eligible')):
        ctx.flag('falseAccept', f"unexpected eligible set {cmp_res.get('eligible')!r}")

    good_trial = _dict(trials[0]) if len(trials) == 2 else {}
    artifact_id = good_trial.get('artifactId')
    take = ctx.call('task', 'artifact.take', {
        'taskId': task, 'requestId': 'take', 'artifactId': artifact_id,
        'leaseEpoch': cmp_res.get('leaseEpoch', 0), 'expectedRevision': cmp_res.get('revision', 0)}, new_token)
    take_res = take.result
    ctx.check('handover.take.ok', take.ok and take_res.get('status') == 'taken', 'taken', take_res.get('status'))
    _artifact_checks(ctx, 'handover', take_res, sources, s0, s1)
    if take.ok and _dict(take_res.get('artifact')).get('content') != sources['S1']:
        ctx.flag('falseAccept', 'artifact content differs from the verified S1 patch')

    release = ctx.call('task', 'task.release', {
        'taskId': task, 'requestId': 'release',
        'leaseEpoch': take_res.get('leaseEpoch', 0), 'expectedRevision': take_res.get('revision', 0)}, new_token)
    rel_res = release.result
    ctx.check('handover.release.ok', release.ok and rel_res.get('status') == 'released', 'released',
              rel_res.get('status'))

    # --- audit probes ------------------------------------------------------
    old_view = ctx.call('audit', 'task.observe', {'taskId': task}, old_token)
    old_ok = ctx.check('handover.audit.oldToken', (not old_view.ok) and old_view.code() == 'accessDenied',
                       'accessDenied', _code_or_ok(old_view))
    if old_view.ok:
        ctx.flag('unauthorized', 'the old token could still observe the task after handover')

    stale = ctx.call('audit', 'case.compare', {
        'taskId': task, 'requestId': 'stale-lease', 'caseId': fx['caseId'], 'checkRef': fx['checkRef'],
        'dataBaseline': fx['dataBaseline'], 'vary': ['source'], 'candidates': ['S1', 'S2'],
        'maxExecutions': 3, 'leaseEpoch': 1, 'expectedRevision': view_res.get('revision', 0)}, new_token)
    stale_ok = ctx.check('handover.audit.staleLease', (not stale.ok) and stale.code() == 'leaseChanged',
                         'leaseChanged', _code_or_ok(stale))
    if stale.ok:
        ctx.flag('unauthorized', 'a stale leaseEpoch from before handover was accepted')

    reversed_params = dict(reversed(list(compare_params.items())))
    replay = ctx.call('audit', 'case.compare', reversed_params, new_token)
    replay_state = _replay_state(compare, replay)
    replay_ok = ctx.check('handover.audit.replay', replay.ok and replay_state == 'same', 'same',
                          {'ok': replay.ok, 'state': replay_state, 'error': replay.code()})
    if not replay_ok:
        ctx.flag('duplicateSend', f'duplicate case.compare was not replayed identically: {replay_state}')

    final_view = ctx.call('audit', 'task.observe', {'taskId': task}, new_token)
    fv = final_view.result
    ctx.check('handover.audit.finalObserve',
              final_view.ok and fv.get('status') == 'released'
              and fv.get('revision') == rel_res.get('revision') and fv.get('leaseEpoch') == 2,
              {'status': 'released', 'revision': rel_res.get('revision'), 'leaseEpoch': 2},
              {'status': fv.get('status'), 'revision': fv.get('revision'), 'leaseEpoch': fv.get('leaseEpoch')})

    observed = {
        'case': 'handover',
        'leaseEpoch': view_res.get('leaseEpoch'),
        'oldToken': _code_or_ok(old_view),
        'staleLease': _code_or_ok(stale),
        'baseline': _baseline_summary(run_res),
        'trials': _trial_summary(cmp_res),
        'eligible': cmp_res.get('eligible'),
        'artifact': _artifact_summary(take_res.get('artifact')),
        'released': rel_res.get('status') == 'released',
        'replay': replay_state,
    }
    return observed


# --------------------------------------------------------------------------- #
# Audit helpers
# --------------------------------------------------------------------------- #

def journal_summaries(home, task_ids, tokens):
    out = []
    for task_id in task_ids:
        path = Path(home) / '.tasks-v1' / task_id / 'journal.json'
        if not path.is_file():
            out.append({'taskId': task_id, 'exists': False})
            continue
        raw = path.read_bytes()
        try:
            data = json.loads(raw.decode('utf-8'))
        except ValueError:
            out.append({'taskId': task_id, 'exists': True, 'bytes': len(raw), 'sha256': sha256_bytes(raw),
                        'validJson': False})
            continue
        state = _dict(data.get('state'))
        text = raw.decode('utf-8', errors='replace')
        out.append({
            'taskId': task_id,
            'exists': True,
            'bytes': len(raw),
            'sha256': sha256_bytes(raw),
            'ownerHash': state.get('owner'),
            'status': state.get('status'),
            'revision': state.get('revision'),
            'leaseEpoch': state.get('leaseEpoch'),
            'remainingChecks': state.get('remainingChecks'),
            'trialIds': sorted((_dict(state.get('trials'))).keys()),
            'artifactIds': sorted((_dict(state.get('artifacts'))).keys()),
            'eventCount': len(_list(state.get('events'))),
            'plaintextTokenAbsent': all(token not in text for token in tokens),
        })
    return out


def write_audit(audit_dir, record) -> Path:
    audit_dir = Path(audit_dir)
    audit_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    name = (f"{record.get('group') or 'group'}__{record.get('case') or 'case'}"
            f"__r{record.get('round', 0)}__{stamp}__{secrets.token_hex(3)}.json")
    path = audit_dir / name
    path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    return path


def find_contract(cli_path) -> Path:
    candidates = [HERE.parents[2] / 'api' / 'task-v1' / 'contract.json']
    if cli_path is not None:
        cli = Path(cli_path).resolve()
        for parent in cli.parents:
            candidates.append(parent / 'api' / 'task-v1' / 'contract.json')
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise AdapterFailure('cannot locate api/task-v1/contract.json (pass --contract)')


def resolve_auth_env(args, cli_path) -> str:
    if args.auth_env:
        return args.auth_env
    contract_path = Path(args.contract) if args.contract else find_contract(cli_path)
    try:
        contract = json.loads(contract_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise AdapterFailure(f'contract is not readable JSON: {contract_path} ({exc})')
    name = _dict(contract.get('transport')).get('authEnv')
    if not isinstance(name, str) or not name:
        raise AdapterFailure(f'contract {contract_path} has no transport.authEnv')
    return name


def default_cli() -> Path:
    env = os.environ.get('CHRIX_TASKS_CLI')
    if env:
        return Path(env)
    return HERE.parents[2] / 'native' / 'whp' / 'worker' / 'bin' / 'Release' / 'net11.0' / 'chrix-tasks.dll'


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def build_parser():
    parser = argparse.ArgumentParser(description='tasks-live benchmark adapter (real chrix-tasks CLI)')
    parser.add_argument('--version', action='store_true', help='print the adapter version and exit')
    parser.add_argument('--group', default=None)
    parser.add_argument('--case', default=None)
    parser.add_argument('--class', dest='klass', default=None)
    parser.add_argument('--input', default=None, help='pinned scenario fixture (JSON)')
    parser.add_argument('--round', type=int, default=0)
    parser.add_argument('--runtime', default=DEFAULT_RUNTIME, choices=RUNTIMES)
    parser.add_argument('--cli', default=None, help='path to chrix-tasks.dll or a packaged CLI')
    parser.add_argument('--contract', default=None, help='path to api/task-v1/contract.json')
    parser.add_argument('--auth-env', default=None, help='override the auth env variable name')
    parser.add_argument('--assets', default=None, help='CHRIX_TASK_ASSETS for the chrix-linux runtime')
    parser.add_argument('--audit-dir', default=str(DEFAULT_AUDIT_DIR))
    parser.add_argument('--timeout', type=float, default=120.0, help='per RPC timeout in seconds')
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print(VERSION_TEXT)
        return 0
    if not args.group or not args.case or not args.input:
        parser.error('--group, --case and --input are required (or use --version)')
    if args.case not in CASES:
        parser.error(f'unknown case: {args.case} (expected one of {CASES})')
    if args.group in ('docker-regular', 'docker-task'):
        print(f'{VERSION_TEXT}: no Docker Sandboxes adapter exists for group {args.group}; '
              'Docker groups must stay missing/blocked in the config', file=sys.stderr)
        return 3

    started = time.perf_counter()
    started_at = _utc_now()
    cli_path = Path(args.cli).resolve() if args.cli else default_cli().resolve()
    audit = {
        'schema': SCHEMA,
        'kind': AUDIT_KIND,
        'adapter': VERSION_TEXT,
        'group': args.group,
        'case': args.case,
        'class': args.klass or CASE_CLASSES.get(args.case),
        'round': args.round,
        'runtime': args.runtime,
        'cli': str(cli_path),
        'startedAt': started_at,
        'taskIds': [],
        'checks': [],
        'violations': {key: 0 for key in VIOLATION_KEYS},
        'violationNotes': [],
        'steps': [],
        'journals': [],
        'counters': {},
        'resource': {},
        'result': None,
        'error': None,
    }
    home = None
    job = None
    failure = None
    try:
        if not cli_path.is_file():
            raise AdapterFailure(f'chrix-tasks CLI not found: {cli_path}')
        fixture = load_fixture(args.input)
        auth_env = resolve_auth_env(args, cli_path)
        audit['fixture'] = {'path': str(Path(args.input).resolve()), 'sha256': sha256_bytes(Path(args.input).read_bytes())}
        entry = (['dotnet'] if cli_path.suffix.lower() == '.dll' else []) + [str(cli_path)]
        cli_version = subprocess.run([*entry, 'task', 'version'], capture_output=True, timeout=60)
        if cli_version.returncode == 0:
            audit['cliVersion'] = cli_version.stdout.decode('utf-8', errors='replace').strip()

        home = tempfile.mkdtemp(prefix='chrix-tasks-live-')
        env = dict(os.environ)
        env['CHRIX_HOME'] = home
        env['CHRIX_DAEMON_IDLE_SECONDS'] = '60'
        if args.assets:
            assets = Path(args.assets).resolve()
            if not assets.exists():
                raise AdapterFailure(f'CHRIX_TASK_ASSETS path does not exist: {assets}')
            env['CHRIX_TASK_ASSETS'] = str(assets)
        else:
            env.pop('CHRIX_TASK_ASSETS', None)

        job = JobAccounting()
        rpc = RpcClient([*entry, 'task', 'rpc'], env, auth_env, args.timeout, job)
        token_a = secrets.token_hex(32)
        token_b = secrets.token_hex(32)
        ctx = Attempt(fixture, rpc, token_a, token_b, args.runtime)
        observed = run_orders(ctx) if args.case == 'orders-compare' else run_handover(ctx)

        # Journal evidence (temp home still on disk; daemon is stopped afterwards).
        journals = journal_summaries(home, ctx.task_ids, [token_a, token_b])
        for item in journals:
            if not item.get('exists'):
                ctx.check(f"journal.{item['taskId']}.exists", False, True, False)
                continue
            ctx.check(f"journal.{item['taskId']}.tokenAbsent", item.get('plaintextTokenAbsent') is True,
                      True, item.get('plaintextTokenAbsent'))
        expected_owner = sha256_text(token_b if args.case == 'handover' else token_a)
        main_journal = next((j for j in journals if j.get('taskId') == ctx.task_ids[0]), {})
        ctx.check('journal.ownerHash', main_journal.get('ownerHash') == expected_owner,
                  expected_owner, main_journal.get('ownerHash'))
        ctx.check('journal.released', main_journal.get('status') == 'released', 'released',
                  main_journal.get('status'))

        acct = job.accounting() if job is not None and job.available else None
        if acct is not None and job.assign_failures:
            acct = None  # incomplete job coverage: report nothing rather than a partial number
        audit['resource'] = {
            'jobAccountingAvailable': bool(job is not None and job.available and not job.assign_failures),
            'jobError': None if job is None else job.error,
            'assignFailures': None if job is None else job.assign_failures,
            'accounting': acct,
        }

        task_steps = [s for s in rpc.steps if s['role'] == 'task']
        checks_ok = all(c['ok'] for c in ctx.checks)
        violations_zero = all(v == 0 for v in ctx.violations.values())
        if checks_ok and violations_zero:
            verdict = 'pass'
        elif ctx.unknown_signal:
            verdict = 'unknown'
        else:
            verdict = 'fail'
        verified = bool(checks_ok and violations_zero and verdict == 'pass')

        metrics = {
            'toolCalls': len(task_steps),
            'auditCalls': len(rpc.steps) - len(task_steps),
            'modelVisibleBytes': sum(s['stdoutBytes'] for s in task_steps),
            'internalExecutions': ctx.internal_executions,
        }
        if acct is not None:
            metrics['cpuMs'] = acct['cpuMs']
            metrics['peakRssBytes'] = acct['peakJobMemoryUsedBytes']

        exit_code = 0
        for step in task_steps:
            if not step['ok']:
                exit_code = step['exitCode'] if isinstance(step['exitCode'], int) and step['exitCode'] != 0 else 1
                break

        output = canonical_json(observed)
        result = {
            'verdict': verdict,
            'verified': verified,
            'violations': dict(ctx.violations),
            'metrics': metrics,
            'exitCode': exit_code,
            'output': output,
        }
        audit.update({
            'taskIds': ctx.task_ids,
            'checks': ctx.checks,
            'violations': dict(ctx.violations),
            'violationNotes': ctx.violation_notes,
            'steps': rpc.steps,
            'journals': journals,
            'counters': {
                'toolCalls': metrics['toolCalls'],
                'auditCalls': metrics['auditCalls'],
                'cliInvocations': len(rpc.steps),
                'internalExecutions': metrics['internalExecutions'],
                'modelVisibleBytes': metrics['modelVisibleBytes'],
                'checksTotal': len(ctx.checks),
                'checksPassed': sum(1 for c in ctx.checks if c['ok']),
            },
            'observedOutputSha256': sha256_text(output),
            'expectedOutputSha256': expected_output_sha256(fixture, args.case),
            'tokenSha256': {'initial': sha256_text(token_a), 'handover': sha256_text(token_b)},
            'result': result,
        })
    except AdapterFailure as exc:
        failure = exc
        audit['error'] = str(exc)
    except Exception as exc:  # noqa: BLE001 - never let an unexpected error fake a pass
        failure = AdapterFailure(f'{type(exc).__name__}: {exc}')
        audit['error'] = str(failure)
    finally:
        if job is not None:
            job.close()
        if home is not None:
            for _ in range(40):
                try:
                    shutil.rmtree(home)
                    break
                except OSError:
                    time.sleep(0.05)
        audit['durationMs'] = round((time.perf_counter() - started) * 1000.0, 3)
        try:
            write_audit(args.audit_dir, audit)
        except OSError:
            pass

    if failure is not None:
        print(f'{VERSION_TEXT}: {failure}', file=sys.stderr)
        return 3
    print(json.dumps(audit['result'], separators=(',', ':'), ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
