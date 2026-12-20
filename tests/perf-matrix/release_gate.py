#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Release gate for Chrix performance, functional and security evidence.

Implements the gates of chapters 10 and 14 of the improvement plan:

  * every input must be a real ``profile=release`` report from its runner;
  * baseline and candidate must share the same host environment, the same
    fixed workloads/binaries/digests and must contain no failed paired sample;
  * CPU target workloads (``--targets``) must improve the warm median by at
    least 5% with a paired-bootstrap 95% interval that excludes zero, while
    every other CPU workload may not regress more than 3%;
  * Agent CLI workloads must keep their medians within 3% and at least one
    target (``--agent-targets``, default: one of the four required ops) must
    improve by at least 5% with a 95% interval excluding zero;
  * steady-state I/O items (9P / virtio-block / network) may not regress >3%;
  * npm-install needs >= 10 interleaved pairs, all functional checks passing
    and a median within 3% of baseline;
  * G5 is a ladder rather than a single ``npm <= 2.0`` switch: the npm ratio is
    placed on ``tier1 <= 29x`` / ``tier2 <= 10x`` / ``tier3 <= 5x`` and the
    legacy target ``<= 2.0x``; the Agent CLI exam contributes its real
    ``geomeanP50Ratio`` (from ``result`` when present, recomputed from the
    retained rows/paired statistics otherwise) and every non-npm workload
    (CPU, Agent CLI, I/O) must show no regression above 3%;
  * functional oracle, formal proof (schema 2 / ruleId chrix.dynjit.v2 with
    its four ruleIds), security regressions and cache identity (proof digest,
    rule ABI, rejection of old/corrupt/foreign caches, discard telemetry) must
    all pass -- the five release gate classes of chapter 20;
  * execution telemetry carried by perf-matrix samples (instruction layer
    counts, exit reason counts, aot_sync_context count, per-page SMC counts)
    is validated against its real-evidence invariants whenever present;
    reports from older runners without that envelope stay accepted (legacy
    fallback);
  * missing data, malformed reports, unverified G5 claims and non-release
    profiles are rejected.

Input formats (all JSON; see ``tests/perf-matrix/README.md`` and the runner
outputs):

  --baseline / --candidate   perf-matrix schema 2 report (profile=release)
  --agent / --io / --npm     either two paths ``BASE CAND``, a directory with
                             ``baseline.json``/``candidate.json`` or one JSON
                             object ``{"baseline": ..., "candidate": ...}``
  --functional               {"profile":"release","passed":true,
                              "lockfileSha256":"...","fileManifestSha256":"...",
                              "oracle":{"lockfileSha256":"...","fileManifestSha256":"..."},
                              "workloads":[{"id":"...","exitCode":0,"ok":true,
                                            "stdoutSha256":"...","expectedStdoutSha256":"..."}]}
  --security                 {"profile":"release","passed":true,
                              "checks":{"wx":true,"appContainer":true,
                                        "proxyFailClosed":true,"lease":true,
                                        "rollback":true,"cacheDiscard":true}}
  --proof                    optional proof schema 2 manifest supplement:
                             {"schema":2,"status":"pass",
                              "ruleId":"chrix.dynjit.v2",
                              "ruleIds":["x64.incdec-reg.jcc.dead.v1",
                                          "x64.alu-reg.jcc.v1",
                                          "x64.memory.single-page.v1",
                                          "runtime.lifecycle.v1"],
                              "manifestSha256":"...","checks":[...],
                              "proofs":9,"negativeCases":33,
                              "runtimeVerified":false}
  --differential             REQUIRED W0 rule-candidate differential reports
                             from tests/aot/incdec/{alu_diff,run_diff,memory_diff}.py
                             (all three suites alu-jcc / incdec /
                             single-page-memory).  Without --proof they must be
                             unproven: manifestSha256 and proofFileSha256 null, a
                             shared unprovenRulesSha256 equal to the real SHA-256
                             of tools/aot/formal/rules.json, pinned DLL identities
                             (dllSha256, buildId, rule ABI, feature mask, solver 0,
                             all-zero manifest digest), full-corpus coverage,
                             candidate rule hits > 0, positive/negative cases and a
                             top-level randomized {seed, cases, failures: 0}
                             object per suite (fixed vectors stay).  With --proof
                             the reports must be proven by that manifest instead
                             (same digest, nonzero solver).  A differential
                             bundle alone satisfies the proof gate class; --proof
                             is an optional strict supplement and can never
                             replace the differential evidence.
  --candidate-dll /          optional actual candidate/baseline DLL file (or
    --baseline-dll           existing trusted sidecar JSON evidence) whose
                             SHA-256, byte size and sidecar identity must match
                             every differential report's candidate/baseline pin.
  --cache-identity           {"profile":"release","passed":true,
                              "checks":{"proofManifestSha256":true,
                                        "ruleAbiVersion":true,
                                        "recordIdentity":true,
                                        "oldCacheRejected":true,
                                        "truncatedRejected":true,
                                        "forgedBuildTagRejected":true,
                                        "isaFlagsRejected":true,
                                        "vcpuCacheRejected":true,
                                        "discardTelemetry":true,
                                        "corruptCacheColdBoot":true,
                                        "manifestChangeNoReuse":true}}

Exit codes: 0 = gate passed, 1 = gate failed, 2 = rejected input/missing data.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import re
import statistics
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from pair_stats import paired_summary  # noqa: E402
from telemetry import validate_telemetry as validate_telemetry_sample  # noqa: E402

IMPROVEMENT_MIN = 0.05
REGRESSION_MAX = 0.03
G5_TARGET_RATIO = 2.0
# G5 ladder from the improvement plan: tier1 <= 29x (TCG single-core parity),
# tier2 <= 10x, tier3 <= 5x, and the unverified total target <= 2.0x.
G5_LADDER = (
    ('tier1', 29.0),
    ('tier2', 10.0),
    ('tier3', 5.0),
    ('target', G5_TARGET_RATIO),
)
EPS = 1e-9
RELEASE_MIN_ROUNDS = 20
RELEASE_MIN_AGENT_PAIRS = 20
RELEASE_MIN_NPM_PAIRS = 10
REQUIRED_STATES = ('cold', 'warm', 'persistent', 'io-steady')
REQUIRED_AGENT_OPS = ('grep-tree', 'find-count', 'python-scan', 'git-status')
REQUIRED_AGENT_SCENARIOS = ('npm', 'typescript', 'fui')
REQUIRED_SECURITY = ('wx', 'appcontainer', 'proxyfailclosed', 'lease', 'rollback', 'cachediscard')
PROOF_SCHEMA = 2
PROOF_RULE_ID = 'chrix.dynjit.v2'
PROOF_RULE_IDS = (
    'x64.incdec-reg.jcc.dead.v1',
    'x64.alu-reg.jcc.v1',
    'x64.memory.single-page.v1',
    'runtime.lifecycle.v1',
)
PROOF_STRUCTURAL_PREFIXES = (
    'proof_schema_', 'proof_rule_id_', 'proof_rule_ids_', 'proof_status_missing',
    'proof_manifest_sha_', 'proof_runtime_verified_', 'proof_checks_missing',
    'proof_checks_empty', 'proof_proofs_missing', 'proof_proofs_invalid',
    'proof_negative_cases_missing', 'proof_negative_cases_invalid',
)
# W0 unproven rule-candidate differential evidence (tests/aot/incdec/*diff.py).
DIFFERENTIAL_SCHEMA = 2
DIFFERENTIAL_SUITES = (
    ('alu-jcc', 'x64.alu-reg.jcc.v1'),
    ('incdec', 'x64.incdec-reg.jcc.dead.v1'),
    ('single-page-memory', 'x64.memory.single-page.v1'),
)
DIFFERENTIAL_SUITE_RULES = dict(DIFFERENTIAL_SUITES)
DIFFERENTIAL_RULE_FLAGS = ('incdecJcc', 'aluJcc', 'singlePage')
DIFFERENTIAL_FEATURE_BITS = {'incdecJcc': 1, 'aluJcc': 4, 'singlePage': 8}
DIFFERENTIAL_FEATURE_STATS = 2
DIFFERENTIAL_UNPROVEN_DIGEST = '0' * 64
DIFFERENTIAL_RULES_FILE = ('tools', 'aot', 'formal', 'rules.json')
DIFFERENTIAL_MIN_CASES = {'alu-jcc': 1000, 'incdec': 100, 'single-page-memory': 50}
DIFFERENTIAL_MIN_REFERENCE_CASES = 10000
DIFFERENTIAL_RULE_STAT_KEYS = ('aluHit', 'aluLive', 'aluReject', 'lahf', 'seto',
                               'updateFlags', 'pageRead', 'pageWrite')
DIFFERENTIAL_INCDEC_KEYS = ('cache', 'hit', 'disabled', 'carry', 'high8', 'memory',
                            'page', 'live', 'restart', 'budget')
DIFFERENTIAL_DYNJIT_KEYS = ('compiles', 'steps', 'bytes', 'flushes')
DIFFERENTIAL_DLL_ROLES = ('candidate', 'baseline')
DIFFERENTIAL_STRUCTURAL_PREFIXES = (
    'differential_missing', 'differential_invalid', 'differential_report_invalid',
    'differential_suite_', 'differential_schema_', 'differential_rule_',
    'differential_proof_', 'differential_identity_', 'differential_rules_sha_',
    'differential_manifest_', 'differential_unproven_', 'differential_proven_',
    'differential_report_sha_', 'differential_build_', 'differential_dll_',
    'differential_randomized_missing', 'differential_randomized_invalid',
)
# Cache identity gate (plan chapter 14 stage 5 / chapter 20): each entry is a
# canonical check name and the normalized key fragments accepted for it.
REQUIRED_CACHE_IDENTITY = (
    ('proofManifestSha256', ('proofmanifest', 'proofsha')),
    ('ruleAbiVersion', ('ruleabi',)),
    ('recordIdentity', ('recordidentity', 'mergeidentity', 'identitymerge', 'ruleidentity')),
    ('oldCacheRejected', ('oldcache',)),
    ('truncatedRejected', ('truncated',)),
    ('forgedBuildTagRejected', ('buildtag', 'forgedbuild')),
    ('isaFlagsRejected', ('isaflags', 'isa')),
    ('vcpuCacheRejected', ('vcpu',)),
    ('discardTelemetry', ('discardtelemetry', 'discardreason')),
    ('corruptCacheColdBoot', ('coldboot', 'corruptcache')),
    ('manifestChangeNoReuse', ('manifestchange',)),
)
BOOTSTRAP_SEED = 20261207
BOOTSTRAP_RESAMPLES = 10001
_CI_LOW_RANK = 250
_CI_HIGH_RANK = 9750


def _is_num(value) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value))


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sha256_ok(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F]{64}', value) is not None


def _lower_sha256_ok(value) -> bool:
    return (isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None
            and value != '0' * 64)


_PAIRED_CACHE = {}


def _paired(pairs):
    """paired_summary with a bounded cache so repeated verification stays fast."""
    try:
        key = json.dumps(pairs, sort_keys=True, separators=(',', ':'), default=repr)
    except (TypeError, ValueError):
        return paired_summary(pairs)
    cached = _PAIRED_CACHE.get(key)
    if cached is None:
        cached = paired_summary(pairs)
        if len(_PAIRED_CACHE) >= 512:
            _PAIRED_CACHE.clear()
        _PAIRED_CACHE[key] = cached
    return cached


def _nonempty(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _valid_ci(ci) -> bool:
    return (isinstance(ci, list) and len(ci) == 2
            and all(_is_num(x) and x > 0 for x in ci) and ci[0] <= ci[1])


def _valid_stats(stats) -> bool:
    if not isinstance(stats, dict):
        return False
    if stats.get('invalidRounds'):
        return False
    if not isinstance(stats.get('validPairs'), int) or isinstance(stats.get('validPairs'), bool):
        return False
    if stats.get('eligible') is not True:
        return False
    if not (_is_num(stats.get('ratioMedian')) and stats['ratioMedian'] > 0):
        return False
    if not (_is_num(stats.get('ratioP95')) and stats['ratioP95'] > 0):
        return False
    if not _valid_ci(stats.get('ratioCI95')):
        return False
    return True


def _field(report, *path):
    cur = report
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _as_list(value):
    if isinstance(value, str):
        return [x.strip() for x in value.split(',') if x.strip()]
    if isinstance(value, (list, tuple)):
        return [x for x in value if x]
    return []


def _geomean(values):
    if not values:
        return None
    return math.exp(sum(math.log(v) for v in values) / len(values))


def _validate_g5_ladder(value):
    """Validate an optional report g5.ladder declaration; None means legacy."""
    if value is None:
        return None
    pairs = {}
    if isinstance(value, dict):
        for name, _target in G5_LADDER:
            item = value.get(name)
            if not _is_num(item):
                return 'invalid'
            pairs[name] = float(item)
    elif isinstance(value, list):
        for item in value:
            if not isinstance(item, dict):
                return 'invalid'
            name = item.get('name')
            ratio = item.get('targetRatio', item.get('ratio'))
            if not isinstance(name, str) or not _is_num(ratio):
                return 'invalid'
            pairs[name] = float(ratio)
    else:
        return 'invalid'
    for name, target in G5_LADDER:
        if name not in pairs or abs(pairs[name] - target) > EPS:
            return 'invalid'
    return 'ok'


def _g5_ladder_tiers(ratio):
    tiers = {}
    achieved = None
    for name, target in G5_LADDER:
        ok = _is_num(ratio) and ratio <= target + EPS
        tiers[name] = {'name': name, 'targetRatio': target, 'ok': ok}
        if ok:
            achieved = name
    return tiers, achieved


def _agent_geomean_evidence(report):
    """Return (value, source, errors) for the Agent CLI geomeanP50Ratio.

    ``result.geomeanP50Ratio`` is accepted when it matches a value recomputed
    from the report's own evidence (summary, paired statistics or raw rows).
    Older reports without ``result`` fall back to that recomputation.
    """
    errors = []
    if not isinstance(report, dict):
        return None, 'missing', ['missing']
    reported = _field(report, 'result', 'geomeanP50Ratio')
    reported_ok = _is_num(reported) and reported > 0
    if reported is not None and not reported_ok:
        errors.append('agent_geomean_invalid')
    computed = {}
    summary = report.get('summary')
    if isinstance(summary, dict) and summary:
        ratios = [entry['p50Ratio'] for entry in summary.values()
                  if isinstance(entry, dict) and entry.get('valid') is True
                  and _is_num(entry.get('p50Ratio')) and entry['p50Ratio'] > 0]
        if ratios:
            computed['summary'] = _geomean(ratios)
    paired = report.get('paired')
    if isinstance(paired, dict) and paired:
        ratios = [stats['ratioMedian'] for stats in paired.values()
                  if isinstance(stats, dict) and stats.get('eligible') is True
                  and _is_num(stats.get('ratioMedian')) and stats['ratioMedian'] > 0]
        if ratios:
            computed['paired'] = _geomean(ratios)
    rows = report.get('rows')
    if isinstance(rows, list) and rows:
        per_op = {}
        for row in rows:
            if not isinstance(row, dict) or row.get('valid') is not True:
                continue
            rnd = row.get('round')
            if isinstance(rnd, bool) or not isinstance(rnd, int) or rnd < 1:
                continue
            ms = row.get('ms')
            if not _is_num(ms) or ms <= 0:
                continue
            backend = row.get('backend')
            op = row.get('op')
            if backend not in ('wsl2', 'chrix') or not isinstance(op, str):
                continue
            per_op.setdefault(op, {'wsl2': [], 'chrix': []})[backend].append(ms)
        ratios = [statistics.median(s['chrix']) / statistics.median(s['wsl2'])
                  for s in per_op.values() if s['wsl2'] and s['chrix']]
        if ratios:
            computed['rows'] = _geomean(ratios)
    if reported_ok:
        for source in ('summary', 'paired', 'rows'):
            if source in computed:
                actual = computed[source]
                if abs(reported - actual) > 1e-6 * max(1.0, abs(actual)):
                    errors.append(f'agent_geomean_mismatch:{reported:.6f}!={actual:.6f}')
                return reported, source, errors
        return reported, 'result', errors
    for source in ('summary', 'paired', 'rows'):
        if source in computed:
            return computed[source], source, errors
    return None, 'missing', errors


def validate_telemetry(report, label):
    """Validate perf-matrix telemetry samples when they carry execution evidence.

    Reports without telemetry samples (older inputs) are accepted unchanged;
    samples that are present must be valid x64-stats evidence and their
    execution envelope must satisfy the real-evidence invariants.
    """
    reasons = []
    if not isinstance(report, dict):
        return [f'{label}_missing']
    benchmarks = report.get('benchmarks')
    if not isinstance(benchmarks, list):
        return []
    for benchmark in benchmarks:
        if not isinstance(benchmark, dict):
            continue
        bid = benchmark.get('id', '?')
        for field in ('telemetryCold', 'telemetryWarm'):
            sample = benchmark.get(field)
            if sample is None:
                continue
            if not isinstance(sample, dict):
                reasons.append(f'{label}_telemetry_sample_invalid:{bid}:{field}')
                continue
            if sample.get('ok') is not True:
                reasons.append(f'{label}_telemetry_sample_not_ok:{bid}:{field}')
            tel = sample.get('telemetry')
            if not isinstance(tel, dict):
                reasons.append(f'{label}_telemetry_missing:{bid}:{field}')
                continue
            if not isinstance(tel.get('x64Stats'), dict):
                reasons.append(f'{label}_x64_stats_missing:{bid}:{field}')
            for err in validate_telemetry_sample(tel):
                reasons.append(f'{label}_telemetry_{err}:{bid}:{field}')
    return reasons


def validate_environment(report, label):
    reasons = []
    env = report.get('environment') if isinstance(report, dict) else None
    if not isinstance(env, dict):
        return [f'{label}_environment_missing']
    if not _nonempty(env.get('commit')):
        reasons.append(f'{label}_environment_commit_missing')
    if env.get('gitDirty') is not False:
        reasons.append(f'{label}_git_dirty_or_unknown')
    wb = env.get('windowsBuild')
    if not isinstance(wb, dict) or not isinstance(wb.get('build'), int) or isinstance(wb.get('build'), bool):
        reasons.append(f'{label}_windows_build_missing')
    cpu = env.get('cpu')
    if not isinstance(cpu, dict) or not _nonempty(cpu.get('model')) or not isinstance(cpu.get('logicalCount'), int):
        reasons.append(f'{label}_cpu_missing')
    pp = env.get('powerPlan')
    if not isinstance(pp, dict) or not _nonempty(pp.get('guid')):
        reasons.append(f'{label}_power_plan_missing')
    for tool in ('clang', 'dotnet'):
        entry = env.get(tool)
        if not isinstance(entry, dict) or not _nonempty(entry.get('version')):
            reasons.append(f'{label}_{tool}_version_missing')
    for key in ('assetsManifest', 'initrd', 'kernel'):
        entry = env.get(key)
        if not isinstance(entry, dict) or not _sha256_ok(entry.get('sha256')):
            reasons.append(f'{label}_{key}_sha_missing')
    initrd = env.get('initrd')
    if not isinstance(initrd, dict) or initrd.get('matchesManifest') is not True:
        reasons.append(f'{label}_initrd_manifest_mismatch')
    for key in ('wslDistro', 'wslKernel', 'hostCpu'):
        if not _nonempty(report.get(key)):
            reasons.append(f'{label}_{key}_missing')
    if not _sha256_ok(report.get('rootSha256')):
        reasons.append(f'{label}_root_sha_missing')
    return reasons


def compare_environments(base, cand):
    reasons = []
    fields = [
        ('windowsBuild.build', ('environment', 'windowsBuild', 'build')),
        ('cpu.model', ('environment', 'cpu', 'model')),
        ('cpu.logicalCount', ('environment', 'cpu', 'logicalCount')),
        ('cpu.processAffinityMask', ('environment', 'cpu', 'processAffinityMask')),
        ('powerPlan.guid', ('environment', 'powerPlan', 'guid')),
        ('clang.version', ('environment', 'clang', 'version')),
        ('dotnet.version', ('environment', 'dotnet', 'version')),
        ('assetsManifest.sha256', ('environment', 'assetsManifest', 'sha256')),
        ('initrd.sha256', ('environment', 'initrd', 'sha256')),
        ('rootSha256', ('rootSha256',)),
        ('wslDistro', ('wslDistro',)),
        ('wslKernel', ('wslKernel',)),
        ('hostCpu', ('hostCpu',)),
    ]
    for name, path in fields:
        b = _field(base, *path)
        c = _field(cand, *path)
        if b is None or c is None:
            reasons.append(f'environment_field_missing:{name}')
        elif b != c:
            reasons.append(f'environment_mismatch:{name}')
    return reasons


def validate_report_meta(report, label, require_cpu=True):
    reasons = []
    if not isinstance(report, dict):
        return [f'{label}_missing']
    if report.get('schema') != 2:
        reasons.append(f'{label}_schema_not_2')
    if report.get('profile') != 'release':
        reasons.append(f'{label}_profile_not_release')
    if report.get('referenceOnly') is not False:
        reasons.append(f'{label}_reference_only')
    if report.get('status') != 'complete':
        reasons.append(f'{label}_status_not_complete')
    if report.get('allPassed') is not True:
        reasons.append(f'{label}_all_passed_not_true')
    rounds = report.get('rounds')
    if not isinstance(rounds, int) or isinstance(rounds, bool) or rounds < RELEASE_MIN_ROUNDS:
        reasons.append(f'{label}_rounds_below_{RELEASE_MIN_ROUNDS}')
    g5 = report.get('g5')
    if not isinstance(g5, dict) or g5.get('targetRatio') != G5_TARGET_RATIO:
        reasons.append(f'{label}_g5_target_not_{G5_TARGET_RATIO}')
    if isinstance(g5, dict) and 'ladder' in g5:
        if _validate_g5_ladder(g5.get('ladder')) != 'ok':
            reasons.append(f'{label}_g5_ladder_invalid')
    workloads = report.get('workloads')
    if not isinstance(g5, dict) or g5.get('status') != 'unverified':
        reasons.append(f'{label}_g5_status_not_unverified')
    if not isinstance(workloads, dict):
        reasons.append(f'{label}_workloads_missing')
    else:
        for key in ('cpu', 'io', 'npm', 'agent'):
            if not isinstance(workloads.get(key), list):
                reasons.append(f'{label}_workloads_{key}_missing')
        if require_cpu and not workloads.get('cpu'):
            reasons.append(f'{label}_cpu_workloads_empty')
    benchmarks = report.get('benchmarks')
    if not isinstance(benchmarks, list) or not benchmarks:
        reasons.append(f'{label}_benchmarks_missing')
    return reasons


def compare_fixed_samples(base, cand):
    reasons = []
    if base.get('rounds') != cand.get('rounds'):
        reasons.append('rounds_mismatch')
    wb = base.get('workloads') or {}
    wc = cand.get('workloads') or {}
    for key in ('cpu', 'io', 'npm', 'agent'):
        if list(wb.get(key) or []) != list(wc.get(key) or []):
            reasons.append(f'workloads_{key}_mismatch')
    if base.get('gcc') != cand.get('gcc') or not _nonempty(base.get('gcc')):
        reasons.append('gcc_mismatch')
    bb = base.get('binariesSha256') or {}
    bc = cand.get('binariesSha256') or {}
    if not isinstance(bb, dict) or not isinstance(bc, dict) or not bb or set(bb) != set(bc):
        reasons.append('binaries_set_mismatch')
    else:
        for name in sorted(bb):
            if not _sha256_ok(bb[name]) or bb[name] != bc.get(name):
                reasons.append(f'binary_sha_mismatch:{name}')
    bmap = {b.get('id'): b for b in (base.get('benchmarks') if isinstance(base.get('benchmarks'), list) else [])
            if isinstance(b, dict)}
    cmap = {b.get('id'): b for b in (cand.get('benchmarks') if isinstance(cand.get('benchmarks'), list) else [])
            if isinstance(b, dict)}
    if set(bmap) != set(cmap) or not bmap:
        reasons.append('benchmark_ids_mismatch')
    for bid in sorted(set(bmap) & set(cmap)):
        for field in ('bench', 'family', 'category', 'cpus', 'ramMiB', 'expectedDigest', 'jobSha256'):
            if bmap[bid].get(field) != cmap[bid].get(field):
                reasons.append(f'fixed_field_mismatch:{bid}:{field}')
        if not _nonempty(bmap[bid].get('expectedDigest')):
            reasons.append(f'expected_digest_missing:{bid}')
        if not _nonempty(bmap[bid].get('jobSha256')):
            reasons.append(f'job_sha_missing:{bid}')
    return reasons


def validate_states(report, label):
    reasons = []
    rounds = report.get('rounds')
    benchmarks = report.get('benchmarks')
    if not isinstance(benchmarks, list):
        return [f'{label}_benchmarks_missing']
    for b in benchmarks:
        if not isinstance(b, dict):
            reasons.append(f'{label}_benchmark_invalid')
            continue
        bid = b.get('id', '?')
        if b.get('passed') is not True:
            reasons.append(f'{label}_benchmark_not_passed:{bid}')
        states = b.get('states') or {}
        for name in REQUIRED_STATES:
            st = states.get(name)
            if not isinstance(st, dict):
                reasons.append(f'{label}_state_missing:{bid}:{name}')
                continue
            if st.get('status') != 'complete':
                reasons.append(f'{label}_state_not_complete:{bid}:{name}:{st.get("status")}')
                continue
            pairs = st.get('pairs')
            if not isinstance(pairs, list) or len(pairs) != rounds:
                reasons.append(f'{label}_state_pairs_mismatch:{bid}:{name}')
            stats = st.get('statistics')
            if not isinstance(stats, dict):
                reasons.append(f'{label}_state_statistics_missing:{bid}:{name}')
                continue
            if stats.get('invalidRounds'):
                reasons.append(f'{label}_state_invalid_rounds:{bid}:{name}')
            if stats.get('validPairs') != rounds or stats.get('totalRounds') != rounds:
                reasons.append(f'{label}_state_valid_pairs_mismatch:{bid}:{name}')
            if stats.get('eligible') is not True:
                reasons.append(f'{label}_state_not_eligible:{bid}:{name}')
            if not _valid_stats(stats):
                reasons.append(f'{label}_state_ratio_stats_invalid:{bid}:{name}')
            if name in ('persistent', 'io-steady'):
                session = st.get('session')
                if not isinstance(session, dict):
                    reasons.append(f'{label}_state_session_missing:{bid}:{name}')
                else:
                    if session.get('boots') != 1:
                        reasons.append(f'{label}_state_session_boots:{bid}:{name}')
                    executions = session.get('executions')
                    if not isinstance(executions, int) or isinstance(executions, bool) or executions < rounds:
                        reasons.append(f'{label}_state_session_executions:{bid}:{name}')
                    if session.get('persistentShell') is not True:
                        reasons.append(f'{label}_state_persistent_shell_missing:{bid}:{name}')
            if isinstance(pairs, list):
                bad = False
                for p in pairs:
                    if not isinstance(p, dict):
                        reasons.append(f'{label}_pair_invalid:{bid}:{name}')
                        bad = True
                        break
                    for side in ('wsl2', 'chrix'):
                        s = p.get(side)
                        if (not isinstance(s, dict) or s.get('ok') is not True
                                or not _is_num(s.get('ms')) or s['ms'] <= 0
                                or not _nonempty(s.get('digest'))):
                            reasons.append(f'{label}_pair_side_invalid:{bid}:{name}:round={p.get("round")}:{side}')
                            bad = True
                            break
                    if bad:
                        break
                if not bad and len(pairs) == rounds:
                    computed = _paired(pairs)
                    if computed.get('invalidRounds') or computed.get('eligible') is not True:
                        reasons.append(f'{label}_state_pairs_not_eligible:{bid}:{name}')
                    elif computed.get('validPairs') != rounds:
                        reasons.append(f'{label}_state_pairs_valid_count:{bid}:{name}')
                    else:
                        for key in ('ratioMedian', 'ratioP95'):
                            reported = stats.get(key)
                            actual = computed.get(key)
                            if not (_is_num(reported) and _is_num(actual)
                                    and abs(reported - actual) <= 1e-6 * max(1.0, abs(actual))):
                                reasons.append(f'{label}_state_statistics_mismatch:{bid}:{name}:{key}')
                        ci = stats.get('ratioCI95')
                        actual_ci = computed.get('ratioCI95')
                        if not (isinstance(ci, list) and isinstance(actual_ci, list)
                                and len(ci) == 2 and len(actual_ci) == 2
                                and all(_is_num(a) and _is_num(b)
                                        and abs(a - b) <= 1e-6 * max(1.0, abs(b))
                                        for a, b in zip(ci, actual_ci))):
                            reasons.append(f'{label}_state_statistics_mismatch:{bid}:{name}:ratioCI95')
    return reasons


def pair_ratios(state):
    pairs = state.get('pairs') if isinstance(state, dict) else None
    if not isinstance(pairs, list) or not pairs:
        return None
    ratios = []
    for p in pairs:
        if not isinstance(p, dict):
            return None
        w = p.get('wsl2')
        c = p.get('chrix')
        if not isinstance(w, dict) or not isinstance(c, dict):
            return None
        if w.get('ok') is not True or c.get('ok') is not True:
            return None
        if not _is_num(w.get('ms')) or not _is_num(c.get('ms')) or w['ms'] <= 0 or c['ms'] <= 0:
            return None
        ratios.append(c['ms'] / w['ms'])
    return ratios


def bootstrap_diff_ci(ratios_a, ratios_b, seed=BOOTSTRAP_SEED, resamples=BOOTSTRAP_RESAMPLES):
    """Paired-bootstrap 95% interval of median(a) - median(b)."""
    rng = random.Random(seed)
    diffs = []
    for _ in range(resamples):
        sa = rng.choices(ratios_a, k=len(ratios_a))
        sb = rng.choices(ratios_b, k=len(ratios_b))
        diffs.append(statistics.median(sa) - statistics.median(sb))
    diffs.sort()
    return diffs[_CI_LOW_RANK], diffs[_CI_HIGH_RANK]


def check_cpu(base, cand, targets):
    input_errors = []
    reasons = []
    checks = []
    bmap = {b.get('id'): b for b in base.get('benchmarks', []) if isinstance(b, dict)}
    cmap = {b.get('id'): b for b in cand.get('benchmarks', []) if isinstance(b, dict)}
    cpu_ids = [bid for bid, b in bmap.items() if b.get('family') == 'cpu']
    if not targets:
        input_errors.append('cpu_targets_missing')
    target_set = set(targets or ())
    for target in sorted(target_set):
        if target not in cpu_ids:
            input_errors.append(f'cpu_target_missing:{target}')
    for bid in cpu_ids:
        if bid not in cmap:
            input_errors.append(f'cpu_candidate_missing:{bid}')
            continue
        br = pair_ratios((bmap[bid].get('states') or {}).get('warm'))
        cr = pair_ratios((cmap[bid].get('states') or {}).get('warm'))
        if not br or not cr:
            input_errors.append(f'cpu_warm_pairs_missing:{bid}')
            continue
        bm = statistics.median(br)
        cm = statistics.median(cr)
        improvement = (bm - cm) / bm
        item = {'id': bid, 'baselineRatioMedian': round(bm, 6),
                'candidateRatioMedian': round(cm, 6), 'improvement': round(improvement, 6),
                'target': bid in target_set}
        if bid in target_set:
            low, high = bootstrap_diff_ci(br, cr)
            item['improvementCI95'] = [round(low, 6), round(high, 6)]
            if improvement + EPS < IMPROVEMENT_MIN:
                reasons.append(f'cpu_target_improvement_below_5pct:{bid}:{improvement:.4f}')
            if low <= EPS:
                reasons.append(f'cpu_target_ci_crosses_zero:{bid}:{low:.6f}')
        elif cm > bm * (1 + REGRESSION_MAX) + EPS:
            reasons.append(f'cpu_regression_above_3pct:{bid}:{(cm / bm - 1):.4f}')
        checks.append(item)
    return input_errors, reasons, checks


def _agent_ratios(report, op):
    rows = report.get('rows')
    if not isinstance(rows, list):
        return None
    by_round = {}
    for row in rows:
        if not isinstance(row, dict) or row.get('op') != op:
            continue
        rnd = row.get('round')
        if isinstance(rnd, bool) or not isinstance(rnd, int) or rnd < 1:
            continue
        by_round.setdefault(rnd, {})[row.get('backend')] = row
    if not by_round:
        return None
    ratios = []
    for rnd in sorted(by_round):
        sides = by_round[rnd]
        c = sides.get('chrix')
        w = sides.get('wsl2')
        if not isinstance(c, dict) or not isinstance(w, dict):
            return None
        if c.get('valid') is not True or w.get('valid') is not True:
            return None
        if not _is_num(c.get('ms')) or not _is_num(w.get('ms')) or c['ms'] <= 0 or w['ms'] <= 0:
            return None
        ratios.append(c['ms'] / w['ms'])
    return ratios


def _agent_pair_records(report, op, rounds):
    """Rebuild the pair_stats round records from the retained raw rows."""
    rows = report.get('rows')
    if not isinstance(rows, list):
        return None
    by_round = {}
    for row in rows:
        if not isinstance(row, dict) or row.get('op') != op:
            continue
        rnd = row.get('round')
        if isinstance(rnd, bool) or not isinstance(rnd, int) or rnd < 1:
            continue
        by_round.setdefault(rnd, {})[row.get('backend')] = row
    records = []
    for number in range(1, rounds + 1):
        sides = by_round.get(number, {})
        order = None
        for row in sides.values():
            pair_order = row.get('pairOrder')
            if (isinstance(pair_order, (list, tuple)) and len(pair_order) == 2
                    and all(isinstance(x, str) for x in pair_order)):
                order = list(pair_order)
                break
        record = {'round': number, 'order': order}
        for side_name in ('wsl2', 'chrix'):
            row = sides.get(side_name)
            if not isinstance(row, dict):
                record[side_name] = None
                continue
            side = {'ok': row.get('valid') is True}
            ms = row.get('ms')
            if _is_num(ms):
                side['ms'] = ms
            if _nonempty(row.get('sha256')):
                side['digest'] = row['sha256']
            if row.get('error'):
                side['error'] = str(row['error'])
            record[side_name] = side
        records.append(record)
    return records


def validate_agent(report, label):
    reasons = []
    if not isinstance(report, dict):
        return [f'{label}_missing']
    if report.get('profile') != 'release':
        reasons.append(f'{label}_profile_not_release')
    if report.get('passed') is not True:
        reasons.append(f'{label}_not_passed')
    if report.get('complete') is not True:
        reasons.append(f'{label}_incomplete')
    if report.get('status') != 'pass':
        reasons.append(f'{label}_status_not_pass')
    if report.get('skipped'):
        reasons.append(f'{label}_skipped_workloads')
    # G5 is never verified by this exam; claiming it is fake evidence.
    if report.get('g5Verified') is not False:
        reasons.append(f'{label}_g5_verified_not_false')
    g5 = report.get('g5')
    if isinstance(g5, dict):
        if g5.get('verified') is not False:
            reasons.append(f'{label}_g5_claimed_verified')
        if 'status' in g5 and g5.get('status') != 'unverified':
            reasons.append(f'{label}_g5_status_not_unverified')
        if 'ladder' in g5 and _validate_g5_ladder(g5.get('ladder')) != 'ok':
            reasons.append(f'{label}_g5_ladder_invalid')
    geomean_value, _geomean_source, geomean_errors = _agent_geomean_evidence(report)
    reasons.extend(f'{label}_{err}' for err in geomean_errors)
    if isinstance(g5, dict) and 'agentGeomeanP50Ratio' in g5:
        listed = g5.get('agentGeomeanP50Ratio')
        if not _is_num(listed) or listed <= 0:
            reasons.append(f'{label}_g5_agent_geomean_invalid')
        elif geomean_value is not None and abs(listed - geomean_value) > 1e-6 * max(1.0, abs(geomean_value)):
            reasons.append(f'{label}_g5_agent_geomean_mismatch')
    # Real npm / TypeScript / FUI workloads must have been staged and passed.
    scenarios = report.get('scenarios')
    if not isinstance(scenarios, dict):
        reasons.append(f'{label}_scenarios_missing')
    else:
        for name in REQUIRED_AGENT_SCENARIOS:
            entry = scenarios.get(name)
            if not isinstance(entry, dict):
                reasons.append(f'{label}_scenario_missing:{name}')
                continue
            if entry.get('requested') is not True:
                reasons.append(f'{label}_scenario_not_requested:{name}')
            if entry.get('status') != 'passed':
                reasons.append(f'{label}_scenario_not_passed:{name}:{entry.get("status")}')
    pairs = report.get('pairs')
    if not isinstance(pairs, int) or isinstance(pairs, bool) or pairs < RELEASE_MIN_AGENT_PAIRS:
        reasons.append(f'{label}_pairs_below_{RELEASE_MIN_AGENT_PAIRS}')
    if not _sha256_ok(report.get('inputSha256')):
        reasons.append(f'{label}_input_pin_missing')
    rows = report.get('rows')
    if not isinstance(rows, list) or not rows:
        reasons.append(f'{label}_rows_missing')
    else:
        for row in rows:
            if not isinstance(row, dict) or row.get('valid') is not True:
                reasons.append(f'{label}_invalid_row')
                break
    paired = report.get('paired')
    if not isinstance(paired, dict):
        reasons.append(f'{label}_paired_missing')
        return reasons
    for op in REQUIRED_AGENT_OPS:
        if op not in paired:
            reasons.append(f'{label}_required_op_missing:{op}')
    for op, st in paired.items():
        if not isinstance(st, dict):
            reasons.append(f'{label}_paired_invalid:{op}')
            continue
        if st.get('invalidRounds'):
            reasons.append(f'{label}_paired_failed:{op}')
        if st.get('eligible') is not True:
            reasons.append(f'{label}_paired_not_eligible:{op}')
        if isinstance(pairs, int) and st.get('validPairs') != pairs:
            reasons.append(f'{label}_paired_valid_pairs_mismatch:{op}')
        if not _valid_stats(st):
            reasons.append(f'{label}_paired_stats_invalid:{op}')
        if _agent_ratios(report, op) is None:
            reasons.append(f'{label}_paired_rows_missing:{op}')
        if isinstance(pairs, int) and not isinstance(pairs, bool) and pairs >= 1:
            records = _agent_pair_records(report, op, pairs)
            computed = _paired(records) if records is not None else None
            if not isinstance(computed, dict) or computed.get('eligible') is not True:
                reasons.append(f'{label}_paired_rows_not_eligible:{op}')
            elif computed.get('validPairs') != pairs:
                reasons.append(f'{label}_paired_rows_valid_count:{op}')
            else:
                for key in ('ratioMedian', 'ratioP95'):
                    reported = st.get(key)
                    actual = computed.get(key)
                    if not (_is_num(reported) and _is_num(actual)
                            and abs(reported - actual) <= 1e-6 * max(1.0, abs(actual))):
                        reasons.append(f'{label}_paired_statistics_mismatch:{op}:{key}')
                ci = st.get('ratioCI95')
                actual_ci = computed.get('ratioCI95')
                if not (isinstance(ci, list) and isinstance(actual_ci, list)
                        and len(ci) == 2 and len(actual_ci) == 2
                        and all(_is_num(a) and _is_num(b)
                                and abs(a - b) <= 1e-6 * max(1.0, abs(b))
                                for a, b in zip(ci, actual_ci))):
                    reasons.append(f'{label}_paired_statistics_mismatch:{op}:ratioCI95')
    return reasons


def check_agent(base, cand, targets):
    input_errors = []
    reasons = []
    checks = []
    bp = base.get('paired') or {}
    cp = cand.get('paired') or {}
    if set(bp) != set(cp):
        input_errors.append('agent_ops_set_mismatch')
    ops = sorted(set(bp) & set(cp))
    explicit_targets = list(targets or ())
    target_pool = explicit_targets or list(REQUIRED_AGENT_OPS)
    for target in target_pool:
        if target not in cp:
            input_errors.append(f'agent_target_missing:{target}')
    improved_targets = []
    for op in ops:
        br = _agent_ratios(base, op)
        cr = _agent_ratios(cand, op)
        if not br or not cr:
            input_errors.append(f'agent_rows_missing:{op}')
            continue
        bm = statistics.median(br)
        cm = statistics.median(cr)
        improvement = (bm - cm) / bm
        low = high = None
        if op in target_pool:
            low, high = bootstrap_diff_ci(br, cr)
        item = {'op': op, 'baselineRatioMedian': round(bm, 6),
                'candidateRatioMedian': round(cm, 6), 'improvement': round(improvement, 6),
                'target': op in target_pool}
        if low is not None:
            item['improvementCI95'] = [round(low, 6), round(high, 6)]
        if explicit_targets:
            if op in explicit_targets:
                if improvement + EPS < IMPROVEMENT_MIN:
                    reasons.append(f'agent_target_improvement_below_5pct:{op}:{improvement:.4f}')
                if low is not None and low <= EPS:
                    reasons.append(f'agent_target_ci_crosses_zero:{op}:{low:.6f}')
                if improvement + EPS >= IMPROVEMENT_MIN and low is not None and low > EPS:
                    improved_targets.append(op)
        else:
            if op in REQUIRED_AGENT_OPS and improvement + EPS >= IMPROVEMENT_MIN and low is not None and low > EPS:
                improved_targets.append(op)
        if cm > bm * (1 + REGRESSION_MAX) + EPS:
            reasons.append(f'agent_regression_above_3pct:{op}:{(cm / bm - 1):.4f}')
        checks.append(item)
    if not explicit_targets and not improved_targets:
        reasons.append('agent_target_improvement_below_5pct:none')
    return input_errors, reasons, checks


def _is_perf_report(doc):
    return isinstance(doc, dict) and doc.get('schema') == 2 and isinstance(doc.get('benchmarks'), list)


def _io_items_from_perf(report, label):
    reasons = validate_report_meta(report, label, require_cpu=False)
    reasons += validate_environment(report, label)
    reasons += validate_states(report, label)
    reasons += validate_telemetry(report, label)
    items = {}
    for b in report.get('benchmarks', []):
        if not isinstance(b, dict) or b.get('family') != 'io':
            continue
        st = (b.get('states') or {}).get('io-steady')
        ratios = pair_ratios(st)
        if not ratios:
            reasons.append(f'{label}_io_steady_pairs_missing:{b.get("id")}')
            continue
        items[b.get('id')] = {'category': b.get('category', 'io'), 'ratios': ratios,
                              'ratioMedian': statistics.median(ratios), 'statistics': st.get('statistics')}
    if not items:
        reasons.append(f'{label}_io_workloads_missing')
    return reasons, items


def _io_items_from_gate(doc, label):
    reasons = []
    if not isinstance(doc, dict):
        return [f'{label}_missing'], {}
    if doc.get('profile') != 'release':
        reasons.append(f'{label}_profile_not_release')
    items_doc = doc.get('items')
    if not isinstance(items_doc, list) or not items_doc:
        return reasons + [f'{label}_items_missing'], {}
    items = {}
    for item in items_doc:
        if not isinstance(item, dict):
            reasons.append(f'{label}_item_invalid')
            continue
        iid = item.get('id')
        if not _nonempty(iid):
            reasons.append(f'{label}_item_id_missing')
            continue
        if iid in items:
            reasons.append(f'{label}_item_duplicate:{iid}')
            continue
        category = str(item.get('category') or '').lower()
        if category not in ('9p', 'virtio-block', 'network'):
            reasons.append(f'{label}_item_category_invalid:{iid}:{category}')
        stats = item.get('statistics')
        if not isinstance(stats, dict):
            stats = {k: item.get(k) for k in
                     ('validPairs', 'invalidRounds', 'eligible', 'ratioMedian', 'ratioP95', 'ratioCI95')}
        if stats.get('invalidRounds'):
            reasons.append(f'{label}_item_invalid_rounds:{iid}')
        if stats.get('eligible') is not True:
            reasons.append(f'{label}_item_not_eligible:{iid}')
        if not isinstance(stats.get('validPairs'), int) or isinstance(stats.get('validPairs'), bool) or stats['validPairs'] < 10:
            reasons.append(f'{label}_item_valid_pairs_below_10:{iid}')
        if not (_is_num(stats.get('ratioMedian')) and stats['ratioMedian'] > 0):
            reasons.append(f'{label}_item_ratio_missing:{iid}')
        if not _valid_ci(stats.get('ratioCI95')):
            reasons.append(f'{label}_item_ci_missing:{iid}')
        ratios = item.get('ratios')
        if ratios is not None:
            if not (isinstance(ratios, list) and ratios and all(_is_num(x) and x > 0 for x in ratios)):
                reasons.append(f'{label}_item_ratios_invalid:{iid}')
                ratios = None
        items[iid] = {'category': category, 'ratios': ratios,
                      'ratioMedian': statistics.median(ratios) if ratios else stats.get('ratioMedian'),
                      'statistics': stats}
    return reasons, items


def check_io(base_doc, cand_doc):
    input_errors = []
    reasons = []
    if _is_perf_report(base_doc) and _is_perf_report(cand_doc):
        b_reasons, bitems = _io_items_from_perf(base_doc, 'io_baseline')
        c_reasons, citems = _io_items_from_perf(cand_doc, 'io_candidate')
        input_errors += b_reasons + c_reasons
        if not b_reasons and not c_reasons:
            input_errors += compare_environments(base_doc, cand_doc)
            bmap = {b.get('id'): b for b in base_doc.get('benchmarks', []) if isinstance(b, dict) and b.get('family') == 'io'}
            cmap = {b.get('id'): b for b in cand_doc.get('benchmarks', []) if isinstance(b, dict) and b.get('family') == 'io'}
            if set(bmap) != set(cmap):
                input_errors.append('io_benchmark_ids_mismatch')
            for bid in sorted(set(bmap) & set(cmap)):
                for field in ('bench', 'expectedDigest', 'jobSha256'):
                    if bmap[bid].get(field) != cmap[bid].get(field):
                        input_errors.append(f'io_fixed_field_mismatch:{bid}:{field}')
    else:
        b_reasons, bitems = _io_items_from_gate(base_doc, 'io_baseline')
        c_reasons, citems = _io_items_from_gate(cand_doc, 'io_candidate')
        input_errors += b_reasons + c_reasons
    if set(bitems) != set(citems):
        input_errors.append('io_item_set_mismatch')
    checks = []
    for iid in sorted(set(bitems) & set(citems)):
        bm = bitems[iid]['ratioMedian']
        cm = citems[iid]['ratioMedian']
        if not (_is_num(bm) and bm > 0 and _is_num(cm) and cm > 0):
            input_errors.append(f'io_ratio_missing:{iid}')
            continue
        item = {'id': iid, 'baselineRatioMedian': round(bm, 6),
                'candidateRatioMedian': round(cm, 6), 'improvement': round((bm - cm) / bm, 6)}
        if cm > bm * (1 + REGRESSION_MAX) + EPS:
            reasons.append(f'io_regression_above_3pct:{iid}:{(cm / bm - 1):.4f}')
        checks.append(item)
    return input_errors, reasons, checks


def _npm_stats(report):
    if not isinstance(report, dict):
        return None
    rounds = report.get('rounds')
    if isinstance(rounds, list) and rounds:
        computed = _paired(rounds)
        return computed if _valid_stats(computed) else None
    stats = report.get('statistics')
    return stats if _valid_stats(stats) else None


def validate_npm(report, label):
    reasons = []
    if not isinstance(report, dict):
        return [f'{label}_missing']
    if report.get('g5Verified') is True:
        reasons.append(f'{label}_g5_claimed_verified')
    g5 = report.get('g5')
    if isinstance(g5, dict) and (g5.get('verified') is True
                                 or ('status' in g5 and g5.get('status') != 'unverified')):
        reasons.append(f'{label}_g5_claimed_verified')
    if report.get('profile') != 'release':
        reasons.append(f'{label}_profile_not_release')
    if report.get('passed') is not True:
        reasons.append(f'{label}_not_passed')
    functional = report.get('functional')
    func_ok = (report.get('functionalPassed') is True
               or (isinstance(functional, dict) and functional.get('passed') is True))
    if not func_ok:
        reasons.append(f'{label}_functional_not_passed')
    lock_ok = (report.get('lockfileUnchanged') is True
               or (isinstance(functional, dict) and functional.get('lockfileUnchanged') is True))
    if not lock_ok:
        reasons.append(f'{label}_lockfile_changed_or_unknown')
    if not _sha256_ok(report.get('lockfileSha256')):
        reasons.append(f'{label}_lockfile_sha_missing')
    if not _nonempty(report.get('workload')):
        reasons.append(f'{label}_workload_missing')
    rounds = report.get('rounds')
    stats = report.get('statistics')
    if isinstance(rounds, list):
        if len(rounds) < RELEASE_MIN_NPM_PAIRS:
            reasons.append(f'{label}_pairs_below_{RELEASE_MIN_NPM_PAIRS}')
        computed = _paired(rounds)
        if computed.get('invalidRounds'):
            reasons.append(f'{label}_invalid_rounds')
        if computed.get('eligible') is not True:
            reasons.append(f'{label}_not_eligible')
        if computed.get('validPairs') != len(rounds):
            reasons.append(f'{label}_valid_pairs_mismatch')
        if not _valid_stats(computed):
            reasons.append(f'{label}_stats_invalid')
        if not computed.get('alternating'):
            reasons.append(f'{label}_not_alternating')
        if len(computed.get('orders') or []) != 2:
            reasons.append(f'{label}_orders_missing')
        if isinstance(stats, dict):
            if stats.get('invalidRounds'):
                reasons.append(f'{label}_statistics_invalid_rounds')
            if stats.get('eligible') is not True:
                reasons.append(f'{label}_statistics_not_eligible')
            if not _valid_stats(stats):
                reasons.append(f'{label}_statistics_invalid')
            if (_is_num(stats.get('ratioMedian')) and _is_num(computed.get('ratioMedian'))
                    and abs(stats['ratioMedian'] - computed['ratioMedian']) > 1e-6):
                reasons.append(f'{label}_statistics_mismatch')
    elif isinstance(stats, dict):
        if stats.get('invalidRounds'):
            reasons.append(f'{label}_invalid_rounds')
        if stats.get('eligible') is not True:
            reasons.append(f'{label}_not_eligible')
        if not isinstance(stats.get('validPairs'), int) or isinstance(stats.get('validPairs'), bool) or stats['validPairs'] < RELEASE_MIN_NPM_PAIRS:
            reasons.append(f'{label}_valid_pairs_below_{RELEASE_MIN_NPM_PAIRS}')
        if not _valid_stats(stats):
            reasons.append(f'{label}_stats_invalid')
        if stats.get('alternating') is not True:
            reasons.append(f'{label}_not_alternating')
        if len(stats.get('orders') or []) != 2:
            reasons.append(f'{label}_orders_missing')
        if isinstance(report.get('pairs'), int) and stats.get('validPairs') != report.get('pairs'):
            reasons.append(f'{label}_pairs_mismatch')
    else:
        reasons.append(f'{label}_pairs_missing')
    return reasons


def check_npm(base, cand):
    input_errors = []
    reasons = []
    if base.get('workload') != cand.get('workload'):
        input_errors.append('npm_workload_mismatch')
    if base.get('lockfileSha256') != cand.get('lockfileSha256'):
        input_errors.append('npm_lockfile_sha_mismatch')
    base_stats = _npm_stats(base)
    cand_stats = _npm_stats(cand)
    if base_stats is None or cand_stats is None:
        input_errors.append('npm_stats_missing')
        return input_errors, reasons, None
    bm = base_stats['ratioMedian']
    cm = cand_stats['ratioMedian']
    if not (_is_num(bm) and bm > 0 and _is_num(cm) and cm > 0):
        input_errors.append('npm_ratio_missing')
        return input_errors, reasons, None
    tiers, achieved = _g5_ladder_tiers(cm)
    item = {'baselineRatioMedian': round(bm, 6), 'candidateRatioMedian': round(cm, 6),
            'improvement': round((bm - cm) / bm, 6), 'g5Ratio': round(cm, 6),
            'g5Tiers': tiers, 'g5AchievedTier': achieved}
    if cm > bm * (1 + REGRESSION_MAX) + EPS:
        reasons.append(f'npm_regression_above_3pct:{(cm / bm - 1):.4f}')
    return input_errors, reasons, item


def validate_functional(doc):
    reasons = []
    if doc.get('passed') is not True:
        reasons.append('functional_not_passed')
    lock = doc.get('lockfileSha256')
    manifest = doc.get('fileManifestSha256')
    if not _sha256_ok(lock):
        reasons.append('functional_lockfile_sha_missing')
    if not _sha256_ok(manifest):
        reasons.append('functional_file_manifest_sha_missing')
    oracle = doc.get('oracle')
    if not isinstance(oracle, dict):
        reasons.append('functional_oracle_missing')
    else:
        if oracle.get('lockfileSha256') != lock:
            reasons.append('functional_lockfile_oracle_mismatch')
        if oracle.get('fileManifestSha256') != manifest:
            reasons.append('functional_manifest_oracle_mismatch')
    workloads = doc.get('workloads')
    if not isinstance(workloads, list) or not workloads:
        reasons.append('functional_workloads_missing')
        return reasons
    seen = set()
    for w in workloads:
        if not isinstance(w, dict):
            reasons.append('functional_workload_invalid')
            continue
        wid = w.get('id')
        if not _nonempty(wid):
            reasons.append('functional_workload_id_missing')
            continue
        if wid in seen:
            reasons.append(f'functional_duplicate_workload:{wid}')
        seen.add(wid)
        if w.get('ok') is not True:
            reasons.append(f'functional_workload_not_ok:{wid}')
        if w.get('exitCode') != 0:
            reasons.append(f'functional_exit_nonzero:{wid}')
        stdout_sha = w.get('stdoutSha256')
        expected = w.get('expectedStdoutSha256')
        if not _sha256_ok(stdout_sha):
            reasons.append(f'functional_stdout_sha_missing:{wid}')
        if not _sha256_ok(expected):
            reasons.append(f'functional_expected_stdout_missing:{wid}')
        elif expected != stdout_sha:
            reasons.append(f'functional_stdout_mismatch:{wid}')
        if 'lockfileSha256' in w and w.get('lockfileSha256') != lock:
            reasons.append(f'functional_workload_lockfile_mismatch:{wid}')
        if 'fileManifestSha256' in w and w.get('fileManifestSha256') != manifest:
            reasons.append(f'functional_workload_manifest_mismatch:{wid}')
    return reasons


def _norm_key(value) -> str:
    return re.sub(r'[^a-z0-9]', '', str(value or '').lower())


def validate_security(doc):
    reasons = []
    if doc.get('passed') is not True:
        reasons.append('security_not_passed')
    checks = doc.get('checks')
    items = doc.get('items')
    observed = {}
    if isinstance(checks, dict):
        for key, value in checks.items():
            observed[_norm_key(key)] = value is True
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                reasons.append('security_item_invalid')
                continue
            observed[_norm_key(item.get('id') or item.get('name'))] = item.get('passed') is True
    if not observed:
        reasons.append('security_checks_missing')
        return reasons
    for required in REQUIRED_SECURITY:
        matched = [value for key, value in observed.items() if required in key]
        if not matched:
            reasons.append(f'security_check_missing:{required}')
        elif not all(matched):
            reasons.append(f'security_check_failed:{required}')
    return reasons


def _proof_count(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, list):
        return len(value)
    if isinstance(value, dict) and all(isinstance(v, int) and not isinstance(v, bool)
                                       for v in value.values()):
        return sum(value.values())
    return None


def _proof_checks(checks):
    """Flatten schema-2 checks whether given as a list, per-rule dict or nested checks."""
    rows = []
    if isinstance(checks, list):
        return checks
    if isinstance(checks, dict):
        for rule, value in checks.items():
            if isinstance(value, list):
                for row in value:
                    if isinstance(row, dict) and 'rule' not in row and 'ruleId' not in row:
                        row = dict(row, ruleId=rule)
                    rows.append(row)
            elif isinstance(value, dict):
                if isinstance(value.get('checks'), list):
                    for row in value['checks']:
                        if isinstance(row, dict) and 'rule' not in row and 'ruleId' not in row:
                            row = dict(row, ruleId=rule)
                        rows.append(row)
                elif 'result' in value or 'status' in value:
                    rows.append(dict(value, case=value.get('case', rule)))
            elif isinstance(value, str):
                rows.append({'case': rule, 'result': value})
    return rows


def validate_proof(doc):
    """Validate the schema-2 proof bundle (ruleId chrix.dynjit.v2, four ruleIds)."""
    reasons = []
    if not isinstance(doc, dict):
        return ['proof_missing']
    if doc.get('schema') != PROOF_SCHEMA:
        reasons.append('proof_schema_not_2')
    if doc.get('ruleId') != PROOF_RULE_ID:
        reasons.append('proof_rule_id_not_chrix_dynjit_v2')
    rule_ids = doc.get('ruleIds')
    if not isinstance(rule_ids, (list, tuple)):
        reasons.append('proof_rule_ids_missing')
    elif tuple(rule_ids) != PROOF_RULE_IDS:
        reasons.append('proof_rule_ids_mismatch')
    status = doc.get('status')
    if not _nonempty(status):
        reasons.append('proof_status_missing')
    elif str(status).lower() not in ('pass', 'unsat'):
        reasons.append(f'proof_status_not_pass:{status}')
    if not _lower_sha256_ok(doc.get('manifestSha256')):
        reasons.append('proof_manifest_sha_missing')
    if 'runtimeVerified' not in doc:
        reasons.append('proof_runtime_verified_missing')
    elif doc.get('runtimeVerified') is not False:
        reasons.append('proof_runtime_verified_not_false')
    if doc.get('complete') is False:
        reasons.append('proof_incomplete')
    for key in ('unknown', 'timeout', 'missing'):
        value = doc.get(key, 0)
        if value not in (0, None, [], {}):
            reasons.append(f'proof_{key}_present')
    checks_raw = doc.get('checks')
    if not isinstance(checks_raw, (list, dict)):
        reasons.append('proof_checks_missing')
        return reasons
    checks = _proof_checks(checks_raw)
    if not checks:
        reasons.append('proof_checks_empty')
        return reasons
    declared_proofs = _proof_count(doc.get('proofs'))
    declared_negative = _proof_count(doc.get('negativeCases'))
    if not isinstance(doc.get('proofs'), int) or isinstance(doc.get('proofs'), bool):
        if 'proofs' not in doc:
            reasons.append('proof_proofs_missing')
        elif declared_proofs is None:
            reasons.append('proof_proofs_invalid')
    if not isinstance(doc.get('negativeCases'), int) or isinstance(doc.get('negativeCases'), bool):
        if 'negativeCases' not in doc:
            reasons.append('proof_negative_cases_missing')
        elif declared_negative is None:
            reasons.append('proof_negative_cases_invalid')
    unsat_count = 0
    sat_count = 0
    for row in checks:
        if not isinstance(row, dict):
            reasons.append('proof_check_invalid')
            continue
        name = row.get('case') or row.get('name') or row.get('id') or row.get('ruleId') or '?'
        expected = row.get('expected', row.get('expect', row.get('requirement')))
        result = row.get('result', row.get('actual', row.get('status', row.get('verdict', row.get('outcome')))))
        result_norm = str(result).lower() if isinstance(result, str) else result
        if result_norm not in ('sat', 'unsat'):
            reasons.append(f'proof_check_result_not_sat_unsat:{name}:{result_norm or "missing"}')
            continue
        if expected is None:
            expected_norm = result_norm
        else:
            expected_norm = str(expected).lower() if isinstance(expected, str) else expected
            if expected_norm not in ('sat', 'unsat'):
                reasons.append(f'proof_check_expected_invalid:{name}:{expected_norm}')
                continue
            if result_norm != expected_norm:
                reasons.append(f'proof_check_result_mismatch:{name}:{expected_norm}!={result_norm}')
                continue
        if result_norm == 'unsat':
            unsat_count += 1
        else:
            sat_count += 1
    if declared_proofs is not None and declared_proofs != unsat_count:
        reasons.append(f'proof_proofs_mismatch:{declared_proofs}!={unsat_count}')
    if declared_negative is not None and declared_negative != sat_count:
        reasons.append(f'proof_negative_cases_mismatch:{declared_negative}!={sat_count}')
    if unsat_count < 1:
        reasons.append('proof_no_positive_proofs')
    if sat_count < 1:
        reasons.append('proof_no_negative_cases')
    return reasons


# ---------------------------------------------------------------------------
# W0 rule-candidate differential evidence (tests/aot/incdec/*diff.py)
# ---------------------------------------------------------------------------

def _canonical_json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      allow_nan=False).encode('utf-8')


def rules_sha256(root=None):
    """SHA-256 of the reviewed rules.json an unproven differential report pins."""
    base = Path(root) if root is not None else REPO_ROOT
    path = base.joinpath(*DIFFERENTIAL_RULES_FILE)
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _differential_dll_evidence(value):
    """Validate optional actual-DLL / trusted-sidecar evidence per role.

    ``value`` maps ``candidate`` / ``baseline`` to ``{sha256, bytes?, sidecar?}``
    where ``sha256``/``bytes`` come from the real DLL file and ``sidecar`` is the
    adjacent build evidence document when one exists.
    """
    if value is None:
        return {}, []
    if not isinstance(value, dict):
        return {}, ['differential_dll_evidence_invalid']
    evidence, errors = {}, []
    for role in DIFFERENTIAL_DLL_ROLES:
        item = value.get(role)
        if item is None:
            continue
        if not isinstance(item, dict):
            errors.append(f'differential_dll_evidence_invalid:{role}')
            continue
        sha = item.get('sha256')
        if not _lower_sha256_ok(sha):
            errors.append(f'differential_dll_evidence_invalid:{role}:sha256')
            continue
        size = item.get('bytes')
        if size is not None and (not _is_int(size) or size <= 0):
            errors.append(f'differential_dll_evidence_invalid:{role}:bytes')
            continue
        sidecar = item.get('sidecar')
        if sidecar is not None and not isinstance(sidecar, dict):
            errors.append(f'differential_dll_evidence_invalid:{role}:sidecar')
            continue
        evidence[role] = {'sha256': sha, 'bytes': size, 'sidecar': sidecar}
    return evidence, errors


def _differential_randomized(doc, suite, errors):
    """Validate the per-suite top-level randomized {seed, cases, failures} object.

    Fixed-vector coverage checks remain in force; randomized test counts and
    their seed are additional evidence.  Older incdec reports whose reference
    block already pins the random seed and case count are adapted with
    ``failures = 0``.
    """
    value = doc.get('randomized')
    adapted = False
    if value is None and suite == 'incdec':
        reference = doc.get('reference')
        if isinstance(reference, dict) and 'seed' in reference and 'cases' in reference:
            value = {'seed': reference.get('seed'), 'cases': reference.get('cases'),
                     'failures': 0}
            adapted = True
    if value is None:
        errors.append(f'differential_randomized_missing:{suite}')
        return None
    if not isinstance(value, dict):
        errors.append(f'differential_randomized_invalid:{suite}')
        return None
    seed, cases, failures = value.get('seed'), value.get('cases'), value.get('failures')
    if not _is_int(seed) or seed < 0:
        errors.append(f'differential_randomized_invalid:{suite}:seed')
    if not _is_int(cases) or cases <= 0:
        errors.append(f'differential_randomized_invalid:{suite}:cases')
    if not _is_int(failures) or failures < 0:
        errors.append(f'differential_randomized_invalid:{suite}:failures')
    elif failures != 0:
        errors.append(f'differential_randomized_failures:{suite}:{failures}')
    return {'seed': seed, 'cases': cases, 'failures': failures, 'adapted': adapted}


def _differential_reports(value):
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, dict):
        if 'suite' in value:
            return [value]
        if isinstance(value.get('reports'), list):
            return list(value['reports'])
        if value and all(isinstance(item, dict) and 'suite' in item
                         for item in value.values()):
            return list(value.values())
    return None


def _differential_counter(counters, role, group, keys, suite, errors):
    node = counters.get(role) if isinstance(counters, dict) else None
    node = node.get(group) if isinstance(node, dict) else None
    if not isinstance(node, dict):
        errors.append(f'differential_counters_missing:{suite}:{role}:{group}')
        return None
    values = {}
    for key in keys:
        value = node.get(key)
        if not _is_int(value) or value < 0:
            errors.append(f'differential_counters_invalid:{suite}:{role}:{group}:{key}')
            return None
        values[key] = value
    return values


def _validate_differential_report(suite, doc, *, unproven, proof_digest,
                                  proof_file_sha, rules_sha, dll_evidence=None):
    errors = []
    info = {}
    if doc.get('schema') != DIFFERENTIAL_SCHEMA:
        errors.append(f'differential_schema_not_2:{suite}')
    if doc.get('ruleId') != DIFFERENTIAL_SUITE_RULES[suite]:
        errors.append(f'differential_rule_id_mismatch:{suite}')
    status = doc.get('status')
    if not isinstance(status, str) or not status:
        errors.append(f'differential_status_missing:{suite}')
    elif status != 'pass':
        errors.append(f'differential_status_not_pass:{suite}:{status}')
    if doc.get('error') is not None:
        errors.append(f'differential_error_present:{suite}')
    if doc.get('failure') is not None:
        errors.append(f'differential_failure_present:{suite}')
    if doc.get('replay') is not None or doc.get('replayResult') is not None:
        errors.append(f'differential_replay_not_full:{suite}')
    randomized = _differential_randomized(doc, suite, errors)
    if randomized is not None:
        info['randomized'] = randomized

    proof_summary = doc.get('proof')
    if not isinstance(proof_summary, dict):
        errors.append(f'differential_proof_missing:{suite}')
    else:
        if proof_summary.get('ruleId') != PROOF_RULE_ID:
            errors.append(f'differential_proof_rule_id_mismatch:{suite}')
        rule_ids = proof_summary.get('ruleIds')
        if not isinstance(rule_ids, (list, tuple)) or tuple(rule_ids) != PROOF_RULE_IDS:
            errors.append(f'differential_proof_rule_ids_mismatch:{suite}')
        declared = proof_summary.get('manifestSha256')
        if unproven:
            if declared is not None:
                errors.append(f'differential_unproven_proof_manifest_present:{suite}')
        elif not _lower_sha256_ok(declared):
            errors.append(f'differential_proof_manifest_invalid:{suite}')
        elif declared != proof_digest:
            errors.append(f'differential_proof_manifest_mismatch:{suite}')

    if unproven:
        if 'manifestSha256' not in doc:
            errors.append(f'differential_identity_manifest_missing:{suite}')
        elif doc.get('manifestSha256') is not None:
            errors.append(f'differential_unproven_manifest_present:{suite}')
        if 'proofFileSha256' not in doc:
            errors.append(f'differential_identity_proof_file_missing:{suite}')
        elif doc.get('proofFileSha256') is not None:
            errors.append(f'differential_unproven_proof_file_present:{suite}')
        declared_rules = doc.get('unprovenRulesSha256')
        if not _lower_sha256_ok(declared_rules):
            errors.append(f'differential_rules_sha_missing:{suite}')
        elif rules_sha is not None and declared_rules != rules_sha:
            errors.append(f'differential_rules_sha_mismatch:{suite}')
        if _lower_sha256_ok(declared_rules):
            info['rulesSha256'] = declared_rules
    else:
        declared = doc.get('manifestSha256')
        if not _lower_sha256_ok(declared):
            errors.append(f'differential_manifest_missing:{suite}')
        elif declared != proof_digest:
            errors.append(f'differential_manifest_mismatch:{suite}')
        file_sha = doc.get('proofFileSha256')
        if not _lower_sha256_ok(file_sha):
            errors.append(f'differential_proof_file_sha_invalid:{suite}')
        elif proof_file_sha is not None and file_sha != proof_file_sha:
            errors.append(f'differential_proof_file_sha_mismatch:{suite}')
        if 'unprovenRulesSha256' in doc:
            errors.append(f'differential_proven_unproven_rules_present:{suite}')

    cand_sha = doc.get('candidateSha256')
    base_sha = doc.get('baselineSha256')
    if not _lower_sha256_ok(cand_sha):
        errors.append(f'differential_identity_candidate_sha_invalid:{suite}')
    else:
        info['candidateSha256'] = cand_sha
    if not _lower_sha256_ok(base_sha):
        errors.append(f'differential_identity_baseline_sha_invalid:{suite}')
    else:
        info['baselineSha256'] = base_sha
    if _lower_sha256_ok(cand_sha) and _lower_sha256_ok(base_sha) and cand_sha == base_sha:
        errors.append(f'differential_identity_candidate_equals_baseline:{suite}')
    dlls = doc.get('dlls')
    if not isinstance(dlls, dict):
        errors.append(f'differential_identity_dlls_missing:{suite}')
    else:
        builds = {}
        for role, expected_sha in (('candidate', cand_sha), ('baseline', base_sha)):
            record = dlls.get(role)
            if not isinstance(record, dict):
                errors.append(f'differential_identity_dll_missing:{suite}:{role}')
                continue
            dll_sha = record.get('dllSha256')
            if not _lower_sha256_ok(dll_sha):
                errors.append(f'differential_identity_dll_sha_invalid:{suite}:{role}')
            elif _lower_sha256_ok(expected_sha) and dll_sha != expected_sha:
                errors.append(f'differential_identity_dll_sha_mismatch:{suite}:{role}')
            size = record.get('dllBytes')
            if not _is_int(size) or size <= 0:
                errors.append(f'differential_identity_dll_bytes_invalid:{suite}:{role}')
            build_id = record.get('buildId')
            if not (isinstance(build_id, str)
                    and re.fullmatch(r'[0-9a-f]{16}', build_id) is not None):
                errors.append(f'differential_build_id_invalid:{suite}:{role}')
            else:
                builds[role] = build_id
                info[f'{role}BuildId'] = build_id
            rule_abi = record.get('ruleAbi')
            if not _is_int(rule_abi) or rule_abi != 1:
                errors.append(f'differential_identity_rule_abi_invalid:{suite}:{role}')
            flags = record.get('flags')
            if (not isinstance(flags, dict) or set(flags) != set(DIFFERENTIAL_RULE_FLAGS)
                    or not all(isinstance(flags[flag], bool)
                               for flag in DIFFERENTIAL_RULE_FLAGS)):
                errors.append(f'differential_identity_flags_invalid:{suite}:{role}')
            else:
                if role == 'candidate' and not all(flags.values()):
                    errors.append(f'differential_identity_candidate_flags_disabled:{suite}')
                if role == 'baseline' and any(flags.values()):
                    errors.append(f'differential_identity_baseline_flags_enabled:{suite}')
                expected_features = DIFFERENTIAL_FEATURE_STATS | sum(
                    DIFFERENTIAL_FEATURE_BITS[flag]
                    for flag in DIFFERENTIAL_RULE_FLAGS if flags[flag])
                features = record.get('features')
                if not _is_int(features) or features != expected_features:
                    errors.append(f'differential_identity_features_mismatch:{suite}:{role}')
            solver = record.get('solver')
            if not _is_int(solver):
                errors.append(f'differential_identity_solver_invalid:{suite}:{role}')
            elif unproven and solver != 0:
                errors.append(f'differential_unproven_solver_nonzero:{suite}:{role}')
            elif not unproven and solver <= 0:
                errors.append(f'differential_proven_solver_zero:{suite}:{role}')
            manifest = record.get('manifestSha256')
            if unproven:
                if manifest != DIFFERENTIAL_UNPROVEN_DIGEST:
                    errors.append(f'differential_unproven_digest_not_zero:{suite}:{role}')
            elif not _lower_sha256_ok(manifest):
                errors.append(f'differential_identity_dll_manifest_invalid:{suite}:{role}')
            elif manifest != proof_digest:
                errors.append(f'differential_proven_digest_mismatch:{suite}:{role}')
        if len(builds) == 2 and builds['candidate'] == builds['baseline']:
            errors.append(f'differential_identity_build_id_equal:{suite}')
        if isinstance(dll_evidence, dict):
            for role in DIFFERENTIAL_DLL_ROLES:
                evidence = dll_evidence.get(role)
                record = dlls.get(role)
                if not isinstance(evidence, dict) or not isinstance(record, dict):
                    continue
                declared = cand_sha if role == 'candidate' else base_sha
                evidence_sha = evidence.get('sha256')
                if (_lower_sha256_ok(evidence_sha) and _lower_sha256_ok(declared)
                        and declared != evidence_sha):
                    errors.append(f'differential_dll_file_sha_mismatch:{suite}:{role}')
                size = evidence.get('bytes')
                if (_is_int(size) and size > 0 and _is_int(record.get('dllBytes'))
                        and record.get('dllBytes') != size):
                    errors.append(f'differential_dll_file_bytes_mismatch:{suite}:{role}')
                sidecar = evidence.get('sidecar')
                if not isinstance(sidecar, dict):
                    continue
                if sidecar.get('dllSha256') != evidence_sha:
                    errors.append(f'differential_dll_sidecar_sha_mismatch:{suite}:{role}')
                if (_is_int(size) and size > 0
                        and sidecar.get('dllBytes') != size):
                    errors.append(f'differential_dll_sidecar_bytes_mismatch:{suite}:{role}')
                if sidecar.get('buildId') != record.get('buildId'):
                    errors.append(f'differential_dll_sidecar_mismatch:{suite}:{role}:buildId')
                if sidecar.get('ruleAbi') != record.get('ruleAbi'):
                    errors.append(f'differential_dll_sidecar_mismatch:{suite}:{role}:ruleAbi')
                flags = record.get('flags')
                if isinstance(flags, dict):
                    for flag in DIFFERENTIAL_RULE_FLAGS:
                        if sidecar.get(flag) is not flags.get(flag):
                            errors.append(f'differential_dll_sidecar_mismatch:{suite}:{role}:{flag}')
                if sidecar.get('ruleStats') is not True:
                    errors.append(f'differential_dll_sidecar_mismatch:{suite}:{role}:ruleStats')
                proof_info = sidecar.get('arithmeticProof')
                if unproven:
                    if proof_info is not None:
                        errors.append(
                            f'differential_dll_sidecar_mismatch:{suite}:{role}:arithmeticProof')
                    side_rules = sidecar.get('rulesSha256')
                    if not _lower_sha256_ok(side_rules):
                        errors.append(
                            f'differential_dll_sidecar_mismatch:{suite}:{role}:rulesSha256')
                    elif rules_sha is not None and side_rules != rules_sha:
                        errors.append(f'differential_dll_sidecar_rules_sha_mismatch:{suite}:{role}')
                elif not isinstance(proof_info, dict):
                    errors.append(
                        f'differential_dll_sidecar_mismatch:{suite}:{role}:arithmeticProof')
                elif (proof_info.get('ruleId') != PROOF_RULE_ID
                      or not isinstance(proof_info.get('ruleIds'), (list, tuple))
                      or tuple(proof_info['ruleIds']) != PROOF_RULE_IDS):
                    errors.append(
                        f'differential_dll_sidecar_mismatch:{suite}:{role}:arithmeticProof')
                elif proof_info.get('manifestSha256') != proof_digest:
                    errors.append(f'differential_dll_sidecar_manifest_mismatch:{suite}:{role}')

    hits = doc.get('hits')
    if not _is_int(hits):
        errors.append(f'differential_hits_invalid:{suite}')
        hits = None
    elif hits <= 0:
        errors.append(f'differential_hits_zero:{suite}')

    cases = doc.get('cases')
    if suite != 'incdec':
        if not _is_int(cases) or cases <= 0:
            errors.append(f'differential_coverage_cases_invalid:{suite}')
            cases = None
        elif cases < DIFFERENTIAL_MIN_CASES[suite]:
            errors.append(f'differential_coverage_cases_below_min:{suite}:{cases}')

    counters = doc.get('counters')
    cand_rule = _differential_counter(counters, 'candidate', 'rule',
                                      DIFFERENTIAL_RULE_STAT_KEYS, suite, errors)
    base_rule = _differential_counter(counters, 'baseline', 'rule',
                                      DIFFERENTIAL_RULE_STAT_KEYS, suite, errors)
    cand_incdec = _differential_counter(counters, 'candidate', 'incdec',
                                        DIFFERENTIAL_INCDEC_KEYS, suite, errors)
    base_incdec = _differential_counter(counters, 'baseline', 'incdec',
                                        DIFFERENTIAL_INCDEC_KEYS, suite, errors)
    cand_dynjit = _differential_counter(counters, 'candidate', 'dynjit',
                                        DIFFERENTIAL_DYNJIT_KEYS, suite, errors)
    _differential_counter(counters, 'baseline', 'dynjit',
                          DIFFERENTIAL_DYNJIT_KEYS, suite, errors)
    if base_rule is not None:
        for key in ('aluHit', 'aluLive', 'pageRead', 'pageWrite'):
            if base_rule[key] != 0:
                errors.append(f'differential_counters_baseline_rule_active:{suite}:{key}')
    if base_incdec is not None:
        for key in ('hit', 'live'):
            if base_incdec[key] != 0:
                errors.append(f'differential_counters_baseline_incdec_active:{suite}:{key}')
    if cand_dynjit is not None and cand_dynjit['steps'] <= 0:
        errors.append(f'differential_counters_steps_zero:{suite}')

    if suite == 'alu-jcc':
        negative = doc.get('negativeCases')
        if not _is_int(negative) or negative <= 0:
            errors.append(f'differential_negative_cases_invalid:{suite}')
        elif cases is not None and negative >= cases:
            errors.append(f'differential_negative_cases_cover_all:{suite}')
        for field in ('corpusSha256', 'observationsSha256'):
            if not _lower_sha256_ok(doc.get(field)):
                errors.append(f'differential_hashes_invalid:{suite}:{field}')
        decoded = doc.get('decoded')
        if not isinstance(decoded, dict):
            errors.append(f'differential_decoded_missing:{suite}')
        else:
            if not _is_int(decoded.get('fragments')) or decoded['fragments'] <= 0:
                errors.append(f'differential_decoded_invalid:{suite}:fragments')
            if not _is_int(decoded.get('instructions')) or decoded['instructions'] <= 0:
                errors.append(f'differential_decoded_invalid:{suite}:instructions')
            if not _lower_sha256_ok(decoded.get('sha256')):
                errors.append(f'differential_decoded_invalid:{suite}:sha256')
        outcomes = doc.get('outcomes')
        keys = ('taken', 'fall', 'fallback', 'budget', 'dead', 'live', 'mixed',
                'hits', 'liveHits', 'rejects')
        if not isinstance(outcomes, dict) or not all(
                _is_int(outcomes.get(key)) and outcomes[key] >= 0 for key in keys):
            errors.append(f'differential_outcomes_invalid:{suite}')
        else:
            if cases is not None:
                if outcomes['taken'] + outcomes['fall'] != cases:
                    errors.append(f'differential_outcomes_mismatch:{suite}:taken_fall')
                if outcomes['fallback'] + outcomes['budget'] != cases:
                    errors.append(f'differential_outcomes_mismatch:{suite}:fallback_budget')
                if outcomes['dead'] + outcomes['live'] + outcomes['mixed'] != cases:
                    errors.append(f'differential_outcomes_mismatch:{suite}:liveness')
            if hits is not None and outcomes['hits'] + outcomes['liveHits'] != hits:
                errors.append(f'differential_outcomes_mismatch:{suite}:hits')
            for key in ('taken', 'fall', 'dead', 'live'):
                if outcomes[key] <= 0:
                    errors.append(f'differential_outcomes_incomplete:{suite}:{key}')
            if outcomes['rejects'] <= 0:
                errors.append(f'differential_negative_cases_unexercised:{suite}')
        if (cand_rule is not None and hits is not None
                and cand_rule['aluHit'] + cand_rule['aluLive'] != hits):
            errors.append(f'differential_counters_hits_mismatch:{suite}')
    elif suite == 'incdec':
        reference = doc.get('reference')
        if not isinstance(reference, dict):
            errors.append(f'differential_reference_missing:{suite}')
        else:
            ref_cases = reference.get('cases')
            if not _is_int(ref_cases) or ref_cases < DIFFERENTIAL_MIN_REFERENCE_CASES:
                errors.append(f'differential_reference_coverage_invalid:{suite}')
            for field in ('corpusSha256', 'observationSha256'):
                if not _lower_sha256_ok(reference.get(field)):
                    errors.append(f'differential_reference_hashes_invalid:{suite}:{field}')
            ref_outcomes = reference.get('outcomes')
            ref_keys = ('taken', 'fallthrough', 'cfDependent')
            if not isinstance(ref_outcomes, dict) or not all(
                    _is_int(ref_outcomes.get(key)) and ref_outcomes[key] >= 0
                    for key in ref_keys):
                errors.append(f'differential_reference_outcomes_invalid:{suite}')
            else:
                if any(ref_outcomes[key] <= 0 for key in ref_keys):
                    errors.append(f'differential_reference_outcomes_incomplete:{suite}')
                if (_is_int(ref_cases)
                        and ref_outcomes['taken'] + ref_outcomes['fallthrough'] != ref_cases):
                    errors.append(f'differential_reference_outcomes_mismatch:{suite}')
                if _is_int(ref_cases) and ref_outcomes['cfDependent'] > ref_cases:
                    errors.append(f'differential_reference_outcomes_mismatch:{suite}:cf')
            if not _is_int(reference.get('seed')):
                errors.append(f'differential_reference_seed_invalid:{suite}')
        dynjit_block = doc.get('dynjit')
        if not isinstance(dynjit_block, dict):
            errors.append(f'differential_coverage_dynjit_missing:{suite}')
        else:
            dcases = dynjit_block.get('cases')
            if not _is_int(dcases) or dcases < DIFFERENTIAL_MIN_CASES['incdec']:
                errors.append(f'differential_coverage_cases_below_min:{suite}:dynjit')
            if hits is not None and dynjit_block.get('hits') != hits:
                errors.append(f'differential_hits_mismatch:{suite}')
            dnegative = dynjit_block.get('negativeCases')
            if not _is_int(dnegative) or dnegative <= 0:
                errors.append(f'differential_negative_cases_invalid:{suite}')
            if not _is_int(dynjit_block.get('probeCases')) or dynjit_block['probeCases'] <= 0:
                errors.append(f'differential_coverage_probe_missing:{suite}')
            for field in ('corpusSha256', 'observationsSha256'):
                if not _lower_sha256_ok(dynjit_block.get(field)):
                    errors.append(f'differential_hashes_invalid:{suite}:dynjit.{field}')
            decoded = dynjit_block.get('decoded')
            if not isinstance(decoded, dict) or decoded.get('ok') is not True:
                errors.append(f'differential_decoded_missing:{suite}')
            doutcomes = dynjit_block.get('outcomes')
            dkeys = ('hit', 'budget', 'reject', 'taken', 'fall', 'decodedRows')
            if not isinstance(doutcomes, dict) or not all(
                    _is_int(doutcomes.get(key)) and doutcomes[key] >= 0 for key in dkeys):
                errors.append(f'differential_outcomes_invalid:{suite}')
            else:
                if (_is_int(dcases)
                        and doutcomes['hit'] + doutcomes['reject'] + doutcomes['budget'] != dcases):
                    errors.append(f'differential_outcomes_mismatch:{suite}:cases')
                if _is_int(dnegative) and doutcomes['reject'] != dnegative:
                    errors.append(f'differential_negative_cases_mismatch:{suite}')
                if hits is not None and doutcomes['hit'] != hits:
                    errors.append(f'differential_hits_mismatch:{suite}:outcomes')
                if doutcomes['taken'] + doutcomes['fall'] != doutcomes['hit'] + doutcomes['budget']:
                    errors.append(f'differential_outcomes_mismatch:{suite}:taken_fall')
                for key in ('hit', 'reject', 'taken', 'fall'):
                    if doutcomes[key] <= 0:
                        errors.append(f'differential_outcomes_incomplete:{suite}:{key}')
                if doutcomes['decodedRows'] <= 0:
                    errors.append(f'differential_decoded_empty:{suite}')
        if cand_incdec is not None and hits is not None and cand_incdec['hit'] != hits:
            errors.append(f'differential_counters_hits_mismatch:{suite}')
    elif suite == 'single-page-memory':
        negative = doc.get('negativeCases')
        if not _is_int(negative) or negative <= 0:
            errors.append(f'differential_negative_cases_invalid:{suite}')
        elif cases is not None and hits is not None and hits + negative != cases:
            errors.append(f'differential_negative_cases_mismatch:{suite}')
        for field in ('corpusSha256', 'observationsSha256'):
            if not _lower_sha256_ok(doc.get(field)):
                errors.append(f'differential_hashes_invalid:{suite}:{field}')
        report_sha = doc.get('reportSha256')
        if not _lower_sha256_ok(report_sha):
            errors.append(f'differential_report_sha_missing:{suite}')
        else:
            body = {key: value for key, value in doc.items() if key != 'reportSha256'}
            if hashlib.sha256(_canonical_json_bytes(body)).hexdigest() != report_sha:
                errors.append(f'differential_report_sha_mismatch:{suite}')
        outcomes = doc.get('outcomes')
        okeys = ('retired', 'fault', 'smc')
        if not isinstance(outcomes, dict) or not all(
                _is_int(outcomes.get(key)) and outcomes[key] >= 0 for key in okeys):
            errors.append(f'differential_outcomes_invalid:{suite}')
        else:
            if any(outcomes[key] <= 0 for key in okeys):
                errors.append(f'differential_outcomes_incomplete:{suite}')
            if cases is not None and sum(outcomes[key] for key in okeys) != cases:
                errors.append(f'differential_outcomes_mismatch:{suite}')
        if doc.get('candidateRule') is not True or doc.get('baselineRule') is not False:
            errors.append(f'differential_identity_rule_flags_mismatch:{suite}')
        if (cand_rule is not None and hits is not None
                and cand_rule['pageRead'] + cand_rule['pageWrite'] != hits):
            errors.append(f'differential_counters_hits_mismatch:{suite}')
    return errors, info


def validate_differential(value, proof=None, proof_file_sha=None, root=None, dll_files=None):
    """Validate the W0 rule-candidate differential bundle (three suites).

    Without an explicit proof manifest the reports must be unproven: both
    DLLs are solver-0/all-zero-digest builds, every report pins the real
    ``tools/aot/formal/rules.json`` digest in ``unprovenRulesSha256``, and
    the three suites share one candidate/baseline DLL pair (sha256, buildId,
    feature mask) with full-corpus coverage, rule hits, positive/negative
    cases and a top-level randomized ``{seed, cases, failures: 0}`` object.
    With a proof manifest the reports must instead be proven by that exact
    manifest digest and proof file digest.  Optional ``dll_files`` evidence
    (actual DLL sha256/bytes or a trusted sidecar JSON) pins every report's
    candidate/baseline DLL identity to the real file or sidecar.
    """
    reports = _differential_reports(value)
    if reports is None:
        return ['differential_invalid']
    if not reports:
        return ['differential_missing_reports']
    dll_evidence, dll_errors = _differential_dll_evidence(dll_files)
    explicit = isinstance(proof, dict)
    proof_digest = proof.get('manifestSha256') if explicit else None
    if explicit and not _lower_sha256_ok(proof_digest):
        return ['differential_proof_manifest_invalid:proof'] + dll_errors
    unproven = not explicit
    rules_sha = rules_sha256(root) if unproven else None
    errors = list(dll_errors)
    if unproven and rules_sha is None:
        errors.append('differential_rules_sha_unavailable')
    by_suite = {}
    for index, doc in enumerate(reports):
        if not isinstance(doc, dict):
            errors.append(f'differential_report_invalid:{index}')
            continue
        suite = doc.get('suite')
        if suite not in DIFFERENTIAL_SUITE_RULES:
            errors.append(f'differential_suite_unknown:{suite!r}')
            continue
        if suite in by_suite:
            errors.append(f'differential_suite_duplicate:{suite}')
            continue
        by_suite[suite] = doc
    for suite, _rule in DIFFERENTIAL_SUITES:
        if suite not in by_suite:
            errors.append(f'differential_suite_missing:{suite}')
    infos = {}
    for suite, _rule in DIFFERENTIAL_SUITES:
        doc = by_suite.get(suite)
        if doc is None:
            continue
        report_errors, info = _validate_differential_report(
            suite, doc, unproven=unproven, proof_digest=proof_digest,
            proof_file_sha=proof_file_sha, rules_sha=rules_sha,
            dll_evidence=dll_evidence)
        errors.extend(report_errors)
        infos[suite] = info
    if len(infos) == len(DIFFERENTIAL_SUITES):
        for field in ('candidateSha256', 'baselineSha256',
                      'candidateBuildId', 'baselineBuildId'):
            values = {info.get(field) for info in infos.values() if info.get(field)}
            if len(values) > 1:
                errors.append(f'differential_identity_cross_suite_mismatch:{field}')
        if unproven:
            values = {info.get('rulesSha256') for info in infos.values()
                      if info.get('rulesSha256')}
            if len(values) > 1:
                errors.append('differential_rules_sha_cross_suite_mismatch')
    return errors


def validate_cache_identity(doc):
    """Schema-5 cache identity gate (plan chapter 14 stage 5 / chapter 20)."""
    reasons = []
    if not isinstance(doc, dict):
        return ['cache_identity_missing']
    if doc.get('passed') is not True:
        reasons.append('cache_identity_not_passed')
    observed = {}
    checks = doc.get('checks')
    items = doc.get('items')
    if isinstance(checks, dict):
        for key, value in checks.items():
            observed[_norm_key(key)] = value is True
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                reasons.append('cache_identity_item_invalid')
                continue
            observed[_norm_key(item.get('id') or item.get('name'))] = item.get('passed') is True
    if not observed:
        reasons.append('cache_identity_checks_missing')
    else:
        for name, tokens in REQUIRED_CACHE_IDENTITY:
            matched = [value for key, value in observed.items()
                       if any(token in key for token in tokens)]
            if not matched:
                reasons.append(f'cache_identity_check_missing:{name}')
            elif not all(matched):
                reasons.append(f'cache_identity_check_failed:{name}')
    header = doc.get('header')
    if header is not None:
        if not isinstance(header, dict):
            reasons.append('cache_identity_header_invalid')
        else:
            if not _lower_sha256_ok(header.get('proofManifestSha256')):
                reasons.append('cache_identity_header_proof_sha_missing')
            abi = header.get('ruleAbiVersion')
            if not isinstance(abi, int) or isinstance(abi, bool) or abi < 1:
                reasons.append('cache_identity_header_rule_abi_missing')
    if 'proofManifestSha256' in doc and not _lower_sha256_ok(doc.get('proofManifestSha256')):
        reasons.append('cache_identity_proof_sha_invalid')
    if 'ruleAbiVersion' in doc:
        abi = doc.get('ruleAbiVersion')
        if not isinstance(abi, int) or isinstance(abi, bool) or abi < 1:
            reasons.append('cache_identity_rule_abi_invalid')
    return reasons


def split_pair(value, name):
    if isinstance(value, dict) and 'baseline' in value and 'candidate' in value:
        return value.get('baseline'), value.get('candidate')
    if isinstance(value, (list, tuple)) and len(value) == 2:
        return value[0], value[1]
    return None, None


def _finish(profile, checks, reasons, input_errors):
    thresholds = {'improvementMin': IMPROVEMENT_MIN, 'regressionMax': REGRESSION_MAX,
                  'g5TargetRatio': G5_TARGET_RATIO,
                  'g5Ladder': {name: ratio for name, ratio in G5_LADDER}}
    all_reasons = list(dict.fromkeys(list(input_errors) + list(reasons)))
    status = 'pass' if not all_reasons else ('rejected' if input_errors else 'fail')
    return {
        'schema': 1,
        'gate': 'release',
        'profile': profile,
        'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'passed': status == 'pass',
        'status': status,
        'thresholds': thresholds,
        'reasons': all_reasons,
        'inputErrors': list(dict.fromkeys(input_errors)),
        'checks': checks,
    }


def evaluate_gate(inputs):
    """Evaluate a release gate from parsed inputs (pure; no file or process I/O)."""
    profile = inputs.get('profile', 'release')
    checks = {}
    reasons = []
    input_errors = []
    if profile != 'release':
        input_errors.append(f'gate_profile_not_release:{profile}')
        return _finish(profile, checks, reasons, input_errors)

    base = inputs.get('baseline')
    cand = inputs.get('candidate')
    base_ok = cand_ok = False
    telemetry_errors = []
    if not isinstance(base, dict):
        input_errors.append('missing_baseline')
    if not isinstance(cand, dict):
        input_errors.append('missing_candidate')
    if isinstance(base, dict):
        tel_errs = validate_telemetry(base, 'baseline')
        telemetry_errors.extend(tel_errs)
        errs = (validate_report_meta(base, 'baseline') + validate_environment(base, 'baseline')
                + validate_states(base, 'baseline') + tel_errs)
        checks['baseline'] = {'ok': not errs, 'reasons': errs}
        input_errors.extend(errs)
        base_ok = not errs
    if isinstance(cand, dict):
        tel_errs = validate_telemetry(cand, 'candidate')
        telemetry_errors.extend(tel_errs)
        errs = (validate_report_meta(cand, 'candidate') + validate_environment(cand, 'candidate')
                + validate_states(cand, 'candidate') + tel_errs)
        checks['candidate'] = {'ok': not errs, 'reasons': errs}
        input_errors.extend(errs)
        cand_ok = not errs
    checks['telemetry'] = {'ok': not telemetry_errors, 'reasons': telemetry_errors}
    if isinstance(base, dict) and isinstance(cand, dict):
        env_errors = compare_environments(base, cand)
        checks['sameEnvironment'] = {'ok': not env_errors, 'reasons': env_errors}
        input_errors.extend(env_errors)
        sample_errors = compare_fixed_samples(base, cand)
        checks['fixedSamples'] = {'ok': not sample_errors, 'reasons': sample_errors}
        input_errors.extend(sample_errors)

    targets = _as_list(inputs.get('targets'))
    if base_ok and cand_ok:
        cpu_input, cpu_reasons, cpu_checks = check_cpu(base, cand, targets)
        input_errors.extend(cpu_input)
        reasons.extend(cpu_reasons)
        all_cpu = cpu_input + cpu_reasons
        checks['cpu'] = {'ok': not all_cpu, 'reasons': all_cpu, 'items': cpu_checks}
    else:
        checks['cpu'] = {'ok': False, 'reasons': ['skipped_due_to_invalid_reports']}
        if not targets:
            input_errors.append('cpu_targets_missing')

    # Agent CLI gate
    agent_base, agent_cand = split_pair(inputs.get('agent'), 'agent')
    if agent_base is None or agent_cand is None:
        input_errors.append('missing_agent')
        checks['agent'] = {'ok': False, 'reasons': ['missing_agent']}
    else:
        ab = validate_agent(agent_base, 'agent_baseline')
        ac = validate_agent(agent_cand, 'agent_candidate')
        if (isinstance(agent_base, dict) and isinstance(agent_cand, dict)
                and _sha256_ok(agent_base.get('inputSha256'))
                and agent_base.get('inputSha256') != agent_cand.get('inputSha256')):
            ac.append('agent_input_pin_mismatch')
        input_errors.extend(ab + ac)
        if not ab and not ac:
            agent_input, agent_reasons, agent_checks = check_agent(
                agent_base, agent_cand, _as_list(inputs.get('agentTargets')))
            input_errors.extend(agent_input)
            reasons.extend(agent_reasons)
            all_agent = agent_input + agent_reasons
            checks['agent'] = {'ok': not all_agent, 'reasons': all_agent, 'items': agent_checks}
        else:
            checks['agent'] = {'ok': False, 'reasons': ab + ac}

    # I/O steady-state gate (explicit input, or io workloads from baseline/candidate)
    io_value = inputs.get('io')
    if io_value is not None:
        io_base, io_cand = split_pair(io_value, 'io')
    elif (isinstance(base, dict) and isinstance(cand, dict)
          and isinstance(base.get('benchmarks'), list)
          and any(isinstance(b, dict) and b.get('family') == 'io' for b in base.get('benchmarks'))):
        io_base, io_cand = base, cand
    else:
        io_base = io_cand = None
    if io_base is None or io_cand is None:
        input_errors.append('missing_io')
        checks['io'] = {'ok': False, 'reasons': ['missing_io']}
    else:
        io_input, io_reasons, io_checks = check_io(io_base, io_cand)
        input_errors.extend(io_input)
        reasons.extend(io_reasons)
        all_io = io_input + io_reasons
        checks['io'] = {'ok': not all_io, 'reasons': all_io, 'items': io_checks}

    # npm gate and G5 ladder evidence (npm ratio + Agent CLI geomeanP50Ratio +
    # non-npm no-regression; old inputs without the ladder fields still work).
    npm_base, npm_cand = split_pair(inputs.get('npm'), 'npm')
    agent_base_doc = agent_base if isinstance(agent_base, dict) else None
    agent_cand_doc = agent_cand if isinstance(agent_cand, dict) else None
    agent_base_geo, _base_geo_src, _ = (
        _agent_geomean_evidence(agent_base_doc) if agent_base_doc else (None, 'missing', []))
    agent_cand_geo, agent_cand_src, _ = (
        _agent_geomean_evidence(agent_cand_doc) if agent_cand_doc else (None, 'missing', []))
    non_npm_regressions = [r for r in reasons
                           if re.match(r'^(cpu|agent|io)_regression_above_3pct:', r)]
    non_npm_evaluated = all(isinstance(checks.get(name), dict) and 'items' in checks[name]
                            for name in ('cpu', 'agent', 'io'))
    g5_common = {
        'targetRatio': G5_TARGET_RATIO,
        'agentGeomeanP50Ratio': round(agent_cand_geo, 6) if _is_num(agent_cand_geo) else None,
        'agentGeomeanP50RatioSource': agent_cand_src,
        'agentBaselineGeomeanP50Ratio': round(agent_base_geo, 6) if _is_num(agent_base_geo) else None,
        'nonNpmNoRegression': bool(non_npm_evaluated and not non_npm_regressions),
        'nonNpmRegressions': list(non_npm_regressions),
    }
    if npm_base is None or npm_cand is None:
        input_errors.append('missing_npm')
        checks['npm'] = {'ok': False, 'reasons': ['missing_npm']}
        checks['g5'] = {'ok': False, 'ratio': None, 'npmRatio': None,
                        'tiers': _g5_ladder_tiers(None)[0], 'achievedTier': None,
                        'reasons': ['missing_npm'], **g5_common}
    else:
        nb = validate_npm(npm_base, 'npm_baseline')
        nc = validate_npm(npm_cand, 'npm_candidate')
        input_errors.extend(nb + nc)
        if not nb and not nc:
            npm_input, npm_reasons, npm_item = check_npm(npm_base, npm_cand)
            input_errors.extend(npm_input)
            reasons.extend(npm_reasons)
            all_npm = npm_input + npm_reasons
            checks['npm'] = {'ok': not all_npm, 'reasons': all_npm, 'item': npm_item}
            g5_ratio = npm_item.get('g5Ratio') if isinstance(npm_item, dict) else None
            tiers, achieved = _g5_ladder_tiers(g5_ratio)
            g5_reasons = []
            if achieved is None and _is_num(g5_ratio):
                g5_reasons.append(f'g5_below_first_tier:{g5_ratio:.4f}')
            if not non_npm_evaluated:
                g5_reasons.append('g5_non_npm_not_evaluated')
            g5_reasons.extend(non_npm_regressions)
            if not isinstance(agent_cand_doc, dict):
                g5_reasons.append('g5_agent_report_missing')
            elif not (_is_num(agent_cand_geo) and agent_cand_geo > 0):
                g5_reasons.append('g5_agent_geomean_missing')
            reasons.extend(g5_reasons)
            g5_ok = (isinstance(npm_item, dict) and not npm_input and _is_num(g5_ratio)
                     and achieved is not None
                     and _is_num(agent_cand_geo) and agent_cand_geo > 0
                     and non_npm_evaluated and not non_npm_regressions)
            checks['g5'] = {'ok': g5_ok, 'ratio': g5_ratio, 'npmRatio': g5_ratio,
                            'tiers': tiers, 'achievedTier': achieved,
                            'reasons': list(dict.fromkeys(g5_reasons)),
                            **g5_common}
        else:
            checks['npm'] = {'ok': False, 'reasons': nb + nc}
            checks['g5'] = {'ok': False, 'ratio': None, 'npmRatio': None,
                            'tiers': _g5_ladder_tiers(None)[0], 'achievedTier': None,
                            'reasons': list(dict.fromkeys(['npm_invalid'] + non_npm_regressions)),
                            **g5_common}

    # Functional, security and cache-identity gates.
    cache_doc = inputs.get('cacheIdentity')
    if cache_doc is None and 'cache_identity' in inputs:
        cache_doc = inputs.get('cache_identity')
    gates = (('functional', validate_functional, inputs.get('functional')),
             ('security', validate_security, inputs.get('security')),
             ('cacheIdentity', validate_cache_identity, cache_doc))
    for name, validator, doc in gates:
        if not isinstance(doc, dict):
            input_errors.append(f'missing_{name}')
            checks[name] = {'ok': False, 'reasons': [f'missing_{name}']}
            continue
        if doc.get('profile') != 'release':
            input_errors.append(f'{name}_profile_not_release')
            checks[name] = {'ok': False, 'reasons': [f'{name}_profile_not_release']}
            continue
        errs = validator(doc)
        checks[name] = {'ok': not errs, 'reasons': errs}
        reasons.extend(errs)

    # Proof gate (five gate classes with performance: functional, proof,
    # performance, security, cache identity): the W0 rule-candidate
    # differential report bundle is required (DLL/rulesSha256/buildId/
    # coverage/randomized validated); an explicit schema-2 proof manifest is
    # an optional strict supplement that pins the same digest and never
    # replaces the differential evidence.
    proof_doc = inputs.get('proof')
    differential = inputs.get('differential')
    proof_profile_bad = False
    proof_invalid = False
    if proof_doc is not None:
        if not isinstance(proof_doc, dict):
            proof_invalid = True
            input_errors.append('proof_invalid')
            checks['proof'] = {'ok': False, 'reasons': ['proof_invalid']}
        elif 'profile' in proof_doc and proof_doc.get('profile') != 'release':
            proof_profile_bad = True
            input_errors.append('proof_profile_not_release')
            checks['proof'] = {'ok': False, 'reasons': ['proof_profile_not_release']}
        else:
            errs = validate_proof(proof_doc)
            checks['proof'] = {'ok': not errs, 'reasons': errs}
            structural = [e for e in errs if e.startswith(PROOF_STRUCTURAL_PREFIXES)]
            input_errors.extend(structural)
            reasons.extend(e for e in errs if e not in structural)
    if differential is None:
        input_errors.append('missing_differential')
        checks['differential'] = {'ok': False, 'reasons': ['missing_differential'],
                                  'mode': 'missing'}
        if proof_doc is None:
            checks['proof'] = {'ok': False, 'reasons': ['missing_differential'],
                               'mode': 'missing'}
    else:
        proof_for_diff = (proof_doc if isinstance(proof_doc, dict)
                          and not proof_profile_bad and not proof_invalid else None)
        diff_errors = validate_differential(
            differential, proof=proof_for_diff,
            proof_file_sha=inputs.get('proofFileSha256'),
            dll_files=inputs.get('dllFiles'))
        checks['differential'] = {
            'ok': not diff_errors, 'reasons': diff_errors,
            'mode': 'proven' if proof_for_diff is not None else 'unproven',
        }
        structural = [e for e in diff_errors
                      if e.startswith(DIFFERENTIAL_STRUCTURAL_PREFIXES)]
        input_errors.extend(structural)
        reasons.extend(e for e in diff_errors if e not in structural)
        if proof_doc is None:
            checks['proof'] = {'ok': not diff_errors, 'reasons': diff_errors,
                               'mode': 'differential'}

    return _finish(profile, checks, reasons, input_errors)


def _load_json(path):
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f'input file not found: {p}')
    return json.loads(p.read_text(encoding='utf-8-sig'))


def _load_pair_spec(values, kind):
    if not values:
        return None
    if len(values) == 2:
        return {'baseline': _load_json(values[0]), 'candidate': _load_json(values[1])}
    if len(values) == 1:
        p = Path(values[0])
        if p.is_dir():
            return {'baseline': _load_json(p / 'baseline.json'),
                    'candidate': _load_json(p / 'candidate.json')}
        data = _load_json(p)
        if isinstance(data, dict) and 'baseline' in data and 'candidate' in data:
            return data
        raise ValueError(f'{kind} input must be two paths, a directory, or a {{baseline,candidate}} JSON object')
    raise ValueError(f'{kind} accepts one or two paths')


def _load_differential(values):
    """Load W0 differential report files into a flat list of report objects."""
    reports = []
    for value in values:
        data = _load_json(value)
        if isinstance(data, list):
            reports.extend(data)
        elif isinstance(data, dict) and isinstance(data.get('reports'), list):
            reports.extend(data['reports'])
        elif (isinstance(data, dict) and 'suite' not in data and data
              and all(isinstance(item, dict) and 'suite' in item
                      for item in data.values())):
            reports.extend(data.values())
        else:
            reports.append(data)
    return reports


def _save(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(obj, indent=2, allow_nan=False, ensure_ascii=False) + '\n'
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False, encoding='utf-8') as f:
        f.write(payload)
    Path(f.name).replace(path)


def _digest_inputs(paths):
    result = {}
    for key, path in paths.items():
        if path is None:
            continue
        p = Path(path)
        if p.is_file():
            with p.open('rb') as handle:
                result[key] = {'path': str(p), 'sha256': hashlib.file_digest(handle, 'sha256').hexdigest()}
        else:
            result[key] = {'path': str(p), 'sha256': None}
    return result


def _load_dll_evidence(path, role):
    """Load actual DLL sha256/bytes or an existing trusted sidecar JSON evidence."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f'{role} DLL evidence not found: {p}')
    if p.suffix.lower() == '.json':
        doc = json.loads(p.read_text(encoding='utf-8-sig'))
        if not isinstance(doc, dict) or not _lower_sha256_ok(doc.get('dllSha256')):
            raise ValueError(f'{role} DLL sidecar evidence lacks a valid dllSha256')
        size = doc.get('dllBytes')
        return {'path': str(p), 'sha256': doc['dllSha256'],
                'bytes': size if _is_int(size) and size > 0 else None,
                'sidecar': doc, 'source': 'sidecar'}
    data = p.read_bytes()
    sidecar = None
    side_path = p.with_suffix('.json')
    if side_path.is_file():
        doc = json.loads(side_path.read_text(encoding='utf-8-sig'))
        if not isinstance(doc, dict):
            raise ValueError(f'{role} DLL sidecar is not a JSON object: {side_path}')
        sidecar = doc
    return {'path': str(p), 'sha256': hashlib.sha256(data).hexdigest(),
            'bytes': len(data), 'sidecar': sidecar, 'source': 'file'}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--profile', default='release')
    ap.add_argument('--baseline', type=Path)
    ap.add_argument('--candidate', type=Path)
    ap.add_argument('--agent', nargs='+', type=Path)
    ap.add_argument('--io', nargs='+', type=Path)
    ap.add_argument('--npm', nargs='+', type=Path)
    ap.add_argument('--functional', type=Path)
    ap.add_argument('--security', type=Path)
    ap.add_argument('--proof', type=Path,
                    help='optional schema-2 proof manifest supplement to --differential')
    ap.add_argument('--differential', nargs='+', type=Path,
                    help='required W0 differential reports (alu-jcc, incdec, '
                         'single-page-memory); all three suites are required')
    ap.add_argument('--candidate-dll', '--on-dll', dest='candidate_dll', type=Path,
                    help='actual candidate DLL file or its sidecar JSON evidence')
    ap.add_argument('--baseline-dll', '--off-dll', dest='baseline_dll', type=Path,
                    help='actual baseline DLL file or its sidecar JSON evidence')
    ap.add_argument('--cache-identity', dest='cache_identity', type=Path)
    ap.add_argument('--targets', default='')
    ap.add_argument('--agent-targets', default='')
    ap.add_argument('--out', type=Path)
    args = ap.parse_args(argv)
    load_errors = []
    inputs = {
        'profile': args.profile,
        'targets': [x.strip() for x in args.targets.split(',') if x.strip()],
        'agentTargets': [x.strip() for x in args.agent_targets.split(',') if x.strip()],
    }

    def load_single(path, name):
        if path is None:
            return None
        try:
            return _load_json(path)
        except (OSError, ValueError) as exc:
            load_errors.append(f'{name}_unreadable:{type(exc).__name__}:{exc}')
            return None

    inputs['baseline'] = load_single(args.baseline, 'baseline')
    inputs['candidate'] = load_single(args.candidate, 'candidate')
    for name, values in (('agent', args.agent), ('io', args.io), ('npm', args.npm)):
        if not values:
            inputs[name] = None
            continue
        try:
            inputs[name] = _load_pair_spec(values, name)
        except (OSError, ValueError) as exc:
            load_errors.append(f'{name}_unreadable:{type(exc).__name__}:{exc}')
            inputs[name] = None
    inputs['functional'] = load_single(args.functional, 'functional')
    inputs['security'] = load_single(args.security, 'security')
    inputs['proof'] = load_single(args.proof, 'proof')
    if args.proof is not None and isinstance(inputs.get('proof'), dict):
        try:
            inputs['proofFileSha256'] = hashlib.sha256(args.proof.read_bytes()).hexdigest()
        except OSError:
            pass
    if args.differential:
        try:
            inputs['differential'] = _load_differential(args.differential)
        except (OSError, ValueError) as exc:
            load_errors.append(f'differential_unreadable:{type(exc).__name__}:{exc}')
            inputs['differential'] = None
    else:
        inputs['differential'] = None
    dll_files = {}
    for role, path in (('candidate', args.candidate_dll),
                       ('baseline', args.baseline_dll)):
        if path is None:
            continue
        try:
            dll_files[role] = _load_dll_evidence(path, role)
        except (OSError, ValueError) as exc:
            load_errors.append(f'{role}_dll_unreadable:{type(exc).__name__}:{exc}')
    inputs['dllFiles'] = dll_files or None
    inputs['cacheIdentity'] = load_single(args.cache_identity, 'cacheIdentity')

    result = evaluate_gate(inputs)
    if load_errors:
        result['inputErrors'] = list(dict.fromkeys(load_errors + result.get('inputErrors', [])))
        result['reasons'] = list(dict.fromkeys(result['inputErrors'] + result.get('reasons', [])))
        result['passed'] = False
        result['status'] = 'rejected'
    digest_paths = {
        'baseline': args.baseline, 'candidate': args.candidate,
        'agent': args.agent[0] if args.agent and len(args.agent) == 1 else None,
        'io': args.io[0] if args.io and len(args.io) == 1 else None,
        'npm': args.npm[0] if args.npm and len(args.npm) == 1 else None,
        'functional': args.functional, 'security': args.security, 'proof': args.proof,
        'candidateDll': args.candidate_dll, 'baselineDll': args.baseline_dll,
        'cacheIdentity': args.cache_identity,
    }
    if args.differential:
        for index, path in enumerate(args.differential):
            digest_paths[f'differential{index}'] = path
    result['inputs'] = _digest_inputs(digest_paths)
    if args.out:
        _save(args.out, result)
    print(json.dumps({'gate': 'release', 'status': result['status'], 'passed': result['passed'],
                      'reasons': result['reasons']}, ensure_ascii=False))
    if result['passed']:
        return 0
    return 2 if result['status'] == 'rejected' else 1


if __name__ == '__main__':
    sys.exit(main())
