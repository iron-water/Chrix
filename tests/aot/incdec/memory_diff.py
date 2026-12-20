#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Differential single-page memory evidence for x64.memory.single-page.v1.

One corpus is executed three ways: the candidate DLL (--on, all three rules on),
the baseline DLL (--off, all three rules off, ruleStats on in both) and a Python
specification that mirrors the guest RAM, the soft page table walk and the
one-page cache rule.  With ``--proof`` both DLLs must match one unified schema-2
proof manifest (ruleId chrix.dynjit.v2) through their sidecar arithmeticProof;
without it they must instead be unproven (solver 0, all-zero digest) and both
sidecars must carry a top-level ``rulesSha256`` equal to the real SHA-256 of
``tools/aot/formal/rules.json``.  An unproven run adds ``unprovenRulesSha256``
to the report and keeps every other field of the schema.

Corpus categories, each a scalar MOV load or store (width 1/2/4/8) at a fixed
code slot followed by a UD2 tripwire:

* in-page naturally aligned accesses: the rule's domain;
* a repeated slice that must hit the warm one-page cache (TLB hot hit);
* page-tail accesses that end exactly at the 4 KiB boundary;
* misaligned and cross-page accesses that must stay on the slow path;
* the R/W/X permission matrix, the exact fault PC and a restart after the host
  repairs the leaf PTE;
* the full 128 KiB content digest after every slice;
* a store into a code frame through a writable alias (SMC generation) and
  ordinary non-code pages that must leave the generation untouched.

Every case runs twice on a fresh state: a warm-up slice fills the one-page
cache, the measured slice reads the dynamic pageRead/pageWrite counters from
`Machine.extended()`.  Candidate, baseline and specification must agree on the
full plan-8.3 observation (exit code and reason, RIP, all GPRs, full RFLAGS,
fault PC/VA/access, SMC count/frame, budget remaining, XMM/YMM dirty state, RAM
digest and changed byte intervals); the candidate counters must equal the
specification and the baseline page counters must stay zero.

Failures record a replayable JSON object (input state, guest bytes, reference
trace, proof rule id, cache identity) and are minimised with a bounded greedy
pass.  `--replay FILE` re-runs exactly that record.

Run: python -B tests/aot/incdec/memory_diff.py --on ON.dll --off OFF.dll \
         --proof .work/formal/proof-result.json --out .work/formal/memory-diff.json
     python -B tests/aot/incdec/memory_diff.py --on ON.dll --off OFF.dll \
         --out .work/formal/memory-diff.json
"""
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import dynjit  # noqa: E402

RULE = dynjit.MEMORY_RULE
PAGE = 4096
RAM_BYTES = PAGE * 32
CODE_VA, DATA_VA, NEXT_VA, ALIAS_VA = 0x4000, 0x8000, 0x9000, 0x20000
ALIAS_VPN = 0x20
STORE_VALUE = 0x5050505000000003  # dynjit.Machine base.r[3]: the store source
SLICE = 16
NEED = (0x52, 0xd4, 0x58)  # leaf PTE bits required for read, write and exec
OBSERVED = ('rc', 'rip', 'rax', 'faultVa', 'faultAccess', 'smc', 'steps', 'digest',
            'exit', 'exitReason', 'regs', 'rflags', 'budget', 'fault', 'smcState',
            'vector_dirty', 'xmm_bytes_digest', 'ymmh_bytes_digest', 'changed')
# AOT_EXIT_* codes returned by chrix_aot_run for the slices below.
FALLBACK, FAULT, SMC = 2, 3, 4
REGS_BASE = [0x5050505000000000 + i for i in range(16)]
REGS_BASE[4] = 0x7800
RFLAGS_IDLE = 0x202

# mov al/ax/eax/rax, [rax] and mov [rax], bl/bx/ebx/rbx.  RAX carries the
# effective address; the store source is RBX = STORE_VALUE.
MOV = {('load', 1): b'\x8a\x00', ('load', 2): b'\x66\x8b\x00',
       ('load', 4): b'\x8b\x00', ('load', 8): b'\x48\x8b\x00',
       ('store', 1): b'\x88\x18', ('store', 2): b'\x66\x89\x18',
       ('store', 4): b'\x89\x18', ('store', 8): b'\x48\x89\x18'}
SLOT = {key: index * 0x10 for index, key in enumerate(MOV)}
UD2 = b'\x0f\x0b'


def code_image():
    image = bytearray(PAGE)
    for key, off in SLOT.items():
        mov = MOV[key]
        image[off:off + len(mov) + len(UD2)] = mov + UD2
    return bytes(image)


def page_image(seed):
    return bytes(((index * 73 + seed * 29 + 17) & 0xFF) for index in range(PAGE))


CODE = code_image()
DATA_A = page_image(1)
DATA_B = page_image(2)


def slot_vas(case):
    mov = CODE_VA + SLOT[(case['kind'], case['width'])]
    return mov, mov + len(MOV[(case['kind'], case['width'])])


def corpus():
    cases = []

    def add(cid, kind, width, ea, rights=0xd7, nxt=0x5a, alias=0x5a, fix=None):
        cases.append({'id': cid, 'kind': kind, 'width': width, 'ea': ea,
                      'rights': rights, 'next': nxt, 'alias': alias, 'fix': fix})

    for kind in ('load', 'store'):
        for width in (1, 2, 4, 8):
            for off in (0x000, 0x040, 0x7C0):
                add(f'{kind}{width * 8}-aligned-{off:04x}', kind, width, DATA_VA + off)
    for kind in ('load', 'store'):
        for width in (1, 2, 4, 8):
            off = PAGE - width
            add(f'{kind}{width * 8}-tail-{off:04x}', kind, width, DATA_VA + off)
    for kind in ('load', 'store'):
        for width in (2, 4, 8):
            for off in (0x001, 0x003, 0x041):
                add(f'{kind}{width * 8}-misaligned-{off:04x}', kind, width, DATA_VA + off)
    for kind in ('load', 'store'):
        for width in (2, 4, 8):
            off = PAGE - width // 2
            add(f'{kind}{width * 8}-cross-{off:04x}', kind, width, DATA_VA + off, nxt=0xd7)
    for kind in ('load', 'store'):
        add(f'{kind}64-cross-missing', kind, 8, DATA_VA + PAGE - 4)
    for rights, label in ((0x5b, 'rx'), (0x53, 'ro'), (0x5a, 'np'), (0x1b, 'bad'),
                          (0xd5, 'usro'), (0xdf, 'rwx')):
        for kind in ('load', 'store'):
            for width in (1, 8):
                add(f'{kind}{width * 8}-perm-{label}', kind, width, DATA_VA + 0x100, rights=rights)
    add('load64-codeframe', 'load', 8, CODE_VA + 0x800)
    add('store64-codeframe', 'store', 8, CODE_VA + 0x800)
    add('store64-smc', 'store', 8, ALIAS_VA + 0x800, alias=0xd7)
    add('store8-smc', 'store', 1, ALIAS_VA + 0x900, alias=0xd7)
    add('store64-noncode', 'store', 8, DATA_VA + 0x200)
    for kind in ('load', 'store'):
        add(f'{kind}64-fault-restart', kind, 8, DATA_VA + 0x300, rights=0x5a, fix=0xd7)
    return cases


def randomized_corpus(seed, count):
    """Deterministic random single-page memory cases for the three-way differential."""
    rng = random.Random(seed)
    cases = []
    for index in range(count):
        roll = rng.random()
        kind = 'load' if rng.random() < 0.5 else 'store'
        width = rng.choice((1, 2, 4, 8))
        rights, nxt, alias, fix = 0xd7, 0x5a, 0x5a, None
        if roll < 0.35:
            category = 'aligned'
            ea = DATA_VA + rng.randrange(0, PAGE, width)
        elif roll < 0.50:
            category = 'tail'
            ea = DATA_VA + PAGE - width
        elif roll < 0.65:
            category = 'misaligned'
            if width == 1:
                width = 2
            offset = rng.randrange(1, PAGE - width)
            while offset % width == 0:
                offset = rng.randrange(1, PAGE - width)
            ea = DATA_VA + offset
        elif roll < 0.80:
            category = 'cross'
            if width == 1:
                width = 2
            gap = rng.randrange(1, width)
            ea = DATA_VA + PAGE - gap
            nxt = rng.choice((0xd7, 0x5a))
        elif roll < 0.90:
            category = 'perm'
            ea = DATA_VA + rng.randrange(0, PAGE - width + 1)
            rights = rng.choice((0x5b, 0x53, 0x5a, 0x1b, 0xd5, 0xdf))
        elif roll < 0.95:
            category = 'code'
            ea = CODE_VA + rng.randrange(0, PAGE - width + 1)
        elif roll < 0.98:
            category = 'smc'
            kind = 'store'
            ea = ALIAS_VA + rng.randrange(0, PAGE - width + 1)
            alias = 0xd7
        else:
            category = 'restart'
            ea = DATA_VA + rng.randrange(0, PAGE - width + 1)
            rights = 0x5a
            fix = 0xd7
        cases.append({'id': f'rand-{index:04d}-{category}-{kind}{width * 8}',
                      'kind': kind, 'width': width, 'ea': ea, 'rights': rights,
                      'next': nxt, 'alias': alias, 'fix': fix})
    return cases


class Mismatch(dynjit.Failure):
    def __init__(self, case, phase, engine, field, expected, actual):
        super().__init__(f'{case} {phase} {engine} {field}: expected {expected!r}, got {actual!r}',
                         case=case, phase=phase, engine=engine, field=field,
                         expected=expected, actual=actual)


def merge(ea, value, width):
    """Guest RAX after mov al/ax/eax/rax, [rax] (32-bit writes zero-extend)."""
    if width >= 4:
        return value
    mask = (1 << (width * 8)) - 1
    return (ea & ~mask) | value


class Model:
    """Pure-Python mirror of the guest RAM, page tables and PTE permission rule."""
    def __init__(self):
        self.ram = bytearray(RAM_BYTES)
        self.frames = {}
        self.code_frames = {5}  # frame 5 holds the code image and is always marked
        for n in (1, 2, 3):
            struct.pack_into('<Q', self.ram, PAGE * n, ((n + 1) << 10) | 1)
        for vpn, frame, rights in ((4, 5, 0x5b), (5, 7, 0x5b), (7, 6, 0xd7)):
            self.map(vpn, frame, rights)
        for n in range(8, 32):
            self.map(n, n, 0x5b)

    def map(self, vpn, frame, rights):
        self.frames[vpn] = frame
        struct.pack_into('<Q', self.ram, 4 * PAGE + vpn * 8, (frame << 10) | rights)

    def put(self, va, data):
        while data:
            vpn, off = divmod(va, PAGE)
            base = self.frames[vpn] * PAGE
            chunk = data[:PAGE - off]
            self.ram[base + off:base + off + len(chunk)] = chunk
            va += len(chunk)
            data = data[len(chunk):]

    def translate(self, va, access):
        """aot_walk_inline_ex: returns the physical byte offset or None."""
        if (va >> 48) != 0:
            return None
        entry = struct.unpack_from('<Q', self.ram, 4 * PAGE + (va >> 12) * 8)[0]
        if (entry & 1) == 0 or (entry & 14) == 0:
            return None
        need = NEED[access]
        if (entry & need) != need or (entry & 6) == 4:
            return None
        page = ((entry >> 10) & 0xfffffffffff) << 12
        if page < PAGE or page + PAGE > RAM_BYTES or page % PAGE:
            return None
        return page + (va % PAGE)


def spec_observe(model, case, phase):
    """Expected observation for one slice, mutating the model like the guest would."""
    width, ea, kind = case['width'], case['ea'], case['kind']
    access = 1 if kind == 'store' else 0
    mov_va, ud2_va = slot_vas(case)
    value = STORE_VALUE & ((1 << (width * 8)) - 1)
    before_ram = bytes(model.ram)
    result = {'rc': FALLBACK, 'rip': ud2_va, 'rax': ea, 'faultVa': 0, 'faultAccess': 0,
              'smc': 0, 'steps': 1, 'pageRead': 0, 'pageWrite': 0}
    fault = None
    smc_frame = None
    frame = None
    single = width == 1 or (ea % PAGE) + width <= PAGE
    if single:
        pa = model.translate(ea, access)
        if pa is None:
            fault = (ea, access)
        else:
            frame = pa >> 12
            if kind == 'load':
                result['rax'] = merge(ea, int.from_bytes(model.ram[pa:pa + width], 'little'), width)
            else:
                model.ram[pa:pa + width] = value.to_bytes(width, 'little')
                if frame in model.code_frames:
                    smc_frame = frame << 12
    elif kind == 'load':
        data = bytearray()
        for index in range(width):
            pa = model.translate(ea + index, 0)
            if pa is None:
                fault = (ea + index, 0)
                break
            data.append(model.ram[pa])
        if fault is None:
            result['rax'] = merge(ea, int.from_bytes(bytes(data), 'little'), width)
    else:
        first = model.translate(ea, 1)
        edge = (ea | (PAGE - 1)) + 1
        second = None if first is None else model.translate(edge, 1)
        if first is None:
            fault = (ea, 1)
        elif second is None:
            fault = (edge, 1)
        else:
            for index in range(width):
                pa = model.translate(ea + index, 1)
                model.ram[pa] = (value >> (8 * index)) & 0xFF
            if (first >> 12) in model.code_frames or (second >> 12) in model.code_frames:
                smc_frame = (first >> 12) << 12
    if fault is not None:
        result.update(rc=FAULT, rip=mov_va, faultVa=fault[0], faultAccess=fault[1], steps=0)
    elif smc_frame is not None:
        result.update(rc=SMC, smc=1, faultVa=smc_frame)
    elif phase == 'measure' and single and (ea & (width - 1)) == 0 and frame not in model.code_frames:
        # aot_data_fill + dyn_emit_data_page: aligned single-page non-code frame
        if kind == 'load':
            result['pageRead'] = 1
        else:
            result['pageWrite'] = 1
    result['digest'] = hashlib.sha256(model.ram).hexdigest()
    result.update({
        'exit': result['rc'], 'exitReason': dynjit.EXIT_NAMES[result['rc']],
        'regs': [result['rax']] + REGS_BASE[1:],
        'rflags': RFLAGS_IDLE,
        'budget': 1024 - result['steps'],
        'fault': ({'pc': mov_va, 'va': fault[0], 'access': fault[1], 'misaligned': 0}
                  if fault is not None else None),
        'smcState': ({'count': 1, 'frame': smc_frame} if smc_frame is not None
                     else {'count': 0, 'frame': 0}),
        'vector_dirty': 0, 'xmm_bytes_digest': dynjit.INITIAL_XMM_SHA,
        'ymmh_bytes_digest': dynjit.INITIAL_YMMH_SHA,
        'changed': dynjit.changed_ranges(before_ram, bytes(model.ram)),
    })
    return result


def setup(machine, case):
    machine.map(4, 5, 0x5b)
    machine.map(8, 8, case['rights'])
    machine.map(9, 9, case['next'])
    machine.map(ALIAS_VPN, 5, case['alias'])
    machine.put(CODE_VA, CODE)
    machine.put(DATA_VA, DATA_A)
    machine.put(NEXT_VA, DATA_B)


def observe_machine(machine, case):
    mov_va, _ = slot_vas(case)
    before = dynjit.snapshot_counters(machine, 0)
    before_ram = bytes(machine.ram)
    state = machine.state(mov_va, rax=case['ea'], limit=SLICE)
    machine.run(state)
    after = dynjit.snapshot_counters(machine, 0)
    obs = dynjit.observe(machine, state, before_ram)
    delta = dynjit.counter_delta(before, after)
    # dynjit.observe exposes the same SMC object under ``smc``. Preserve a
    # structured alias for the memory proof schema before ``smc`` is reduced
    # to its scalar count below.
    obs.update({
        'smcState': dict(obs['smc']),
        'rc': obs['exit'],
        'rax': obs['regs'][0],
        'faultVa': int(state.fault_va),
        'faultAccess': int(state.fault_access),
        'smc': int(state.smc_count),
        'digest': obs['ram_bytes_digest'],
        'pageRead': delta['rule']['pageRead'],
        'pageWrite': delta['rule']['pageWrite'],
        'delta': delta,
    })
    return obs


def check(case, phase, spec, candidate, baseline, baseline_rule):
    for engine, observed in (('candidate', candidate), ('baseline', baseline)):
        for field in OBSERVED:
            if observed.get(field) != spec[field]:
                raise Mismatch(case['id'], phase, engine, field, spec[field],
                               observed.get(field))
    for field in ('pageRead', 'pageWrite'):
        if candidate[field] != spec[field]:
            raise Mismatch(case['id'], phase, 'candidate', field, spec[field], candidate[field])
        want = spec[field] if baseline_rule else 0
        if baseline[field] != want:
            raise Mismatch(case['id'], phase, 'baseline', field, want, baseline[field])
    cand = candidate['delta']
    for key in ('aluHit', 'aluLive', 'aluReject'):
        if cand['rule'][key] != 0:
            raise Mismatch(case['id'], phase, 'candidate', key, 0, cand['rule'][key])
    for key, value in cand['incdec'].items():
        if value != 0:
            raise Mismatch(case['id'], phase, 'candidate', f'incdec.{key}', 0, value)
    for key in ('aluHit', 'aluLive', 'aluReject', 'pageRead', 'pageWrite'):
        if baseline['delta']['rule'][key] != 0:
            raise Mismatch(case['id'], phase, 'baseline', key, 0,
                           baseline['delta']['rule'][key])


def run_case(candidate, baseline, case, baseline_rule):
    setup(candidate, case)
    setup(baseline, case)
    model = Model()
    setup(model, case)
    phases = ['warm', 'measure'] + (['restart'] if case['fix'] is not None else [])
    records = []
    for phase in phases:
        if phase == 'restart':
            candidate.map(8, 8, case['fix'])
            baseline.map(8, 8, case['fix'])
            model.map(8, 8, case['fix'])
        spec = spec_observe(model, case, phase)
        cand = observe_machine(candidate, case)
        base = observe_machine(baseline, case)
        try:
            check(case, phase, spec, cand, base, baseline_rule)
        except Mismatch as exc:
            exc.detail['candidate'] = dynjit.json_safe(
                {key: cand.get(key) for key in OBSERVED + ('pageRead', 'pageWrite')})
            exc.detail['baseline'] = dynjit.json_safe(
                {key: base.get(key) for key in OBSERVED + ('pageRead', 'pageWrite')})
            exc.detail['spec'] = dynjit.json_safe(spec)
            exc.detail['caseRecord'] = dict(case)
            raise
        records.append({'case': case['id'], 'phase': phase, 'spec': spec,
                        'candidate': cand, 'baseline': base})
    return records


def replay_record(case, exc, candidate, baseline):
    return {
        'mode': 'single-page-memory', 'suite': 'single-page-memory', 'ruleId': RULE,
        'case': case['id'], 'caseRecord': dict(case),
        'inputState': {'regs': [case['ea']] + REGS_BASE[1:], 'rflags': RFLAGS_IDLE,
                       'rip': slot_vas(case)[0], 'limit': SLICE,
                       'memory': {'codePage': CODE_VA, 'dataPage': DATA_VA,
                                  'rights': hex(case['rights']), 'next': hex(case['next']),
                                  'alias': hex(case['alias']), 'fix': case['fix']}},
        'guestBytes': CODE[SLOT[(case['kind'], case['width'])]:
                           SLOT[(case['kind'], case['width'])] +
                           len(MOV[(case['kind'], case['width'])])].hex(),
        'candidateBytes': None,
        'referenceTrace': dynjit.json_safe(exc.detail.get('spec')),
        'observed': dynjit.json_safe(exc.detail),
        'cacheIdentity': {'candidate': candidate.record(), 'baseline': baseline.record()},
    }


def minimize_case(candidate, baseline, case, baseline_rule):
    record = dict(case)

    def suggest(current):
        ea = current['ea']
        base = ea & ~(PAGE - 1)
        if ea != base and base == DATA_VA:
            yield dict(current, ea=base)
        if ea != DATA_VA:
            yield dict(current, ea=DATA_VA)
        if current['rights'] != 0xd7:
            yield dict(current, rights=0xd7)
        if current['next'] != 0x5a:
            yield dict(current, next=0x5a)
        if current['alias'] != 0x5a:
            yield dict(current, alias=0x5a)
        if current['fix'] is not None:
            yield dict(current, fix=None)
        if current['width'] > 1:
            yield dict(current, width=1)

    def fails(current):
        try:
            run_case(candidate, baseline, current, baseline_rule)
            return False
        except Mismatch:
            return True
        except Exception:
            return False

    if not fails(record):
        return record, 0, False
    best, attempts = dynjit.minimize(record, suggest, fails, max_trials=24)
    return best, attempts, True


def run_randomized(candidate, baseline, report, args, baseline_rule, seed, count):
    """Run the replayable randomized memory differential on both DLLs."""
    cases = randomized_corpus(seed, count)

    def evaluate(case):
        try:
            run_case(candidate, baseline, case, baseline_rule)
        except Mismatch as exc:
            exc.detail.setdefault('case', case['id'])
            exc.detail['caseRecord'] = dict(case)
            exc.detail['randomized'] = {'seed': seed,
                                        'index': report['randomized']['cases'] - 1}
            if not args.no_minimize:
                best, attempts, reproduced = minimize_case(candidate, baseline, case,
                                                           baseline_rule)
                exc.detail['minimized'] = best
                exc.detail['minimizationAttempts'] = attempts
                exc.detail['minimizationReproduced'] = reproduced
            exc.detail['replay'] = replay_record(case, exc, candidate, baseline)
            raise

    dynjit.execute_randomized(seed, cases, evaluate, report)


def seal_report(report):
    """Seal the report with a self-hash that covers every field, randomized included."""
    report.pop('reportSha256', None)
    report['reportSha256'] = dynjit.sha(dynjit.canonical(report))
    return report


def evaluate(args, report):
    try:
        proof = dynjit.load_evidence(args.proof, replay=args.replay_proof)
    except ValueError as exc:
        raise dynjit.Failure(str(exc))
    report.update(dynjit.report_header('single-page-memory', RULE, proof))
    report.update({'scope': 'single-page-scalar-memory'})
    random_seed, random_cases = dynjit.random_parameters(args)
    report.setdefault('randomized', {'seed': random_seed, 'cases': 0, 'failures': 0})
    try:
        candidate = dynjit.Machine(args.on, proof, expect='on')
        baseline = dynjit.Machine(args.off, proof, expect='off')
    except ValueError as exc:
        raise dynjit.Failure(str(exc))
    dynjit.attach_dlls(report, candidate, baseline)
    baseline_rule = baseline.flags['singlePage']
    report['candidateRule'] = candidate.flags['singlePage']
    report['baselineRule'] = baseline_rule
    if not candidate.flags['singlePage']:
        raise ValueError('candidate DLL was not built with x64.memory.single-page.v1')

    if args.replay is not None:
        recorded = dynjit.load_replay(args.replay)
        if recorded.get('ruleId') != RULE or recorded.get('suite') != 'single-page-memory':
            raise ValueError('replay record does not belong to the memory differential')
        case = dict(recorded['caseRecord'])
        records = run_case(candidate, baseline, case, baseline_rule)
        report.update(status='pass', cases=1, replay=dynjit.json_safe(recorded),
                      replayResult=dynjit.json_safe(
                          [{'phase': r['phase'], 'candidate': r['candidate']['exitReason'],
                            'steps': r['candidate']['steps']} for r in records]))
        report['hits'] = sum(1 for r in records if r['phase'] == 'measure'
                             and (r['candidate']['pageRead'] or r['candidate']['pageWrite']))
        return report

    cases = corpus()
    if args.case is not None:
        selected = [c for c in cases if c['id'] == args.case]
        if len(selected) != 1:
            raise ValueError(f'--case must match exactly one corpus case: {args.case}')
        cases = selected
    report.update(cases=len(cases), corpusSha256=dynjit.sha(dynjit.canonical(cases)),
                  sources={'tests/aot/incdec/memory_diff.py':
                           dynjit.sha(Path(__file__).read_bytes()),
                           'tests/aot/incdec/dynjit.py':
                           dynjit.sha((HERE / 'dynjit.py').read_bytes())})
    rows, hits = [], 0
    totals = {who: {'rule': {k: 0 for k in dynjit.RULE_STAT_KEYS},
                    'incdec': {k: 0 for k in dynjit.REASONS},
                    'dynjit': {k: 0 for k in dynjit.DYNJIT_STAT_KEYS}}
              for who in ('candidate', 'baseline')}
    outcomes = {'retired': 0, 'fault': 0, 'smc': 0}
    for case in cases:
        try:
            records = run_case(candidate, baseline, case, baseline_rule)
        except Mismatch as exc:
            if not args.no_minimize:
                best, attempts, reproduced = minimize_case(candidate, baseline, case,
                                                           baseline_rule)
                exc.detail['minimized'] = best
                exc.detail['minimizationAttempts'] = attempts
                exc.detail['minimizationReproduced'] = reproduced
            exc.detail['replay'] = replay_record(case, exc, candidate, baseline)
            raise
        for record in records:
            phase = record['phase']
            spec, cand, base = record['spec'], record['candidate'], record['baseline']
            row = {'case': case['id'], 'phase': phase, 'pageRead': cand['pageRead'],
                   'pageWrite': cand['pageWrite'], 'baselineRead': base['pageRead'],
                   'baselineWrite': base['pageWrite']}
            row.update({field: spec[field] for field in OBSERVED})
            rows.append(row)
            for who, obs in (('candidate', cand), ('baseline', base)):
                for key in dynjit.RULE_STAT_KEYS:
                    totals[who]['rule'][key] += obs['delta']['rule'][key]
                for key in dynjit.REASONS:
                    totals[who]['incdec'][key] += obs['delta']['incdec'][key]
                for key in dynjit.DYNJIT_STAT_KEYS:
                    totals[who]['dynjit'][key] += obs['delta']['dynjit'][key]
            if phase == 'measure':
                if spec['pageRead'] or spec['pageWrite']:
                    hits += 1
                outcomes[{FALLBACK: 'retired', FAULT: 'fault', SMC: 'smc'}[spec['rc']]] += 1
    if args.case is None:
        run_randomized(candidate, baseline, report, args, baseline_rule,
                       random_seed, random_cases)
    report.update(status='pass', hits=hits, negativeCases=len(cases) - hits,
                  observationsSha256=dynjit.sha(dynjit.canonical(rows)),
                  counters=totals, outcomes=outcomes)
    seal_report(report)
    return report


def build_parser():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--on', type=Path, required=True,
                    help='candidate DLL with incdecJcc+aluJcc+singlePage+stats enabled')
    ap.add_argument('--off', type=Path, required=True,
                    help='baseline DLL with the three rules disabled and stats enabled')
    ap.add_argument('--proof', type=Path, default=None,
                    help='optional unified schema-2 proof manifest (ruleId chrix.dynjit.v2); '
                         'without it the run uses the unproven contract')
    ap.add_argument('--out', type=Path, default=ROOT / '.work/formal/memory-diff.json')
    ap.add_argument('--case', help='run a single corpus case by id')
    ap.add_argument('--replay', type=Path, help='replay record written by a failed report')
    ap.add_argument('--replay-proof', action='store_true',
                    help='recompute every SMT obligation while loading the proof (needs --proof)')
    ap.add_argument('--no-minimize', action='store_true', help='skip failure minimisation')
    dynjit.add_random_arguments(ap)
    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.replay_proof and args.proof is None:
        ap.error('--replay-proof requires --proof')
    for other in (args.on, args.off, args.proof):
        if other is not None and args.out.resolve() == other.resolve():
            ap.error('output must differ from every input')
    try:
        random_seed, random_cases = dynjit.random_parameters(args)
    except ValueError as exc:
        ap.error(str(exc))
    proof_stub = {'ruleId': dynjit.RULE_ID, 'ruleIds': list(dynjit.RULE_IDS),
                  'manifestSha256': None, 'fileSha256': None}
    report = dynjit.report_header('single-page-memory', RULE, proof_stub)
    report['randomized'] = {'seed': random_seed, 'cases': 0, 'failures': 0}
    try:
        evaluate(args, report)
    except dynjit.Failure as exc:
        report.update(status='fail', error=str(exc), failure=dynjit.json_safe(exc.detail))
        if isinstance(exc.detail.get('replay'), dict):
            report['replay'] = dynjit.json_safe(exc.detail['replay'])
    except Exception as exc:
        report.update(status='fail', error=f'{type(exc).__name__}: {exc}',
                      failure={'exception': type(exc).__name__, 'message': str(exc)})
    dynjit.write_json(args.out, report)
    if report['status'] == 'pass':
        print(f"PASS {RULE} cases={report['cases']} hits={report['hits']} "
              f"negative={report['negativeCases']} sha256={report['manifestSha256']}")
        return 0
    print(f"FAIL {RULE} {report['error']}", file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
