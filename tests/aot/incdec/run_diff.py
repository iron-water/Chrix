#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""INC/DEC three-way differential: C# One(), DynJIT candidate and independent oracle.

Plan chapters 8 and 15: three execution objects share one unified schema-2
proof manifest (ruleId ``chrix.dynjit.v2``):

  1. Reference  - plain C# ``One()`` (tests/aot/incdec/IncDecProbe.cs) runs
                  ``INC|DEC AL/AX/EAX/RAX ; Jcc`` and reports the full RAX,
                  RFLAGS, RSP, RIP and the branch outcome;
  2. Candidate  - the unified ON DLL (incdecJcc + aluJcc + singlePage + stats)
                  and OFF DLL (same build, three rules disabled, stats on) run
                  the INC/DEC + flag-kill fragments through ``chrix_aot_run``;
  3. Independent decoder / spec - a pure-Python Intel-SDM model plus GNU
                  objdump (tests/aot/incdec/decode.py) which decodes every
                  fused host INC/DEC + Jcc byte span read back through
                  ``chrix_aot_incdec_stats``.

Failures write a replayable JSON record (input state, guest bytes, candidate
bytes, reference trace, proof rule id, cache identity) into the report and are
minimised with a bounded greedy pass.  ``--replay FILE`` re-runs exactly that
record.  Exit status 0 means status=pass in the report written to --out.

Usage:
    python -B tests/aot/incdec/run_diff.py --proof .work/formal/proof-result.json \
        --on ON.dll --off OFF.dll --out .work/formal/reference-diff.json
    python -B tests/aot/incdec/run_diff.py --on ON.dll --off OFF.dll --out unproven.json
    python -B tests/aot/incdec/run_diff.py --proof ... --case "1 inc 4 ff 1"
    python -B tests/aot/incdec/run_diff.py --proof ... --replay replay.json

``--proof`` is optional.  With it the run is strict: both DLL sidecars must
declare that manifest digest and the rule identities must carry its solver
version.  Without it the unproven contract applies: both sidecars must carry
``arithmeticProof: null``, a top-level ``rulesSha256`` equal to the real SHA-256
of ``tools/aot/formal/rules.json``, and rule identities with solver 0 and an
all-zero digest.  The report always keeps the same schema; an unproven run adds
``unprovenRulesSha256``.
"""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import decode  # noqa: E402
import dynjit  # noqa: E402
import incdec_rule as rule  # noqa: E402

SEED = 0xC601
PROBE_CODE = 0x4000
PROBE_RSP = 0x7800
PROBE_FLAG_MASK = 0x8d5
INCDEC_MASK = 0x8d4


# ---------------------------------------------------------------------------
# Reference corpus: width / inc-dec / cc / initial full RAX / initial CF
# ---------------------------------------------------------------------------

def corpus():
    rng = random.Random(SEED)
    for width in (1, 2, 4, 8):
        top = 1 << (width * 8 - 1)
        mask = top * 2 - 1
        # All low bytes, transitions in and out of sign, carry, nibble and half-word boundaries.
        values = [0, 1, 0xf, 0x10, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000,
                  top - 2, top - 1, top, top + 1, mask - 1, mask]
        values += list(range(256)) + [rng.getrandbits(64) for _ in range(256)]
        for value in values:
            initial = (rng.getrandbits(64) & ~mask) | (value & mask)
            for op in ('inc', 'dec'):
                for cf in (0, 1):
                    for cc in range(16):
                        yield f'{width} {op} {cc} {initial:x} {cf}'


def probe_alu_len(width):
    return {1: 2, 2: 3, 4: 2, 8: 3}[width]


def reference_expected(case):
    """Plain C#/native/Python agreement for INC/DEC + Jcc (two retired insns)."""
    w, op, cc, raw, carry = case.split()
    n, x, cf = int(w) * 8, int(raw, 16), int(carry)
    mask, sign = (1 << n) - 1, 1 << (n - 1)
    delta = 1 if op == 'inc' else -1
    y = (x + delta) & mask
    rax = y | (x & ~mask if n < 32 else 0)
    sf, zf = bool(y & sign), y == 0
    of = (x & mask) == sign - int(delta > 0)
    af = (x & 15) + delta not in range(16)
    pf = (y & 255).bit_count() % 2 == 0
    flags = cf | (pf << 2) | (af << 4) | (zf << 6) | (sf << 7) | (of << 11)
    predicates = (of, not of, cf, not cf, zf, not zf, cf or zf, not cf and not zf,
                  sf, not sf, pf, not pf, sf != of, sf == of, zf or sf != of,
                  not zf and sf == of)
    taken = int(predicates[int(cc)])
    full_flags = 0x202 | cf | (flags & INCDEC_MASK)
    alu_len = probe_alu_len(int(w))
    rip = PROBE_CODE + alu_len + (4 if taken else 2)
    return {'rax': rax, 'flags': flags, 'rflags': full_flags, 'taken': taken, 'rip': rip}


def reference_spec_line(case):
    info = reference_expected(case)
    return f"{info['rax']:x} {info['flags']:x} {info['taken']}"


# ---------------------------------------------------------------------------
# Replayable randomized differential phase
# ---------------------------------------------------------------------------

def _random_value(rng, width):
    bits = width * 8
    if rng.random() < 0.35:
        return rng.choice(rule._base_values(width))
    return rng.getrandbits(bits)


def randomized_cases(seed, count):
    """Deterministic random INC/DEC cases for the three-way differential."""
    rng = random.Random(seed)
    cases = []
    for index in range(count):
        width = rng.choice((1, 2, 4, 8))
        op = rng.choice(('inc', 'dec'))
        roll = rng.random()
        name = f'rand-{seed:x}-{index:04d}'
        if roll < 0.08:
            # CF-conditioned Jcc: host INC/DEC preserves CF, so it must reject.
            cc = rng.choice(rule.CF_CCS)
            reg = rng.randrange(16)
            x = _random_value(rng, width)
            cf = rng.randrange(2)
            case = rule._case(f'{name}-{op}{width * 8}-cc{cc}-carry', 'carry', width,
                              op, cc, reg=reg, limit=8, x=x, cf=cf, spec_kind=None,
                              reason='carry', expect='reject')
        elif roll < 0.12:
            width = 1
            cc = rng.choice(rule.NON_CF_CCS)
            reg = rng.randrange(4)
            x = rng.randrange(256)
            cf = rng.randrange(2)
            case = rule._case(f'{name}-{op}8-cc{cc}-r{reg}-high8', 'high8', 1, op,
                              cc, reg=reg, high=True, limit=8, x=x, cf=cf,
                              spec_kind=None, reason='high8', expect='reject')
        elif roll < 0.16:
            cc = rng.choice(rule.NON_CF_CCS)
            reg = rng.randrange(16)
            x = _random_value(rng, width)
            cf = rng.randrange(2)
            case = rule._case(f'{name}-{op}{width * 8}-cc{cc}-r{reg}-live', 'live',
                              width, op, cc, reg=reg, live=True, limit=8, x=x, cf=cf,
                              spec_kind=None, reason='live', expect='reject')
        elif roll < 0.19:
            cc = rng.choice(rule.NON_CF_CCS)
            mem_bytes = bytes(rng.randrange(256) for _ in range(64))
            case = rule._case(f'{name}-{op}{width * 8}-cc{cc}-mem', 'memory', width,
                              op, cc, limit=8, mem=True, mem_bytes=mem_bytes,
                              spec_kind=None, reason='memory', expect='reject')
        elif roll < 0.20:
            cc = rng.choice(rule.NON_CF_CCS)
            mem_bytes = bytes(rng.randrange(256) for _ in range(64))
            case = rule._case(f'{name}-{op}{width * 8}-cc{cc}-lock', 'lock', width,
                              op, cc, limit=8, lock=True, mem_bytes=mem_bytes,
                              spec_kind=None, reason='memory', expect='reject')
        else:
            probe_case = index % 4 == 0
            reg = 0 if probe_case else rng.randrange(16)
            cc = rng.choice(rule.NON_CF_CCS)
            x = _random_value(rng, width)
            cf = rng.randrange(2)
            rflags_extra = 0 if probe_case else (0x400 if rng.random() < 0.15 else 0)
            if rng.random() < 0.15:
                limit = rng.choice((0, 1, 2, 3))
                kind = 'budget'
                reason = 'hit' if limit >= 3 else 'budget'
            else:
                limit = rng.choice((3, 4, 8, 16))
                kind = 'hit'
                reason = 'hit'
            case = rule._case(f'{name}-{op}{width * 8}-cc{cc}-r{reg}-x{x:x}-l{limit}',
                              kind, width, op, cc, reg=reg, limit=limit, x=x, cf=cf,
                              rflags_extra=rflags_extra, spec_kind='dead',
                              reason=reason, expect='hit')
        case['id'] = f'rand-{index:04d}'
        cases.append(case)
    return cases


def run_tool(command, stdin=None):
    proc = subprocess.run(command, cwd=ROOT, input=stdin, capture_output=True, timeout=300)
    if proc.returncode:
        raise RuntimeError(f'{command[0]} exit {proc.returncode}: ' +
                           (proc.stderr or proc.stdout)[-2000:].decode('utf-8', 'replace'))
    return proc.stdout.decode('ascii').splitlines() if stdin is not None else []


def parse_probe_line(line, fields, who):
    parts = line.split()
    if len(parts) != fields:
        raise dynjit.Failure(f'{who}: malformed probe output', output=line, fields=fields)
    try:
        if fields == 5:
            return {'rax': int(parts[0], 16), 'flags': int(parts[1], 16),
                    'rsp': int(parts[2], 16), 'rip': int(parts[3], 16),
                    'taken': int(parts[4], 10)}
        return {'rax': int(parts[0], 16), 'flags': int(parts[1], 16),
                'taken': int(parts[2], 10)}
    except ValueError as exc:
        raise dynjit.Failure(f'{who}: non-numeric probe output', output=line, error=str(exc))


class ReferenceTools:
    """The compiled C# probe and native hardware oracle inside one scratch dir."""

    def __init__(self, work, distro):
        self.work = Path(work)
        self.distro = distro
        feed = self.work / 'offline'
        feed.mkdir(parents=True, exist_ok=True)
        run_tool(['dotnet', 'build', str(HERE / 'IncDecProbe.csproj'), '-c', 'Release',
                  '--nologo', '--artifacts-path', str(self.work / 'artifacts'),
                  '--source', str(feed), '-o', str(self.work / 'bin')])
        self.cs = ['dotnet', str(self.work / 'bin/IncDecProbe.dll')]
        oracle = self.work / 'native'
        wsl = ['wsl', '-d', distro, '--cd', str(ROOT), '--exec']
        binary = oracle.relative_to(ROOT).as_posix()
        run_tool([*wsl, 'gcc', '-std=c17', '-O2', '-mno-red-zone', '-Wall', '-Wextra',
                  '-Werror', (HERE / 'native.c').relative_to(ROOT).as_posix(), '-o', binary])
        self.hw = [*wsl, './' + binary]

    def outputs(self, cases):
        data = ('\n'.join(cases) + '\n').encode('ascii')
        return run_tool(self.cs, data), run_tool(self.hw, data)


def compare_reference(cases, tools, report):
    ref, hw = tools.outputs(cases)
    if len(ref) != len(cases) or len(hw) != len(cases):
        raise dynjit.Failure('incomplete probe output',
                             cases=len(cases), csharp=len(ref), hardware=len(hw))
    observations = hashlib.sha256()
    outcomes = {'taken': 0, 'fallthrough': 0, 'cfDependent': 0}
    for index, (case, cs_line, hw_line) in enumerate(zip(cases, ref, hw)):
        spec = reference_expected(case)
        cs = parse_probe_line(cs_line, 5, 'C# probe')
        native = parse_probe_line(hw_line, 3, 'native oracle')
        if (cs['rax'] != spec['rax'] or native['rax'] != spec['rax']
                or cs['flags'] != spec['rflags'] or (cs['flags'] & PROBE_FLAG_MASK) != spec['flags']
                or native['flags'] != spec['flags']
                or cs['rsp'] != PROBE_RSP or cs['rip'] != spec['rip']
                or cs['taken'] != spec['taken'] or native['taken'] != spec['taken']):
            raise dynjit.Failure('reference divergence', index=index, case=case,
                                 expected=spec, csharp=cs, hardware=native)
        observations.update((reference_spec_line(case) + '\n').encode('ascii'))
        outcomes['taken' if spec['taken'] else 'fallthrough'] += 1
        outcomes['cfDependent'] += int(case.split()[2]) in (2, 3, 6, 7)
    report['reference'].update(cases=len(cases), seed=SEED, corpusSha256=formal_sha(
        ('\n'.join(cases) + '\n').encode('ascii')), outcomes=outcomes,
        observationSha256=observations.hexdigest())


def formal_sha(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# DynJIT candidate phase (ON/OFF unified DLLs)
# ---------------------------------------------------------------------------

XMM_SHA = dynjit.INITIAL_XMM_SHA
YMMH_SHA = dynjit.INITIAL_YMMH_SHA


def run_dynjit_slice(machine, case):
    machine.put(case['va'], case['fragment'], invalidate=True)
    if case.get('mem'):
        machine.put(case['mem'][0], case['mem'][1])
    for va, data in case.get('extra_code', []):
        machine.put(va, data, invalidate=True)
    before = dynjit.snapshot_counters(machine, 0)
    before_ram = bytes(machine.ram)
    st = machine.state(case['va'], rax=case['initial_regs'][0], cf=0,
                       limit=case['limit'], vid=0)
    st.r[:] = case['initial_regs']
    st.rflags = case['initial_rflags']
    st = machine.run(st)
    obs = dynjit.observe(machine, st, before_ram)
    after = dynjit.snapshot_counters(machine, 0)
    _, rule_bytes = machine.stats(0)
    return {'obs': obs, 'delta': dynjit.counter_delta(before, after),
            'ruleBytes': rule_bytes}


def spec_steps(limit):
    return min(limit, 3)


def check_spec_obs(case, obs, spec, who):
    limit = case['limit']
    steps = spec_steps(limit)
    state = spec['states'][steps]
    mask = spec['masks'][steps]
    if obs['regs'] != state['regs']:
        for reg, (got, exp) in enumerate(zip(obs['regs'], state['regs'])):
            if got != exp:
                raise dynjit.Failure(f'{who}: GPR r{reg} mismatch', case=case['id'],
                                     field=f'regs.{reg}', expected=hex(exp), actual=hex(got))
    if obs['rip'] != state['rip']:
        raise dynjit.Failure(f'{who}: RIP mismatch', case=case['id'], expected=hex(state['rip']),
                             actual=hex(obs['rip']), steps=steps)
    if (obs['rflags'] & mask) != (state['rflags'] & mask):
        raise dynjit.Failure(f'{who}: defined RFLAGS mismatch', case=case['id'],
                             mask=hex(mask), expected=hex(state['rflags'] & mask),
                             actual=hex(obs['rflags'] & mask))
    preserved = ~mask & 0xFFFFFFFF
    if (obs['rflags'] & preserved) != (state['rflags'] & preserved):
        raise dynjit.Failure(f'{who}: preserved RFLAGS bits changed', case=case['id'],
                             preservedMask=hex(preserved),
                             expected=hex(state['rflags'] & preserved),
                             actual=hex(obs['rflags'] & preserved))
    exit_code = dynjit.FALLBACK if (steps == 3 and limit > 3) else dynjit.BUDGET
    if obs['exit'] != exit_code:
        raise dynjit.Failure(f'{who}: exit code mismatch', case=case['id'],
                             expected=exit_code, actual=obs['exit'], steps=steps, limit=limit)
    if obs['steps'] != steps:
        raise dynjit.Failure(f'{who}: retired steps mismatch', case=case['id'],
                             expected=steps, actual=obs['steps'])
    if obs['budget'] != 1024 - steps:
        raise dynjit.Failure(f'{who}: budget remaining mismatch', case=case['id'],
                             expected=1024 - steps, actual=obs['budget'])
    if obs['fault'] is not None:
        raise dynjit.Failure(f'{who}: unexpected fault', case=case['id'], fault=obs['fault'])
    if obs['smc'] != {'count': 0, 'frame': 0}:
        raise dynjit.Failure(f'{who}: unexpected SMC state', case=case['id'], smc=obs['smc'])
    if obs['vector_dirty'] != 0 or obs['xmm_bytes_digest'] != XMM_SHA or obs['ymmh_bytes_digest'] != YMMH_SHA:
        raise dynjit.Failure(f'{who}: XMM/YMM state modified', case=case['id'],
                             dirty=obs['vector_dirty'])
    if obs['changed']:
        raise dynjit.Failure(f'{who}: unexpected guest memory change', case=case['id'],
                             changed=obs['changed'])


def check_spec_counters(case, candidate, baseline):
    limit = case['limit']
    steps = spec_steps(limit)
    expected_compiles = 0 if limit == 0 else 1
    for who, run in (('candidate', candidate), ('baseline', baseline)):
        if run['delta']['dynjit']['compiles'] != expected_compiles:
            raise dynjit.Failure(f'{who}: compile count mismatch', case=case['id'],
                                 expected=expected_compiles,
                                 actual=run['delta']['dynjit']['compiles'])
        if run['delta']['dynjit']['steps'] != steps:
            raise dynjit.Failure(f'{who}: executed step count mismatch', case=case['id'],
                                 expected=steps, actual=run['delta']['dynjit']['steps'])
    cand, base = candidate['delta']['incdec'], baseline['delta']['incdec']
    if case['kind'] == 'hit' or (case['kind'] == 'budget' and limit >= 3):
        if cand['hit'] != 1:
            raise dynjit.Failure('candidate did not count the fused hit', case=case['id'],
                                 delta=cand)
    elif limit in (1, 2):
        if cand['hit'] != 0 or cand['budget'] != 1:
            raise dynjit.Failure('candidate poll path accounting mismatch', case=case['id'],
                                 delta=cand)
    else:  # limit == 0: the engine never enters the trace
        if any(cand[key] for key in dynjit.REASONS):
            raise dynjit.Failure('candidate counted without entering the trace',
                                 case=case['id'], delta=cand)
    want_base = {'hit': 0, 'budget': 1 if limit in (1, 2) else 0,
                 'disabled': 1 if limit >= 3 else 0}
    for key in dynjit.REASONS:
        expected = want_base.get(key, 0)
        if base[key] != expected:
            raise dynjit.Failure('baseline decision counter mismatch', case=case['id'],
                                 key=key, expected=expected, actual=base[key])
    for key in dynjit.REASONS:
        if key == 'cache':
            continue
        expected = 0
        if key == 'hit' and (case['kind'] == 'hit' or (case['kind'] == 'budget' and limit >= 3)):
            expected = 1
        if key == 'budget' and limit in (1, 2):
            expected = 1
        if cand[key] != expected:
            raise dynjit.Failure('candidate decision counter mismatch', case=case['id'],
                                 key=key, expected=expected, actual=cand[key])
    for key in ('aluHit', 'aluLive', 'aluReject', 'pageRead', 'pageWrite'):
        if candidate['delta']['rule'][key] != 0:
            raise dynjit.Failure('candidate touched an unrelated rule counter',
                                 case=case['id'], key=key,
                                 actual=candidate['delta']['rule'][key])


def check_reject_case(case, candidate, baseline):
    on, off = candidate['obs'], baseline['obs']
    keys = ('regs', 'rip', 'rflags', 'exit', 'steps', 'budget', 'fault', 'smc',
            'vector_dirty', 'xmm_bytes_digest', 'ymmh_bytes_digest', 'ram_bytes_digest',
            'changed')
    for key in keys:
        if on[key] != off[key]:
            raise dynjit.Failure('candidate/baseline disagreement on rejected shape',
                                 case=case['id'], field=key, candidate=on[key],
                                 baseline=off[key])
    if on['steps'] < 1:
        raise dynjit.Failure('rejected shape retired no instruction', case=case['id'],
                             steps=on['steps'])
    cand, base = candidate['delta']['incdec'], baseline['delta']['incdec']
    reason = case['reason']
    if case['kind'] == 'lock' and cand[reason] in (0, 1):
        # LOCK-prefixed INC/DEC can be rejected by the decoder before the
        # INC/DEC rule decision point exists. It must still stay unfused.
        pass
    elif cand[reason] != 1:
        raise dynjit.Failure('candidate did not count the rejection reason',
                             case=case['id'], reason=reason, delta=cand)
    for key in dynjit.REASONS:
        if key in ('cache', reason):
            continue
        if cand[key] != 0:
            raise dynjit.Failure('candidate counted an unexpected decision',
                                 case=case['id'], key=key, actual=cand[key], reason=reason)
    if case['kind'] == 'lock':
        if base['disabled'] not in (0, 1) or any(base[key] for key in dynjit.REASONS
                                                if key not in ('cache', 'disabled')):
            raise dynjit.Failure('baseline decoder-level reject counter mismatch',
                                 case=case['id'], delta=base)
    elif base['disabled'] != 1 or any(base[key] for key in dynjit.REASONS
                                      if key not in ('cache', 'disabled')):
        raise dynjit.Failure('baseline disabled-rule counter mismatch', case=case['id'],
                             delta=base)
    for key in ('aluHit', 'aluLive', 'aluReject'):
        if candidate['delta']['rule'][key] != 0:
            raise dynjit.Failure('candidate touched the ALU rule counter for an INC/DEC case',
                                 case=case['id'], key=key,
                                 actual=candidate['delta']['rule'][key])


def evaluate_dynjit_case(on_machine, off_machine, case):
    cand = run_dynjit_slice(on_machine, case)
    base = run_dynjit_slice(off_machine, case)
    if case['spec'] is not None:
        check_spec_obs(case, cand['obs'], case['spec'], 'candidate')
        check_spec_obs(case, base['obs'], case['spec'], 'baseline')
        check_spec_counters(case, cand, base)
        if cand['ruleBytes'] == b'' and case['limit'] >= 1:
            raise dynjit.Failure('candidate captured no fused rule bytes', case=case['id'])
        if base['ruleBytes'] != b'':
            raise dynjit.Failure('baseline captured fused rule bytes', case=case['id'],
                                 bytes=base['ruleBytes'].hex())
    else:
        check_reject_case(case, cand, base)
        if cand['ruleBytes'] != b'':
            raise dynjit.Failure('rejected shape still captured fused rule bytes',
                                 case=case['id'], bytes=cand['ruleBytes'].hex())
    return cand, base


def check_reference_probe(probe_lines, probe_outputs, cases_by_line):
    """C# reference probe vs the independent spec for the RAX-destination hits."""
    parsed = [parse_probe_line(line, 5, 'C# probe') for line in probe_outputs]
    for line, cs, case in zip(probe_lines, parsed, cases_by_line):
        spec = case['spec']
        state = spec['states'][1]  # after INC/DEC, before the Jcc
        taken = spec['taken']
        alu_len = case['jcc_off']
        rip = case['va'] + alu_len + (4 if taken else 2)
        if (cs['rax'] != state['regs'][0] or cs['flags'] != state['rflags']
                or cs['rsp'] != PROBE_RSP or cs['rip'] != rip or cs['taken'] != int(taken)):
            raise dynjit.Failure('C# reference disagrees with the independent spec',
                                 case=case['id'], line=line, expected={
                                     'rax': state['regs'][0], 'rflags': state['rflags'],
                                     'rsp': PROBE_RSP, 'rip': rip, 'taken': int(taken)},
                                 csharp=cs)


def check_random_probe(probe_lines, cases, cs_lines, hw_lines):
    """C# probe, native hardware oracle and Python spec on randomized cases."""
    if len(cs_lines) != len(cases) or len(hw_lines) != len(cases):
        raise dynjit.Failure('incomplete randomized probe output', cases=len(cases),
                             csharp=len(cs_lines), hardware=len(hw_lines))
    for line, case, cs_line, hw_line in zip(probe_lines, cases, cs_lines, hw_lines):
        spec = case['spec']
        state = spec['states'][1]
        taken = spec['taken']
        expected = reference_expected(line)
        cs = parse_probe_line(cs_line, 5, 'C# probe')
        native = parse_probe_line(hw_line, 3, 'native oracle')
        want_rip = case['va'] + case['jcc_off'] + (4 if taken else 2)
        if (expected['rax'] != state['regs'][0]
                or expected['flags'] != (state['rflags'] & rule.FLAG_MASK)
                or expected['taken'] != int(taken)
                or expected['rip'] != want_rip):
            raise dynjit.Failure('randomized probe disagrees with the independent spec',
                                 case=case['id'], line=line, expected=expected,
                                 state=state, taken=taken)
        if (cs['rax'] != state['regs'][0] or native['rax'] != state['regs'][0]
                or cs['flags'] != state['rflags'] or native['flags'] != expected['flags']
                or (cs['flags'] & PROBE_FLAG_MASK) != expected['flags']
                or cs['rsp'] != PROBE_RSP or cs['rip'] != want_rip
                or cs['taken'] != int(taken) or native['taken'] != int(taken)):
            raise dynjit.Failure('randomized reference divergence', case=case['id'],
                                 line=line, expected={'rax': state['regs'][0],
                                                      'flags': expected['flags'],
                                                      'rip': want_rip, 'taken': int(taken)},
                                 csharp=cs, hardware=native)


def run_randomized(on_machine, off_machine, tools, report, args, seed, count):
    """Run the replayable randomized INC/DEC differential on both DLLs."""
    cases = randomized_cases(seed, count)

    def evaluate(case):
        try:
            evaluate_dynjit_case(on_machine, off_machine, case)
        except dynjit.Failure as exc:
            exc.detail.setdefault('case', case['id'])
            exc.detail['caseRecord'] = rule.case_record(case)
            exc.detail['randomized'] = {'seed': seed,
                                        'index': report['randomized']['cases'] - 1}
            exc.detail['replay'] = dynjit_replay(case, exc, on_machine, off_machine)
            raise

    dynjit.execute_randomized(seed, cases, evaluate, report)
    probe_cases = [case for case in cases if case['probe']]
    if probe_cases:
        lines = [case['probe'] for case in probe_cases]
        cs_lines, hw_lines = tools.outputs(lines)
        try:
            check_random_probe(lines, probe_cases, cs_lines, hw_lines)
        except dynjit.Failure:
            report['randomized']['failures'] += 1
            raise


def corpus_sha(cases):
    return dynjit.sha(dynjit.canonical([rule.case_record(c) for c in cases]))


def evaluate_dynjit(on_machine, off_machine, tools, report, args):
    cases = rule.build_cases()
    report['dynjit'].update(cases=len(cases), negativeCases=sum(
        1 for c in cases if c['spec'] is None), corpusSha256=corpus_sha(cases))

    # C# probe cross-check for every RAX-destination positive case.
    probe_cases = [c for c in cases if c['probe']]
    probe_lines = [c['probe'] for c in probe_cases]
    cs_out, _ = tools.outputs(probe_lines)
    check_reference_probe(probe_lines, cs_out, probe_cases)
    report['dynjit']['probeCases'] = len(probe_cases)

    totals = {who: {'rule': {k: 0 for k in dynjit.RULE_STAT_KEYS},
                    'incdec': {k: 0 for k in dynjit.REASONS},
                    'dynjit': {k: 0 for k in dynjit.DYNJIT_STAT_KEYS}}
              for who in ('candidate', 'baseline')}
    observations = []
    decode_rows = []
    hits = 0
    outcomes = {'hit': 0, 'budget': 0, 'reject': 0, 'taken': 0, 'fall': 0,
                'decodedRows': 0}
    for case in cases:
        cand = base = None
        try:
            cand, base = evaluate_dynjit_case(on_machine, off_machine, case)
        except dynjit.Failure as exc:
            exc.detail.setdefault('case', case['id'])
            exc.detail['caseRecord'] = rule.case_record(case)
            exc.detail['candidate'] = None if cand is None else {
                'obs': cand['obs'], 'delta': cand['delta'],
                'ruleBytes': cand['ruleBytes'].hex()}
            exc.detail['baseline'] = None if base is None else {
                'obs': base['obs'], 'delta': base['delta'],
                'ruleBytes': base['ruleBytes'].hex()}
            if not args.no_minimize:
                best, attempts, reproduced = minimize_dynjit(on_machine, off_machine, case)
                exc.detail['minimized'] = best
                exc.detail['minimizationAttempts'] = attempts
                exc.detail['minimizationReproduced'] = reproduced
            exc.detail['replay'] = dynjit_replay(case, exc, on_machine, off_machine)
            raise
        for who, run in (('candidate', cand), ('baseline', base)):
            for group in totals[who]:
                for key, value in run['delta'][group].items():
                    totals[who][group][key] += value
        if case['spec'] is not None:
            if case['kind'] == 'budget' and case['reason'] == 'budget':
                outcomes['budget'] += 1
            else:
                outcomes['hit'] += 1
            outcomes['taken' if case['spec']['taken'] else 'fall'] += 1
            if case['limit'] >= 1:
                decode_rows.append({'op': case['op'], 'width': case['width'],
                                    'cc': case['cc'], 'hex': cand['ruleBytes'].hex(),
                                    'case': case['id']})
            hits += cand['delta']['incdec']['hit']
        else:
            outcomes['reject'] += 1
        observations.append({
            'id': case['id'], 'kind': case['kind'], 'taken': (case['spec'] or {}).get('taken'),
            'candidate': {k: cand['obs'][k] for k in
                          ('regs', 'rip', 'rflags', 'exit', 'steps', 'budget', 'fault',
                           'smc', 'vector_dirty', 'changed')},
            'baseline': {k: base['obs'][k] for k in
                         ('regs', 'rip', 'rflags', 'exit', 'steps', 'budget', 'fault',
                          'smc', 'vector_dirty', 'changed')},
            'delta': cand['delta'],
        })

    # Independent objdump decode of every captured fused host byte span.
    if not decode_rows:
        raise dynjit.Failure('no fused rule bytes captured for decoding')
    try:
        summary = decode.verify_emissions(decode_rows, getattr(args, 'distro', 'Ubuntu-26.04'))
    except ValueError as exc:
        raise dynjit.Failure('independent decode rejected captured bytes', error=str(exc),
                             rows=len(decode_rows))
    outcomes['decodedRows'] = len(decode_rows)
    report['dynjit'].update(
        hits=hits, decoded=summary, outcomes=outcomes,
        observationsSha256=dynjit.sha(dynjit.canonical(observations)))
    report['hits'] = hits
    report['counters'] = totals
    return totals


# ---------------------------------------------------------------------------
# Replayable failures and bounded minimisation
# ---------------------------------------------------------------------------

def reference_replay(case, failure, on_machine, off_machine):
    observed = dynjit.json_safe({key: value for key, value in failure.detail.items()
                                 if key != 'replay'})
    return {
        'mode': 'reference', 'suite': 'incdec', 'ruleId': rule.INCDEC_RULE,
        'case': case,
        'inputState': {'width': int(case.split()[0]), 'op': case.split()[1],
                       'cc': int(case.split()[2]), 'rax': case.split()[3],
                       'cf': int(case.split()[4])},
        'guestBytes': None,
        'referenceTrace': observed,
        'candidateBytes': None,
        'cacheIdentity': {
            'candidate': on_machine.record() if on_machine else None,
            'baseline': off_machine.record() if off_machine else None,
        },
    }


def minimize_reference(case, tools, failure):
    def suggest(current):
        w, op, cc, rax, cf = current.split()
        for small in ('0', '1', 'f', 'ff', '7f', '80'):
            if small != rax:
                yield f'{w} {op} {cc} {small} {cf}'
        yield f'{w} {op} {cc} {rax} {"1" if cf == "0" else "0"}'

    def fails(candidate):
        try:
            ref, hw = tools.outputs([candidate])
            spec = reference_expected(candidate)
            cs = parse_probe_line(ref[0], 5, 'C# probe')
            native = parse_probe_line(hw[0], 3, 'native oracle')
            return not (cs['rax'] == native['rax'] == spec['rax']
                        and cs['flags'] == spec['rflags']
                        and (cs['flags'] & PROBE_FLAG_MASK) == spec['flags'] == native['flags']
                        and cs['rsp'] == PROBE_RSP and cs['rip'] == spec['rip']
                        and cs['taken'] == native['taken'] == spec['taken'])
        except Exception:
            return False

    best, attempts = dynjit.minimize(case, suggest, fails, max_trials=10)
    return best, attempts


def dynjit_replay(case, failure, on_machine, off_machine):
    record = rule.case_record(case)
    detail = failure.detail
    candidate = detail.get('candidate') or {}
    candidate_bytes = candidate.get('ruleBytes')
    if isinstance(candidate_bytes, (bytes, bytearray)):
        candidate_bytes = candidate_bytes.hex()
    return {
        'mode': 'dynjit', 'suite': 'incdec', 'ruleId': rule.INCDEC_RULE,
        'case': case['id'], 'caseRecord': record,
        'inputState': {
            'regs': list(case['initial_regs']), 'rflags': case['initial_rflags'],
            'rip': case['va'], 'limit': case['limit'],
            'memory': ([case['mem'][0], case['mem'][1].hex()] if case.get('mem') else None),
        },
        'guestBytes': case['fragment'].hex(),
        'candidateBytes': candidate_bytes,
        'referenceTrace': ({'states': case['spec']['states'], 'taken': case['spec']['taken'],
                            'total': case['spec']['total']} if case['spec'] else None),
        'observed': dynjit.json_safe(detail),
        'cacheIdentity': {
            'candidate': on_machine.record(),
            'baseline': off_machine.record(),
        },
    }


def minimize_dynjit(on_machine, off_machine, case):
    record = rule.case_record(case)
    width = record['width']
    mask = (1 << (width * 8)) - 1
    reg = record['reg']

    def suggest(current):
        rflags = current['initial_rflags']
        if rflags & ~0x203:
            yield dict(current, initial_rflags=rflags & 0x203)
        regs = list(current['initial_regs'])
        x = regs[reg] & mask
        for simple in (0, 1, 2, 0x7F, 0x80, 0xFF):
            simple &= mask
            if simple != x:
                changed = list(regs)
                changed[reg] = (regs[reg] & ~mask) | simple
                yield dict(current, initial_regs=changed)
        zeroed = [0 if i != reg else regs[i] for i in range(16)]
        if zeroed != regs:
            yield dict(current, initial_regs=zeroed)
        limit = current['limit']
        if limit > 3:
            yield dict(current, limit=3)
        elif limit == 3:
            yield dict(current, limit=2)
        elif limit == 2:
            yield dict(current, limit=1)
        elif limit == 1:
            yield dict(current, limit=0)

    def fails(current):
        try:
            candidate = rule.case_from_record(current)
            evaluate_dynjit_case(on_machine, off_machine, candidate)
            return False
        except dynjit.Failure:
            return True
        except Exception:
            return False

    if not fails(record):
        return record, 0, False
    best, attempts = dynjit.minimize(record, suggest, fails, max_trials=32)
    return best, attempts, True


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--proof', '--proof-manifest', dest='proof', type=Path, default=None,
                    help='optional unified schema-2 proof manifest (ruleId chrix.dynjit.v2); '
                         'without it the run uses the unproven contract')
    ap.add_argument('--on', type=Path, help='candidate DLL with all three rules enabled')
    ap.add_argument('--off', type=Path, help='baseline DLL with all three rules disabled')
    ap.add_argument('--out', type=Path, default=ROOT / '.work/formal/reference-diff.json')
    ap.add_argument('--distro', default='Ubuntu-26.04')
    ap.add_argument('--case', help='single reference input line from a mismatch record')
    ap.add_argument('--replay', type=Path, help='replay record written by a failed report')
    ap.add_argument('--replay-proof', action='store_true',
                    help='recompute every SMT obligation while loading the proof (needs --proof)')
    ap.add_argument('--no-minimize', action='store_true', help='skip failure minimisation')
    dynjit.add_random_arguments(ap)
    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    if (args.on is None) != (args.off is None):
        ap.error('--on and --off must be given together')
    if args.replay_proof and args.proof is None:
        ap.error('--replay-proof requires --proof')
    for other in (args.proof, args.on, args.off):
        if other is not None and args.out.resolve() == other.resolve():
            ap.error('output must differ from every input')
    try:
        random_seed, random_cases = dynjit.random_parameters(args)
    except ValueError as exc:
        ap.error(str(exc))

    report = None
    try:
        proof = dynjit.load_evidence(args.proof, replay=args.replay_proof)
        report = dynjit.report_header('incdec', rule.INCDEC_RULE, proof)
        report.update({
            'proof': dynjit.proof_summary(proof),
            'reference': {'scope': ['C# One()', 'native x86-64 SETcc', 'Python'],
                          'cases': 0, 'seed': SEED, 'corpusSha256': None,
                          'observationSha256': None, 'outcomes': None},
            'dynjit': {'cases': 0, 'hits': 0, 'negativeCases': 0, 'probeCases': 0,
                       'corpusSha256': None, 'observationsSha256': None,
                       'decoded': None, 'outcomes': None},
            'randomized': {'seed': random_seed, 'cases': 0, 'failures': 0},
        })
        on_machine = off_machine = None
        if args.on is not None:
            on_machine = dynjit.Machine(args.on, proof, expect='on')
            off_machine = dynjit.Machine(args.off, proof, expect='off')
            dynjit.attach_dlls(report, on_machine, off_machine)
        elif args.case is None and args.replay is None:
            raise ValueError('--on and --off are required for the unified differential run')
        report['sources'] = {
            'IncDecProbe.cs': dynjit.sha((HERE / 'IncDecProbe.cs').read_bytes()),
            'IncDecProbe.csproj': dynjit.sha((HERE / 'IncDecProbe.csproj').read_bytes()),
            'native.c': dynjit.sha((HERE / 'native.c').read_bytes()),
            'run_diff.py': dynjit.sha(Path(__file__).read_bytes()),
            'dynjit.py': dynjit.sha((HERE / 'dynjit.py').read_bytes()),
            'incdec_rule.py': dynjit.sha((HERE / 'incdec_rule.py').read_bytes()),
            'decode.py': dynjit.sha((HERE / 'decode.py').read_bytes()),
            'proof': proof['manifestSha256'],
        }

        with tempfile.TemporaryDirectory(dir=ROOT / '.work', prefix='incdec-ref-') as tmp:
            tools = ReferenceTools(tmp, args.distro)
            mode = 'full'
            reference_cases = None
            dynjit_mode = True
            if args.replay is not None:
                record = dynjit.load_replay(args.replay)
                mode = 'replay'
                if record.get('mode') == 'reference':
                    reference_cases = [record['case']]
                    dynjit_mode = False
                elif record.get('mode') == 'dynjit':
                    if on_machine is None:
                        raise ValueError('--on/--off are required to replay a DynJIT case')
                    case = rule.case_from_record(record['caseRecord'])
                    cand, _ = evaluate_dynjit_case(on_machine, off_machine, case)
                    report['replay'] = record
                    report['replayResult'] = {'case': case['id'],
                                              'bytes': cand['ruleBytes'].hex(),
                                              'observation': cand['obs']}
                    report['status'] = 'pass'
                    report['hits'] = cand['delta']['incdec']['hit']
                    report['counters'] = {'candidate': cand['delta'],
                                          'baseline': None}
                    report['dynjit'].update(cases=1, hits=report['hits'])
                else:
                    raise ValueError(f"unknown replay mode {record.get('mode')!r}")
            elif args.case is not None:
                mode = 'case'
                reference_cases = [args.case]
                dynjit_mode = False

            def run_reference(cases, label):
                try:
                    compare_reference(cases, tools, report)
                except dynjit.Failure as exc:
                    line = exc.detail.get('case', cases[exc.detail.get('index', 0)])
                    exc.detail['caseRecord'] = line
                    if not args.no_minimize:
                        best, attempts = minimize_reference(line, tools, exc)
                        exc.detail['minimized'] = best
                        exc.detail['minimizationAttempts'] = attempts
                    exc.detail['replay'] = reference_replay(line, exc, on_machine, off_machine)
                    raise

            if reference_cases is not None:
                run_reference(reference_cases, mode)
                if args.replay is not None:
                    report['replay'] = dynjit.json_safe(record)
                    report['replayResult'] = {'reference': 'pass', 'cases': 1}
                report['status'] = 'pass'
            else:
                run_reference(list(corpus()), 'full')
                if dynjit_mode:
                    if on_machine is None:
                        raise ValueError('--on/--off are required for the unified differential run')
                    evaluate_dynjit(on_machine, off_machine, tools, report, args)
                    run_randomized(on_machine, off_machine, tools, report, args,
                                   random_seed, random_cases)
                    report['status'] = 'pass'
    except dynjit.Failure as exc:
        if report is None:
            report = {'schema': dynjit.PROOF_SCHEMA, 'suite': 'incdec',
                      'ruleId': rule.INCDEC_RULE, 'status': 'fail'}
        report['status'] = 'fail'
        report['error'] = str(exc)
        report['failure'] = dynjit.json_safe(exc.detail)
        if isinstance(exc.detail.get('replay'), dict):
            report['replay'] = dynjit.json_safe(exc.detail['replay'])
    except Exception as exc:  # keep the report schema even for unexpected errors
        if report is None:
            report = {'schema': dynjit.PROOF_SCHEMA, 'suite': 'incdec',
                      'ruleId': rule.INCDEC_RULE, 'status': 'fail'}
        report['status'] = 'fail'
        report['error'] = f'{type(exc).__name__}: {exc}'
        report['failure'] = {'exception': type(exc).__name__, 'message': str(exc)}
    report.setdefault('randomized', {'seed': random_seed, 'cases': 0, 'failures': 0})
    dynjit.write_json(args.out, report)
    print(f"{report['status'].upper()} incdec cases={report.get('reference', {}).get('cases', 0)}"
          f"+{report.get('dynjit', {}).get('cases', 0)} hits={report.get('hits', 0)}"
          f" proof={report.get('proof', {}).get('manifestSha256')}"
          + ('' if report['status'] == 'pass' else f" error={report['error']}"))
    return 0 if report['status'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
