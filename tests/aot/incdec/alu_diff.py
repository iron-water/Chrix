#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Differential evidence for the x64.alu-reg.jcc.v1 register ALU + Jcc rule.

The harness generates a deterministic corpus that covers CMP/TEST/ADD/SUB/AND/
OR/XOR in widths 1/2/4/8, all sixteen Jcc conditions, dead/live/mixed flag
liveness, short budgets, every GPR destination and both branch outcomes, plus
negative shapes the rule must reject (memory operands, high-8 registers,
ADC/SBB, cross-page producers and LOCK).  For every case it:

  * computes a pure-Python architectural specification (Intel SDM guest
    semantics: result register/memory, RIP, defined RFLAGS, exit code and
    budget/steps) with no help from the DLLs;
  * runs the exact same fragment through the unified candidate DLL (--on, all
    three rules enabled) and baseline DLL (--off, all three disabled, ruleStats
    on in both) with tests/aot/incdec/dynjit.py's Machine;
  * checks both observations against the specification on the full plan-8.3
    state (GPRs, RIP, defined/preserved RFLAGS bits, fault PC/VA/access, SMC
    state, budget remaining, XMM/YMM dirty state, RAM digest and changed byte
    intervals), checks that the two DLLs agree architecturally, and checks the
    dynamic rule counters reported by Machine.extended() (aluHit/aluLive/
    aluReject/lahf/seto/updateFlags plus the shared pageRead/pageWrite
    counters);
  * independently disassembles every unique guest fragment with GNU objdump in
    WSL (``/usr/bin/objdump -D -b binary -mi386:x86-64 -M intel``) and verifies
    the encoded operation, width, register/immediate operands, Jcc condition
    and branch displacement.

Failures record a replayable JSON object (input state, guest bytes, reference
trace, proof rule id, cache identity) and are minimised with a bounded greedy
pass.  ``--replay FILE`` re-runs exactly that record.

The supplied DLLs are only loaded/executed for this differential evidence run;
this script never emits machine code itself.  Exit status 0 means status=pass
in the JSON written to --out, 1 means status=fail with failure details.

Usage:
    python -B tests/aot/incdec/alu_diff.py --on ON.dll --off OFF.dll \
        --proof .work/formal/proof-result.json --out .work/formal/alu-diff.json
    python -B tests/aot/incdec/alu_diff.py --on ON.dll --off OFF.dll \
        --out .work/formal/alu-diff.json

``--proof`` is optional.  With it the run is strict: both sidecars must declare
that manifest digest and the rule identities must carry its solver version.
Without it the unproven contract applies: both sidecars must carry
``arithmeticProof: null``, a top-level ``rulesSha256`` equal to the real SHA-256
of ``tools/aot/formal/rules.json``, and rule identities with solver 0 and an
all-zero digest.  The report keeps its schema in both modes; an unproven run
adds ``unprovenRulesSha256``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[3]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import dynjit  # noqa: E402

RULE_ID = dynjit.ALU_RULE
OPS = ('cmp', 'test', 'add', 'sub', 'and', 'or', 'xor')
WIDTHS = (1, 2, 4, 8)
ARITH_OPS = frozenset({'cmp', 'add', 'sub', 'adc', 'sbb'})
LOGIC_OPS = frozenset({'test', 'and', 'or', 'xor'})
WRITE_OPS = frozenset({'add', 'sub', 'and', 'or', 'xor', 'adc', 'sbb'})
SUB = {'add': 0, 'or': 1, 'adc': 2, 'sbb': 3, 'and': 4, 'sub': 5, 'xor': 6, 'cmp': 7}
CC_NAMES = ('jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja',
            'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle', 'jg')
JCC_CC = {
    'jo': 0, 'jno': 1, 'jb': 2, 'jc': 2, 'jnae': 2, 'jae': 3, 'jnb': 3, 'jnc': 3,
    'je': 4, 'jz': 4, 'jne': 5, 'jnz': 5, 'jbe': 6, 'jna': 6, 'ja': 7, 'jnbe': 7,
    'js': 8, 'jns': 9, 'jp': 10, 'jpe': 10, 'jnp': 11, 'jpo': 11,
    'jl': 12, 'jnge': 12, 'jge': 13, 'jnl': 13, 'jle': 14, 'jng': 14,
    'jg': 15, 'jnle': 15,
}
FLAG_MASK = 0x8D5
LOGIC_MASK = 0x8C5
MASK64 = (1 << 64) - 1
CODE_VA = 0x4000
CROSS_VA = 0x4FFF
MEM_VA = 0x7000
MEM_LEN = 64
COUNTER_KEYS = dynjit.RULE_STAT_KEYS
DECISION_KEYS = ('aluHit', 'aluLive', 'aluReject')
SAVE_KEYS = ('lahf', 'seto', 'updateFlags')

_R64 = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
        'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')
_R32 = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi',
        'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d')
_R16 = ('ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di',
        'r8w', 'r9w', 'r10w', 'r11w', 'r12w', 'r13w', 'r14w', 'r15w')
_R8 = ('al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil',
       'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b')
_HIGH8 = ('ah', 'ch', 'dh', 'bh')


class Failure(dynjit.Failure):
    """A verification failure carrying structured detail for the report."""


def require(condition, message, **detail):
    if not condition:
        raise Failure(message, **detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def write_json(path, value):
    dynjit.write_json(path, value)


# ---------------------------------------------------------------------------
# Proof manifest and DLL loading (unified schema-2 contract in dynjit.py)
# ---------------------------------------------------------------------------

def load_evidence(path=None, replay=False):
    try:
        return dynjit.load_evidence(path, replay=replay)
    except ValueError as exc:
        raise Failure(str(exc))


def load_machine(path, expect, proof):
    try:
        machine = dynjit.Machine(path, proof, expect=expect)
    except ValueError as exc:
        raise Failure(str(exc))
    return machine, machine.info, machine.record()


# ---------------------------------------------------------------------------
# Guest instruction encoding (independent of the DLL decoder)
# ---------------------------------------------------------------------------

def reg_name(reg, width, high=False):
    if width == 8:
        return _R64[reg]
    if width == 4:
        return _R32[reg]
    if width == 2:
        return _R16[reg]
    if high:
        return _HIGH8[reg - 4]
    return _R8[reg]


def _append_rex(out, width, force=False, r=0, b=0):
    value = 0x40 | (8 if width == 8 else 0) | (((r >> 3) & 1) << 2) | ((b >> 3) & 1)
    if force or value != 0x40:
        out.append(value)


def encode_producer(case):
    """Encode the register/memory ALU or TEST producer bytes."""
    op, width = case['op'], case['width']
    out = bytearray()
    if case['lock']:
        out.append(0xF0)
    if width == 2:
        out.append(0x66)
    rex_w = width == 8

    def rex(force=False, r=0, b=0):
        value = 0x40 | (8 if rex_w else 0) | (((r >> 3) & 1) << 2) | ((b >> 3) & 1)
        if force or value != 0x40:
            out.append(value)

    if case['mem_base'] is not None:
        base, src = case['mem_base'], case['src']
        hs = case['high_src']
        if op == 'test':
            opcode = 0x84 if width == 1 else 0x85
        else:
            opcode = (SUB[op] << 3) | (0 if width == 1 else 1)
        modrm = ((src & 7) << 3) | (base & 7)  # mod=00, [base], base is RSI
        if width == 1:
            if hs:
                require(not rex_w and src < 8 and base < 8, 'invalid high-8 memory operand')
            else:
                rex(force=(src >= 4 or base >= 4), r=src, b=base)
        else:
            rex(r=src, b=base)
        out.append(opcode)
        out.append(modrm)
        return bytes(out)

    dst = case['dst']
    hd = case['high_dst']
    if case['imm'] is not None:
        imm = case['imm']
        if op == 'test':
            if width == 1:
                if not hd:
                    rex(force=(dst >= 4), b=dst)
                out.append(0xF6)
                out.append(0xC0 | (dst & 7))
                out.append(imm & 0xFF)
            elif width == 2:
                rex(b=dst)
                out.append(0xF7)
                out.append(0xC0 | (dst & 7))
                out += (imm & 0xFFFF).to_bytes(2, 'little')
            else:
                rex(b=dst)
                out.append(0xF7)
                out.append(0xC0 | (dst & 7))
                out += (imm & 0xFFFFFFFF).to_bytes(4, 'little')
        else:
            sub = SUB[op]
            if width == 1:
                if not hd:
                    rex(force=(dst >= 4), b=dst)
                out.append(0x80)
                out.append(0xC0 | (sub << 3) | (dst & 7))
                out.append(imm & 0xFF)
            else:
                rex(b=dst)
                out.append(0x83)
                out.append(0xC0 | (sub << 3) | (dst & 7))
                out.append(imm & 0xFF)
        return bytes(out)

    src = case['src']
    hs = case['high_src']
    if op == 'test':
        opcode = 0x84 if width == 1 else 0x85
    else:
        opcode = (SUB[op] << 3) | (0 if width == 1 else 1)
    modrm = 0xC0 | ((src & 7) << 3) | (dst & 7)
    if width == 1:
        if hd or hs:
            require(not rex_w and dst < 8 and src < 8, 'invalid high-8 register operand')
        else:
            rex(force=(dst >= 4 or src >= 4), r=src, b=dst)
    else:
        rex(r=src, b=dst)
    out.append(opcode)
    out.append(modrm)
    return bytes(out)


def build_fragment(case):
    producer = encode_producer(case)
    jcc_off = len(producer)
    live_edge = b'\x0f\x0b'            # ud2: exit needs flags -> flags live
    dead_edge = b'\x39\xd2\x0f\x0b'    # cmp edx,edx; ud2: flags killed on the edge
    liveness = case['liveness']
    if liveness == 'dead':
        taken_live = fall_live = False
    elif liveness == 'live':
        taken_live = fall_live = True
    elif liveness == 'mixed_taken':
        taken_live, fall_live = True, False
    elif liveness == 'mixed_fall':
        taken_live, fall_live = False, True
    else:
        raise ValueError(f'unknown liveness {liveness!r}')
    fall_edge = live_edge if fall_live else dead_edge
    taken_edge = live_edge if taken_live else dead_edge
    fall_off = jcc_off + 2
    taken_off = fall_off + len(fall_edge)
    disp = taken_off - (jcc_off + 2)
    require(0 < disp <= 127, 'Jcc displacement out of rel8 range', disp=disp)
    jcc = bytes([0x70 + case['cc'], disp])
    case['jcc_off'] = jcc_off
    case['fall_off'] = fall_off
    case['taken_off'] = taken_off
    case['taken_live'] = taken_live
    case['fall_live'] = fall_live
    case['producer_len'] = len(producer)
    return producer + jcc + fall_edge + taken_edge


# ---------------------------------------------------------------------------
# Pure-Python guest specification
# ---------------------------------------------------------------------------

def alu_semantics(op, width, x, y, cf_in=0):
    bits = width * 8
    mask = (1 << bits) - 1
    sign = 1 << (bits - 1)
    x &= mask
    y &= mask
    if op in ('add', 'adc'):
        carry = cf_in if op == 'adc' else 0
        total = x + y + carry
        res = total & mask
        cf = total > mask
        of = bool((~(x ^ y) & (x ^ res)) & sign)
        af = ((x & 0xF) + (y & 0xF) + carry) > 0xF
    elif op in ('sub', 'sbb', 'cmp'):
        borrow = cf_in if op == 'sbb' else 0
        diff = x - y - borrow
        res = diff & mask
        cf = diff < 0
        of = bool(((x ^ y) & (x ^ res)) & sign)
        af = ((x & 0xF) - (y & 0xF) - borrow) < 0
    elif op in ('and', 'test'):
        res = x & y
        cf = of = af = False
    elif op == 'or':
        res = x | y
        cf = of = af = False
    elif op == 'xor':
        res = x ^ y
        cf = of = af = False
    else:
        raise ValueError(f'unsupported op {op!r}')
    flags = {
        'CF': cf, 'PF': (res & 0xFF).bit_count() % 2 == 0, 'AF': af,
        'ZF': res == 0, 'SF': bool(res & sign), 'OF': of,
    }
    return res, flags


def flags_to_word(flags):
    return ((1 if flags['CF'] else 0) | (4 if flags['PF'] else 0) |
            (0x10 if flags['AF'] else 0) | (0x40 if flags['ZF'] else 0) |
            (0x80 if flags['SF'] else 0) | (0x800 if flags['OF'] else 0))


def merge_flags(base, flags):
    return (base & ~FLAG_MASK) | flags_to_word(flags)


def condition(cc, flags):
    cf, zf, sf, of = flags['CF'], flags['ZF'], flags['SF'], flags['OF']
    base = (of, cf, zf, cf or zf, sf, flags['PF'], sf != of, zf or (sf != of))
    value = base[cc >> 1]
    return (not value) if (cc & 1) else value


def read_operand(regs, reg, width, high=False):
    if high:
        return (regs[reg & 3] >> 8) & 0xFF
    value = regs[reg]
    if width == 8:
        return value & MASK64
    if width == 4:
        return value & 0xFFFFFFFF
    if width == 2:
        return value & 0xFFFF
    return value & 0xFF


def write_operand(regs, reg, width, value, high=False):
    if high:
        base = reg & 3
        regs[base] = (regs[base] & ~0xFF00) | ((value & 0xFF) << 8)
        return
    if width == 8:
        regs[reg] = value & MASK64
    elif width == 4:
        regs[reg] = value & 0xFFFFFFFF
    elif width == 2:
        regs[reg] = (regs[reg] & ~0xFFFF) | (value & 0xFFFF)
    else:
        regs[reg] = (regs[reg] & ~0xFF) | (value & 0xFF)


def insert_slice(value64, operand, width, high=False):
    if high:
        return (value64 & ~0xFF00) | ((operand & 0xFF) << 8)
    if width == 8:
        return operand & MASK64
    if width == 4:
        return (value64 & 0xFFFFFFFF00000000) | (operand & 0xFFFFFFFF)
    if width == 2:
        return (value64 & ~0xFFFF) | (operand & 0xFFFF)
    return (value64 & ~0xFF) | (operand & 0xFF)


def imm_value(op, width, imm):
    bits = width * 8
    mask = (1 << bits) - 1
    if op == 'test':
        if width == 1:
            return imm & 0xFF
        if width == 2:
            return imm & 0xFFFF
        value = imm & 0xFFFFFFFF
        if width == 8 and value & 0x80000000:
            value -= 0x100000000
        return value & mask
    value = imm & 0xFF
    if value & 0x80:
        value -= 0x100
    return value & mask


def simulate(case):
    """Return the independent architectural state after 0..total_steps insns."""
    regs = list(case['initial_regs'])
    flags_word = case['initial_rflags']
    mem = bytearray(case['mem_initial']) if case['mem_initial'] is not None else None
    states = []
    base = case['base_va']

    def snapshot(rip):
        return {'regs': tuple(regs), 'rflags': flags_word, 'rip': rip,
                'mem': bytes(mem) if mem is not None else None}

    states.append(snapshot(base))
    cf_in = 1 if (flags_word & 1) else 0
    if case['mem_base'] is not None:
        address = regs[case['mem_base']]
        offset = address - MEM_VA
        require(0 <= offset and offset + case['width'] <= len(mem),
                'spec memory operand outside the mapped page', address=hex(address))
        x = int.from_bytes(mem[offset:offset + case['width']], 'little')
        y = (imm_value(case['op'], case['width'], case['imm']) if case['imm'] is not None
             else read_operand(regs, case['src'], case['width'], case['high_src']))
        res, flags = alu_semantics(case['op'], case['width'], x, y, cf_in)
        if case['op'] not in ('cmp', 'test'):
            mem[offset:offset + case['width']] = res.to_bytes(case['width'], 'little')
    else:
        x = read_operand(regs, case['dst'], case['width'], case['high_dst'])
        y = (imm_value(case['op'], case['width'], case['imm']) if case['imm'] is not None
             else read_operand(regs, case['src'], case['width'], case['high_src']))
        res, flags = alu_semantics(case['op'], case['width'], x, y, cf_in)
        if case['op'] in WRITE_OPS:
            write_operand(regs, case['dst'], case['width'], res, case['high_dst'])
    flags_word = merge_flags(flags_word, flags)
    states.append(snapshot(base + case['jcc_off']))
    taken = condition(case['cc'], flags)
    edge_va = base + (case['taken_off'] if taken else case['fall_off'])
    edge_live = case['taken_live'] if taken else case['fall_live']
    states.append(snapshot(edge_va))
    total = 2
    if not edge_live:
        cmp_flags = {'CF': False, 'PF': True, 'AF': False, 'ZF': True,
                     'SF': False, 'OF': False}
        flags_word = merge_flags(flags_word, cmp_flags)
        total = 3
        states.append(snapshot(edge_va + 2))
    return {'states': states, 'taken': taken, 'edge_live': edge_live,
            'total_steps': total, 'ud2_va': states[total]['rip']}


# ---------------------------------------------------------------------------
# Corpus generation
# ---------------------------------------------------------------------------

def _values(width, salt):
    bits = width * 8
    mask = (1 << bits) - 1
    base = [0, 1, 2, 3, 0x0F, 0x10, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000,
            0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, (1 << 63) - 1, 1 << 63, MASK64]
    values, seen = [], set()
    for value in base:
        value &= mask
        if value not in seen:
            seen.add(value)
            values.append(value)
    rng = random.Random(salt)
    for _ in range(48):
        value = rng.getrandbits(bits)
        if value not in seen:
            seen.add(value)
            values.append(value)
    return values


_IMM_CANDIDATES = (0, 1, 2, 3, 0x0F, 0x10, 0x7F)


def find_operands(op, width, cc, want_taken, form, salt):
    values = _values(width, salt)
    if form == 'reg':
        for x in values:
            for y in values:
                _, flags = alu_semantics(op, width, x, y, 0)
                if condition(cc, flags) == want_taken:
                    return x, y, None
        return None
    for x in values:
        for imm in _IMM_CANDIDATES:
            y = imm_value(op, width, imm)
            _, flags = alu_semantics(op, width, x, y, 0)
            if condition(cc, flags) == want_taken:
                return x, imm, imm
    return None


def _pattern_regs(seed):
    mix = (seed * 0x9E3779B97F4A7C15) & MASK64
    return [((0x5050505000000000 + i * 0x010101010101) ^ mix) & MASK64 for i in range(16)]


def make_case(name, op, width, cc, liveness, dst, src, imm, high_dst, high_src,
              x, y, limit, expect, kind, base_va=CODE_VA, mem_base=None,
              lock=False, same_operand=False, initial_cf=None):
    seed = int.from_bytes(hashlib.sha256(name.encode('ascii')).digest()[:8], 'little')
    regs = _pattern_regs(seed)
    mem_initial = None
    if mem_base is not None:
        regs[mem_base] = MEM_VA
        mem = bytearray((i * 37 + 11) & 0xFF for i in range(MEM_LEN))
        mask = (1 << (width * 8)) - 1
        mem[0:width] = (x & mask).to_bytes(width, 'little')
        mem_initial = bytes(mem)
    if dst is not None:
        dbase = (dst & 3) if high_dst else dst
        regs[dbase] = insert_slice(regs[dbase], x, width, high_dst)
    if src is not None:
        sbase = (src & 3) if high_src else src
        dbase = ((dst & 3) if high_dst else dst) if dst is not None else None
        if not (same_operand and sbase == dbase):
            regs[sbase] = insert_slice(regs[sbase], y, width, high_src)
    cf = (initial_cf & 1) if initial_cf is not None else (seed & 1)
    rflags = 0x202 | cf | ((seed * 0x35 + cc * 0x11) & (FLAG_MASK & ~1))
    if seed % 4 == 0:
        rflags |= 0x400  # DF: a preserved non-arithmetic bit
    case = {
        'id': None, 'name': name, 'kind': kind, 'op': op, 'width': width, 'cc': cc,
        'liveness': liveness, 'dst': dst, 'src': src, 'imm': imm,
        'high_dst': high_dst, 'high_src': high_src, 'mem_base': mem_base,
        'lock': lock, 'base_va': base_va, 'limit': limit, 'expect': expect,
        'initial_regs': regs, 'initial_rflags': rflags, 'mem_initial': mem_initial,
    }
    case['fragment'] = build_fragment(case)
    case['spec'] = simulate(case)
    return case


def build_corpus():
    cases = []

    def add(case):
        case['id'] = f'{len(cases):04d}-{case["name"]}'
        cases.append(case)

    # 1. Core matrix: every op x width x 16 cc x dead/live x both reachable outcomes.
    for oi, op in enumerate(OPS):
        for wi, width in enumerate(WIDTHS):
            for cc in range(16):
                for li, liveness in enumerate(('dead', 'live')):
                    for want in (0, 1):
                        form = 'imm' if ((oi * 3 + wi * 5 + cc * 7 + want * 11 + li * 13) % 4 == 0) else 'reg'
                        salt = (oi << 16) ^ (wi << 12) ^ (cc << 8) ^ (want << 4) ^ li
                        found = find_operands(op, width, cc, bool(want), form, salt)
                        if found is None:
                            continue  # architecturally unreachable (e.g. logic CF/OF fixed)
                        x, y_or_imm, imm_val = found
                        dst = (oi * 5 + wi * 3 + cc + want * 7 + li * 11) % 16
                        if form == 'reg':
                            src = (dst + 1 + ((cc * 3 + want * 5 + oi) % 15)) % 16
                            y = y_or_imm
                        else:
                            src = None
                            y = imm_value(op, width, imm_val)
                        add(make_case(
                            f'{op}{width * 8}-cc{cc}-{liveness}-{"taken" if want else "fall"}-{form}',
                            op, width, cc, liveness, dst, src, imm_val, False, False,
                            x, y, 8, 'hit' if liveness == 'dead' else 'live', 'core'))

    # 2. Mixed liveness (flags live on one edge only) for per-edge materialisation.
    for oi, op in enumerate(OPS):
        for wi, width in enumerate(WIDTHS):
            for shape, want in (('mixed_taken', 1), ('mixed_fall', 0)):
                for k, cc in enumerate((4, 5, 12, 13)):
                    form = 'reg' if k % 2 == 0 else 'imm'
                    salt = 0x1000 ^ (oi << 12) ^ (wi << 8) ^ (cc << 4) ^ want
                    found = find_operands(op, width, cc, bool(want), form, salt)
                    if found is None:
                        continue
                    x, y_or_imm, imm_val = found
                    dst = (oi * 3 + wi * 7 + cc + want) % 16
                    if form == 'reg':
                        src = (dst + 1 + ((cc + oi) % 15)) % 16
                        y = y_or_imm
                    else:
                        src = None
                        y = imm_value(op, width, imm_val)
                    add(make_case(
                        f'{op}{width * 8}-cc{cc}-{shape}-{"taken" if want else "fall"}-{form}',
                        op, width, cc, shape, dst, src, imm_val, False, False,
                        x, y, 8, 'live', 'mixed'))

    # 3. Short budgets (limit 1..3) for precise budget exits and prefix states.
    budget_plan = ((4, 1), (5, 0), (8, 1))
    for oi, op in enumerate(OPS):
        for wi, width in enumerate(WIDTHS):
            for li, liveness in enumerate(('dead', 'live')):
                for bi, limit in enumerate((1, 2, 3)):
                    cc, want = budget_plan[bi]
                    form = 'reg' if bi % 2 == 0 else 'imm'
                    salt = 0x2000 ^ (oi << 12) ^ (wi << 8) ^ (li << 4) ^ bi
                    found = find_operands(op, width, cc, bool(want), form, salt)
                    require(found is not None, 'budget operand search failed',
                            op=op, width=width, cc=cc)
                    x, y_or_imm, imm_val = found
                    dst = (oi + wi + limit + li) % 16
                    if form == 'reg':
                        src = (dst + 1 + ((cc + limit) % 15)) % 16
                        y = y_or_imm
                    else:
                        src = None
                        y = imm_value(op, width, imm_val)
                    add(make_case(
                        f'{op}{width * 8}-cc{cc}-{liveness}-lim{limit}-{form}',
                        op, width, cc, liveness, dst, src, imm_val, False, False,
                        x, y, limit, 'hit' if liveness == 'dead' else 'live', 'budget'))

    # 4. Negative shapes: memory operands (all ops x widths).
    for oi, op in enumerate(OPS):
        for wi, width in enumerate(WIDTHS):
            src = (oi + wi) % 4  # avoids RSI (memory base)
            vals = _values(width, 0x3000 ^ (oi << 8) ^ wi)
            x = vals[(oi * 3 + wi * 5) % len(vals)]
            y = vals[(oi * 5 + wi * 3 + 7) % len(vals)]
            cc = (oi * 4 + wi) % 16
            add(make_case(
                f'{op}{width * 8}-mem-cc{cc}', op, width, cc, 'dead', None, src, None,
                False, False, x, y, 8, 'reject', 'memory', mem_base=6))

    # 5. Negative shapes: high-8 registers (width 1 only).
    high_cases = [
        ('add', 4, 3, 4, 0x7F, 0x01, 'dead'),   # add ah, bl
        ('xor', 5, 7, 5, 0x55, 0x55, 'live'),   # xor ch, bh
        ('cmp', 6, 0, 2, 0x00, 0x01, 'dead'),   # cmp dh, al
        ('test', 7, 7, 4, 0x0F, 0x0F, 'live'),  # test bh, bh
        ('add', 3, 4, 5, 0x80, 0x80, 'dead'),   # add bl, ah (high source only)
        ('sub', 7, 1, 9, 0x00, 0x01, 'live'),   # sub bh, cl
        ('or', 4, 1, 10, 0x00, 0x00, 'dead'),   # or ah, cl
        ('and', 2, 5, 11, 0xFF, 0x0F, 'live'),  # and dl, ch (high source only)
    ]
    for idx, (op, dst, src, cc, x, y, liveness) in enumerate(high_cases):
        high_dst = dst >= 4
        high_src = src >= 4
        same = (dst == src)
        add(make_case(
            f'{op}8-high8-{idx}-cc{cc}', op, 1, cc, liveness, dst, src, None,
            high_dst, high_src, x, y, 8, 'reject', 'high8', same_operand=same))

    # 6. Negative shapes: ADC/SBB (read CF, outside the rule's operation set).
    for oi, op in enumerate(('adc', 'sbb')):
        for wi, width in enumerate(WIDTHS):
            for li, liveness in enumerate(('dead', 'live')):
                for cf_in in (0, 1):
                    cc = (oi * 5 + wi * 3 + li * 7 + cf_in * 11) % 16
                    form = 'reg' if (wi + li) % 2 == 0 else 'imm'
                    vals = _values(width, 0x4000 ^ (oi << 8) ^ (wi << 4) ^ li)
                    x = vals[(cf_in * 3 + wi + oi) % len(vals)]
                    y = vals[(cf_in * 5 + wi * 2 + oi + 2) % len(vals)]
                    dst = (oi * 7 + wi * 3 + li * 5 + cf_in * 11) % 16
                    if form == 'imm':
                        imm_val = _IMM_CANDIDATES[(oi + wi + li + cf_in) % len(_IMM_CANDIDATES)]
                        src = None
                        y_eff = imm_value(op, width, imm_val)
                    else:
                        imm_val = None
                        src = (dst + 1 + ((cc + cf_in) % 15)) % 16
                        y_eff = y
                    add(make_case(
                        f'{op}{width * 8}-cc{cc}-{liveness}-cf{cf_in}-{form}',
                        op, width, cc, liveness, dst, src, imm_val, False, False,
                        x, y_eff, 8, 'reject', 'adc/sbb', initial_cf=cf_in))

    # 7. Negative shapes: cross-page producer (0x4FFF -> 0x5000).
    for op, width, liveness, cc, x, y in (
            ('add', 4, 'dead', 5, 0x7FFFFFFF, 1),
            ('cmp', 8, 'live', 4, 0x7FFFFFFFFFFFFFFF, 1)):
        add(make_case(
            f'{op}{width * 8}-page-cc{cc}', op, width, cc, liveness, 0, 3, None,
            False, False, x, y, 8, 'reject', 'page', base_va=CROSS_VA))

    # 8. Negative shapes: LOCK prefix on a memory destination.
    for op, width, liveness, cc, x, y in (
            ('add', 4, 'dead', 5, 0x7FFFFFFF, 1),
            ('and', 8, 'live', 4, 0xFFFFFFFFFFFFFFFF, 0x00FF00FF00FF00FF)):
        add(make_case(
            f'{op}{width * 8}-lock-cc{cc}', op, width, cc, liveness, None, 0, None,
            False, False, x, y, 8, 'reject', 'lock', mem_base=6, lock=True))

    check_coverage(cases)
    return cases


def check_coverage(cases):
    matrix = set()
    dsts = set()
    outcomes = {}
    liveness = set()
    limits = set()
    neg_kinds = set()
    for case in cases:
        if case['expect'] == 'reject':
            neg_kinds.add(case['kind'])
            continue
        matrix.add((case['op'], case['width'], case['cc']))
        if (case['mem_base'] is None and not case['high_dst'] and not case['high_src']
                and case['dst'] is not None):
            dsts.add(case['dst'])
        outcomes.setdefault((case['op'], case['width'], case['cc']), set()).add(case['spec']['taken'])
        liveness.add(case['liveness'])
        limits.add(case['limit'])
    require(len(matrix) == len(OPS) * len(WIDTHS) * 16,
            'corpus does not cover every op x width x cc',
            covered=len(matrix), expected=len(OPS) * len(WIDTHS) * 16)
    require(dsts == set(range(16)), 'corpus does not cover every GPR destination',
            covered=sorted(dsts))
    require({'dead', 'live', 'mixed_taken', 'mixed_fall'} <= liveness,
            'corpus lacks a liveness shape', liveness=sorted(liveness))
    require({1, 2, 3}.issubset(limits), 'corpus lacks short budgets', limits=sorted(limits))
    require({'memory', 'high8', 'adc/sbb', 'page', 'lock'} <= neg_kinds,
            'corpus lacks a negative shape', kinds=sorted(neg_kinds))
    for op in ('cmp', 'add', 'sub'):
        for width in WIDTHS:
            for cc in range(16):
                require(outcomes.get((op, width, cc)) == {True, False},
                        'arith op lacks both branch outcomes', op=op, width=width, cc=cc)


# ---------------------------------------------------------------------------
# Replayable randomized differential phase
# ---------------------------------------------------------------------------

def _random_alu_operands(rng, op, width, cc, form, want_taken):
    """Pick random operands, honouring the branch outcome for mixed liveness."""
    for _ in range(128):
        if form == 'reg':
            x = rng.getrandbits(width * 8)
            y = rng.getrandbits(width * 8)
            imm = None
        else:
            imm = rng.choice(_IMM_CANDIDATES)
            x = rng.getrandbits(width * 8)
            y = imm_value(op, width, imm)
        if want_taken is None:
            return x, y, imm
        _, flags = alu_semantics(op, width, x, y, 0)
        if condition(cc, flags) == want_taken:
            return x, y, imm
    return None


def randomized_corpus(seed, count):
    """Deterministic random ALU/Jcc cases for the three-way differential."""
    rng = random.Random(seed)
    cases = []
    for index in range(count):
        name = f'rand-{seed:x}-{index:04d}'
        roll = rng.random()
        if roll < 0.10:
            op = rng.choice(OPS)
            width = rng.choice(WIDTHS)
            cc = rng.randrange(16)
            liveness = rng.choice(('dead', 'live'))
            src = rng.choice([r for r in range(16) if r != 6])
            x = rng.getrandbits(width * 8)
            y = rng.getrandbits(width * 8)
            case = make_case(f'{name}-{op}{width * 8}-mem', op, width, cc, liveness,
                             None, src, None, False, False, x, y, 8, 'reject',
                             'memory', mem_base=6)
        elif roll < 0.16:
            op = rng.choice(OPS)
            cc = rng.randrange(16)
            liveness = rng.choice(('dead', 'live'))
            dst = rng.randrange(8)
            src = rng.randrange(8)
            if dst < 4 and src < 4:
                if rng.random() < 0.5:
                    dst += 4
                else:
                    src += 4
            high_dst, high_src = dst >= 4, src >= 4
            same = dst == src
            x = rng.randrange(256)
            y = x if same else rng.randrange(256)
            case = make_case(f'{name}-{op}8-high8', op, 1, cc, liveness, dst, src,
                             None, high_dst, high_src, x, y, 8, 'reject', 'high8',
                             same_operand=same)
        elif roll < 0.22:
            op = rng.choice(('adc', 'sbb'))
            width = rng.choice(WIDTHS)
            cc = rng.randrange(16)
            liveness = rng.choice(('dead', 'live'))
            form = 'reg' if rng.random() < 0.5 else 'imm'
            dst = rng.randrange(16)
            cf = rng.randrange(2)
            if form == 'reg':
                src = (dst + 1 + rng.randrange(15)) % 16
                imm = None
                x = rng.getrandbits(width * 8)
                y = rng.getrandbits(width * 8)
            else:
                src = None
                imm = rng.choice(_IMM_CANDIDATES)
                x = rng.getrandbits(width * 8)
                y = imm_value(op, width, imm)
            case = make_case(f'{name}-{op}{width * 8}-cc{cc}-{form}', op, width, cc,
                             liveness, dst, src, imm, False, False, x, y, 8, 'reject',
                             'adc/sbb', initial_cf=cf)
        elif roll < 0.24:
            op = rng.choice(('add', 'sub', 'and', 'or', 'xor'))
            width = rng.choice(WIDTHS)
            cc = rng.randrange(16)
            liveness = rng.choice(('dead', 'live'))
            src = rng.choice([r for r in range(16) if r != 6])
            x = rng.getrandbits(width * 8)
            y = rng.getrandbits(width * 8)
            case = make_case(f'{name}-{op}{width * 8}-lock', op, width, cc, liveness,
                             None, src, None, False, False, x, y, 8, 'reject',
                             'lock', mem_base=6, lock=True)
        else:
            for _ in range(32):
                op = rng.choice(OPS)
                width = rng.choice(WIDTHS)
                cc = rng.randrange(16)
                liveness = rng.choice(('dead', 'live', 'mixed_taken', 'mixed_fall'))
                form = 'reg' if rng.random() < 0.65 else 'imm'
                want = None
                if liveness == 'mixed_taken':
                    want = True
                elif liveness == 'mixed_fall':
                    want = False
                operands = _random_alu_operands(rng, op, width, cc, form, want)
                if operands is not None:
                    break
            else:
                raise ValueError('cannot generate a random ALU case')
            x, y, imm = operands
            dst = rng.randrange(16)
            if form == 'reg':
                src = (dst + 1 + rng.randrange(15)) % 16
            else:
                src = None
            if liveness in ('dead', 'live') and rng.random() < 0.15:
                limit = rng.choice((1, 2, 3))
                kind = 'budget'
            else:
                limit = rng.choice((8, 16))
                kind = 'core' if liveness in ('dead', 'live') else 'mixed'
            expect = 'hit' if liveness == 'dead' else 'live'
            case = make_case(f'{name}-{op}{width * 8}-cc{cc}-{liveness}-{form}',
                             op, width, cc, liveness, dst, src, imm, False, False,
                             x, y, limit, expect, kind)
        case['id'] = f'rand-{index:04d}'
        cases.append(case)
    return cases


# ---------------------------------------------------------------------------
# Independent guest-fragment decoding with GNU objdump (WSL)
# ---------------------------------------------------------------------------

_OBJDUMP_LINE = re.compile(r'^[ \t]+([0-9a-fA-F]+):\s*(.*)$')
_HEX2 = re.compile(r'^[0-9a-fA-F]{2}$')


def _run_objdump(blob, distro):
    work = ROOT / '.work'
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=work, prefix='alu-decode-', suffix='.bin',
                                     delete=False) as handle:
        path = Path(handle.name)
        handle.write(blob)
    try:
        rel = path.relative_to(ROOT).as_posix()
        cmd = ['wsl', '-d', distro, '--cd', str(ROOT), '--exec', '/usr/bin/objdump',
               '-D', '-b', 'binary', '-mi386:x86-64', '-M', 'intel', rel]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=180)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Failure(f'failed to invoke objdump via WSL {distro!r}: {exc}',
                          decode=str(exc))
    finally:
        try:
            path.unlink()
        except OSError:
            pass
    stdout = proc.stdout.decode('utf-8', 'replace')
    stderr = proc.stderr.decode('utf-8', 'replace')
    if proc.returncode != 0:
        detail = (stderr.strip() or stdout.strip())[-500:]
        raise Failure(f'objdump via WSL {distro!r} failed (exit {proc.returncode}): {detail}',
                      decode=detail)
    return stdout


def _parse_objdump(stdout):
    insns = []
    for line in stdout.splitlines():
        match = _OBJDUMP_LINE.match(line)
        if not match:
            continue
        addr = int(match.group(1), 16)
        rest = match.group(2)
        if '\t' in rest:
            byte_field, _, text = rest.partition('\t')
        else:
            tokens = rest.split()
            cut = 0
            while cut < len(tokens) and _HEX2.match(tokens[cut]):
                cut += 1
            byte_field = ' '.join(tokens[:cut])
            text = ' '.join(tokens[cut:])
        byte_tokens = byte_field.split()
        if not byte_tokens or any(not _HEX2.match(tok) for tok in byte_tokens):
            raise Failure(f'cannot parse objdump byte field: {line!r}', decode=line)
        raw = bytes(int(tok, 16) for tok in byte_tokens)
        text = text.strip()
        if not text:
            require(insns, 'objdump continuation without a previous instruction',
                    decode=line)
            prev = insns[-1]
            require(prev['addr'] + len(prev['raw']) == addr,
                    'objdump continuation address mismatch', decode=line)
            prev['raw'] += raw
            continue
        insns.append({'addr': addr, 'raw': raw, 'text': text})
    require(insns, 'objdump produced no decodable instructions')
    return insns


def _split_insn_text(text):
    tokens = text.strip().split(None, 1)
    prefix = ''
    # GNU objdump prints a REX encoding marker as a pseudo-prefix in Intel
    # syntax, for example ``rex cmp BYTE PTR [rsi],al`` or ``rex.W add``.
    # REX is encoded in the instruction bytes and is not an architectural
    # mnemonic, so remove it before comparing the decoded operation.
    while tokens and tokens[0].lower().startswith('rex'):
        rest = tokens[1] if len(tokens) > 1 else ''
        tokens = rest.split(None, 1)
    if tokens and tokens[0].lower() in ('lock', 'rep', 'repz', 'repnz'):
        prefix = tokens[0].lower()
        rest = tokens[1] if len(tokens) > 1 else ''
        tokens = rest.split(None, 1)
    mnemonic = tokens[0].lower() if tokens else ''
    operands = tokens[1].strip() if len(tokens) > 1 else ''
    return prefix, mnemonic, operands


def _norm(text):
    return re.sub(r'\s+', ' ', text.strip().lower())


def _expected_operands(case):
    width = case['width']
    size_kw = {1: 'BYTE PTR', 2: 'WORD PTR', 4: 'DWORD PTR', 8: 'QWORD PTR'}[width]
    if case['mem_base'] is not None:
        dst = f'{size_kw} [{reg_name(case["mem_base"], 8)}]'
    else:
        dst = reg_name(case['dst'], width, case['high_dst'])
    if case['imm'] is not None:
        src = f'0x{case["imm"]:x}'
    else:
        src = reg_name(case['src'], width, case['high_src'])
    return _norm(f'{dst},{src}')


def _expected_disasm(case):
    rows = [{
        'prefix': 'lock' if case['lock'] else '',
        'mnemonic': case['op'],
        'operands': _expected_operands(case),
    }]
    rows.append({'prefix': '', 'mnemonic': CC_NAMES[case['cc']],
                 'target_off': case['taken_off']})
    for live in (case['fall_live'], case['taken_live']):
        if live:
            rows.append({'prefix': '', 'mnemonic': 'ud2', 'operands': ''})
        else:
            rows.append({'prefix': '', 'mnemonic': 'cmp', 'operands': 'edx,edx'})
            rows.append({'prefix': '', 'mnemonic': 'ud2', 'operands': ''})
    return rows


def decode_check(cases, distro):
    unique = {}
    for case in cases:
        unique.setdefault(case['fragment'], case)
    blob = bytearray()
    spans = []
    for fragment, case in unique.items():
        start = len(blob)
        blob += fragment
        spans.append((start, len(blob), case))
    stdout = _run_objdump(bytes(blob), distro)
    insns = _parse_objdump(stdout)
    pos = 0
    for insn in insns:
        require(insn['addr'] == pos, 'objdump output is not contiguous',
                expected=hex(pos), actual=hex(insn['addr']))
        pos += len(insn['raw'])
    require(pos == len(blob), 'objdump decoded bytes do not cover the batch',
            decoded=pos, total=len(blob))
    by_addr = {insn['addr']: insn for insn in insns}
    total_insns = 0
    for start, end, case in spans:
        expected = _expected_disasm(case)
        cur = start
        index = 0
        while cur < end:
            insn = by_addr.get(cur)
            require(insn is not None, 'missing decoded instruction in fragment',
                    case=case['id'], offset=hex(cur))
            require(index < len(expected), 'fragment has extra decoded instructions',
                    case=case['id'], text=insn['text'])
            prefix, mnemonic, operands = _split_insn_text(insn['text'])
            want = expected[index]
            require(prefix == want['prefix'] and mnemonic == want['mnemonic'],
                    'decoded mnemonic mismatch', case=case['id'], index=index,
                    expected=f"{want['prefix']} {want['mnemonic']}".strip(),
                    actual=insn['text'])
            if 'target_off' in want:
                target_text = operands.strip()
                require(re.fullmatch(r'0x[0-9a-f]+', target_text) is not None,
                        'Jcc target is not a relative address', case=case['id'],
                        actual=insn['text'])
                target = int(target_text, 16)
                require(target == start + want['target_off'],
                        'Jcc target mismatch', case=case['id'], expected=hex(start + want['target_off']),
                        actual=hex(target))
            else:
                require(_norm(operands) == want['operands'],
                        'decoded operands mismatch', case=case['id'], index=index,
                        expected=want['operands'], actual=operands)
            cur += len(insn['raw'])
            index += 1
            total_insns += 1
        require(index == len(expected) and cur == end,
                'fragment instruction count mismatch', case=case['id'],
                decoded=index, expected=len(expected))
    return {'fragments': len(unique), 'instructions': total_insns,
            'sha256': sha(stdout.encode('utf-8'))}


# ---------------------------------------------------------------------------
# Dual-DLL execution and checks
# ---------------------------------------------------------------------------

def run_case(machine, case):
    machine.put(case['base_va'], case['fragment'], invalidate=True)
    if case['mem_initial'] is not None:
        machine.put(MEM_VA, case['mem_initial'])
    before = dynjit.snapshot_counters(machine, 0)
    before_ram = bytes(machine.ram)
    st = machine.state(case['base_va'], rax=case['initial_regs'][0],
                       limit=case['limit'], vid=0)
    st.r[:] = case['initial_regs']
    st.rflags = case['initial_rflags']
    st = machine.run(st)
    obs = dynjit.observe(machine, st, before_ram)
    after = dynjit.snapshot_counters(machine, 0)
    delta = dynjit.counter_delta(before, after)
    obs['delta'] = delta['rule']
    obs['incdec'] = delta['incdec']
    obs['dynjit'] = delta['dynjit']
    if case['mem_initial'] is not None:
        frame = machine.frames[MEM_VA >> 12]
        obs['mem'] = bytes(machine.ram[frame * dynjit.PAGE:
                                        frame * dynjit.PAGE + len(case['mem_initial'])])
    return obs


def _flag_mask(case, steps):
    if steps == 0:
        return 0xFFFFFFFF
    if steps == 3:
        return FLAG_MASK  # dead edge cmp edx,edx is arithmetic
    return FLAG_MASK if case['op'] in ARITH_OPS else LOGIC_MASK


def _compare_flags(case, steps, got, expected, who):
    if steps == 0:
        require(got == expected, f'{who}: RFLAGS changed without retired instruction',
                expected=hex(expected), actual=hex(got))
        return
    mask = _flag_mask(case, steps)
    require((got & mask) == (expected & mask), f'{who}: defined RFLAGS mismatch',
            mask=hex(mask), expected=hex(expected & mask), actual=hex(got & mask))
    require((got & ~FLAG_MASK) == (expected & ~FLAG_MASK),
            f'{who}: preserved RFLAGS bits changed',
            expected=hex(expected & ~FLAG_MASK), actual=hex(got & ~FLAG_MASK))


def check_observation(case, spec, obs, who):
    n = obs['steps']
    total = spec['total_steps']
    require(0 <= n <= total, f'{who}: retired steps outside the fragment',
            steps=n, total=total, case=case['id'])
    require(n >= 1, f'{who}: no progress in a non-empty slice',
            steps=n, case=case['id'])
    state = spec['states'][n]
    if list(obs['regs']) != list(state['regs']):
        for reg, (got, exp) in enumerate(zip(obs['regs'], state['regs'])):
            if got != exp:
                raise Failure(f'{who}: GPR {reg_name(reg, 8)} mismatch',
                              case=case['id'], field=f'r[{reg}]', expected=hex(exp),
                              actual=hex(got), steps=n)
    require(obs['rip'] == state['rip'], f'{who}: RIP mismatch', case=case['id'],
            expected=hex(state['rip']), actual=hex(obs['rip']), steps=n)
    _compare_flags(case, n, obs['rflags'], state['rflags'], who)
    if case['mem_initial'] is not None:
        require(obs.get('mem') == state['mem'], f'{who}: memory mismatch',
                case=case['id'], expected=state['mem'].hex(), actual=(obs.get('mem') or b'').hex())
    require(obs['vector_dirty'] == 0 and obs['xmm_bytes_digest'] == dynjit.INITIAL_XMM_SHA
            and obs['ymmh_bytes_digest'] == dynjit.INITIAL_YMMH_SHA,
            f'{who}: XMM/YMM state modified', case=case['id'], dirty=obs['vector_dirty'])
    require(obs['fault'] is None, f'{who}: unexpected fault', case=case['id'],
            fault=obs['fault'])
    require(obs['smc'] == {'count': 0, 'frame': 0}, f'{who}: unexpected SMC state',
            case=case['id'], smc=obs['smc'])
    expected_exit = dynjit.FALLBACK if (n == total and case['limit'] > total) else dynjit.BUDGET
    require(obs['exit'] == expected_exit, f'{who}: exit code mismatch', case=case['id'],
            expected=expected_exit, actual=obs['exit'], steps=n, limit=case['limit'])
    require(obs['exitReason'] == dynjit.EXIT_NAMES.get(expected_exit),
            f'{who}: exit reason mismatch', case=case['id'],
            expected=dynjit.EXIT_NAMES.get(expected_exit), actual=obs['exitReason'])
    require(obs['budget'] == 1024 - n, f'{who}: budget/steps accounting mismatch',
            case=case['id'], budget=obs['budget'], steps=n)


def check_cross(case, spec, cand, base):
    total = spec['total_steps']
    if case['limit'] > total:
        require(cand['steps'] == base['steps'] == total,
                'full run did not retire the whole fragment',
                case=case['id'], candidate=cand['steps'], baseline=base['steps'], total=total)
    if cand['steps'] == base['steps']:
        n = cand['steps']
        require(cand['regs'] == base['regs'], 'candidate/baseline GPR divergence',
                case=case['id'], steps=n)
        require(cand['rip'] == base['rip'], 'candidate/baseline RIP divergence',
                case=case['id'], candidate=hex(cand['rip']), baseline=hex(base['rip']))
        require(cand['exit'] == base['exit'], 'candidate/baseline exit divergence',
                case=case['id'], candidate=cand['exit'], baseline=base['exit'])
        require(cand['budget'] == base['budget'], 'candidate/baseline budget divergence',
                case=case['id'], candidate=cand['budget'], baseline=base['budget'])
        mask = _flag_mask(case, n)
        require((cand['rflags'] & mask) == (base['rflags'] & mask) and
                (cand['rflags'] & ~FLAG_MASK) == (base['rflags'] & ~FLAG_MASK),
                'candidate/baseline RFLAGS divergence', case=case['id'], steps=n,
                candidate=hex(cand['rflags']), baseline=hex(base['rflags']))
        if case['mem_initial'] is not None:
            require(cand.get('mem') == base.get('mem'),
                    'candidate/baseline memory divergence', case=case['id'])
        require(cand['changed'] == base['changed'],
                'candidate/baseline memory change interval divergence', case=case['id'],
                candidate=cand['changed'], baseline=base['changed'])
        require(cand['fault'] == base['fault'], 'candidate/baseline fault divergence',
                case=case['id'], candidate=cand['fault'], baseline=base['fault'])
        require(cand['smc'] == base['smc'], 'candidate/baseline SMC state divergence',
                case=case['id'], candidate=cand['smc'], baseline=base['smc'])
        require(cand['vector_dirty'] == base['vector_dirty']
                and cand['xmm_bytes_digest'] == base['xmm_bytes_digest']
                and cand['ymmh_bytes_digest'] == base['ymmh_bytes_digest'],
                'candidate/baseline XMM/YMM state divergence', case=case['id'])


def expected_save(op, edge_live):
    """Expected candidate flag materialisation for the retired path.

    A live edge materialises the producer's flags. A dead edge reaches the
    synthetic ``cmp edx,edx`` terminator, which uses the arithmetic save path.
    """
    if edge_live and op in LOGIC_OPS:
        return {'lahf': 1, 'seto': 0, 'updateFlags': 1}
    return {'lahf': 1, 'seto': 1, 'updateFlags': 1}


def expected_baseline_save(op, edge_live):
    """Baseline saves the producer and, on a dead edge, the terminal CMP."""
    expected = expected_save(op, edge_live)
    if not edge_live:
        producer = {'lahf': 1, 'seto': 1 if op in ARITH_OPS else 0, 'updateFlags': 1}
        expected = {key: expected[key] + producer[key] for key in expected}
    return expected


def check_counters(case, spec, cand, base):
    cd, bd = cand['delta'], base['delta']
    for key in DECISION_KEYS:
        require(bd[key] == 0, f'baseline reported {key}',
                case=case['id'], key=key, actual=bd[key])
    for delta, who in ((cd, 'candidate'), (bd, 'baseline')):
        require(delta['updateFlags'] == delta['lahf'],
                f'{who}: updateFlags must equal lahf',
                case=case['id'], lahf=delta['lahf'], updateFlags=delta['updateFlags'])
        require(0 <= delta['seto'] <= delta['lahf'],
                f'{who}: seto must not exceed lahf',
                case=case['id'], lahf=delta['lahf'], seto=delta['seto'])
    completed = (cand['exit'] == dynjit.FALLBACK and cand['steps'] == spec['total_steps'])
    if case['expect'] in ('hit', 'live'):
        if completed:
            expected = {'aluHit': 1 if case['expect'] == 'hit' else 0,
                        'aluLive': 1 if case['expect'] == 'live' else 0,
                        'aluReject': 0}
            for key in DECISION_KEYS:
                require(cd[key] == expected[key], f'candidate {key} mismatch',
                        case=case['id'], expect=case['expect'], expected=expected[key],
                        actual=cd[key])
            candidate_save = expected_save(case['op'], spec['edge_live'])
            baseline_save = expected_baseline_save(case['op'], spec['edge_live'])
            for key in SAVE_KEYS:
                require(cd[key] == candidate_save[key], f'candidate {key} save mismatch',
                        case=case['id'], expected=candidate_save[key], actual=cd[key])
                require(bd[key] == baseline_save[key], f'baseline {key} save mismatch',
                        case=case['id'], expected=baseline_save[key], actual=bd[key])
        else:
            total = sum(cd[key] for key in DECISION_KEYS)
            require(0 <= total <= 1, 'candidate budget-truncated decision count > 1',
                    case=case['id'], delta=cd)
            for key in DECISION_KEYS:
                require(cd[key] in (0, 1), f'candidate {key} out of range',
                        case=case['id'], actual=cd[key])
            if cand['steps'] == spec['total_steps']:
                candidate_save = expected_save(case['op'], spec['edge_live'])
                baseline_save = expected_baseline_save(case['op'], spec['edge_live'])
                for key in SAVE_KEYS:
                    require(cd[key] == candidate_save[key],
                            f'candidate {key} save mismatch at full prefix',
                            case=case['id'], expected=candidate_save[key], actual=cd[key])
                    require(bd[key] == baseline_save[key],
                            f'baseline {key} save mismatch at full prefix',
                            case=case['id'], expected=baseline_save[key], actual=bd[key])
    else:
        if completed:
            # A producer crossing the page boundary is rejected by the trace
            # decoder before the ALU/Jcc decision point exists. It must remain
            # a cold fallback and may therefore have no rule counter.
            if case['kind'] in ('page', 'lock'):
                require(cd['aluReject'] in (0, 1),
                        'decoder-level reject counter is outside the allowed range',
                        case=case['id'], kind=case['kind'], delta=cd)
            else:
                require(cd['aluReject'] == 1, 'candidate did not count the rejected shape',
                        case=case['id'], kind=case['kind'], delta=cd)
            require(cd['aluHit'] == 0 and cd['aluLive'] == 0,
                    'candidate reported a hit for a rejected shape',
                    case=case['id'], kind=case['kind'], delta=cd)
        else:
            total = sum(cd[key] for key in DECISION_KEYS)
            require(0 <= total <= 1, 'candidate budget-truncated decision count > 1',
                    case=case['id'], delta=cd)


def corpus_record(case):
    return {
        'id': case['id'], 'name': case['name'], 'kind': case['kind'],
        'op': case['op'], 'width': case['width'], 'cc': case['cc'],
        'liveness': case['liveness'], 'dst': case['dst'], 'src': case['src'],
        'imm': case['imm'], 'high_dst': case['high_dst'], 'high_src': case['high_src'],
        'mem_base': case['mem_base'], 'lock': case['lock'],
        'base_va': case['base_va'], 'limit': case['limit'], 'expect': case['expect'],
        'initial_regs': case['initial_regs'], 'initial_rflags': case['initial_rflags'],
        'mem_initial': case['mem_initial'].hex() if case['mem_initial'] is not None else None,
        'fragment': case['fragment'].hex(),
        'jcc_off': case['jcc_off'], 'fall_off': case['fall_off'],
        'taken_off': case['taken_off'], 'taken_live': case['taken_live'],
        'fall_live': case['fall_live'],
    }


def observation_record(case, spec, cand, base):
    def compact(obs):
        row = {key: obs[key] for key in ('regs', 'rip', 'rflags', 'exit', 'steps',
                                         'budget', 'delta')}
        if 'mem' in obs:
            row['mem'] = obs['mem'].hex()
        return row
    return {
        'id': case['id'], 'expect': case['expect'], 'kind': case['kind'],
        'taken': spec['taken'], 'edgeLive': spec['edge_live'],
        'totalSteps': spec['total_steps'], 'ud2': hex(spec['ud2_va']),
        'candidate': compact(cand), 'baseline': compact(base),
    }


# ---------------------------------------------------------------------------
# Replayable failures and bounded minimisation
# ---------------------------------------------------------------------------

def case_from_record(record):
    """Rebuild a runnable case (and its independent spec) from a corpus record."""
    case = dict(record)
    for key in ('fragment', 'mem_initial'):
        if case.get(key) is not None:
            case[key] = bytes.fromhex(case[key])
    case['spec'] = simulate(case)
    return case


def compact_observation(obs):
    return {key: obs[key] for key in ('regs', 'rip', 'rflags', 'exit', 'exitReason',
                                      'steps', 'budget', 'fault', 'smc', 'vector_dirty',
                                      'xmm_bytes_digest', 'ymmh_bytes_digest', 'ram_bytes_digest',
                                      'changed', 'delta')}

def evaluate_case(on_machine, off_machine, case):
    spec = case['spec']
    cand = base = None
    try:
        cand = run_case(on_machine, case)
        base = run_case(off_machine, case)
        check_observation(case, spec, cand, 'candidate')
        check_observation(case, spec, base, 'baseline')
        check_cross(case, spec, cand, base)
        check_counters(case, spec, cand, base)
    except Failure as exc:
        exc.detail.setdefault('case', case['id'])
        exc.detail['caseRecord'] = corpus_record(case)
        exc.detail['candidate'] = None if cand is None else compact_observation(cand)
        exc.detail['baseline'] = None if base is None else compact_observation(base)
        raise
    return cand, base


def replay_record(case, exc, on_machine, off_machine):
    return {
        'mode': 'alu-jcc', 'suite': 'alu-jcc', 'ruleId': RULE_ID, 'case': case['id'],
        'caseRecord': corpus_record(case),
        'inputState': {
            'regs': list(case['initial_regs']), 'rflags': case['initial_rflags'],
            'rip': case['base_va'], 'limit': case['limit'],
            'memory': ({'va': hex(MEM_VA), 'bytes': case['mem_initial'].hex()}
                       if case['mem_initial'] is not None else None),
        },
        'guestBytes': case['fragment'].hex(),
        'candidateBytes': None,
        'referenceTrace': {'states': case['spec']['states'], 'taken': case['spec']['taken'],
                           'totalSteps': case['spec']['total_steps']},
        'observed': dynjit.json_safe(exc.detail),
        'cacheIdentity': {'candidate': on_machine.record(), 'baseline': off_machine.record()},
    }


def minimize_case(on_machine, off_machine, case):
    record = corpus_record(case)

    def suggest(current):
        rflags = current['initial_rflags']
        reduced = 0x202 | (rflags & 1)
        if rflags != reduced:
            yield dict(current, initial_rflags=reduced)
        regs = list(current['initial_regs'])
        keep_dst = current['dst'] if not current['high_dst'] else None
        keep_base = current['mem_base']
        if any(regs[i] and i != keep_dst and i != keep_base for i in range(16)):
            zeroed = [regs[i] if i in (keep_dst, keep_base) else 0 for i in range(16)]
            yield dict(current, initial_regs=zeroed)
        if keep_dst is not None:
            width = current['width']
            mask = (1 << (width * 8)) - 1
            value = regs[keep_dst] & mask
            for simple in (0, 1, 2, 0x7F, 0x80, 0xFF, mask):
                simple &= mask
                if simple != value:
                    changed = list(regs)
                    changed[keep_dst] = (regs[keep_dst] & ~mask) | simple
                    yield dict(current, initial_regs=changed)
        if current['limit'] > 3:
            yield dict(current, limit=3)

    def fails(current):
        try:
            evaluate_case(on_machine, off_machine, case_from_record(current))
            return False
        except Failure:
            return True
        except Exception:
            return False

    if not fails(record):
        return record, 0, False
    best, attempts = dynjit.minimize(record, suggest, fails, max_trials=32)
    return best, attempts, True


def run_randomized(on_machine, off_machine, report, args, seed, count):
    """Run the replayable randomized ALU/Jcc differential on both DLLs."""
    cases = randomized_corpus(seed, count)

    def evaluate(case):
        try:
            evaluate_case(on_machine, off_machine, case)
        except Failure as exc:
            exc.detail.setdefault('case', case['id'])
            exc.detail['caseRecord'] = corpus_record(case)
            exc.detail['randomized'] = {'seed': seed,
                                        'index': report['randomized']['cases'] - 1}
            if not args.no_minimize:
                best, attempts, reproduced = minimize_case(on_machine, off_machine, case)
                exc.detail['minimized'] = best
                exc.detail['minimizationAttempts'] = attempts
                exc.detail['minimizationReproduced'] = reproduced
            exc.detail['replay'] = replay_record(case, exc, on_machine, off_machine)
            raise

    dynjit.execute_randomized(seed, cases, evaluate, report)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--on', type=Path, required=True,
                    help='candidate DLL with incdecJcc+aluJcc+singlePage+ruleStats enabled')
    ap.add_argument('--off', type=Path, required=True,
                    help='baseline DLL with the three rules disabled and ruleStats enabled')
    ap.add_argument('--proof', type=Path, default=None,
                    help='optional unified schema-2 proof manifest (ruleId chrix.dynjit.v2); '
                         'without it the run uses the unproven contract')
    ap.add_argument('--out', type=Path, required=True, help='output report JSON')
    ap.add_argument('--distro', default='Ubuntu-26.04',
                    help='WSL distribution used for the independent objdump decode')
    ap.add_argument('--case', help='run a single corpus case by id (or name)')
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
            ap.error('--out must differ from --on/--off/--proof')
    try:
        random_seed, random_cases = dynjit.random_parameters(args)
    except ValueError as exc:
        ap.error(str(exc))
    report = None
    observations = []
    try:
        proof = load_evidence(args.proof, replay=args.replay_proof)
        report = dynjit.report_header('alu-jcc', RULE_ID, proof)
        report.update({
            'cases': 0, 'negativeCases': 0, 'corpusSha256': None,
            'observationsSha256': None, 'decoded': None, 'counters': None,
            'outcomes': None,
            'randomized': {'seed': random_seed, 'cases': 0, 'failures': 0},
        })
        on_machine, on_info, on_id = load_machine(args.on, 'on', proof)
        off_machine, off_info, off_id = load_machine(args.off, 'off', proof)
        dynjit.attach_dlls(report, on_machine, off_machine)

        if args.replay is not None:
            recorded = dynjit.load_replay(args.replay)
            require(recorded.get('ruleId') == RULE_ID and recorded.get('suite') == 'alu-jcc',
                    'replay record does not belong to the ALU differential', replay=str(args.replay))
            case = case_from_record(recorded['caseRecord'])
            cand, _ = evaluate_case(on_machine, off_machine, case)
            report['replay'] = dynjit.json_safe(recorded)
            report['replayResult'] = {'case': case['id'], 'observation': compact_observation(cand)}
            report['cases'] = 1
            report['hits'] = cand['delta']['aluHit'] + cand['delta']['aluLive']
            report['status'] = 'pass'
            dynjit.write_json(args.out, report)
            print(f"PASS {RULE_ID} replay case={case['id']} hits={report['hits']}")
            return 0

        cases = build_corpus()
        if args.case is not None:
            selected = [c for c in cases if c['id'] == args.case or c['name'] == args.case]
            require(len(selected) == 1, f'--case must match exactly one corpus case: {args.case}',
                    matches=[c['id'] for c in selected])
            cases = selected
        report['cases'] = len(cases)
        report['negativeCases'] = sum(1 for c in cases if c['expect'] == 'reject')
        report['corpusSha256'] = sha(canonical([corpus_record(c) for c in cases]))
        report['decoded'] = decode_check(cases, args.distro)

        totals = {who: {'rule': {key: 0 for key in dynjit.RULE_STAT_KEYS},
                        'incdec': {key: 0 for key in dynjit.REASONS},
                        'dynjit': {key: 0 for key in dynjit.DYNJIT_STAT_KEYS}}
                  for who in ('candidate', 'baseline')}
        outcomes = {'taken': 0, 'fall': 0, 'fallback': 0, 'budget': 0,
                    'dead': 0, 'live': 0, 'mixed': 0,
                    'hits': 0, 'liveHits': 0, 'rejects': 0}
        hits = 0
        for case in cases:
            spec = case['spec']
            try:
                cand, base = evaluate_case(on_machine, off_machine, case)
            except Failure as exc:
                if not args.no_minimize:
                    best, attempts, reproduced = minimize_case(on_machine, off_machine, case)
                    exc.detail['minimized'] = best
                    exc.detail['minimizationAttempts'] = attempts
                    exc.detail['minimizationReproduced'] = reproduced
                    exc.detail['replay'] = replay_record(case, exc, on_machine, off_machine)
                raise
            for who, run in (('candidate', cand), ('baseline', base)):
                for key in dynjit.RULE_STAT_KEYS:
                    totals[who]['rule'][key] += run['delta'][key]
                for key in dynjit.REASONS:
                    totals[who]['incdec'][key] += run['incdec'][key]
                for key in dynjit.DYNJIT_STAT_KEYS:
                    totals[who]['dynjit'][key] += run['dynjit'][key]
            hits += cand['delta']['aluHit'] + cand['delta']['aluLive']
            outcomes['taken' if spec['taken'] else 'fall'] += 1
            outcomes['fallback' if cand['exit'] == dynjit.FALLBACK else 'budget'] += 1
            outcomes['dead' if case['liveness'] == 'dead' else
                     'live' if case['liveness'] == 'live' else 'mixed'] += 1
            outcomes['hits'] += cand['delta']['aluHit']
            outcomes['liveHits'] += cand['delta']['aluLive']
            outcomes['rejects'] += cand['delta']['aluReject']
            observations.append(observation_record(case, spec, cand, base))

        require(hits > 0, 'candidate reported no ALU rule hits')
        report['hits'] = hits
        report['counters'] = totals
        report['outcomes'] = outcomes
        report['observationsSha256'] = sha(canonical(observations))
        if args.case is None:
            run_randomized(on_machine, off_machine, report, args,
                           random_seed, random_cases)
        report['status'] = 'pass'
    except Failure as exc:
        if report is None:
            report = {'schema': dynjit.PROOF_SCHEMA, 'suite': 'alu-jcc', 'ruleId': RULE_ID,
                      'status': 'fail'}
        report['status'] = 'fail'
        report['error'] = str(exc)
        report['failure'] = dynjit.json_safe(exc.detail)
        if isinstance(exc.detail.get('replay'), dict):
            report['replay'] = dynjit.json_safe(exc.detail['replay'])
        if observations:
            report['observationsSha256'] = sha(canonical(observations))
    except Exception as exc:  # keep the report schema even for unexpected errors
        if report is None:
            report = {'schema': dynjit.PROOF_SCHEMA, 'suite': 'alu-jcc', 'ruleId': RULE_ID,
                      'status': 'fail'}
        report['status'] = 'fail'
        report['error'] = f'{type(exc).__name__}: {exc}'
        report['failure'] = {'exception': type(exc).__name__, 'message': str(exc)}
        if observations:
            report['observationsSha256'] = sha(canonical(observations))
    report.setdefault('randomized', {'seed': random_seed, 'cases': 0, 'failures': 0})
    write_json(args.out, report)
    print(f"{report['status'].upper()} {RULE_ID} cases={report.get('cases', 0)}"
          f" hits={report.get('hits', 0)}"
          f" proof={report.get('proof', {}).get('manifestSha256')}"
          + ('' if report['status'] == 'pass' else f" error={report['error']}"))
    return 0 if report['status'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
