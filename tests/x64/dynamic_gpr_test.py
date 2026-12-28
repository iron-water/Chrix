#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the dynamic GPR slot on Windows x64 with a --rule-stats DynJIT DLL.

python -B tests/x64/dynamic_gpr_test.py --dll on.dll [--baseline off.dll]
The optional baseline uses the same rules and CHRIX_DYNAMIC_GPR=0. A DLL
with --proof manifest.json must retain the original mapping even by default.
"""
import argparse
import ctypes as C
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aot' / 'incdec'))
import dynjit as dj


UD2 = bytes.fromhex('0f 0b')
END_BR = bytes.fromhex('f3 0f 1e fa')
MASK = (1 << 64) - 1


def invert(reg):
    return bytes((0x49, 0xf7, 0xd0 + (reg & 7)))  # not r8..r15


def template(machine, body):
    page = C.create_string_buffer((body + UD2).ljust(dj.PAGE, b'\xcc'), dj.PAGE)
    buf, used = (dj.U64 * 8192)(), dj.U32()
    dj.require(machine.compile(page, 0, 0, buf, C.sizeof(buf), C.byref(used)) == 1,
               'template compilation failed', guest=body.hex())
    # JitTplHdr followed by JitTplEntry[], JitTplReloc[], then host code.
    size, length, _, entries, relocs = struct.unpack_from('<IIIHH', buf)
    pos = 112 + entries * 8 + relocs * 12
    dj.require(size == used.value and pos + length <= size and entries == 1,
               'invalid one-block template')
    code = bytes(buf)[pos:pos + length]
    dj.require(code.startswith(END_BR), 'missing block entry')
    return code[len(END_BR):]


def check_emission(machine, enabled):
    # Compare actual instructions, including load and writeback. A no-op
    # implementation cannot satisfy the enabled cases by producing correct GPRs.
    for g in range(8, 16):
        slot = bytes((g * 8,))
        load, store = b'\x4c\x8b\x45' + slot, b'\x4c\x89\x45' + slot
        plain = b'\x48\x8b\x55' + slot + b'\x48\xf7\xd2\x48\x89\x55' + slot
        body = invert(g) * 3
        expected = load + invert(8) * 3 + store if enabled else plain * 3
        code = template(machine, body)
        dj.require(code.startswith(expected), 'wrong slot or commit', reg=g,
                   actual=code[:len(expected)].hex(), expected=expected.hex())
        dj.require(template(machine, invert(g)).startswith(plain), 'single use promoted', reg=g)
    # Already folded into a single memory instruction each, with no net gain.
    folded = template(machine, bytes.fromhex('49 83 c4 01') * 4)
    dj.require(folded.startswith(bytes.fromhex('48 83 45 60 01')), 'folded add promoted')
    if enabled:
        mixed = template(machine, invert(8) + invert(15) * 3 + invert(8))
        dj.require(mixed.startswith(bytes.fromhex('4c 8b 45 78')), 'hotter R15 lost to R8')
        reads = template(machine, bytes.fromhex('4c 01 c8') * 3)
        dj.require(reads.startswith(bytes.fromhex('4c 8b 45 48')) and b'\x4c\x89\x45\x48' not in reads,
                   'read-only R9 needs one load and no spill')
        defs = template(machine, bytes.fromhex('45 31 ed 41 83 c5 01 41 d1 e5'))
        dj.require(defs.startswith(bytes.fromhex('45 31 c0')), 'xor definition reloaded R13')


def exercise(machine):
    results = {}
    machine.map(0x20, 5, 0xd7)  # writable alias of the executable page at 0x4000

    def check(name, body, initial, updates, steps, flags=0x203, *, pc=0x4000,
              limit=32, rc=dj.FALLBACK, offset=None):
        machine.put(pc, body + UD2, invalidate=True)
        state = machine.state(pc, cf=1, limit=limit)
        for reg, value in initial.items():
            state.r[reg] = value
        regs = list(state.r)
        for reg, value in updates.items():
            regs[reg] = value
        before = bytes(machine.ram)
        obs = dj.observe(machine, machine.run(state), before)
        expected = dict(regs=regs, exit=rc, steps=steps, budget=1024 - steps, rflags=flags,
                        rip=pc + (len(body) if offset is None else offset), vector_dirty=0,
                        xmm_bytes_digest=dj.INITIAL_XMM_SHA, ymmh_bytes_digest=dj.INITIAL_YMMH_SHA)
        for key, value in expected.items():
            dj.require(obs[key] == value, name, field=key, expected=value, actual=obs[key])
        if rc == dj.FAULT:
            dj.require(obs['fault'] == dict(pc=pc + offset, va=0x6000, access=0, misaligned=0),
                       name, fault=obs['fault'])
        if rc == dj.SMC:
            data = bytearray(before)
            struct.pack_into('<Q', data, 0x5800, regs[12])
            dj.require(obs['smc'] == dict(count=1, frame=0x5000) and machine.ram == data, name)
        else:
            dj.require(not obs['changed'] and obs['smc']['count'] == 0, name, changed=obs['changed'])
        results[name] = obs

    for g in range(8, 16):
        x = 0xfedcba9876543210 + g
        check(f'r{g}', invert(g) * 3, {g: x}, {g: x ^ MASK}, 3)
    check('competition', invert(8) + invert(15) * 3 + invert(8), {8: 11, 15: 7}, {15: MASK ^ 7}, 5)
    check('read-only', bytes.fromhex('4c 01 c8') * 3, {0: 1, 9: 2}, {0: 7}, 3, 0x202)
    # Zero definition, 32-bit ALU and shift followed by a live 64-bit NEG.
    check('definition', bytes.fromhex('45 31 ed 41 83 c5 01 41 d1 e5 49 f7 dd'),
          {13: MASK}, {13: MASK - 1}, 4, 0x293)
    # mov r10d,r10d must clear the high half. INC preserves incoming carry.
    check('partial', bytes.fromhex('45 89 d2 41 ff c2 41 b2 34 b4 7a'),
          {10: MASK}, {10: 0x34, 0: 0x7a00}, 4, 0x257)
    # Dirty R15 as source for another memory-backed GPR, then as destination.
    check('aliases', bytes.fromhex('4d 89 f9 4d 01 cf 4d 31 f6 4d 89 fe 4d 01 f7'),
          {15: 3}, {9: 3, 14: 6, 15: 12}, 5, 0x206)
    # The unpinned R9 destination reads the dirty R12 through em_get_gr.
    check('dirty-source', bytes.fromhex('49 c7 c4 02 00 00 00 49 f7 d4 4d 01 e1 4d 85 e4'),
          {9: 3}, {9: 0, 12: MASK - 2}, 4, 0x282)
    prefix = invert(12) * 3
    # ADC consumes incoming carry outside the island and updates the slot in memory.
    check('two-islands', prefix + bytes.fromhex('49 83 d4 00') + prefix,
          {12: 0}, {12: MASK}, 7, 0x257)
    check('live-jcc', prefix + bytes.fromhex('49 83 fc 01 74 02') + UD2,
          {12: MASK - 1}, {12: 1}, 5, 0x246)
    check('deferred-flags', prefix + bytes.fromhex('49 83 fc 01 41 b9 00 00 00 00 75 02') + UD2,
          {12: MASK - 1}, {12: 1, 9: 0}, 6, 0x246, offset=len(prefix) + 12)
    for limit, offset in ((3, 9), (4, 12), (5, 16)):
        check(f'poll-{limit}', prefix + bytes.fromhex('49 ff c4 74 02') + UD2,
              {12: 0}, {12: MASK if limit == 3 else 0}, limit, 0x203 if limit == 3 else 0x257,
              limit=limit, rc=dj.BUDGET, offset=offset)
    check('fault', prefix + bytes.fromhex('49 8b 1c 24'), {12: MASK ^ 0x6000}, {12: 0x6000},
          3, rc=dj.FAULT, offset=len(prefix))
    check('helper-div-zero', prefix + bytes.fromhex('66 41 f7 f4'), {12: MASK}, {12: 0},
          3, rc=dj.EXIT_DE, offset=len(prefix))
    check('cross-instruction', prefix + invert(12), {12: 19}, {}, 4, pc=0x5000 - len(prefix) - 1)
    check('page-fallthrough', prefix, {12: 19}, {12: MASK ^ 19}, 3, pc=0x5000 - len(prefix))
    check('smc', prefix + bytes.fromhex('4c 89 20'), {0: 0x20800, 12: 42}, {12: MASK ^ 42}, 4, rc=dj.SMC)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dll', required=True, type=Path)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--proof', type=Path)
    args = parser.parse_args()
    proof = dj.load_proof(args.proof) if args.proof else None
    candidate = dj.Machine(args.dll, proof)
    check_emission(candidate, enabled=not candidate.solver)
    results = exercise(candidate)
    if args.baseline:
        baseline = dj.Machine(args.baseline, proof, expect=candidate.flags)
        check_emission(baseline, enabled=False)
        dj.require(exercise(baseline) == results, 'baseline observations differ')
    print(f'PASS dynamic GPR emission and {len(results)} runtime cases')


if __name__ == '__main__':
    main()
