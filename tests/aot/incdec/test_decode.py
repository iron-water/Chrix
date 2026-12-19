#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Real unit tests for tests/aot/incdec/decode.py.

Every row uses byte fragments shaped like DynJIT fused host INC/DEC + Jcc
emissions (including the optional MOV register/spill writeback and the
flag-neutral path-A ``lea r12,[r12-N]`` budget adjust).  verify_emissions()
disassembles them in one batch with GNU objdump inside WSL; the fragments are
never executed.

Run: python -B tests/aot/incdec/test_decode.py
"""
import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import decode  # noqa: E402


def make_row(op, width, cc, hex_str, **extra):
    row = {'op': op, 'width': width, 'cc': cc, 'hex': hex_str}
    row.update(extra)
    return row


# Genuine DynJIT-shaped emissions:
#   width 1: host INC/DEC always runs on RDX (dl) then writes back to the
#            pinned guest register (mov r14b/sil,dl) or the RBP spill slot.
#   width 2: same with the 0x66 prefix (dx -> r14w/si or [rbp+0x28]).
#   width 4: pinned guest registers INC/DEC in place (r14d/esi); guest RBP
#            does inc edx; mov edx,edx; mov [rbp+0x28],rdx.
#   width 8: pinned guest registers INC/DEC in place (r14/r15/rsi/rdi); guest
#            RBP does dec rdx; mov [rbp+0x28],rdx.
# Row 15 is the path-A shape: mov writeback followed by the flag-neutral
# ``lea r12,[r12-0x2]`` budget adjust before the Jcc.
VALID_ROWS = [
    make_row('inc', 1, 5, 'fec24188d67500'),          # inc dl; mov r14b,dl; jne
    make_row('dec', 1, 5, 'feca4088d60f8500000000'),  # dec dl; mov sil,dl; jne rel32
    make_row('inc', 1, 4, 'fec28855287400'),          # inc dl; mov [rbp+0x28],dl; je
    make_row('inc', 2, 5, '66ffc2664189d67500'),      # inc dx; mov r14w,dx; jne
    make_row('dec', 2, 9, '66ffca6689d77900'),        # dec dx; mov di,dx; jns
    make_row('inc', 2, 5, '66ffc2668955287500'),      # inc dx; mov [rbp+0x28],dx; jne
    make_row('inc', 4, 5, '41ffc67500'),              # inc r14d; jne
    make_row('dec', 4, 8, 'ffce7800'),                # dec esi; js
    make_row('inc', 4, 5, 'ffc289d2488955287500'),    # inc edx; mov edx,edx; mov [rbp+0x28],rdx; jne
    make_row('inc', 8, 5, '49ffc67500'),              # inc r14; jne
    make_row('dec', 8, 5, '49ffcf7500'),              # dec r15; jne
    make_row('inc', 8, 5, '48ffc67500'),              # inc rsi; jne
    make_row('dec', 8, 5, '48ffcf7500'),              # dec rdi; jne
    make_row('dec', 8, 5, '48ffca488955287500'),      # dec rdx; mov [rbp+0x28],rdx; jne
    make_row('inc', 1, 5, 'fec24188d64d8d6424fe7500'),  # inc dl; mov r14b,dl; lea r12,[r12-0x2]; jne
]


class ValidEmissionTests(unittest.TestCase):
    def test_summary_counts_and_json_serialisable(self):
        snapshot = copy.deepcopy(VALID_ROWS)
        summary = decode.verify_emissions(VALID_ROWS)
        self.assertEqual(VALID_ROWS, snapshot)
        self.assertIs(summary['ok'], True)
        self.assertEqual(summary['distro'], 'Ubuntu-26.04')
        self.assertEqual(summary['rows'], 15)
        self.assertEqual(summary['instructions'], 41)
        self.assertEqual(summary['bytes'],
                         sum(len(bytes.fromhex(r['hex'])) for r in VALID_ROWS))
        self.assertEqual(summary['ops'], {'inc': 9, 'dec': 6})
        self.assertEqual(summary['widths'], {'1': 4, '2': 3, '4': 3, '8': 5})
        self.assertEqual(summary['conditions'], {'4': 1, '5': 12, '8': 1, '9': 1})
        self.assertEqual(summary['inverted'], 0)
        self.assertEqual(summary['writebackRows'], 9)
        self.assertEqual(summary['writebackInstructions'], 11)
        self.assertEqual(summary['writebackMnemonics'], {'lea': 1, 'mov': 10})
        self.assertEqual(summary['registers'], {
            'dl': 4, 'dx': 3, 'edx': 1, 'esi': 1, 'r14': 1, 'r14d': 1,
            'rdi': 1, 'rdx': 1, 'rsi': 1, 'r15': 1,
        })
        self.assertEqual(summary['jcc'], {'je': 1, 'jne': 12, 'jns': 1, 'js': 1})
        self.assertEqual(json.loads(json.dumps(summary)), summary)

    def test_single_objdump_batch_and_command(self):
        real_run = subprocess.run
        with mock.patch.object(decode.subprocess, 'run', wraps=real_run) as run:
            summary = decode.verify_emissions(VALID_ROWS)
        self.assertEqual(run.call_count, 1)
        cmd = run.call_args[0][0]
        self.assertEqual(cmd[0], 'wsl')
        self.assertIn('/usr/bin/objdump', cmd)
        for arg in ('-D', '-b', 'binary', '-mi386:x86-64', '-M', 'intel'):
            self.assertIn(arg, cmd)
        self.assertEqual(summary['rows'], len(VALID_ROWS))

    def test_all_non_cf_conditions(self):
        ccs = (0, 1, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15)
        rows = [make_row('inc', 1, cc, 'fec24188d6' + format(0x70 + cc, '02x') + '00')
                for cc in ccs]
        summary = decode.verify_emissions(rows)
        self.assertEqual(summary['conditions'], {str(cc): 1 for cc in ccs})
        self.assertEqual(sum(summary['jcc'].values()), len(ccs))

    def test_inverted_condition_semantics(self):
        rows = [
            make_row('inc', 1, 4, 'fec24188d67500', inverted=True),          # jne == je ^ 1
            make_row('inc', 1, 4, 'fec24188d60f8500000000', inverted=True),  # rel32 jne
            make_row('inc', 1, 4, 'fec24188d67400', inverted=False),         # explicit direct je
        ]
        summary = decode.verify_emissions(rows)
        self.assertEqual(summary['inverted'], 2)
        self.assertEqual(summary['jcc'], {'je': 1, 'jne': 2})
        self.assertEqual(summary['conditions'], {'4': 3})

    def test_deterministic_repeat(self):
        first = decode.verify_emissions(VALID_ROWS[:4])
        second = decode.verify_emissions(VALID_ROWS[:4])
        self.assertEqual(first, second)

    def test_hex_whitespace_and_tuple_rows(self):
        row = make_row('inc', 1, 5, 'fe c2 41 88 d6 75 00')
        summary = decode.verify_emissions((row,))
        self.assertEqual(summary['rows'], 1)
        self.assertEqual(summary['bytes'], 7)
        self.assertEqual(summary['registers'], {'dl': 1})


class SchemaRejectionTests(unittest.TestCase):
    def test_schema_and_cf_rejections_never_invoke_objdump(self):
        good = make_row('inc', 1, 5, 'fec24188d67500')
        cases = [
            ([], 'empty list'),
            ((), 'empty tuple'),
            ('not-a-list', 'string'),
            ({}, 'dict'),
            ([good, 'x'], 'non-dict row'),
            ([{k: v for k, v in good.items() if k != 'hex'}], 'missing key'),
            ([make_row('add', 1, 5, 'fec24188d67500')], 'bad op'),
            ([make_row(1, 1, 5, 'fec24188d67500')], 'non-string op'),
            ([make_row('inc', 3, 5, 'fec24188d67500')], 'bad width'),
            ([make_row('inc', True, 5, 'fec24188d67500')], 'bool width'),
            ([make_row('inc', 1, 16, 'fec24188d67500')], 'cc too high'),
            ([make_row('inc', 1, -1, 'fec24188d67500')], 'cc negative'),
            ([make_row('inc', 1, '5', 'fec24188d67500')], 'cc string'),
            ([make_row('inc', 1, True, 'fec24188d67500')], 'bool cc'),
            ([make_row('inc', 1, 5, '')], 'empty hex'),
            ([make_row('inc', 1, 5, 'f')], 'odd hex'),
            ([make_row('inc', 1, 5, 'zz')], 'non-hex digits'),
            ([make_row('inc', 1, 5, '0xfec2')], '0x prefix'),
            ([make_row('inc', 1, 5, 123)], 'non-string hex'),
            ([make_row('inc', 1, 5, 'fec24188d67500', inverted='yes')], 'non-bool inverted'),
            ([make_row('inc', 1, 5, 'fec24188d67500', inverted=1)], 'int inverted'),
        ]
        with mock.patch.object(decode.subprocess, 'run',
                               side_effect=AssertionError('objdump must not run')):
            for rows, name in cases:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    decode.verify_emissions(rows)
            for cc in (2, 3, 6, 7):
                with self.subTest(cf_cc=cc), self.assertRaisesRegex(ValueError, 'CF'):
                    decode.verify_emissions([make_row('inc', 1, cc, 'fec24188d67500')])
            with self.assertRaisesRegex(ValueError, 'distro'):
                decode.verify_emissions([good], distro='')


class DecodeRejectionTests(unittest.TestCase):
    def test_op_mismatch(self):
        with self.assertRaisesRegex(ValueError, 'op mismatch'):
            decode.verify_emissions([make_row('dec', 1, 5, 'fec24188d67500')])

    def test_width_mismatch(self):
        with self.assertRaisesRegex(ValueError, 'width mismatch'):
            decode.verify_emissions([make_row('inc', 1, 5, '66ffc27500')])
        with self.assertRaisesRegex(ValueError, 'width mismatch'):
            decode.verify_emissions([make_row('inc', 4, 5, '49ffc67500')])

    def test_high8_rejected(self):
        with self.assertRaisesRegex(ValueError, 'high-8'):
            decode.verify_emissions([make_row('inc', 1, 5, 'fec47500')])  # inc ah; jne
        with self.assertRaisesRegex(ValueError, 'high-8'):
            decode.verify_emissions([make_row('dec', 1, 5, 'fecc7500')])  # dec ah; jne

    def test_memory_incdec_rejected(self):
        with self.assertRaisesRegex(ValueError, 'register'):
            decode.verify_emissions([make_row('inc', 4, 5, 'ff007500')])  # inc [rax]

    def test_flag_clobbering_intermediates_rejected(self):
        with self.assertRaisesRegex(ValueError, 'flag'):
            decode.verify_emissions([make_row('inc', 1, 5, 'fec283c0017500')])  # add eax,1
        with self.assertRaisesRegex(ValueError, 'flag'):
            decode.verify_emissions([make_row('inc', 1, 5, 'fec29f7500')])  # lahf
        with self.assertRaisesRegex(ValueError, 'high-8'):
            decode.verify_emissions([make_row('inc', 1, 5, 'fec20fb6cc7500')])  # movzx ecx,ah

    def test_jcc_mismatch_and_cf_jcc(self):
        with self.assertRaisesRegex(ValueError, 'condition mismatch'):
            decode.verify_emissions([make_row('inc', 1, 4, 'fec24188d67500')])  # je row vs jne
        with self.assertRaisesRegex(ValueError, 'CF'):
            decode.verify_emissions([make_row('inc', 1, 5, 'fec24188d67200')])  # decoded jb
        with self.assertRaisesRegex(ValueError, 'condition mismatch'):
            decode.verify_emissions([make_row('inc', 1, 5, 'fec24188d67500', inverted=True)])

    def test_missing_or_trailing_instructions(self):
        with self.assertRaises(ValueError):
            decode.verify_emissions([make_row('inc', 1, 5, 'fec24188d6')])  # no Jcc
        with self.assertRaises(ValueError):
            decode.verify_emissions([make_row('inc', 1, 5, '7500')])  # Jcc only
        with self.assertRaises(ValueError):
            decode.verify_emissions([make_row('inc', 1, 5, 'fec24188d6750090')])  # trailing nop
        with self.assertRaises(ValueError):
            decode.verify_emissions([make_row('inc', 1, 5, 'fec20f8500')])  # truncated rel32 Jcc

    def test_budget_lea_bounds_and_other_lea_rejected(self):
        valid = [
            make_row('inc', 1, 5, 'fec24188d64d8d6424ff7500'),  # lea r12,[r12-0x1]
            make_row('inc', 1, 5, 'fec24188d64d8d6424807500'),  # lea r12,[r12-0x80] (128 steps)
            make_row('inc', 4, 5, '41ffc64d8d6424fe7500'),      # inc r14d; lea r12,[r12-0x2]; jne
        ]
        summary = decode.verify_emissions(valid)
        self.assertEqual(summary['rows'], 3)
        self.assertEqual(summary['instructions'], 11)
        self.assertEqual(summary['writebackRows'], 3)
        self.assertEqual(summary['writebackInstructions'], 5)
        self.assertEqual(summary['writebackMnemonics'], {'lea': 3, 'mov': 2})

        bad = [
            ('fec24188d64d8d6424027500', 'positive displacement'),  # lea r12,[r12+0x2]
            ('fec24188d6498d4424fe7500', 'wrong destination'),      # lea rax,[r12-0x2]
            ('fec24188d64d8d65fe7500', 'wrong base'),               # lea r12,[r13-0x2]
            ('fec24188d64d8d24247500', 'no displacement'),          # lea r12,[r12]
            ('fec24188d64d8da4247fffffff7500', 'too many steps'),   # lea r12,[r12-0x81]
            ('fec24188d64d8da42400f0ffff7500', 'huge steps'),       # lea r12,[r12-0x1000]
        ]
        for hex_str, name in bad:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'LEA|steps'):
                decode.verify_emissions([make_row('inc', 1, 5, hex_str)])

    def test_bad_row_poisons_batch(self):
        good = make_row('inc', 1, 5, 'fec24188d67500')
        bad = make_row('inc', 1, 5, 'fec47500')
        with self.assertRaisesRegex(ValueError, 'high-8'):
            decode.verify_emissions([good, bad])


if __name__ == '__main__':
    unittest.main(verbosity=2)
