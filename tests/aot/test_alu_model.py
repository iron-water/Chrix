# SPDX-License-Identifier: GPL-2.0-or-later
"""Contract tests for tools/aot/formal/model/alu_jcc.py (rule B arithmetic model).

What is checked here is only the arithmetic model: the guest specification, the
host-side formulation of the same instruction, the two RFLAGS save sequences and
the sixteen branch conditions for 1/2/4/8 bytes of CMP/TEST/ADD/SUB/AND/OR/XOR.
It is *not* a statement about emitted machine code, trace scheduling, page
boundaries or the step budget; those belong to the L2/L3 obligations and are not
claimed by this model.

The obligations are solved with the same pinned Z3 backend the runner uses
(tools/aot/formal/run.py), so the single-assertion / `(check-sat)` contract that
the runner requires is exercised here as well.

Run: python -B tests/aot/test_alu_model.py
"""
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.aot.formal import run
from tools.aot.formal.model import alu_jcc

EMITTER = ROOT / 'tools/aot/aot_dynjit.h'

# Statements of em_save_flags_arith / em_save_flags_logic / em_save_flags_incdec
# that fix the constants this model encodes (whitespace and case folded).
SAVE_PINS = (
    'em_alu_ri(e, 0, 4, hr_rcx, 0xd5);',      # arith: keep SF ZF AF PF CF from lahf
    'em_alu_ri(e, 0, 4, hr_rcx, 0xc4);',      # logic: keep SF ZF PF only
    'em_alu_ri(e, 0, 4, hr_rcx, 0xd4);',      # incdec: keep SF ZF AF PF, preserve CF
    'em_shift_ri(e, 0, 4, hr_rax, 11);',      # seto al -> OF at bit 11
    'em_update_rflags(e, 0x8d5u, hr_rcx);',   # merge into the guest RFLAGS word
)

# Hand-computed x86 results, independent of the host-side formulation in the
# model: they only pin the guest (SDM) half of each obligation.  The logic group
# (test/and/or/xor) has no AF and always clears CF and OF.
KNOWN_ANSWERS = (
    ('add', 1, 0x7f, 0x01,
     {'CF': False, 'OF': True, 'SF': True, 'ZF': False, 'AF': True, 'PF': False}),
    ('add', 1, 0xff, 0x01,
     {'CF': True, 'OF': False, 'SF': False, 'ZF': True, 'AF': True, 'PF': True}),
    ('sub', 1, 0x00, 0x01,
     {'CF': True, 'OF': False, 'SF': True, 'ZF': False, 'AF': True, 'PF': True}),
    ('cmp', 1, 0x80, 0x01,
     {'CF': False, 'OF': True, 'SF': False, 'ZF': False, 'AF': True, 'PF': False}),
    ('test', 1, 0x0f, 0xf0,
     {'CF': False, 'OF': False, 'SF': False, 'ZF': True, 'PF': True}),
    ('sub', 2, 0x7fff, 0xffff,
     {'CF': True, 'OF': True, 'SF': True, 'ZF': False, 'AF': False, 'PF': True}),
    ('add', 4, 0x7fffffff, 0x01,
     {'CF': False, 'OF': True, 'SF': True, 'ZF': False, 'AF': True, 'PF': True}),
    ('add', 8, 0xffffffffffffffff, 0x01,
     {'CF': True, 'OF': False, 'SF': False, 'ZF': True, 'AF': True, 'PF': True}),
    ('and', 1, 0xf0, 0x0f,
     {'CF': False, 'OF': False, 'SF': False, 'ZF': True, 'PF': True}),
    ('and', 2, 0x8000, 0x8000,
     {'CF': False, 'OF': False, 'SF': True, 'ZF': False, 'PF': True}),
    ('or', 1, 0x80, 0x01,
     {'CF': False, 'OF': False, 'SF': True, 'ZF': False, 'PF': True}),
    ('or', 4, 0x80000000, 0x00,
     {'CF': False, 'OF': False, 'SF': True, 'ZF': False, 'PF': True}),
    ('xor', 1, 0x0f, 0x01,
     {'CF': False, 'OF': False, 'SF': False, 'ZF': False, 'PF': False}),
    ('xor', 8, 0xffffffffffffffff, 0xffffffffffffffff,
     {'CF': False, 'OF': False, 'SF': False, 'ZF': True, 'PF': True}),
)


def _bv(value, bits=64):
    return f'(_ bv{value} {bits})'


class AluModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.solve = staticmethod(run.solver_for('python'))
        cls.rows = list(alu_jcc.cases())
        cls.text = {name: text for name, _, text in cls.rows}
        cls.expected = {name: expected for name, expected, _ in cls.rows}
        cls.result = {name: cls.solve(text) for name, _, text in cls.rows}

    def groups(self):
        for op in alu_jcc.OPS:
            for width in alu_jcc.WIDTHS:
                yield op, width, f'{op}{width * 8}'

    def assertion(self, name):
        return self.text[name].rsplit('(assert ', 1)[1].split(')\n(check-sat)')[0]

    def test_inventory_and_names(self):
        self.assertEqual(alu_jcc.OPS, ('cmp', 'test', 'add', 'sub', 'and', 'or', 'xor'))
        self.assertEqual(alu_jcc.WIDTHS, (1, 2, 4, 8))
        self.assertEqual(alu_jcc.CC, ('O', 'NO', 'B', 'AE', 'E', 'NE', 'BE', 'A',
                                      'S', 'NS', 'P', 'NP', 'L', 'GE', 'LE', 'G'))
        names = [name for name, _, _ in self.rows]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(name.isascii() and ' ' not in name and
                            all(c.isalnum() or c == '-' for c in name) for name in names))
        self.assertEqual(len(names), 456)
        self.assertEqual(sorted({e for e in self.expected.values()}), ['sat', 'unsat'])
        self.assertEqual(sum(e == 'unsat' for e in self.expected.values()), 176)
        for op, width, tag in self.groups():
            own = [n for n in names if n.startswith(tag + '-')]
            self.assertEqual(own, [f'{tag}-{kind}' for kind in alu_jcc.kinds(op)],
                             f'{tag}: case list drifted')
            for kind in alu_jcc.PROOF_KINDS:
                self.assertIn(kind, alu_jcc.kinds(op), tag)
            self.assertEqual(len(own), 18 if op in alu_jcc.LOGIC else 14, tag)

    def test_every_obligation_matches_its_expected_result(self):
        for name, expected, _ in self.rows:
            with self.subTest(name):
                self.assertIn(self.result[name], ('sat', 'unsat'))
                self.assertEqual(self.result[name], expected)

    def test_each_obligation_is_one_self_contained_qf_bv_formula(self):
        for name, _, text in self.rows:
            with self.subTest(name):
                self.assertTrue(text.startswith('(set-logic QF_BV)\n'))
                self.assertEqual(text.count('(assert '), 1)
                self.assertEqual(text.count('(check-sat)'), 1)
                self.assertTrue(text.endswith('(check-sat)\n'))
                self.assertEqual(text.count('(set-logic'), 1)

    def test_live_edges_actually_constrain_the_branch(self):
        for op, width, tag in self.groups():
            with self.subTest(tag):
                taken = self.text[f'{tag}-live-taken']
                fall = self.text[f'{tag}-live-fall']
                self.assertEqual(self.assertion(f'{tag}-live-taken'),
                                 '(and taken (not sameFlags))')
                self.assertEqual(self.assertion(f'{tag}-live-fall'),
                                 '(and (not taken) (not sameFlags))')
                self.assertNotEqual(taken, fall)
                # `taken` is the architectural condition selected by the free 4-bit
                # selector, so the obligation ranges over all sixteen conditions:
                # fifteen comparisons plus the final default branch.
                self.assertEqual(taken.count('(= cc #x'), 15)
                self.assertIn('(declare-const cc (_ BitVec 4))', taken)
                self.assertIn('(define-fun taken () Bool (ite (= cc #x0) gOF', taken)
                self.assertIn('(= cc #xe) (or gZF (distinct gSF gOF)) '
                              '(and (not gZF) (= gSF gOF))', taken)
                self.assertEqual(self.expected[f'{tag}-live-taken'], 'unsat')
                self.assertEqual(self.expected[f'{tag}-live-fall'], 'unsat')

    def test_dead_branch_compares_all_sixteen_conditions(self):
        for op, width, tag in self.groups():
            with self.subTest(tag):
                text = self.text[f'{tag}-dead-branch']
                self.assertEqual(text.count('(define-fun diff_'), 16)
                for cc in alu_jcc.CC:
                    self.assertIn(f'(define-fun diff_{cc} () Bool', text)
                    self.assertIn(f'diff_{cc}', self.assertion(f'{tag}-dead-branch'))
                self.assertIn('hCF', text)
                self.assertIn('hOF', text)
                # The destination is part of the dead-branch obligation exactly when
                # the producer writes one.
                if op in alu_jcc.WRITES:
                    self.assertTrue(self.assertion(f'{tag}-dead-branch').endswith('dstDiff)'))
                else:
                    self.assertFalse(self.assertion(f'{tag}-dead-branch').endswith('dstDiff)'))
                self.assertNotIn('saved', self.assertion(f'{tag}-dead-branch'))
                self.assertNotIn('sameFlags', self.assertion(f'{tag}-dead-branch'))

    def test_cold_exit_materialises_flags_and_destination(self):
        for op, width, tag in self.groups():
            with self.subTest(tag):
                self.assertEqual(self.expected[f'{tag}-cold-exit'], 'unsat')
                if op in alu_jcc.WRITES:
                    self.assertEqual(self.assertion(f'{tag}-cold-exit'),
                                     '(or (not sameFlags) dstDiff)')
                else:
                    self.assertEqual(self.assertion(f'{tag}-cold-exit'), '(not sameFlags)')

    def test_unreachable_conditions_are_marked_not_counted_as_edges(self):
        for op in alu_jcc.OPS:
            never, always = alu_jcc.constant_conditions(op)
            if op in alu_jcc.ARITH:
                self.assertEqual((never, always), ((), ()), op)
            else:
                self.assertEqual(never, ('O', 'B'), op)
                self.assertEqual(always, ('NO', 'AE'), op)
        for op, width, tag in self.groups():
            with self.subTest(tag):
                kinds = alu_jcc.kinds(op)
                if op in alu_jcc.ARITH:
                    self.assertFalse([k for k in kinds if k.startswith('unreachable-')], tag)
                    continue
                for cc in ('O', 'B'):
                    name = f'{tag}-unreachable-taken-{cc}'
                    self.assertIn(f'unreachable-taken-{cc}', kinds)
                    self.assertEqual(self.expected[name], 'unsat')
                    self.assertEqual(self.result[name], 'unsat')
                    self.assertEqual(self.assertion(name), {'O': 'gOF', 'B': 'gCF'}[cc])
                for cc in ('NO', 'AE'):
                    name = f'{tag}-unreachable-fall-{cc}'
                    self.assertIn(f'unreachable-fall-{cc}', kinds)
                    self.assertEqual(self.expected[name], 'unsat')
                    self.assertEqual(self.result[name], 'unsat')
                    self.assertEqual(self.assertion(name),
                                     '(not (not %s))' % {'NO': 'gOF', 'AE': 'gCF'}[cc])
                # The reachability witnesses still hold: the selector can go both ways.
                self.assertEqual(self.result[f'{tag}-reach-taken'], 'sat')
                self.assertEqual(self.result[f'{tag}-reach-fall'], 'sat')

    def test_reachability_witnesses_are_satisfiable(self):
        for op, width, tag in self.groups():
            with self.subTest(tag):
                self.assertEqual(self.assertion(f'{tag}-reach-taken'), 'taken')
                self.assertEqual(self.assertion(f'{tag}-reach-fall'), '(not taken)')
                self.assertEqual(self.result[f'{tag}-reach-taken'], 'sat')
                self.assertEqual(self.result[f'{tag}-reach-fall'], 'sat')
                self.assertEqual(self.result[f'{tag}-witness-flags-change'], 'sat')

    def test_af_is_excluded_for_the_logic_group_only(self):
        self.assertEqual(alu_jcc.FLAG_MASK, 0x8D5)
        self.assertEqual(alu_jcc.FLAG_MASK & alu_jcc.AF_BIT, alu_jcc.AF_BIT)
        self.assertEqual(alu_jcc.LOGIC_MASK, 0x8C5)
        self.assertEqual(alu_jcc.LOGIC_MASK & alu_jcc.AF_BIT, 0)
        self.assertEqual(alu_jcc.INCDEC_MASK, 0x8D4)
        self.assertEqual(alu_jcc.LOGIC, ('test', 'and', 'or', 'xor'))
        self.assertEqual(alu_jcc.ARITH, ('cmp', 'add', 'sub'))
        for op, width, tag in self.groups():
            with self.subTest(tag):
                text = self.text[f'{tag}-live-taken']
                if op in alu_jcc.LOGIC:
                    # Both AFs are free Bools and neither comparison touches bit 4.
                    self.assertIn('(define-fun gAF () Bool guestAF)', text)
                    self.assertIn('(define-fun hAF () Bool hostAF)', text)
                    self.assertIn('(bvand saved (_ bv2245 64))', text)
                    self.assertNotIn('(bvand saved (_ bv2261 64))', text)
                    self.assertIn(f'{tag}-mut-af-required', self.expected)
                    self.assertEqual(self.result[f'{tag}-mut-af-required'], 'sat')
                else:
                    self.assertNotIn('(define-fun gAF () Bool guestAF)', text)
                    self.assertIn('(bvand saved (_ bv2261 64))', text)
                    self.assertNotIn(f'{tag}-mut-af-required', self.expected)

    def test_no_obligation_relates_a_definition_to_itself(self):
        for op, width, tag in self.groups():
            with self.subTest(tag):
                text = self.text[f'{tag}-dead-branch']
                lines = {line.split()[1]: line for line in text.splitlines()
                         if line.startswith('(define-fun ')}
                # The saved side is built from the host hardware flags only ...
                for name in ('wordArith', 'wordLogic', 'wordIncdec', 'savedArith',
                             'savedLogic', 'savedIncdec', 'saved'):
                    body = lines[name]
                    for flag in ('gCF', 'gOF', 'gSF', 'gZF', 'gPF', 'gAF', 'wordGuest',
                                 'guestFlags'):
                        self.assertNotIn(flag, body, f'{tag} {name} reads {flag}')
                # ... and the guest side from the architectural definitions only.
                for name in ('wordGuest', 'guestFlags'):
                    body = lines[name]
                    for flag in ('hCF', 'hOF', 'hSF', 'hZF', 'hPF', 'hAF', 'wordArith',
                                 'wordLogic', 'saved'):
                        self.assertNotIn(flag, body, f'{tag} {name} reads {flag}')
                guest = lines['g']
                host = lines['h']
                self.assertNotEqual(guest, host)
                self.assertTrue('bvneg' in host or 'bvor' in host or 'bvnot' in host, host)
                self.assertNotIn('bvneg', guest)
                self.assertIn('(define-fun gPF () Bool (not (xor', text)
                self.assertIn('(define-fun hPF () Bool (= (bvand (bvlshr #x9669', text)

    def test_destination_rules(self):
        for op, width, tag in self.groups():
            with self.subTest(tag):
                text = self.text[f'{tag}-dead-branch']
                if op in alu_jcc.WRITES:
                    self.assertIn('(define-fun dstDiff () Bool (distinct guestDst hostDst))', text)
                    self.assertNotIn('(define-fun guestDst () (_ BitVec 64) r)', text)
                else:
                    self.assertIn('(define-fun guestDst () (_ BitVec 64) r)', text)
                    self.assertIn('(define-fun hostDst () (_ BitVec 64) r)', text)
                    self.assertNotIn('dstDiff', self.assertion(f'{tag}-dead-branch'))
                    self.assertEqual(self.result[f'{tag}-mut-producer-writes-dst'], 'sat')
                if op in ('add', 'sub', 'and', 'or', 'xor'):
                    self.assertEqual(self.result[f'{tag}-mut-dst-width'], 'sat')
        # The 32-bit write zero-extends, the 8/16-bit writes keep the upper bits.
        self.assertIn('(define-fun guestDst () (_ BitVec 64) ((_ zero_extend 32) g))',
                      self.text['add32-dead-branch'])
        self.assertIn('(define-fun guestDst () (_ BitVec 64) (concat ((_ extract 63 8) r) g))',
                      self.text['add8-dead-branch'])
        self.assertIn('(define-fun guestDst () (_ BitVec 64) (concat ((_ extract 63 16) r) g))',
                      self.text['add16-dead-branch'])
        self.assertIn('(define-fun guestDst () (_ BitVec 64) g)', self.text['add64-dead-branch'])

    def test_logic_operations_clear_carry_and_overflow(self):
        for op, width, tag in self.groups():
            with self.subTest(tag):
                text = self.text[f'{tag}-dead-branch']
                if op in alu_jcc.LOGIC:
                    self.assertIn('(define-fun gCF () Bool false)', text)
                    self.assertIn('(define-fun hCF () Bool false)', text)
                    self.assertIn('(define-fun gOF () Bool false)', text)
                    self.assertIn('(define-fun hOF () Bool false)', text)
                    self.assertEqual(self.result[f'{tag}-mut-of-not-cleared'], 'sat')
                elif op == 'add':
                    self.assertIn('(define-fun hCF () Bool (bvult h x))', text)
                    self.assertIn('(define-fun gCF () Bool (= ((_ extract', text)
                else:
                    self.assertIn('(define-fun hCF () Bool (bvult x y))', text)
                    self.assertIn('(define-fun gCF () Bool (= ((_ extract', text)

    def test_deliberate_mistakes_are_sat(self):
        mutants = [name for name in self.expected if '-mut-' in name]
        self.assertEqual(len(mutants), 196)
        for name in mutants:
            with self.subTest(name):
                self.assertEqual(self.expected[name], 'sat')
                self.assertEqual(self.result[name], 'sat')
        for op, width, tag in self.groups():
            kinds = alu_jcc.kinds(op)
            for required in ('mut-incdec-save', 'mut-wrong-parity', 'mut-branch-stale',
                             'mut-no-save'):
                self.assertIn(required, kinds, tag)
            if op in alu_jcc.ARITH:
                self.assertIn('mut-logic-save', kinds)
                self.assertIn('mut-wrong-of', kinds)
            else:
                self.assertIn('mut-of-not-cleared', kinds)
                self.assertIn('mut-af-required', kinds)

    def test_generation_is_deterministic(self):
        again = list(alu_jcc.cases())
        self.assertEqual([n for n, _, _ in again], [n for n, _, _ in self.rows])
        for (name, _, text), (_, _, other) in zip(self.rows, again):
            self.assertEqual(hashlib.sha256(text.encode()).hexdigest(),
                             hashlib.sha256(other.encode()).hexdigest(), name)
        digests = {hashlib.sha256(text.encode()).hexdigest() for _, _, text in self.rows}
        self.assertEqual(len(digests), len(self.rows))
        for op, width, tag in self.groups():
            self.assertEqual(list(alu_jcc.obligations(op, width)),
                             [row for row in self.rows if row[0].startswith(tag + '-')])

    def test_unsupported_arguments_are_rejected(self):
        for op, width in (('adc', 4), ('CMP', 4), ('nand', 8), ('add', 3), ('add', 16),
                          ('test', 0)):
            with self.subTest(f'{op}{width}'):
                with self.assertRaises(ValueError):
                    list(alu_jcc.obligations(op, width))
        with self.assertRaises(ValueError):
            alu_jcc.kinds('adc')
        with self.assertRaises(ValueError):
            alu_jcc.constant_conditions('adc')

    def test_guest_flags_match_hand_computed_x86_results(self):
        for op, width, x, y, expected in KNOWN_ANSWERS:
            with self.subTest(f'{op}{width * 8}:{x:#x},{y:#x}'):
                prelude = self.text[f'{op}{width * 8}-dead-branch'].rsplit('(assert', 1)[0]
                wanted = ' '.join(f'(= g{name} {"true" if value else "false"})'
                                  for name, value in expected.items())
                probe = (prelude + f'(assert (not (=> (and (= r {_bv(x)}) (= s {_bv(y)})) '
                         f'(and {wanted}))))\n(check-sat)\n')
                self.assertEqual(self.solve(probe), 'unsat', f'{op}{width * 8} {x:#x},{y:#x}')

    def test_model_constants_match_the_emitter_source(self):
        source = ' '.join(EMITTER.read_text(encoding='utf-8').split()).lower()
        for statement in SAVE_PINS:
            with self.subTest(statement):
                self.assertIn(statement, source,
                              f'{EMITTER} no longer matches the save model in alu_jcc.py')

    def test_rule_is_pinned_in_the_unified_formal_runner(self):
        data = run.load_rules(run.RULES)
        rule, = [entry for entry in data['rules'] if entry['id'] == 'x64.alu-reg.jcc.v1']
        self.assertEqual(run.RULE, 'chrix.dynjit.v2')
        self.assertEqual(run.RULE_IDS[1], 'x64.alu-reg.jcc.v1')
        self.assertEqual(rule['operations'], list(alu_jcc.OPS))
        self.assertEqual(rule['widths'], list(alu_jcc.WIDTHS))
        self.assertEqual(rule['proofFile'], 'model/alu_jcc.py')
        self.assertEqual(rule['proofSha256'],
                         run.sha((ROOT / 'tools/aot/formal/model/alu_jcc.py').read_bytes()))
        rows = [[name, expected] for name, expected, _ in self.rows]
        self.assertEqual(rule['cases'], len(rows))
        self.assertEqual(rule['proofs'], sum(1 for _, expected in rows if expected == 'unsat'))
        self.assertEqual(rule['casesSha256'], run.sha(run.canonical(rows)))
        planned = [[name, expected] for rule_id, name, expected, _ in run.cases(data)
                   if rule_id == 'x64.alu-reg.jcc.v1']
        self.assertEqual(planned, rows)
        guards = [text for texts in rule['sourceGuards'].values() for text in texts]
        self.assertTrue(any('CHRIX_ALU_JCC' in text for text in guards), guards)


if __name__ == '__main__':
    unittest.main()
