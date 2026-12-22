# SPDX-License-Identifier: GPL-2.0-or-later
"""Contract tests for tools/aot/formal/model/single_page.py and lifecycle.py.

The two modules cover stage-4 single-page memory obligations (widths 1/2/4/8/16,
permissions, frame/generation identity, DMA/write epochs, SMC, fault PC,
boundaries and mutation counterexamples) and the chapter-13 W^X publication plus
workspace/branch/lease/revocation/retirement/rollback finite state machines.

Every row is (name, expected, smt2_text) with one assertion, one check-sat and
(set-logic QF_BV).  The obligations are solved with the same pinned Z3 backend
the runner uses (tools/aot/formal/run.py), so the single-assertion contract is
exercised here as well.

Run: python -B tests/aot/test_boundary_models.py
"""
import hashlib
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.aot.formal import run
from tools.aot.formal.model import lifecycle, single_page

NAME_RE = re.compile(r'^[a-z0-9][a-z0-9-]*$')
MEMORY = ROOT / 'native/g2/managed/Memory.cs'
DYNJIT = ROOT / 'tools/aot/aot_dynjit.h'
BRANCHING = ROOT / 'product/Branching.cs'
WORKSPACE = ROOT / 'product/Workspace.cs'

MEMORY_PINS = (
    'ulong need=access switch{Access.Read=>0x52UL,Access.Write=>0xd4UL,_=>0x58UL};',
    'if(shift!=12||(e&need)!=need||(e&6)==4||'
    '(!Ram.Page(p)&&!(p==Ram.Zero&&access!=Access.Write)))break;',
    'if((int)(va&4095)+n<=4096){',
    'if((va&4095)<=4094){',
    'if((va&4095)<=4092){',
    'if((va&4095)<=4088){',
    'if((va&4095)<=4080){',
    'if(touchedCode||IsSmp||Volatile.Read(ref arm64)!=null){Interlocked.Increment(ref DmaWriteEpoch);'
    'if(Origin!=IntPtr.Zero)g3_note_dma_write();}',
    'Interlocked.Increment(ref SharedFrameGen[pg]);',
    'Interlocked.Increment(ref GlobalSmcEpoch);',
    'if(RamOrigin!=IntPtr.Zero&&(Volatile.Read(ref isCodeFrame[pg>>6])'
    '&(1L<<(int)(pg&63)))==0){WriteTag[idx]=key;WriteFrame[idx]=f;}',
    'if(!TryTranslateWrite(va,out ulong p1)||'
    '!TryTranslateWrite((va|4095UL)+1,out ulong p2))return 2;',
    'return Modified(p)?1:0;',
)

DYNJIT_PINS = (
    '#define DYN_PAGE_NOACCESS 0x01u',
    '#define DYN_PAGE_READWRITE 0x04u',
    '#define DYN_PAGE_EXECUTE_READ 0x20u',
    'if (r && prot == DYN_PAGE_EXECUTE_READ && g_dyn_flush_icache)',
    'r = g_dyn_flush_icache((void *)(intptr_t)-1, addr, sz);',
    'if (!dyn_vprotect(ds->base + p0, p1 - p0, DYN_PAGE_EXECUTE_READ, &oldp)) return 0;',
)

BRANCH_PINS = (
    'throw new InvalidDataException("snapshot disk digest mismatch");',
    'throw new InvalidDataException("staged rollback disk digest mismatch");',
)

WORKSPACE_PINS = (
    'internal static FileStream AcquireLease(string name)=>Lock(name);',
)


def _body(text, name):
    prefix = f'(define-fun {name} () '
    line = next(line for line in text.splitlines() if line.startswith(prefix))
    return line[len(prefix):]


class BoundaryModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.solve = staticmethod(run.solver_for('python'))
        cls.rows = []
        cls.text = {}
        cls.expected = {}
        for module_name, module in (('single_page', single_page), ('lifecycle', lifecycle)):
            for name, expected, text in module.cases():
                cls.rows.append((module_name, name, expected, text))
                cls.text[name] = text
                cls.expected[name] = expected
        cls.result = {name: cls.solve(text) for _, name, _, text in cls.rows}

    def test_interface_and_inventory(self):
        for module in (single_page, lifecycle):
            rows = list(module.cases())
            self.assertGreater(len(rows), 0)
            names = []
            for row in rows:
                self.assertIsInstance(row, tuple)
                self.assertEqual(len(row), 3)
                name, expected, text = row
                self.assertIsInstance(name, str)
                self.assertIsInstance(expected, str)
                self.assertIsInstance(text, str)
                self.assertRegex(name, NAME_RE)
                self.assertTrue(name.isascii())
                self.assertLessEqual(len(name), 64)
                self.assertIn(expected, ('sat', 'unsat'))
                names.append(name)
            self.assertEqual(len(names), len(set(names)))
            self.assertIn('sat', [self.expected[n] for n in names])
            self.assertIn('unsat', [self.expected[n] for n in names])
        all_names = [name for _, name, _, _ in self.rows]
        self.assertEqual(len(all_names), len(set(all_names)))
        self.assertEqual(single_page.WIDTHS, (1, 2, 4, 8, 16))
        self.assertEqual(
            (lifecycle.DYN_PAGE_NOACCESS, lifecycle.DYN_PAGE_READWRITE,
             lifecycle.DYN_PAGE_EXECUTE_READ), (0x01, 0x04, 0x20))

    def test_single_page_inventory_and_width_boundaries(self):
        names = {name for module, name, _, _ in self.rows if module == 'single_page'}
        self.assertEqual(len(names), 70)
        self.assertEqual(sum(n.startswith('sp-w') for n in names), 24)
        for tag, count in (('sp-perm-', 15), ('sp-frame-', 6), ('sp-gen-', 3),
                           ('sp-dma-', 8), ('sp-smc-', 7), ('sp-fault-', 7)):
            self.assertEqual(sum(n.startswith(tag) for n in names), count, tag)
        for width in single_page.WIDTHS:
            tag = f'sp-w{width}'
            self.assertEqual(self.expected[f'{tag}-guard-eq'], 'unsat')
            self.assertEqual(self.expected[f'{tag}-addr-span'], 'unsat')
            self.assertEqual(self.expected[f'{tag}-tail-ok'], 'sat')
            if width == 1:
                self.assertEqual(self.expected[f'{tag}-mut-reject-tail'], 'sat')
            else:
                self.assertEqual(self.expected[f'{tag}-tail-cross'], 'sat')
                self.assertEqual(self.expected[f'{tag}-mut-off-by-one'], 'sat')

    def test_single_page_coverage_groups(self):
        unsat = (
            'sp-perm-read-eq', 'sp-perm-write-eq', 'sp-perm-exec-eq',
            'sp-perm-zero-eq', 'sp-perm-zero-write-fault',
            'sp-frame-key-eq', 'sp-gen-increment-no-hit', 'sp-gen-wrap-distinct',
            'sp-dma-code-invalidate', 'sp-dma-noncode-quiet', 'sp-dma-noncode-smp',
            'sp-dma-write-epoch-observed', 'sp-dma-range-cross-end',
            'sp-smc-outcome-eq', 'sp-smc-invalidation', 'sp-smc-noncode-ok',
            'sp-smc-resume-next', 'sp-fault-resume-cur', 'sp-fault-vs-smc-pc',
            'sp-fault-cross-atomic-eq', 'sp-fault-cross-atomic',
        )
        for name in unsat:
            self.assertEqual(self.expected[name], 'unsat', name)
        sat = (
            'sp-perm-read-witness', 'sp-perm-write-witness', 'sp-perm-exec-witness',
            'sp-perm-zero-read-ok', 'sp-frame-witness-same', 'sp-smc-code-write',
            'sp-fault-cross-both-ok',
        )
        for name in sat:
            self.assertEqual(self.expected[name], 'sat', name)
        for text in (self.text['sp-perm-read-eq'], self.text['sp-perm-write-eq'],
                     self.text['sp-perm-exec-eq']):
            for literal in ('(_ bv82 64)', '(_ bv212 64)', '(_ bv88 64)',
                            '(_ bv6 64)', '(_ bv4 64)'):
                self.assertIn(literal, text)

    def test_lifecycle_inventory_and_fsm_coverage(self):
        names = {name for module, name, _, _ in self.rows if module == 'lifecycle'}
        self.assertEqual(len(names), 55)
        self.assertEqual(sum(n.startswith('wx-') for n in names), 20)
        self.assertEqual(sum(n.startswith('ws-') for n in names), 23)
        self.assertEqual(sum(n.startswith('br-') for n in names), 12)
        required = (
            'wx-publish-needs-ready', 'wx-flush-only-dirty', 'wx-rx-no-write',
            'wx-fault-enter-unpublished', 'wx-chain-publish', 'wx-chain-reopen',
            'ws-lease-set-eq', 'ws-revoke-only-leased', 'ws-retire-only-failed',
            'ws-released-handle-dead', 'ws-failed-handle-dead',
            'ws-revoked-caps-dead', 'ws-rollback-unauthorized-noop',
            'ws-rollback-unverified-refused', 'ws-rollback-leased-refused',
            'ws-rollback-allowed-witness', 'ws-chain-release', 'ws-chain-revoke',
            'ws-chain-retire', 'br-promote-from-verified', 'br-discard-only-prepared',
            'br-rollback-only-running', 'br-chain-promote', 'br-chain-discard',
            'br-chain-rollback-refused',
        )
        for name in required:
            self.assertIn(name, names)
        for name in ('wx-publish-needs-ready', 'wx-flush-only-dirty', 'wx-rx-no-write',
                     'wx-fault-enter-unpublished', 'ws-lease-set-eq',
                     'ws-rollback-unauthorized-noop', 'ws-rollback-unverified-refused',
                     'ws-rollback-leased-refused', 'br-promote-from-verified',
                     'br-promote-requires-auth', 'br-rollback-only-running'):
            self.assertEqual(self.expected[name], 'unsat', name)
        for name in ('wx-chain-publish', 'wx-chain-reopen', 'ws-rollback-allowed-witness',
                     'ws-chain-release', 'ws-chain-revoke', 'ws-chain-retire',
                     'br-chain-promote', 'br-chain-discard', 'br-chain-rollback-refused'):
            self.assertEqual(self.expected[name], 'sat', name)

    def test_each_case_is_one_self_contained_qf_bv_formula(self):
        for _, name, _, text in self.rows:
            with self.subTest(name):
                self.assertTrue(text.startswith('(set-logic QF_BV)\n'))
                self.assertEqual(text.count('(set-logic'), 1)
                self.assertEqual(text.count('(assert '), 1)
                self.assertEqual(text.count('(check-sat)'), 1)
                self.assertTrue(text.endswith('(check-sat)\n'))
                self.assertNotIn('\r', text)
                self.assertNotIn('(assert true)', text)
                self.assertNotIn('(assert false)', text)
                self.assertGreaterEqual(text.count('(declare-const'), 1)

    def test_every_case_matches_expected_result(self):
        for _, name, expected, _ in self.rows:
            with self.subTest(name):
                self.assertIn(self.result[name], ('sat', 'unsat'))
                self.assertEqual(self.result[name], expected)

    def test_independent_spec_and_impl_formulations(self):
        guard = self.text['sp-w2-guard-eq']
        self.assertNotEqual(_body(guard, 'specFits'), _body(guard, 'implGuard'))
        self.assertIn('bvadd', _body(guard, 'specFits'))
        self.assertIn('bvule', _body(guard, 'implGuard'))
        perm = self.text['sp-perm-read-eq']
        self.assertNotEqual(_body(perm, 'specRead'), _body(perm, 'implRead'))
        self.assertIn('extract', _body(perm, 'V'))
        self.assertIn('bvand', _body(perm, 'implRead'))
        frame = self.text['sp-frame-key-eq']
        self.assertNotEqual(_body(frame, 'specSame'), _body(frame, 'implSame'))
        self.assertNotIn('concat', _body(frame, 'specSame'))
        self.assertIn('concat', _body(frame, 'keyA'))
        wx = self.text['wx-publish-needs-ready']
        self.assertIn('nextState', wx)
        self.assertIn('auth', wx)
        mut = self.text['wx-mut-unauthorized-publish']
        self.assertIn('nextMut', mut)
        self.assertIn('(and true ', mut)
        self.assertIn('digestVerified', self.text['ws-rollback-leased-refused'])

    def test_mutation_counterexamples_and_witnesses_are_sat(self):
        mutants = [name for name in self.expected if '-mut-' in name]
        self.assertGreaterEqual(len(mutants), 30)
        for name in mutants:
            with self.subTest(name):
                self.assertEqual(self.expected[name], 'sat')
                self.assertEqual(self.result[name], 'sat')
        witnesses = [name for name in self.expected
                     if 'witness' in name or '-chain-' in name or '-tail-ok' in name
                     or name.endswith('-read-ok') or name.endswith('-code-write')
                     or name.endswith('-both-ok') or name.endswith('-enter-published')]
        self.assertGreaterEqual(len(witnesses), 20)
        for name in witnesses:
            with self.subTest(name):
                self.assertEqual(self.expected[name], 'sat')
                self.assertEqual(self.result[name], 'sat')

    def test_generation_is_deterministic(self):
        for module in (single_page, lifecycle):
            first = list(module.cases())
            second = list(module.cases())
            self.assertEqual([n for n, _, _ in first], [n for n, _, _ in second])
            for (name, _, text), (_, _, other) in zip(first, second):
                self.assertEqual(hashlib.sha256(text.encode()).hexdigest(),
                                 hashlib.sha256(other.encode()).hexdigest(), name)
        digests = [hashlib.sha256(text.encode()).hexdigest() for _, _, _, text in self.rows]
        self.assertEqual(len(digests), len(set(digests)))

    def test_model_constants_match_source(self):
        for path, pins in ((MEMORY, MEMORY_PINS), (DYNJIT, DYNJIT_PINS),
                           (BRANCHING, BRANCH_PINS), (WORKSPACE, WORKSPACE_PINS)):
            source = ' '.join(path.read_text(encoding='utf-8').split())
            for pin in pins:
                with self.subTest(f'{path.name}:{pin[:48]}'):
                    self.assertIn(pin, source,
                                  f'{path} no longer matches the boundary model')

    def test_rules_are_pinned_in_the_unified_formal_runner(self):
        data = run.load_rules(run.RULES)
        by_id = {rule['id']: rule for rule in data['rules']}
        planned = {}
        for rule_id, name, expected, _ in run.cases(data):
            planned.setdefault(rule_id, []).append([name, expected])
        self.assertEqual(run.RULE, 'chrix.dynjit.v2')
        self.assertEqual(run.RULE_IDS[2], 'x64.memory.single-page.v1')
        self.assertEqual(run.RULE_IDS[3], 'runtime.lifecycle.v1')
        for rule_id, module, template, guard in (
                ('x64.memory.single-page.v1', single_page, 'model/single_page.py',
                 'CHRIX_SINGLE_PAGE'),
                ('runtime.lifecycle.v1', lifecycle, 'model/lifecycle.py', None)):
            rule = by_id[rule_id]
            rows = [[name, expected] for name, expected, _ in module.cases()]
            self.assertEqual(rule['proofFile'], template)
            self.assertEqual(rule['proofSha256'],
                             run.sha((ROOT / 'tools/aot/formal' / template).read_bytes()))
            self.assertEqual(rule['cases'], len(rows))
            self.assertEqual(rule['proofs'], sum(1 for _, expected in rows if expected == 'unsat'))
            self.assertEqual(rule['casesSha256'], run.sha(run.canonical(rows)))
            self.assertEqual(planned[rule_id], rows)
            if guard is not None:
                self.assertTrue(any(guard in text for texts in rule['sourceGuards'].values()
                                    for text in texts), guard)
        self.assertIn('x64.memory.single-page.v1', planned)
        self.assertIn('runtime.lifecycle.v1', planned)


if __name__ == '__main__':
    unittest.main()
