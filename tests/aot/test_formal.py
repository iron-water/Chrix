# SPDX-License-Identifier: GPL-2.0-or-later
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.aot import chrix_aot as aot
from tools.aot.formal import run
from tools.aot.formal.model import alu_jcc, incdec, lifecycle, single_page

REAL_SOLVER_FOR = run.solver_for
_SOLVED = {}
_PYTHON_SOLVER = []


def memo_solver(text):
    """Memoise the pinned python solver: every distinct obligation is still really solved."""
    if text not in _SOLVED:
        if not _PYTHON_SOLVER:
            _PYTHON_SOLVER.append(REAL_SOLVER_FOR('python'))
        _SOLVED[text] = _PYTHON_SOLVER[0](text)
    return _SOLVED[text]


class ProofTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.dir / 'proof-result.json'
        self.enterContext(patch.object(run, 'solver_for', return_value=memo_solver))

    def test_deterministic_replay(self):
        a = run.prove(backend='python', export=self.dir / 'smt')
        run.write_json(self.path, a)
        self.assertEqual(run.verify(self.path, backend='python'), a)
        self.assertEqual((a['schema'], a['status']), (2, 'pass'))
        self.assertEqual(a['ruleId'], 'chrix.dynjit.v2')
        self.assertEqual(a['ruleIds'], list(run.RULE_IDS))
        self.assertEqual((a['proofs'], a['negativeCases']), (250, 373))
        self.assertFalse(a['runtimeVerified'])
        self.assertEqual(len(a['checks']), 623)
        for row in a['checks']:
            smt = self.dir / 'smt' / (row['case'] + '.smt2')
            self.assertEqual(run.sha(smt.read_bytes()), row['smtSha256'])
            self.assertEqual(row['result'], row['expected'])
            self.assertIn(row['ruleId'], run.RULE_IDS)
        self.assertEqual(len({r['smtSha256'] for r in a['checks']}), 623)
        self.assertEqual({r['ruleId'] for r in a['checks']}, set(run.RULE_IDS))
        counts = {rule_id: sum(1 for r in a['checks'] if r['ruleId'] == rule_id)
                  for rule_id in run.RULE_IDS}
        self.assertEqual(counts, {'x64.incdec-reg.jcc.dead.v1': 42, 'x64.alu-reg.jcc.v1': 456,
                                  'x64.memory.single-page.v1': 70, 'runtime.lifecycle.v1': 55})
        unsat = {rule_id: sum(1 for r in a['checks']
                              if r['ruleId'] == rule_id and r['result'] == 'unsat')
                 for rule_id in run.RULE_IDS}
        self.assertEqual(unsat, {'x64.incdec-reg.jcc.dead.v1': 9, 'x64.alu-reg.jcc.v1': 176,
                                 'x64.memory.single-page.v1': 31, 'runtime.lifecycle.v1': 34})

    def test_cf_and_wrong_parity(self):
        solve = REAL_SOLVER_FOR('python')
        for op in ('inc', 'dec'):
            for width in (1, 2, 4, 8):
                _, _, text = next(run.incdec.obligations(op, width))
                self.assertEqual(solve(text.replace('#x9669', '#x6996')), 'sat')
                self.assertEqual(solve(text.replace('(distinct gCF savedCF)', '(distinct gCF hostCarry)')), 'sat')

    def test_unknown_timeout_parse_error_reject_and_replace_stale_output(self):
        for side_effect in (['unknown'], ['timeout'], ['sat'], ['unsat', 'unsat'],
                            ValueError('parse error'), subprocess.TimeoutExpired('z3', 5)):
            run.write_json(self.path, {'status': 'pass'})
            with patch.object(run, 'solver_for') as factory, contextlib.redirect_stderr(io.StringIO()):
                factory.return_value.side_effect = side_effect
                self.assertEqual(run.main(['--out', str(self.path)]), 1)
            self.assertEqual(json.loads(self.path.read_bytes())['status'], 'fail')

    def test_pins_and_coverage(self):
        bad = self.dir / 'rules.json'
        for index, rule_id in enumerate(run.RULE_IDS):
            current = run.load_rules(run.RULES)['rules'][index]
            for key, value in (('proofSha256', '0' * 64), ('widths', [8]), ('allowedCc', ['B']),
                               ('mayFault', not current['mayFault']),
                               ('mayObserveMemory', not current['mayObserveMemory']),
                               ('conditions', []), ('id', 'wrong'),
                               ('cases', 1), ('proofs', 0), ('casesSha256', '0' * 64),
                               ('proofFile', 'model/other.py'), ('sourceGuards', {}),
                               ('guestPattern', 'any')):
                rules = run.load_rules(run.RULES)
                rules['rules'][index][key] = value
                run.write_json(bad, rules)
                with self.subTest(f'{rule_id}:{key}'), self.assertRaises(ValueError):
                    run.prove(bad)
        for key, value in (('schema', 1), ('ruleId', 'chrix.dynjit.v1'), ('rules', []),
                           ('rules', list(reversed(run.load_rules(run.RULES)['rules']))),
                           ('seed', dict(run.SEED, id='other'))):
            rules = run.load_rules(run.RULES)
            rules[key] = value
            run.write_json(bad, rules)
            with self.subTest(key), self.assertRaises(ValueError):
                run.prove(bad)
        rules = run.load_rules(run.RULES)
        rules['solver']['timeoutMs'] = 0
        run.write_json(bad, rules)
        with self.assertRaises(ValueError):
            run.prove(bad)

    def test_template_seed_and_guard_pins(self):
        data = run.load_rules(run.RULES)
        self.assertEqual(run.sha((run.HERE / run.SEED['file']).read_bytes()), run.SEED['sha256'])
        guards = {}
        for rule in data['rules']:
            self.assertEqual(rule['proofFile'], run.RULE_FILES[rule['id']])
            self.assertEqual(rule['proofSha256'],
                             run.sha((run.HERE / rule['proofFile']).read_bytes()))
            self.assertEqual(rule['casesSha256'], run.INVENTORY[rule['id']][2])
            guards[rule['id']] = ' '.join(' '.join(texts)
                                          for texts in rule['sourceGuards'].values())
        # The INC/DEC guards are the reviewed C predicate; the ALU and single-page
        # rules pin the CHRIX_ALU_JCC / CHRIX_SINGLE_PAGE macro they opt in through.
        self.assertIn('CHRIX_INCDEC_JCC', guards['x64.incdec-reg.jcc.dead.v1'])
        self.assertIn('ID_CARRY', guards['x64.incdec-reg.jcc.dead.v1'])
        self.assertIn('CHRIX_ALU_JCC', guards['x64.alu-reg.jcc.v1'])
        self.assertIn('CHRIX_SINGLE_PAGE', guards['x64.memory.single-page.v1'])
        self.assertIn('0x52UL', guards['x64.memory.single-page.v1'])
        self.assertIn('AcquireLease', guards['runtime.lifecycle.v1'])
        bad = self.dir / 'rules.json'
        tampered = (
            (0, 'tools/aot/aot_dynjit.h', 'if (!CHRIX_INCDEC_JCC || !jitc_identity_valid(&g_rule_id)) return ID_DISABLED;'),
            (1, 'tools/aot/aot_dynjit.h', '#ifndef CHRIX_ALU_JCC #define CHRIX_ALU_JCC 0 #endif'),
            (2, 'native/g2/managed/Memory.cs', 'return Modified(p)?1:0;'),
            (3, 'product/Branching.cs', 'throw new InvalidDataException("snapshot disk digest mismatch");'),
        )
        for index, name, guard in tampered:
            rules = run.load_rules(run.RULES)
            texts = rules['rules'][index]['sourceGuards'][name]
            self.assertIn(guard, texts)
            texts[texts.index(guard)] = guard + ' /* tampered */'
            run.write_json(bad, rules)
            with self.subTest(f'{index}:{name}'), self.assertRaises(ValueError):
                run.prove(bad)
        rules = run.load_rules(run.RULES)
        rules['rules'][0]['sourceGuards']['tools/aot/aot_dynjit.h'] = []
        run.write_json(bad, rules)
        with self.assertRaises(ValueError):
            run.prove(bad)
        rules = run.load_rules(run.RULES)
        rules['rules'][1]['sourceGuards']['tools/aot/aot_runtime.h'] = ['#define X 1']
        run.write_json(bad, rules)
        with self.assertRaises(ValueError):
            run.prove(bad)

    def test_guard_changes_change_the_manifest_digest(self):
        valid = run.prove(backend='python')
        run.write_json(self.path, valid)
        rules = run.load_rules(run.RULES)
        rules['rules'][2]['sourceGuards']['tools/aot/aot_dynjit.h'] = [
            text for text in rules['rules'][2]['sourceGuards']['tools/aot/aot_dynjit.h']
            if 'CHRIX_SINGLE_PAGE' not in text]
        grown = self.dir / 'rules.json'
        run.write_json(grown, rules)
        with self.assertRaisesRegex(ValueError, 'stale'):
            run.verify(self.path, rules=grown, backend='python')
        weakened = run.prove(grown, backend='python')
        self.assertNotEqual(weakened['rulesSha256'], valid['rulesSha256'])
        self.assertNotEqual(weakened['manifestSha256'], valid['manifestSha256'])

    def test_missing_repeated_or_renamed_cases_are_rejected_before_solving(self):
        modules = (
            ('x64.incdec-reg.jcc.dead.v1', incdec, 'obligations'),
            ('x64.alu-reg.jcc.v1', alu_jcc, 'cases'),
            ('x64.memory.single-page.v1', single_page, 'cases'),
            ('runtime.lifecycle.v1', lifecycle, 'cases'),
        )
        with patch.object(run, 'solver_for', side_effect=AssertionError('solver must not run')):
            for rule_id, module, attr in modules:
                original = getattr(module, attr)

                def dropped(*args, _original=original, **kwargs):
                    return iter(list(_original(*args, **kwargs))[:-1])

                def renamed(*args, _original=original, **kwargs):
                    rows = list(_original(*args, **kwargs))
                    name, expected, text = rows[-1]
                    return iter(rows[:-1] + [('renamed-' + name, expected, text)])

                with self.subTest(f'{rule_id}:dropped'), patch.object(module, attr, dropped):
                    with self.assertRaisesRegex(ValueError, 'missing or repeated proof cases'):
                        run.prove(backend='python')
                with self.subTest(f'{rule_id}:renamed'), patch.object(module, attr, renamed):
                    with self.assertRaisesRegex(ValueError, 'case inventory mismatch'):
                        run.prove(backend='python')
                doubled = lambda *args, _original=original, **kwargs: iter(
                    list(_original(*args, **kwargs)) + [list(_original(*args, **kwargs))[0]])
                with self.subTest(f'{rule_id}:doubled'), patch.object(module, attr, doubled):
                    with self.assertRaisesRegex(ValueError, 'missing or repeated proof cases'):
                        run.prove(backend='python')

    def test_duplicate_json_keys_are_rejected(self):
        bad = self.dir / 'rules.json'
        original = run.RULES.read_text(encoding='utf-8')
        for label, needle in (('top level', '  "schema": 2,\n'),
                              ('rule object', '      "id": "x64.alu-reg.jcc.v1",\n')):
            line = needle.strip()
            self.assertEqual(original.count(needle), 1, label)
            bad.write_text(original.replace(needle, needle + '  ' + line + '\n', 1),
                           encoding='utf-8')
            with self.subTest(label), self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
                run.prove(bad)

    def test_rehashed_partial_or_stale_results_fail(self):
        valid = run.prove(backend='python')
        for key, value in (('checks', valid['checks'][:-1]), ('sourceSha256', {}),
                           ('rulesSha256', '0' * 64), ('runtimeVerified', True),
                           ('proofs', valid['proofs'] - 1), ('scope', 'all'),
                           ('checks', list(reversed(valid['checks']))),
                           ('checks', [dict(row, ruleId='x64.alu-reg.jcc.v1')
                                       for row in valid['checks']])):
            changed = dict(valid)
            changed.pop('manifestSha256')
            changed[key] = value
            changed['manifestSha256'] = run.sha(run.canonical(changed))
            run.write_json(self.path, changed)
            with self.assertRaisesRegex(ValueError, 'stale'):
                run.verify(self.path, backend='python')

    def test_header_fields_are_rejected_before_solving(self):
        valid = run.prove(backend='python')
        for key, value in (('status', 'fail'), ('ruleId', 'x64.incdec-reg.jcc.dead.v1'),
                           ('schema', 1), ('schema', '2'),
                           ('ruleIds', list(reversed(valid['ruleIds']))),
                           ('ruleIds', list(valid['ruleIds'][:-1])),
                           ('ruleIds', 'x64.incdec-reg.jcc.dead.v1')):
            changed = dict(valid)
            changed[key] = value
            run.write_json(self.path, changed)
            with self.subTest(f'{key}={value}'), \
                    patch.object(run, 'solver_for', side_effect=AssertionError('solver must not run')):
                with self.assertRaisesRegex(ValueError, 'missing successful proof'):
                    run.verify(self.path, backend='python')

    def test_cli_backend_delegates_to_the_pinned_adapter(self):
        with patch.object(run.solver_cli, 'make_solver', return_value=memo_solver) as factory:
            self.assertIs(REAL_SOLVER_FOR(r'C:\tools\z3.exe'), memo_solver)
        factory.assert_called_once_with(r'C:\tools\z3.exe', run.SOLVER)
        with patch.object(run.shutil, 'which', return_value=r'C:\bin\z3.exe'), \
                patch.object(run.solver_cli, 'make_solver', return_value=memo_solver) as factory:
            self.assertIs(REAL_SOLVER_FOR('auto'), memo_solver)
        factory.assert_called_once_with('z3', run.SOLVER)

    def test_aot_build_policy(self):
        with patch.object(aot, 'ROOT', self.dir):
            self.assertIsNone(aot.checked_proof(None, False))
            with self.assertRaises(FileNotFoundError):
                aot.checked_proof(None, True)
            with self.assertRaises(FileNotFoundError):
                aot.checked_proof(self.path, False)
            path = self.dir / '.work/formal/proof-result.json'
            run.write_json(path, {'status': 'fail'})
            with self.assertRaises(ValueError):
                aot.checked_proof(None, False)
        run.write_json(self.path, run.prove(backend='python'))
        proof = aot.checked_proof(self.path, True)
        self.assertNotEqual(aot.build_identity([], True, None), aot.build_identity([], True, proof))
        self.assertNotEqual(aot.build_identity([], False, proof), aot.build_identity([], True, proof))

    def test_aot_generator_includes_proof_without_linking(self):
        proof = run.prove(backend='python')
        run.write_json(self.path, proof)
        out = self.dir / 'runtime.dll'
        argv = ['chrix_aot.py', '--dynjit-only', '--work', str(self.dir), '--out', str(out),
                '--proof-manifest', str(self.path), '--release']
        # Stop at the compiler boundary. A successful compile must still retain the digest.
        with patch.object(aot, 'resolve_wsl_rootfs', return_value='/unused'), \
                patch.object(sys, 'argv', argv), patch.object(aot, 'compile_dll_wsl') as compiler, \
                contextlib.redirect_stdout(io.StringIO()):
            compiler.side_effect = lambda *args: out.write_bytes(b'no tag')
            with self.assertRaisesRegex(RuntimeError, 'missing arithmetic proof identity'):
                aot.main()
            self.assertIn(proof['manifestSha256'], (self.dir / 'aot_tables.c').read_text())
            self.assertFalse(out.with_suffix('.json').exists())


if __name__ == '__main__':
    unittest.main()
