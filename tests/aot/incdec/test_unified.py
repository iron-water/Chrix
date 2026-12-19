#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hermetic contract tests for the unified schema-2 proof chain in tests/aot/incdec.

Covers, without any DLL, WSL call or solver run:

* dynjit.load_proof: accepts a well-formed schema-2 manifest and rejects
  schema/ruleId/ruleIds/manifestSha256/sourceSha256/check-inventory violations;
* incdec_rule: corpus determinism, coverage, replay round-trip and the
  C#-probe/spec agreement of every RAX-destination positive case;
* dynjit.changed_ranges / minimize / json_safe / report helpers;
* the three runner entry points build their argparse interfaces.

Run: python -B tests/aot/incdec/test_unified.py
"""
import copy
import io
import contextlib
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import dynjit  # noqa: E402
import incdec_rule as rule  # noqa: E402
import run_diff  # noqa: E402


def make_proof(checks=None, sources=None, **overrides):
    payload = {
        'schema': 2, 'status': 'pass', 'scope': 'test-scope',
        'runtimeVerified': False, 'ruleId': dynjit.RULE_ID,
        'ruleIds': list(dynjit.RULE_IDS),
        'seedId': 'inc64.seed.v1',
        'solver': {'name': 'z3', 'version': '5.5.0', 'timeoutMs': 5000, 'randomSeed': 0},
        'sourceSha256': sources if sources is not None else {
            'tools/aot/formal/run.py': dynjit.sha((ROOT / 'tools/aot/formal/run.py').read_bytes())},
        'rulesSha256': dynjit.sha(b'rules'),
        'proofs': 4, 'negativeCases': 4,
        'checks': checks if checks is not None else [
            {'ruleId': rule_id, 'case': f'case-{rule_id}-{kind}',
             'expected': kind, 'result': kind,
             'smtSha256': dynjit.sha(f'{rule_id}-{kind}'.encode())}
            for rule_id in dynjit.RULE_IDS for kind in ('unsat', 'sat')],
    }
    payload.update(overrides)
    body = dict(payload)
    body.pop('manifestSha256', None)
    payload['manifestSha256'] = dynjit.sha(dynjit.canonical(body))
    return payload


class ProofLoaderTests(unittest.TestCase):
    def write(self, directory, manifest):
        path = Path(directory) / 'proof.json'
        path.write_text(json.dumps(manifest), encoding='utf-8')
        return path

    def test_accepts_well_formed_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = make_proof()
            path = self.write(tmp, manifest)
            loaded = dynjit.load_proof(path)
            file_sha = dynjit.sha(path.read_bytes())
        self.assertEqual(loaded['ruleId'], dynjit.RULE_ID)
        self.assertEqual(loaded['ruleIds'], list(dynjit.RULE_IDS))
        self.assertEqual(loaded['manifestSha256'], manifest['manifestSha256'])
        self.assertEqual(loaded['proofs'], 4)
        self.assertEqual(loaded['negativeCases'], 4)
        self.assertFalse(loaded['replayed'])
        self.assertEqual(loaded['fileSha256'], file_sha)

    def test_rejects_schema_and_identity_drift(self):
        corruptions = {
            'schema': lambda m: m.update(schema=1),
            'ruleId': lambda m: m.update(ruleId='x64.incdec-reg.jcc.dead.v1'),
            'ruleIds': lambda m: m.update(ruleIds=list(dynjit.RULE_IDS[:-1])),
            'status': lambda m: m.update(status='fail'),
            'runtimeVerified': lambda m: m.update(runtimeVerified=True),
            'manifestSha256': lambda m: m.update(manifestSha256='0' * 64),
            'solver': lambda m: m.update(solver={'name': 'z3', 'version': 'x',
                                                 'timeoutMs': 5000, 'randomSeed': 0}),
            'sources': lambda m: m.update(sourceSha256={}),
            'source-missing': lambda m: m.update(
                sourceSha256={'tools/aot/formal/run.py': '0' * 64}),
        }
        for label, mutate in corruptions.items():
            with self.subTest(label):
                with tempfile.TemporaryDirectory() as tmp:
                    manifest = make_proof()
                    mutate(manifest)
                    if label != 'manifestSha256':
                        body = dict(manifest)
                        body.pop('manifestSha256', None)
                        manifest['manifestSha256'] = dynjit.sha(dynjit.canonical(body))
                    with self.assertRaises(ValueError):
                        dynjit.load_proof(self.write(tmp, manifest))

    def test_rejects_check_inventory_drift(self):
        base = make_proof()
        bad_rows = [
            ('duplicate', base['checks'] + [base['checks'][0]]),
            ('contradiction', [dict(base['checks'][0], result='sat')] + base['checks'][1:]),
            ('unknown-rule', [dict(base['checks'][0], ruleId='x64.other')] + base['checks'][1:]),
            ('missing-rule', base['checks'][2:]),
            ('bad-hash', [dict(base['checks'][0], smtSha256='zz')] + base['checks'][1:]),
            ('count-mismatch', base['checks']),
        ]
        for label, checks in bad_rows:
            with self.subTest(label):
                manifest = make_proof(checks=checks,
                                      proofs=99 if label == 'count-mismatch' else 8)
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        dynjit.load_proof(self.write(tmp, manifest))

    def test_rejects_non_object_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bad.json'
            path.write_text('[1, 2]', encoding='utf-8')
            with self.assertRaises(ValueError):
                dynjit.load_proof(path)
            with self.assertRaises(ValueError):
                dynjit.load_proof(Path(tmp) / 'missing.json')


class CorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = rule.build_cases()

    def test_deterministic_and_covered(self):
        again = rule.build_cases()
        self.assertEqual([c['id'] for c in self.cases], [c['id'] for c in again])
        kinds = {c['kind'] for c in self.cases}
        self.assertLessEqual({'hit', 'budget', 'carry', 'high8', 'memory', 'lock',
                              'live', 'restart', 'page'}, kinds)
        self.assertGreater(len(self.cases), 200)
        ids = [c['id'] for c in self.cases]
        self.assertEqual(len(ids), len(set(ids)))

    def test_replay_roundtrip(self):
        for case in (self.cases[0], self.cases[100], self.cases[-1]):
            record = rule.case_record(case)
            json.dumps(record)  # must be JSON-serialisable
            rebuilt = rule.case_from_record(record)
            self.assertEqual(rebuilt['fragment'], case['fragment'])
            self.assertEqual(rebuilt['initial_regs'], case['initial_regs'])
            self.assertEqual(rebuilt['initial_rflags'], case['initial_rflags'])
            if case['spec'] is None:
                self.assertIsNone(rebuilt['spec'])
            else:
                self.assertEqual(rebuilt['spec']['states'], case['spec']['states'])
                self.assertEqual(rebuilt['spec']['taken'], case['spec']['taken'])

    def test_probe_matches_spec(self):
        probe_cases = [c for c in self.cases if c['probe']]
        self.assertGreater(len(probe_cases), 100)
        for case in probe_cases[:64]:
            spec = case['spec']
            info = run_diff.reference_expected(case['probe'])
            self.assertEqual(info['rax'], spec['states'][1]['regs'][0], case['id'])
            self.assertEqual(info['flags'], spec['states'][1]['rflags'] & 0x8d5, case['id'])
            self.assertEqual(info['taken'], int(spec['taken']), case['id'])
            self.assertEqual(info['rip'], case['va'] + case['jcc_off'] +
                             (4 if spec['taken'] else 2), case['id'])

    def test_fragment_encodings(self):
        by_kind = {}
        for case in self.cases:
            by_kind.setdefault(case['kind'], case)
        self.assertTrue(by_kind['hit']['fragment'].endswith(b'\x39\xd2\x0f\x0b' * 2))
        self.assertTrue(by_kind['live']['fragment'].endswith(b'\x0f\x0b\x0f\x0b'))
        high = by_kind['high8']
        self.assertEqual(high['fragment'][0], 0xFE)
        self.assertEqual(high['fragment'][1] & 0xC7, 0xC4)
        memory = by_kind['memory']
        self.assertEqual(memory['fragment'][0], 0xFE)
        self.assertEqual(memory['fragment'][1], 0x00)
        page = by_kind['page']
        self.assertEqual(page['va'] + page['jcc_off'] + 2 + 8, 0x5002)
        self.assertEqual(page['extra_code'], [(0x5002, b'\x0f\x0b')])


class HelperTests(unittest.TestCase):
    def test_changed_ranges(self):
        a = bytes(256)
        self.assertEqual(dynjit.changed_ranges(a, a), [])
        b = bytearray(a)
        b[10] = 1
        b[20:24] = b'\x02\x02\x02\x02'
        self.assertEqual(dynjit.changed_ranges(a, bytes(b)), [[10, 11], [20, 24]])

    def test_changed_ranges_across_page(self):
        a = bytes(dynjit.PAGE * 2)
        b = bytearray(a)
        b[dynjit.PAGE - 1] = 9
        b[dynjit.PAGE] = 9
        self.assertEqual(dynjit.changed_ranges(a, bytes(b)),
                         [[dynjit.PAGE - 1, dynjit.PAGE + 1]])

    def test_minimize_is_bounded_and_greedy(self):
        def suggest(record):
            if record > 0:
                yield record - 1 - (record % 3)
        best, attempts = dynjit.minimize(1000, suggest, lambda value: value > 0, max_trials=100)
        self.assertTrue(best > 0)
        self.assertLessEqual(attempts, 100)

    def test_json_safe(self):
        value = {'a': b'\x01\x02', 'b': (1, 2), 'c': {3}, 'd': Path('x'), 'e': None}
        safe = dynjit.json_safe(value)
        json.dumps(safe)
        self.assertEqual(safe['a'], '0102')
        self.assertEqual(safe['b'], [1, 2])
        self.assertEqual(safe['c'], [3])
        self.assertEqual(safe['d'], 'x')

    def test_report_header_and_dll_attach(self):
        proof = {'ruleId': dynjit.RULE_ID, 'ruleIds': list(dynjit.RULE_IDS),
                 'manifestSha256': 'a' * 64, 'fileSha256': 'b' * 64}

        class Stub:
            def __init__(self, sha):
                self.sha256 = sha

            def record(self):
                return {'dllSha256': self.sha256}

        report = dynjit.report_header('alu-jcc', dynjit.ALU_RULE, proof,
                                      Stub('c' * 64), Stub('d' * 64))
        self.assertEqual(report['schema'], 2)
        self.assertEqual(report['suite'], 'alu-jcc')
        self.assertEqual(report['proof']['manifestSha256'], 'a' * 64)
        self.assertEqual(report['candidateSha256'], 'c' * 64)
        with self.assertRaises(ValueError):
            dynjit.attach_dlls(report, Stub('e' * 64), Stub('e' * 64))

    def test_expect_normalization(self):
        self.assertEqual(dynjit._normalize_expect('on'), dynjit.EXPECT_ON)
        self.assertEqual(dynjit._normalize_expect('off'), dynjit.EXPECT_OFF)
        with self.assertRaises(ValueError):
            dynjit._normalize_expect({'incdecJcc': True})
        with self.assertRaises(ValueError):
            dynjit._normalize_expect('sometimes')


class AluCorpusRoundTripTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import alu_diff
        cls.module = alu_diff
        cls.cases = alu_diff.build_corpus()

    def test_records_roundtrip(self):
        sample = [self.cases[0], self.cases[len(self.cases) // 2], self.cases[-1]]
        for case in sample:
            record = self.module.corpus_record(case)
            json.dumps(record)
            rebuilt = self.module.case_from_record(record)
            self.assertEqual(rebuilt['fragment'], case['fragment'])
            self.assertEqual(rebuilt['mem_initial'], case['mem_initial'])
            self.assertEqual(rebuilt['spec']['states'], case['spec']['states'])
            self.assertEqual(rebuilt['spec']['taken'], case['spec']['taken'])
            self.assertEqual(rebuilt['spec']['total_steps'], case['spec']['total_steps'])


class MemorySpecTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import memory_diff
        cls.module = memory_diff
        cls.cases = {case['id']: case for case in memory_diff.corpus()}

    def prepare(self, case_id, phase):
        case = self.cases[case_id]
        model = self.module.Model()
        self.module.setup(model, case)
        return case, self.module.spec_observe(model, case, phase)

    def test_aligned_load_and_store_counters(self):
        _, load = self.prepare('load64-aligned-0000', 'measure')
        self.assertEqual(load['pageRead'], 1)
        self.assertEqual(load['pageWrite'], 0)
        self.assertEqual(load['changed'], [])
        _, store = self.prepare('store64-aligned-0000', 'measure')
        self.assertEqual(store['pageWrite'], 1)
        self.assertEqual(store['changed'], [[8 * 4096, 8 * 4096 + 8]])

    def test_warm_phase_has_no_page_counter(self):
        _, warm = self.prepare('load64-aligned-0040', 'warm')
        self.assertEqual(warm['pageRead'], 0)

    def test_misaligned_stays_on_slow_path(self):
        _, spec = self.prepare('load16-misaligned-0001', 'measure')
        self.assertEqual(spec['pageRead'], 0)
        self.assertEqual(spec['rc'], self.module.FALLBACK)

    def test_permission_fault_reports_current_pc(self):
        case, spec = self.prepare('load64-perm-np', 'measure')
        self.assertEqual(spec['rc'], self.module.FAULT)
        self.assertEqual(spec['rip'], self.module.slot_vas(case)[0])
        self.assertEqual(spec['fault']['pc'], self.module.slot_vas(case)[0])
        self.assertEqual(spec['fault']['va'], case['ea'])
        self.assertEqual(spec['fault']['access'], 0)
        self.assertEqual(spec['steps'], 0)

    def test_smc_store_marks_the_code_frame(self):
        case, spec = self.prepare('store64-smc', 'measure')
        self.assertEqual(spec['rc'], self.module.SMC)
        self.assertEqual(spec['smcState'], {'count': 1, 'frame': 5 * 4096})
        self.assertEqual(spec['changed'], [[5 * 4096 + 0x800, 5 * 4096 + 0x801],
                                           [5 * 4096 + 0x804, 5 * 4096 + 0x808]])


class GuestEncodingTests(unittest.TestCase):
    """Independent objdump decode of every generated guest fragment (WSL)."""

    @classmethod
    def setUpClass(cls):
        import shutil
        if shutil.which('wsl') is None:
            raise unittest.SkipTest('wsl not available')
        cls.cases = rule.build_cases()

    def test_decoded_encodings_match_the_model(self):
        import shutil
        if shutil.which('wsl') is None:
            self.skipTest('wsl not available')
        import decode
        blob = bytearray()
        spans = []
        for case in self.cases:
            start = len(blob)
            blob += case['fragment']
            spans.append((start, case))
        insns = decode._decode_batch(bytes(blob), 'Ubuntu-26.04')
        by_addr = {insn.addr: insn for insn in insns}
        widths = {1: (1, ('al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil',
                          'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b')),
                  2: (2, ('ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di',
                          'r8w', 'r9w', 'r10w', 'r11w', 'r12w', 'r13w', 'r14w', 'r15w')),
                  4: (4, ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi',
                          'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d')),
                  8: (8, ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
                          'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15'))}
        for start, case in spans:
            first = by_addr[start]
            size_kw = {1: 'byte ptr', 2: 'word ptr', 4: 'dword ptr', 8: 'qword ptr'}[case['width']]
            if case['kind'] == 'lock':
                self.assertEqual(first.mnemonic, 'lock', case['id'])
                self.assertEqual(first.raw[0], 0xF0, case['id'])
                self.assertTrue(first.operands.lower().startswith(case['op']), case['id'])
            else:
                self.assertEqual(first.mnemonic, case['op'], case['id'])
            if case['kind'] in ('memory', 'lock'):
                self.assertIn(size_kw, first.operands.lower(), case['id'])
                self.assertIn('[rax]', first.operands.lower(), case['id'])
            elif case['kind'] == 'high8':
                self.assertIn(('ah', 'ch', 'dh', 'bh')[case['reg']], first.operands.lower(),
                              case['id'])
            else:
                _, names = widths[case['width']]
                self.assertEqual(first.operands.lower(), names[case['reg']], case['id'])
            jcc = by_addr[start + case['jcc_off']]
            self.assertEqual(decode.JCC_CC.get(jcc.mnemonic), case['cc'], case['id'])
            target = int(jcc.operands.split()[-1], 16)
            if case['kind'] == 'page':
                # taken target sits in the next page (0x1002 offset from the page base)
                self.assertEqual(target - (start + case['jcc_off'] + 2), 8, case['id'])
            else:
                self.assertEqual(target - (start + case['jcc_off'] + 2),
                                 case['taken_off'] - case['fall_off'], case['id'])


class CExportAlignmentTests(unittest.TestCase):
    """The harness requires exactly the extended exports aot_dynjit.h declares today."""

    def test_required_exports_exist_in_the_c_headers(self):
        source = ''.join((ROOT / name).read_text(encoding='utf-8', errors='replace')
                         for name in ('tools/aot/aot_dynjit.h', 'tools/aot/aot_runtime.h'))
        found = set(re.findall(r'__declspec\(dllexport\)[^;{]*?\bchrix_aot_([a-z0-9_]+)\(',
                               source))
        self.assertGreater(len(found), 10)
        self.assertFalse(set(dynjit.REQUIRED_EXPORTS) - found,
                         f'missing exports: {sorted(set(dynjit.REQUIRED_EXPORTS) - found)}')


class ObservationContractTests(unittest.TestCase):
    def test_observation_keys(self):
        self.assertEqual(dynjit.OBSERVATION_KEYS, (
            'regs', 'rip', 'rflags', 'exit', 'exitReason', 'steps', 'budget',
            'fault', 'smc', 'vector_dirty', 'xmm_bytes_digest',
            'ymmh_bytes_digest', 'ram_bytes_digest', 'changed'))
        import alu_diff
        import memory_diff
        for module in (run_diff, alu_diff, memory_diff):
            source = Path(module.__file__).read_text(encoding='utf-8')
            for key in ('vector_dirty', 'xmm_bytes_digest', 'ymmh_bytes_digest'):
                if key in source:
                    self.assertIn(key, dynjit.OBSERVATION_KEYS, module.__name__)

    def test_counter_groups(self):
        self.assertEqual(dynjit.RULE_STAT_KEYS,
                         ('aluHit', 'aluLive', 'aluReject', 'lahf', 'seto', 'updateFlags',
                          'pageRead', 'pageWrite'))
        self.assertEqual(dynjit.REASONS,
                         ('cache', 'hit', 'disabled', 'carry', 'high8', 'memory', 'page',
                          'live', 'restart', 'budget'))


class RunnerInterfaceTests(unittest.TestCase):
    def test_argparse_help(self):
        import alu_diff
        import memory_diff
        for module in (run_diff, alu_diff, memory_diff):
            with self.subTest(module.__name__):
                with contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises(SystemExit) as caught:
                        module.main(['--help'])
                self.assertEqual(caught.exception.code, 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
