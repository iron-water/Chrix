# SPDX-License-Identifier: GPL-2.0-or-later
"""Strict JSON Schema 2020-12 contract for the schema-2 manifests of tools/aot/formal/run.py.

Offline and hermetic: no WSL, no compiler, no Z3 CLI and no .work write. The real
runner is executed once with the pinned python Z3 backend, then every assertion is
either a schema decision (jsonschema Draft202012Validator) or a pure-Python
rejection inside run.py:

* manifest.schema.json is accepted by the 2020-12 metaschema;
* the live run.prove() payload and the file written by run.write_json() validate;
* the live fail manifest written by run.main() for a rejected rules file validates;
* the pass and fail branches are disjoint (oneOf matches exactly one);
* the 623 ordered check rows of the schema equal run.cases() (drift guard) in the
  ruleIds order, and every row carries its ruleId;
* corrupted manifests (re-tagged, reordered, renamed, duplicated or dropped rows,
  tampered ruleIds/solver/source pins) are rejected, and run.verify() refuses a
  tampered file before it ever reaches the solver, including duplicate JSON keys.

Run: python -B tests/aot/test_proof_schema.py
"""
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.aot.formal import run

SCHEMA_PATH = ROOT / 'tools/aot/formal/manifest.schema.json'
SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding='utf-8'))
VALIDATOR = Draft202012Validator(SCHEMA)

INCDEC, ALU, SINGLE_PAGE, LIFECYCLE = run.RULE_IDS
CASE_COUNTS = {'x64.incdec-reg.jcc.dead.v1': 42, 'x64.alu-reg.jcc.v1': 456,
               'x64.memory.single-page.v1': 70, 'runtime.lifecycle.v1': 55}


def branch_validator(name):
    return Draft202012Validator({'$schema': SCHEMA['$schema'], '$defs': SCHEMA['$defs'],
                                 '$ref': f'#/$defs/{name}'})


PASS = branch_validator('pass')
FAIL = branch_validator('fail')


def errors(value, validator=VALIDATOR):
    return [error.message for error in validator.iter_errors(value)]


def parts_of(path):
    return path.split('.') if isinstance(path, str) else tuple(path)


def edit(manifest, path, value):
    out = copy.deepcopy(manifest)
    parts = parts_of(path)
    node = out
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    last = parts[-1]
    if isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value
    return out


def drop(manifest, path):
    out = copy.deepcopy(manifest)
    parts = parts_of(path)
    node = out
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    last = parts[-1]
    if isinstance(node, list):
        del node[int(last)]
    else:
        del node[last]
    return out


def swap(manifest, first, second):
    out = edit(manifest, f'checks.{first}', manifest['checks'][second])
    return edit(out, f'checks.{second}', manifest['checks'][first])


FAIL_MANIFEST = {'schema': 2, 'status': 'fail', 'error': 'ValueError: proof manifest SHA-256 mismatch'}

PASS_CORRUPTIONS = [
    ('schema bumped', lambda m: edit(m, 'schema', 3)),
    ('schema downgraded', lambda m: edit(m, 'schema', 1)),
    ('schema as string', lambda m: edit(m, 'schema', '2')),
    ('status downgraded', lambda m: edit(m, 'status', 'fail')),
    ('scope widened', lambda m: edit(m, 'scope', 'all')),
    ('runtimeVerified forged', lambda m: edit(m, 'runtimeVerified', True)),
    ('ruleId changed', lambda m: edit(m, 'ruleId', 'x64.incdec-reg.jcc.dead.v1')),
    ('ruleId manifest id changed', lambda m: edit(m, 'ruleId', 'chrix.dynjit.v3')),
    ('ruleIds reordered', lambda m: edit(m, 'ruleIds', [ALU, INCDEC, SINGLE_PAGE, LIFECYCLE])),
    ('ruleIds truncated', lambda m: edit(m, 'ruleIds', list(run.RULE_IDS[:3]))),
    ('ruleIds extra', lambda m: edit(m, 'ruleIds', list(run.RULE_IDS) + ['runtime.extra.v1'])),
    ('ruleIds not an array', lambda m: edit(m, 'ruleIds', 'chrix.dynjit.v2')),
    ('ruleIds missing', lambda m: drop(m, 'ruleIds')),
    ('seedId changed', lambda m: edit(m, 'seedId', 'inc64.seed.v2')),
    ('solver timeout relaxed', lambda m: edit(m, 'solver.timeoutMs', 0)),
    ('solver version bumped', lambda m: edit(m, 'solver.version', '5.5.1')),
    ('solver extra key', lambda m: edit(m, 'solver.extra', 'x')),
    ('source hash missing', lambda m: drop(m, ('sourceSha256', 'native/x64/Engine.cs'))),
    ('solver_cli hash missing', lambda m: drop(m, ('sourceSha256', 'tools/aot/formal/solver_cli.py'))),
    ('source hash extra', lambda m: edit(m, ('sourceSha256', 'tools/aot/extra.h'), '0' * 64)),
    ('source hash uppercase', lambda m: edit(m, ('sourceSha256', 'native/x64/Engine.cs'), 'A' * 64)),
    ('source hash truncated', lambda m: edit(m, ('sourceSha256', 'native/x64/Engine.cs'), '0' * 63)),
    ('rulesSha256 truncated', lambda m: edit(m, 'rulesSha256', 'f' * 63)),
    ('proof count wrong', lambda m: edit(m, 'proofs', 249)),
    ('negative count wrong', lambda m: edit(m, 'negativeCases', 372)),
    ('manifestSha256 missing', lambda m: drop(m, 'manifestSha256')),
    ('manifestSha256 uppercase', lambda m: edit(m, 'manifestSha256', m['manifestSha256'].upper())),
    ('extra top-level key', lambda m: edit(m, 'note', 'ok')),
    ('checks truncated', lambda m: drop(m, 'checks.622')),
    ('checks empty', lambda m: edit(m, 'checks', [])),
    ('checks duplicated', lambda m: edit(m, 'checks', m['checks'] + [m['checks'][-1]])),
    ('checks swapped', lambda m: swap(m, 2, 3)),
    ('checks swapped across rules', lambda m: swap(m, 41, 42)),
    ('check expected flipped', lambda m: edit(m, 'checks.2.expected', 'sat')),
    ('check result contradicts expected', lambda m: edit(m, 'checks.3.result', 'unsat')),
    ('check result unknown', lambda m: edit(m, 'checks.0.result', 'unknown')),
    ('check ruleId changed', lambda m: edit(m, 'checks.2.ruleId', ALU)),
    ('check ruleId unknown', lambda m: edit(m, 'checks.0.ruleId', 'x64.unknown.v1')),
    ('check ruleId missing', lambda m: drop(m, 'checks.0.ruleId')),
    ('check ruleId uppercase', lambda m: edit(m, 'checks.42.ruleId', ALU.upper())),
    ('check case renamed', lambda m: edit(m, 'checks.0.case', 'seed-inc63')),
    ('check case order drift', lambda m: edit(m, 'checks.0.case', 'inc8-equivalence')),
    ('check case moved across rules', lambda m: edit(m, 'checks.600.case', 'add8-dead-branch')),
    ('check case lowercase fold', lambda m: edit(m, 'checks.3.case', 'inc8-reject-b')),
    ('check digest missing', lambda m: drop(m, 'checks.0.smtSha256')),
    ('check digest non-hex', lambda m: edit(m, 'checks.0.smtSha256', 'z' * 64)),
    ('check digest uppercase', lambda m: edit(m, 'checks.0.smtSha256', 'A' * 64)),
    ('check extra key', lambda m: edit(m, 'checks.0.note', 'x')),
    ('seed row expected unsat', lambda m: edit(m, 'checks.1.expected', 'unsat')),
    ('checks not an array', lambda m: edit(m, 'checks', {})),
    ('empty object', lambda m: {}),
    ('array root', lambda m: [m]),
]

FAIL_CORRUPTIONS = [
    ('schema bumped', lambda m: edit(m, 'schema', 3)),
    ('schema downgraded', lambda m: edit(m, 'schema', 1)),
    ('schema as string', lambda m: edit(m, 'schema', '2')),
    ('status missing', lambda m: drop(m, 'status')),
    ('status pass', lambda m: edit(m, 'status', 'pass')),
    ('error missing', lambda m: drop(m, 'error')),
    ('error empty', lambda m: edit(m, 'error', '')),
    ('error without type', lambda m: edit(m, 'error', 'proof manifest SHA-256 mismatch')),
    ('error type not identifier', lambda m: edit(m, 'error', 'ValueError(): bad')),
    ('error leading space', lambda m: edit(m, 'error', ' ValueError: bad')),
    ('error newline prefix', lambda m: edit(m, 'error', '\nValueError: bad')),
    ('error not a string', lambda m: edit(m, 'error', 500)),
    ('extra key', lambda m: edit(m, 'manifestSha256', '0' * 64)),
    ('empty object', lambda m: {}),
]

VERIFY_REJECTIONS = [
    ('status not pass', lambda m: edit(m, 'status', 'fail'), ValueError, 'missing successful proof'),
    ('ruleId changed', lambda m: edit(m, 'ruleId', 'x64.incdec-reg.jcc.dead.v1'), ValueError,
     'missing successful proof'),
    ('schema downgraded', lambda m: edit(m, 'schema', 1), ValueError, 'missing successful proof'),
    ('ruleIds reordered', lambda m: edit(m, 'ruleIds', [ALU, INCDEC, SINGLE_PAGE, LIFECYCLE]),
     ValueError, 'missing successful proof'),
    ('ruleIds truncated', lambda m: edit(m, 'ruleIds', list(run.RULE_IDS[:3])), ValueError,
     'missing successful proof'),
    ('manifestSha256 missing', lambda m: drop(m, 'manifestSha256'), KeyError, 'manifestSha256'),
    ('manifestSha256 wrong', lambda m: edit(m, 'manifestSha256', '0' * 64), ValueError,
     'SHA-256 mismatch'),
    ('check result tampered', lambda m: edit(m, 'checks.3.result', 'unsat'), ValueError,
     'SHA-256 mismatch'),
    ('check ruleId tampered', lambda m: edit(m, 'checks.3.ruleId', ALU), ValueError,
     'SHA-256 mismatch'),
    ('check swapped', lambda m: swap(m, 2, 3), ValueError, 'SHA-256 mismatch'),
    ('runtime flag tampered', lambda m: edit(m, 'runtimeVerified', True), ValueError,
     'SHA-256 mismatch'),
    ('check dropped', lambda m: drop(m, 'checks.622'), ValueError, 'SHA-256 mismatch'),
]


class ProofSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.dir = Path(cls.tmp.name)
        cls.proof = run.prove(backend='python')
        cls.proof_path = cls.dir / 'proof-result.json'
        run.write_json(cls.proof_path, cls.proof)
        cls.recorded = json.loads(cls.proof_path.read_text(encoding='utf-8'))

    def test_schema_is_2020_12_and_self_valid(self):
        self.assertEqual(SCHEMA['$schema'], 'https://json-schema.org/draft/2020-12/schema')
        Draft202012Validator.check_schema(SCHEMA)
        self.assertEqual(SCHEMA['$id'], 'urn:chrix:aot:formal:manifest:2')
        self.assertEqual(sorted(SCHEMA['$defs']),
                         ['check', 'checkSat', 'checkUnsat', 'fail', 'pass', 'sha256',
                          'solver', 'sourceHashes'])
        checks = SCHEMA['$defs']['pass']['properties']['checks']
        self.assertIs(checks['items'], False)
        self.assertEqual((checks['minItems'], checks['maxItems']), (623, 623))
        self.assertEqual(len(checks['prefixItems']), 623)
        props = SCHEMA['$defs']['pass']['properties']
        self.assertEqual(props['schema']['const'], 2)
        self.assertEqual(props['ruleId']['const'], 'chrix.dynjit.v2')
        self.assertEqual(props['ruleIds']['prefixItems'],
                         [{'const': rule_id} for rule_id in run.RULE_IDS])
        self.assertEqual(props['scope']['const'], run.SCOPE)
        self.assertEqual(props['proofs']['const'], 250)
        self.assertEqual(props['negativeCases']['const'], 373)
        self.assertEqual(SCHEMA['$defs']['check']['properties']['ruleId']['enum'],
                         list(run.RULE_IDS))
        self.assertEqual(SCHEMA['$defs']['fail']['properties']['schema']['const'], 2)
        self.assertEqual(sorted(SCHEMA['$defs']['sourceHashes']['required']),
                         sorted(run.SOURCES))

    def test_live_prove_manifest_validates(self):
        self.assertEqual(self.recorded, self.proof)
        self.assertEqual(errors(self.proof), [])
        self.assertEqual(errors(self.recorded), [])
        self.assertEqual(errors(self.proof, PASS), [])
        self.assertEqual((self.proof['schema'], self.proof['status']), (2, 'pass'))
        self.assertEqual(self.proof['ruleId'], 'chrix.dynjit.v2')
        self.assertEqual(self.proof['ruleIds'], list(run.RULE_IDS))
        self.assertEqual((self.proof['proofs'], self.proof['negativeCases']), (250, 373))
        self.assertEqual(len(self.proof['checks']), 623)
        self.assertEqual(len({row['case'] for row in self.proof['checks']}), 623)
        for row in self.proof['checks']:
            self.assertIn(row['ruleId'], self.proof['ruleIds'])
            self.assertEqual(row['result'], row['expected'])
        counts = {rule_id: sum(1 for row in self.proof['checks'] if row['ruleId'] == rule_id)
                  for rule_id in run.RULE_IDS}
        self.assertEqual(counts, CASE_COUNTS)
        self.assertEqual([row['ruleId'] for row in self.proof['checks']],
                         [rule_id for rule_id in run.RULE_IDS for _ in range(CASE_COUNTS[rule_id])])

    def test_manifest_binds_rules_templates_and_sources(self):
        rules = run.load_rules(run.RULES)
        self.assertEqual(self.proof['rulesSha256'], run.sha(run.canonical(rules)))
        self.assertEqual(sorted(self.proof['sourceSha256']), sorted(run.SOURCES))
        for name in run.SOURCES:
            self.assertEqual(self.proof['sourceSha256'][name],
                             run.sha((ROOT / name).read_bytes()), name)
        for rule in rules['rules']:
            self.assertEqual(rule['proofSha256'],
                             run.sha((ROOT / 'tools/aot/formal' / rule['proofFile']).read_bytes()))
            self.assertEqual(rule['cases'], CASE_COUNTS[rule['id']])

    def test_live_failure_manifest_validates(self):
        bad = self.dir / 'bad-rules.json'
        rules = run.load_rules(run.RULES)
        rules['rules'][0]['proofSha256'] = '0' * 64
        run.write_json(bad, rules)
        out = self.dir / 'proof-fail.json'
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run.main(['--out', str(out), '--rules', str(bad), '--z3', 'python']), 1)
        failed = json.loads(out.read_text(encoding='utf-8'))
        self.assertEqual(sorted(failed), ['error', 'schema', 'status'])
        self.assertEqual((failed['schema'], failed['status']), (2, 'fail'))
        self.assertTrue(failed['error'].startswith('ValueError: '), failed['error'])
        self.assertEqual(errors(failed), [])
        self.assertEqual(errors(failed, FAIL), [])
        self.assertNotEqual(errors(failed, PASS), [])

    def test_branches_are_mutually_exclusive(self):
        for manifest in (self.proof, FAIL_MANIFEST):
            self.assertEqual(errors(manifest), [])
            matches = sum(not errors(manifest, validator) for validator in (PASS, FAIL))
            self.assertEqual(matches, 1, manifest.get('status'))
        self.assertNotEqual(errors(self.proof, FAIL), [])
        self.assertNotEqual(errors(FAIL_MANIFEST, PASS), [])

    def test_schema_case_order_matches_runner(self):
        constants = {'checkUnsat': 'unsat', 'checkSat': 'sat'}
        rows = SCHEMA['$defs']['pass']['properties']['checks']['prefixItems']
        declared = []
        for row in rows:
            kind = row['$ref'].rsplit('/', 1)[-1]
            properties = row['properties']
            declared.append((properties['ruleId']['const'], properties['case']['const'],
                             constants[kind], constants[kind]))
        expected = [(rule_id, name, outcome, outcome)
                    for rule_id, name, outcome, _ in run.cases(run.load_rules(run.RULES))]
        self.assertEqual(len(expected), 623)
        self.assertEqual(declared, expected)
        self.assertEqual(sum(1 for row in expected if row[2] == 'unsat'), 250)
        for rule_id, count in CASE_COUNTS.items():
            self.assertEqual(sum(1 for row in expected if row[0] == rule_id), count, rule_id)

    def test_corrupted_pass_manifests_are_rejected(self):
        self.assertEqual(errors(self.proof), [])
        for label, mutate in PASS_CORRUPTIONS:
            with self.subTest(label):
                corrupted = mutate(self.proof)
                self.assertNotEqual(errors(corrupted), [], label)
                self.assertNotEqual(errors(corrupted, PASS), [], label)

    def test_corrupted_fail_manifests_are_rejected(self):
        self.assertEqual(errors(FAIL_MANIFEST), [])
        for label, mutate in FAIL_CORRUPTIONS:
            with self.subTest(label):
                corrupted = mutate(FAIL_MANIFEST)
                self.assertNotEqual(errors(corrupted), [], label)
                self.assertNotEqual(errors(corrupted, FAIL), [], label)

    def test_verify_refuses_tampered_manifests_before_solving(self):
        for label, mutate, expected, message in VERIFY_REJECTIONS:
            with self.subTest(label):
                path = self.dir / 'tampered.json'
                run.write_json(path, mutate(self.recorded))
                with patch.object(run, 'solver_for', side_effect=AssertionError('solver must not run')):
                    with self.assertRaises(expected) as caught:
                        run.verify(path, backend='python')
                self.assertIn(message, str(caught.exception))

    def test_verify_refuses_duplicate_json_keys(self):
        text = self.proof_path.read_text(encoding='utf-8')
        needle = '  "schema": 2,\n'
        self.assertEqual(text.count(needle), 1)
        path = self.dir / 'duplicate.json'
        path.write_text(text.replace(needle, needle + needle, 1), encoding='utf-8')
        with patch.object(run, 'solver_for', side_effect=AssertionError('solver must not run')):
            with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
                run.verify(path, backend='python')


if __name__ == '__main__':
    unittest.main()
