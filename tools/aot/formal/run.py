#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline, deterministic SMT generation, proof and replay for the x64 AOT build.

One manifest (schema 2) covers every proof-gated DynJIT rule in rule order:

    x64.incdec-reg.jcc.dead.v1   INC/DEC + dead-flags Jcc          model/incdec.py
    x64.alu-reg.jcc.v1           CMP/TEST/ALU + Jcc                 model/alu_jcc.py
    x64.memory.single-page.v1    aligned single-page load/store     model/single_page.py
    runtime.lifecycle.v1         W^X publication + resource FSMs    model/lifecycle.py

Every obligation is a standalone QF_BV formula with one assertion and one
`(check-sat)`; `unsat` is the positive proof and `sat` is a negative case
(forbidden condition, mutation counterexample or non-emptiness witness).

Integrity chain, all of it re-checked on every prove()/verify():

    manifestSha256  sha256(canonical(manifest without this field))
      rulesSha256   sha256(canonical(rules.json))
        proofSha256 sha256(model template bytes) and sha256(seed bytes)
        casesSha256 sha256(canonical([[case, expected], ...])) per rule
        sourceGuards  substrings that must still be present in the pinned sources
      sourceSha256  sha256(source bytes) of the reviewed AOT/engine sources
      solver        pinned Z3 name/version/timeout/seed

rules.json is parsed with a duplicate-key rejecting JSON reader, every template
and the seed are hash-pinned, and each rule must yield exactly the pinned case
inventory (count, positive count and canonical case digest), so a dropped or
renamed obligation fails before a single solver call is made.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

if __package__:
    from . import solver_cli
    from .model import alu_jcc, incdec, lifecycle, single_page
else:
    import solver_cli
    from model import alu_jcc, incdec, lifecycle, single_page

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RULES = HERE / 'rules.json'
OUT = ROOT / '.work/formal/proof-result.json'
SOLVER = {'name': 'z3', 'version': '5.5.0', 'timeoutMs': 5000, 'randomSeed': 0}
SCHEMA = 2
RULE = 'chrix.dynjit.v2'
SCOPE = 'dynjit-register-flags-single-page-memory-and-runtime-lifecycle'
RULE_IDS = ('x64.incdec-reg.jcc.dead.v1', 'x64.alu-reg.jcc.v1',
            'x64.memory.single-page.v1', 'runtime.lifecycle.v1')
SOURCES = ('tools/aot/aot_dynjit.h', 'tools/aot/aot_runtime.h', 'tools/aot/aot_jitcache.h', 'tools/aot/aot_exec_hints.h',
           'tools/aot/chrix_aot.py', 'tools/aot/formal/run.py', 'tools/aot/formal/solver_cli.py',
           'native/x64/Engine.cs')
SEED = {'id': 'inc64.seed.v1', 'file': 'model/inc64_seed.smt2',
        'sha256': '2fb0fec29b1a624726d7b039085f6cbc50a9d37cb82dda1f034f1f647723a85c'}
RULE_FILES = {
    'x64.incdec-reg.jcc.dead.v1': 'model/incdec.py',
    'x64.alu-reg.jcc.v1': 'model/alu_jcc.py',
    'x64.memory.single-page.v1': 'model/single_page.py',
    'runtime.lifecycle.v1': 'model/lifecycle.py',
}
# rule id -> (case count, positive unsat count, sha256(canonical([[case, expected], ...])))
INVENTORY = {
    'x64.incdec-reg.jcc.dead.v1': (
        42, 9, '1d45b7a6746e789f9241df73128abeace3b28b7c0bb2dad4b6bfde89d8b8deba'),
    'x64.alu-reg.jcc.v1': (
        456, 176, '9572cb30f654b171674f3303bec85deadb7f889a697c2e7256a5a7cde8e03262'),
    'x64.memory.single-page.v1': (
        70, 31, '40b7d3cf00976f29acdecdaaa5d6ea3890807393d28fe77632ad635c42746d03'),
    'runtime.lifecycle.v1': (
        55, 34, 'c76b3ce5008bb6b57ce5a83bfbebd16fe332d6359e6d41040c04c91277090243'),
}
TOTAL_CASES = sum(row[0] for row in INVENTORY.values())
TOTAL_PROOFS = sum(row[1] for row in INVENTORY.values())
# Files the rule guards may pin. Anything else is rejected outright.
GUARD_FILES = ('tools/aot/aot_dynjit.h', 'native/g2/managed/Memory.cs',
               'product/Branching.cs', 'product/Workspace.cs')
PIN_FIELDS = ('id', 'proofFile', 'proofSha256', 'cases', 'proofs', 'casesSha256', 'sourceGuards')

# The reviewed rule metadata. rules.json must carry exactly these values; a
# precondition can only change here and in rules.json together, and the case
# inventory pins above make dropping an obligation impossible without editing
# the runner itself.
RULE_CONTRACT = {
    'x64.incdec-reg.jcc.dead.v1': {
        'guestIsa': 'x86-64',
        'hostIsa': 'x86-64',
        'operations': ['inc', 'dec'],
        'widths': [1, 2, 4, 8],
        'allowedCc': list(incdec.ALLOWED),
        'forbiddenCc': list(incdec.FORBIDDEN),
        'mayFault': False,
        'mayObserveMemory': False,
        'conditions': ['register', 'low-byte-or-wider', 'flags-dead-on-both-edges', 'same-page',
                       'no-restart', 'both-forward-successors-kill-flags-immediately',
                       'remaining-budget>=3'],
        'guestPattern': 'INC/DEC low GPR followed immediately by a non-CF Jcc',
        'hostEmission': 'INC/DEC, optional MOV, LEA R12, Jcc',
        'inputState': ['GPR64', 'RFLAGS', 'RIP', 'remaining-budget'],
        'outputState': ['GPR64', 'taken-or-fallthrough RIP', 'budget-2'],
        'preservedGuestState': ['CF', 'other GPRs', 'non-arithmetic RFLAGS', 'XMM', 'YMM', 'memory'],
        'clobberedHostRegisters': ['RDX', 'R12', 'pinned destination', 'host arithmetic flags'],
    },
    'x64.alu-reg.jcc.v1': {
        'guestIsa': 'x86-64',
        'hostIsa': 'x86-64',
        'operations': list(alu_jcc.OPS),
        'widths': list(alu_jcc.WIDTHS),
        'allowedCc': list(alu_jcc.CC),
        'forbiddenCc': [],
        'mayFault': False,
        'mayObserveMemory': False,
        'conditions': ['register-form', 'no-memory-operand', 'no-high8', 'same-page',
                       'flags-dead-on-both-edges',
                       'flags-live-materialised-on-taken-and-fallthrough-edges',
                       'logic-group-af-undefined', 'destination-write-width-preserved'],
        'guestPattern': 'register CMP/TEST/ADD/SUB/AND/OR/XOR followed immediately by a Jcc',
        'hostEmission': 'host ALU/TEST flags, LAHF+SETO (0xd5) or LAHF (0xc4) materialisation, '
                        'Jcc on host hardware flags',
        'inputState': ['GPR64', 'RFLAGS', 'RIP', '4-bit condition selector'],
        'outputState': ['GPR64 destination', 'guest RFLAGS', 'taken-or-fallthrough RIP'],
        'preservedGuestState': ['other GPRs', 'RFLAGS bits outside 0x8d5', 'XMM', 'YMM', 'memory'],
        'clobberedHostRegisters': ['RAX', 'RCX', 'R12', 'pinned destination',
                                   'host arithmetic flags'],
    },
    'x64.memory.single-page.v1': {
        'guestIsa': 'x86-64',
        'hostIsa': 'x86-64',
        'operations': ['read', 'write'],
        'widths': list(single_page.WIDTHS),
        'mayFault': True,
        'mayObserveMemory': True,
        'conditions': ['aligned-offset', 'single-page-span', 'checked-page-permission',
                       'read-only-zero-page', 'frame-generation-identity',
                       'dma-write-epoch-on-code-touch', 'smc-invalidates-code-frame',
                       'fault-resume-at-current-pc', 'cross-page-probe-atomic'],
        'guestPattern': 'aligned 1/2/4/8/16-byte guest load or store staying inside one guest page',
        'hostEmission': 'single-page fast path load/store, PTE permission walk, SMC invalidation, '
                        'fault resume',
        'inputState': ['GPR64', 'guest virtual address', 'PTE', 'frame generation',
                       'DMA/SMC epochs', 'RIP'],
        'outputState': ['loaded value or stored bytes', 'frame generation and SMC epoch',
                        'next RIP or fault RIP'],
        'preservedGuestState': ['guest RFLAGS', 'other GPRs', 'memory outside the access span'],
    },
    'runtime.lifecycle.v1': {
        'domain': 'runtime',
        'protocols': ['wx-publication', 'workspace-lease', 'branch-lifecycle'],
        'mayFault': False,
        'mayObserveMemory': False,
        'conditions': ['rw-before-rx', 'icache-flush-before-publish', 'published-rx-rejects-writes',
                       'unpublished-code-not-enterable', 'authorised-transitions-only',
                       'promoted-only-from-verified', 'revoked-caps-disabled',
                       'released-handles-dead', 'rollback-needs-verified-digest'],
        'guestPattern': 'host W^X code publication and workspace/branch resource state machines',
        'hostEmission': 'none: finite-state protocol model, no machine code is claimed',
        'inputState': ['W^X page state', 'workspace state', 'branch state', 'authorisation',
                       'lease epoch', 'digests', 'grants'],
        'outputState': ['next state', 'lease epoch', 'disk digest', 'network and secret grants'],
        'preservedGuestState': ['guest registers and memory are outside this model'],
    },
}

_GUARD_CACHE = {}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def read_text(path):
    return path.read_text(encoding='utf-8')  # canonical LF for text inputs on Windows


def require(condition, why):
    if not condition:
        raise ValueError(why)


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, f'duplicate JSON key {key!r}')
        out[key] = value
    return out


def strict_json(text):
    """Parse JSON and reject duplicate keys instead of silently keeping the last one."""
    return json.loads(text, object_pairs_hook=_unique_pairs)


def guard_source(name):
    if name not in _GUARD_CACHE:
        _GUARD_CACHE[name] = ' '.join(read_text(ROOT / name).split())
    return _GUARD_CACHE[name]


def load_rules(path):
    data = strict_json(read_text(path))
    require(isinstance(data, dict) and set(data) == {'schema', 'ruleId', 'solver', 'seed', 'rules'},
            'unexpected rules layout')
    require(data['schema'] == SCHEMA and data['ruleId'] == RULE and data['solver'] == SOLVER,
            'unsupported rules or solver settings')
    seed = data['seed']
    require(seed == SEED, 'unknown seed')
    require(sha((HERE / seed['file']).read_bytes()) == seed['sha256'],
            f"{seed['file']} SHA-256 mismatch")
    rules = data['rules']
    require(isinstance(rules, list) and len(rules) == len(RULE_IDS), 'rule list incomplete')
    require([rule.get('id') if isinstance(rule, dict) else None for rule in rules] == list(RULE_IDS),
            'rule set or order changed')
    for rule in rules:
        rule_id = rule['id']
        require(set(rule) == set(PIN_FIELDS) | set(RULE_CONTRACT[rule_id]),
                f'{rule_id}: unexpected rule fields')
        require({key: value for key, value in rule.items() if key not in PIN_FIELDS}
                == RULE_CONTRACT[rule_id], f'{rule_id}: changed rule preconditions')
        require(rule['proofFile'] == RULE_FILES[rule_id], f'{rule_id}: unknown proof template')
        require(sha((HERE / rule['proofFile']).read_bytes()) == rule['proofSha256'],
                f"{rule['proofFile']} SHA-256 mismatch")
        cases, proofs, digest = INVENTORY[rule_id]
        require(rule['cases'] == cases and rule['proofs'] == proofs
                and rule['casesSha256'] == digest, f'{rule_id}: case inventory changed')
        guards = rule['sourceGuards']
        require(isinstance(guards, dict) and guards, f'{rule_id}: missing source guards')
        for name, texts in guards.items():
            require(name in GUARD_FILES, f'{rule_id}: unpinned guard source {name}')
            require(isinstance(texts, list) and texts, f'{rule_id}: empty guard list for {name}')
            source = guard_source(name)
            for guard in texts:
                require(isinstance(guard, str) and guard.strip(), f'{rule_id}: empty guard')
                require(' '.join(guard.split()) in source,
                        f'{rule_id}: {name} source guard changed: {guard}')
    return data


def solver_for(backend):
    if backend == 'python' or (backend == 'auto' and not shutil.which('z3')):
        import z3
        require(z3.get_version_string() == SOLVER['version'], f'unpinned Z3 {z3.get_version_string()}')

        def solve(text):
            solver = z3.Solver()
            solver.set(timeout=SOLVER['timeoutMs'], random_seed=SOLVER['randomSeed'])
            solver.from_string(text)
            require(len(solver.assertions()) == 1, 'expected a single mismatch assertion')
            return str(solver.check())
        return solve
    # The pinned CLI adapter rejects unknown/timeout/parse errors and any extra
    # output instead of returning it as a proof answer.
    return solver_cli.make_solver('z3' if backend == 'auto' else backend, SOLVER)


def cases(data):
    """Yield (ruleId, case name, expected, SMT-LIB 2) for every obligation in rule order."""
    rule_id = RULE_IDS[0]
    seed = read_text(HERE / data['seed']['file'])
    yield rule_id, 'seed-inc64', 'unsat', seed
    original = '(define-fun host_cf () (_ BitVec 1) cf0)'
    require(seed.count(original) == 1, 'seed CF definition changed')
    yield rule_id, 'seed-flip-cf', 'sat', seed.replace(
        original, '(define-fun host_cf () (_ BitVec 1) (bvnot cf0))')
    rule = data['rules'][0]
    for op in rule['operations']:
        for width in rule['widths']:
            for name, expected, text in incdec.obligations(op, width):
                yield rule_id, f'{op}{width * 8}-{name}', expected, text
    for rule_id, module in ((RULE_IDS[1], alu_jcc), (RULE_IDS[2], single_page),
                            (RULE_IDS[3], lifecycle)):
        for name, expected, text in module.cases():
            yield rule_id, name, expected, text


def check_inventory(planned):
    """Reject a missing, renamed or repeated obligation before any solver call."""
    grouped = {rule_id: [] for rule_id in RULE_IDS}
    for rule_id, name, expected, _ in planned:
        require(rule_id in grouped, f'unexpected rule {rule_id}')
        grouped[rule_id].append([name, expected])
    for rule_id in RULE_IDS:
        own = grouped[rule_id]
        total, proofs, digest = INVENTORY[rule_id]
        require(len(own) == total and len({row[0] for row in own}) == total,
                f'{rule_id}: missing or repeated proof cases')
        require(sum(1 for _, expected in own if expected == 'unsat') == proofs,
                f'{rule_id}: missing positive obligations')
        require(sha(canonical(own)) == digest, f'{rule_id}: case inventory mismatch')
    names = [name for _, name, _, _ in planned]
    require(len(planned) == TOTAL_CASES and len(set(names)) == len(names),
            'missing or repeated proof cases')


def prove(rules=RULES, backend='auto', export=None):
    data = load_rules(rules)
    source_pins = {name: sha((ROOT / name).read_bytes()) for name in SOURCES}
    planned = list(cases(data))
    check_inventory(planned)
    solve = solver_for(backend)
    checks = []
    for rule_id, name, expected, smt in planned:
        encoded = smt.encode('utf-8')
        if export is not None:
            export.mkdir(parents=True, exist_ok=True)
            (export / (name + '.smt2')).write_bytes(encoded)
        actual = solve(smt)
        require(actual == expected, f'{name}: expected {expected}, got {actual[:200]}')
        checks.append({'ruleId': rule_id, 'case': name, 'expected': expected,
                       'result': actual, 'smtSha256': sha(encoded)})
    positive = sum(1 for check in checks if check['result'] == 'unsat')
    require(positive == TOTAL_PROOFS and len(checks) == TOTAL_CASES,
            'missing or repeated proof cases')
    require(len({check['case'] for check in checks}) == len(checks),
            'missing or repeated proof cases')
    payload = {'schema': SCHEMA, 'status': 'pass', 'scope': SCOPE,
               'runtimeVerified': False, 'ruleId': RULE, 'ruleIds': list(RULE_IDS),
               'seedId': data['seed']['id'], 'solver': SOLVER,
               'sourceSha256': source_pins, 'rulesSha256': sha(canonical(data)),
               'proofs': positive, 'negativeCases': len(checks) - positive, 'checks': checks}
    return dict(payload, manifestSha256=sha(canonical(payload)))


def verify(path, rules=RULES, backend='auto'):
    recorded = strict_json(read_text(path))
    require(recorded.get('status') == 'pass' and recorded.get('ruleId') == RULE
            and recorded.get('schema') == SCHEMA
            and recorded.get('ruleIds') == list(RULE_IDS), 'missing successful proof')
    digest = recorded.pop('manifestSha256')
    require(sha(canonical(recorded)) == digest, 'proof manifest SHA-256 mismatch')
    # Independently recompute every obligation. A rehashed status field is not evidence.
    current = prove(rules, backend)
    require(current['manifestSha256'] == digest, 'stale or inconsistent proof manifest')
    return current


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='wb', dir=path.parent, delete=False) as out:
        out.write(json.dumps(value, sort_keys=True, indent=2).encode('utf-8') + b'\n')
    Path(out.name).replace(path)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--rules', type=Path, default=RULES)
    ap.add_argument('--z3', default='auto', help='auto, python or path to pinned z3 CLI')
    action = ap.add_mutually_exclusive_group()
    action.add_argument('--out', type=Path)
    action.add_argument('--verify', type=Path, help='replay and compare an existing manifest')
    args = ap.parse_args(argv)
    target = args.out or OUT
    if not args.verify and target.resolve() in (args.rules.resolve(), RULES.resolve()):
        ap.error('output must differ from the input rules')
    try:
        if args.verify:
            result = verify(args.verify, args.rules, args.z3)
        else:
            result = prove(args.rules, args.z3, target.parent / (target.stem + '-smt'))
            write_json(target, result)
    except Exception as exc:
        error = f'{type(exc).__name__}: {exc}'
        if not args.verify:
            write_json(target, {'schema': SCHEMA, 'status': 'fail', 'error': error})
        print('FAIL', error, file=sys.stderr)
        return 1
    print(f"PASS {RULE} proofs={result['proofs']} negative={result['negativeCases']} "
          f"sha256={result['manifestSha256']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
