# SPDX-License-Identifier: GPL-2.0-or-later
"""Windows x64 test machine, unified evidence loader and shared observation helpers.

Every differential runner in this directory (run_diff.py, alu_diff.py and
memory_diff.py) consumes the same evidence chain (plan chapters 8 and 15):

  * one ON DLL built with incdecJcc + aluJcc + singlePage + ruleStats enabled;
  * one OFF DLL, same build, with the three rules disabled and ruleStats on;
  * either one unified schema-2 proof manifest produced by
    tools/aot/formal/run.py -- ruleId ``chrix.dynjit.v2`` with the four ruleIds
    ``x64.incdec-reg.jcc.dead.v1``, ``x64.alu-reg.jcc.v1``,
    ``x64.memory.single-page.v1`` and ``runtime.lifecycle.v1``, a canonical
    ``manifestSha256`` and the reviewed ``sourceSha256`` pins -- or, when
    ``--proof`` is not given, the unproven contract of :func:`load_evidence`.

With an explicit ``--proof`` the adjacent ``<dll>.json`` sidecar must carry
``arithmeticProof`` with the same ``ruleId``, ``ruleIds`` and
``manifestSha256`` as the proof manifest, and the DLL rule identity must
declare that digest through a nonzero solver version.  Without one the sidecar
must instead carry ``arithmeticProof: null`` and a top-level ``rulesSha256``
equal to the real SHA-256 of ``tools/aot/formal/rules.json``, while the DLL
rule identity stays unproven (``solver_version == 0`` and an all-zero manifest
digest).  Both modes require the boolean ``incdecJcc``, ``aluJcc``,
``singlePage`` and ``ruleStats`` flags to agree with the exported feature mask.
Only ``chrix_aot_run`` executes translated guest code; nothing here emits
machine code.
"""
import ctypes as C
import hashlib
import json
from pathlib import Path
import re
import struct
import tempfile

U8, U16, U32, U64, PTR = C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64, C.c_void_p
PAGE = 4096

# AOT_EXIT_* codes (tools/aot/aot_runtime.h)
BUDGET, FALLBACK, FAULT, SMC, SYSCALL, MARKCODE = 1, 2, 3, 4, 5, 8
EXIT_DE, EXIT_ALIGN = 6, 7
EXIT_NAMES = {BUDGET: 'budget', FALLBACK: 'fallback', FAULT: 'fault', SMC: 'smc',
              SYSCALL: 'syscall', EXIT_DE: 'de', EXIT_ALIGN: 'align',
              MARKCODE: 'markcode'}

# Unified schema-2 proof identity (tools/aot/formal/run.py).
RULE_ID = 'chrix.dynjit.v2'
RULE_IDS = ('x64.incdec-reg.jcc.dead.v1', 'x64.alu-reg.jcc.v1',
            'x64.memory.single-page.v1', 'runtime.lifecycle.v1')
INCDEC_RULE, ALU_RULE, MEMORY_RULE, LIFECYCLE_RULE = RULE_IDS
PROOF_SCHEMA = 2

# Unproven builds have no manifest digest to pin: the reviewed rule file is the binding.
RULES_SHA256_PATH = 'tools/aot/formal/rules.json'
UNPROVEN_DIGEST = '0' * 64

# Replayable randomized differential phase shared by the three runners.
DEFAULT_RANDOM_SEED = 0x5EED
DEFAULT_RANDOM_CASES = 128

# JitRuleIdentity feature bits (tools/aot/aot_jitcache.h).
FEATURE_INCDEC_JCC = 1
FEATURE_RULE_STATS = 2
FEATURE_ALU_JCC = 4
FEATURE_SINGLE_PAGE = 8
RULE_FLAGS = ('incdecJcc', 'aluJcc', 'singlePage')
EXPECT_ON = {'incdecJcc': True, 'aluJcc': True, 'singlePage': True}
EXPECT_OFF = {'incdecJcc': False, 'aluJcc': False, 'singlePage': False}

# chrix_aot_rule_stats order (enum DynRuleStat in tools/aot/aot_dynjit.h).
RULE_STAT_KEYS = ('aluHit', 'aluLive', 'aluReject', 'lahf', 'seto', 'updateFlags',
                  'pageRead', 'pageWrite')
# chrix_aot_incdec_stats: counts[0] is rule_cache_hits, counts[1..9] are
# enum DynIncDecDecision ID_HIT..ID_BUDGET.
REASONS = ('cache', 'hit', 'disabled', 'carry', 'high8', 'memory', 'page', 'live',
           'restart', 'budget')
DYNJIT_STAT_KEYS = ('compiles', 'steps', 'bytes', 'flushes')

REQUIRED_EXPORTS = ('run', 'mark_code_frame', 'invalidate_frame', 'incdec_stats',
                    'rule_stats', 'dynjit_stats', 'set_jitcache_v2', 'jitcache_stats',
                    'jitcache_compile_trace', 'abi_version', 'rule_identity',
                    'enable_dynjit_ex')

MASK = 0x8d5
_SHA_RE = re.compile(r'^[0-9a-f]{64}$')
_HEX16_RE = re.compile(r'^[0-9a-f]{16}$')


class State(C.Structure):
    _fields_ = [('r', U64 * 16), ('rip', U64), ('fs', U64), ('gs', U64),
                ('rflags', U32), ('mxcsr', U32), ('trap_abi', U32), ('exit_code', U32),
                ('xmm', U64 * 32), ('ymmh', U64 * 32), ('budget', U64), ('poll_at', U64),
                ('steps_done', U64), ('fault_va', U64), ('fault_access', U32),
                ('misaligned', U32), ('pgd', U64), ('serial', U64), ('ram_origin', U64),
                ('legacy_first', U32), ('legacy_end', U32), ('legacy_zero', U32),
                ('smc_count', U32), ('new_code_frame', U32), ('v3_active', U32),
                ('xmm_dirty', U32), ('vcpu_id', U32), ('aot_hits', U64),
                ('aot_entries', U64), ('aot_fallbacks', U64), ('tlb_walks', U64),
                ('ram_first', U64), ('ram_end', U64), ('ram_zero', U64)]


class Failure(Exception):
    """A verification failure carrying structured detail for replay."""

    def __init__(self, message, **detail):
        super().__init__(message)
        self.detail = detail


def require(ok, detail, **extra):
    if not ok:
        raise ValueError(f'{detail}: {extra}' if extra else str(detail))


def fragment(width, op, cc, live=False, reg=0, high=False):
    """INC/DEC low GPR + Jcc rel8; both edges end at distinct UD2 tripwires.

    With ``live=False`` the first instruction on both edges is CMP EDX,EDX,
    which defines every arithmetic flag (dead-flag fusion shape). With
    ``live=True`` both edges are bare UD2 (flags live at the exit).
    """
    require(width in (1, 2, 4, 8) and op in ('inc', 'dec') and 0 <= cc < 16 and 0 <= reg < 16,
            'invalid INC/DEC input')
    require(not high or (width == 1 and reg < 4), 'invalid high byte')
    rex = 0x40 | (8 if width == 8 else 0) | (reg >> 3)
    prefix = b'\x66' if width == 2 else b''
    if rex != 0x40 or (width == 1 and reg >= 4):
        prefix += bytes([rex])
    modrm = 0xc0 | (8 if op == 'dec' else 0) | (reg & 7) | (4 if high else 0)
    alu = prefix + bytes([0xfe if width == 1 else 0xff, modrm])
    edge = (b'' if live else b'\x39\xd2') + b'\x0f\x0b'
    return compose_fragment(alu, cc, edge, edge)


def compose_fragment(alu, cc, fall_edge, taken_edge):
    """Place an INC/DEC + Jcc rel8 whose taken target skips ``fall_edge``."""
    require(0 <= cc < 16, 'invalid condition code')
    require(0 < len(fall_edge) < 128, 'fall edge out of rel8 range')
    return alu + bytes([0x70 + cc, len(fall_edge)]) + fall_edge + taken_edge


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


# Guest XMM/YMM images of the base machine (range(32)/range(32,64) u64 halves).
INITIAL_XMM_SHA = sha(struct.pack('<32Q', *range(32)))
INITIAL_YMMH_SHA = sha(struct.pack('<32Q', *range(32, 64)))


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, f'duplicate JSON key {key!r}')
        out[key] = value
    return out


def strict_json(text):
    return json.loads(text, object_pairs_hook=_unique_pairs)


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode('utf-8') + b'\n'
    with tempfile.NamedTemporaryFile(mode='wb', dir=path.parent, delete=False) as handle:
        handle.write(payload)
    Path(handle.name).replace(path)


# ---------------------------------------------------------------------------
# Unified schema-2 proof manifest
# ---------------------------------------------------------------------------

def _repo_root():
    return Path(__file__).resolve().parents[3]


def rules_sha256(root=None):
    """SHA-256 of the reviewed rule file an unproven sidecar must pin."""
    path = (Path(root) if root is not None else _repo_root()) / RULES_SHA256_PATH
    require(path.is_file(), f'reviewed rule file missing: {RULES_SHA256_PATH}', path=str(path))
    return sha(path.read_bytes())


def load_proof(path, *, replay=False, backend='auto'):
    """Validate the unified schema-2 proof manifest.

    Always checks the schema, the canonical ``manifestSha256``, the ruleId /
    ruleIds identity, the reviewed ``sourceSha256`` pins and the per-rule
    check inventory (names unique, expected == result, one of sat/unsat).
    With ``replay=True`` the pinned solver recomputes every obligation through
    tools/aot/formal/run.py and the manifest digest must match again.
    """
    path = Path(path)
    root = _repo_root()
    require(path.is_file(), f'proof manifest not found: {path}')
    raw = path.read_bytes()
    try:
        record = strict_json(raw.decode('utf-8'))
    except (OSError, ValueError) as exc:
        raise ValueError(f'cannot read proof manifest: {exc}')
    require(isinstance(record, dict), 'proof manifest must be a JSON object')
    require(record.get('schema') == PROOF_SCHEMA,
            f'proof schema must be {PROOF_SCHEMA}', schema=record.get('schema'))
    require(record.get('status') == 'pass', 'proof manifest status is not pass',
            status=record.get('status'))
    require(record.get('ruleId') == RULE_ID, f'proof ruleId must be {RULE_ID}',
            ruleId=record.get('ruleId'))
    require(record.get('ruleIds') == list(RULE_IDS),
            'proof ruleIds must match the four unified rule identities',
            ruleIds=record.get('ruleIds'))
    require(record.get('runtimeVerified') is False,
            'proof manifest runtimeVerified must stay false; runtime evidence lives in diff reports')
    digest = record.get('manifestSha256')
    require(isinstance(digest, str) and _SHA_RE.fullmatch(digest),
            'proof manifestSha256 missing or malformed', manifestSha256=digest)
    body = {key: value for key, value in record.items() if key != 'manifestSha256'}
    require(sha(canonical(body)) == digest, 'proof manifest SHA-256 mismatch',
            manifestSha256=digest, recomputed=sha(canonical(body)))

    solver = record.get('solver')
    require(isinstance(solver, dict) and solver.get('name') == 'z3', 'proof solver must be z3')
    require(isinstance(solver.get('version'), str)
            and re.fullmatch(r'\d+\.\d+\.\d+', solver['version']) is not None,
            'proof solver version must be pinned', version=solver.get('version'))
    require(type(solver.get('timeoutMs')) is int and solver['timeoutMs'] > 0,
            'proof solver timeoutMs must be positive')
    require(type(solver.get('randomSeed')) is int, 'proof solver randomSeed must be an integer')

    sources = record.get('sourceSha256')
    require(isinstance(sources, dict) and sources, 'proof sourceSha256 must be a non-empty object')
    for name, expected in sources.items():
        require(isinstance(name, str) and name and '..' not in Path(name).parts
                and not Path(name).is_absolute(), f'invalid proof source path {name!r}')
        require(isinstance(expected, str) and _SHA_RE.fullmatch(expected),
                f'proof source hash malformed: {name}')
        source = root / name
        require(source.is_file(), f'proof source missing: {name}', source=name)
        actual = sha(source.read_bytes())
        require(actual == expected, f'proof source hash mismatch: {name}',
                source=name, expected=expected, actual=actual)

    checks = record.get('checks')
    require(isinstance(checks, list) and checks, 'proof checks must be a non-empty list')
    seen = set()
    per_rule = {rule_id: {'checks': 0, 'proofs': 0, 'negative': 0} for rule_id in RULE_IDS}
    for index, row in enumerate(checks):
        require(isinstance(row, dict), f'proof check {index} must be an object')
        rule_id = row.get('ruleId')
        require(rule_id in per_rule, f'proof check {index} has unknown ruleId {rule_id!r}')
        name = row.get('case')
        require(isinstance(name, str) and name.isascii() and name, f'proof check {index} bad case name')
        require(name not in seen, f'proof check case repeated: {name}')
        seen.add(name)
        expected, result = row.get('expected'), row.get('result')
        require(expected in ('sat', 'unsat') and result in ('sat', 'unsat'),
                f'proof check {name} expected/result must be sat or unsat',
                expected=expected, result=result)
        require(result == expected, f'proof check {name} result contradicts expected',
                expected=expected, result=result)
        require(isinstance(row.get('smtSha256'), str) and _SHA_RE.fullmatch(row['smtSha256']),
                f'proof check {name} smtSha256 malformed')
        counts = per_rule[rule_id]
        counts['checks'] += 1
        counts['proofs' if result == 'unsat' else 'negative'] += 1
    for rule_id, counts in per_rule.items():
        require(counts['checks'] > 0 and counts['proofs'] > 0,
                f'proof has no obligations for {rule_id}')
    proofs = sum(counts['proofs'] for counts in per_rule.values())
    negative = sum(counts['negative'] for counts in per_rule.values())
    if 'proofs' in record:
        require(record['proofs'] == proofs, 'proof proofs count mismatch',
                expected=proofs, actual=record['proofs'])
    if 'negativeCases' in record:
        require(record['negativeCases'] == negative, 'proof negativeCases count mismatch',
                expected=negative, actual=record['negativeCases'])
    if 'rulesSha256' in record:
        require(isinstance(record['rulesSha256'], str) and _SHA_RE.fullmatch(record['rulesSha256']),
                'proof rulesSha256 malformed')

    replayed = False
    if replay:
        import sys
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        from tools.aot.formal import run as formal
        current = formal.verify(path, backend=backend)
        require(current['manifestSha256'] == digest,
                'replayed proof manifest differs from the recorded digest')
        replayed = True

    return {
        'path': str(path),
        'fileSha256': sha(raw),
        'schema': PROOF_SCHEMA,
        'ruleId': RULE_ID,
        'ruleIds': list(RULE_IDS),
        'manifestSha256': digest,
        'scope': record.get('scope'),
        'solver': dict(solver),
        'rulesSha256': record.get('rulesSha256'),
        'sourceSha256': dict(sources),
        'rules': per_rule,
        'proofs': proofs,
        'negativeCases': negative,
        'replayed': replayed,
    }


def proof_summary(proof):
    return {'ruleId': proof['ruleId'], 'ruleIds': list(proof['ruleIds']),
            'manifestSha256': proof['manifestSha256']}


def is_unproven(proof):
    """True when the evidence record came from :func:`unproven_proof`."""
    return isinstance(proof, dict) and proof.get('unproven') is True


def unproven_proof(root=None):
    """Report evidence for a differential run without a replayed proof manifest.

    Rule enablement is gated by differential/oracle coverage, so a build may run
    the rules without a solver digest.  There is then no manifest digest to pin,
    so the reviewed rule file becomes the binding: every DLL sidecar must carry
    its real SHA-256 and both rule identities must stay unproven.
    """
    return {
        'path': None, 'fileSha256': None, 'schema': PROOF_SCHEMA,
        'ruleId': RULE_ID, 'ruleIds': list(RULE_IDS), 'manifestSha256': None,
        'scope': None, 'solver': None, 'rulesSha256': rules_sha256(root),
        'sourceSha256': {}, 'rules': {}, 'proofs': 0, 'negativeCases': 0,
        'replayed': False, 'unproven': True,
    }


def load_evidence(path=None, *, replay=False, backend='auto'):
    """Evidence of one differential run: ``--proof`` is optional.

    An explicit manifest stays strict (see :func:`load_proof`).  Without one the
    unproven contract applies: the sidecar must carry ``arithmeticProof: null``
    and a top-level ``rulesSha256`` equal to the real SHA-256 of
    ``tools/aot/formal/rules.json``, and the DLL rule identity must stay unproven
    (solver version 0, all-zero digest).  Replaying obligations needs an explicit
    manifest, so ``replay`` without one is refused.
    """
    require(not (replay and path is None), 'proof replay needs an explicit proof manifest')
    if path is None:
        return unproven_proof()
    return load_proof(path, replay=replay, backend=backend)


# ---------------------------------------------------------------------------
# Machine: one DLL, one physical address space
# ---------------------------------------------------------------------------

def _normalize_expect(expect):
    if expect is None:
        return None
    if expect == 'on':
        return dict(EXPECT_ON)
    if expect == 'off':
        return dict(EXPECT_OFF)
    if isinstance(expect, dict):
        require(set(expect) == set(RULE_FLAGS), f'expect must name {RULE_FLAGS}')
        require(all(isinstance(expect[key], bool) for key in RULE_FLAGS),
                'expect flags must be booleans')
        return dict(expect)
    raise ValueError(f'unsupported expect specification {expect!r}')


def parse_identity(identity):
    """Decode the 48-byte little-endian JitRuleIdentity of one build."""
    require(isinstance(identity, (bytes, bytearray)) and len(identity) == 48,
            'rule identity must be 48 bytes')
    return struct.unpack('<HHIQ32s', bytes(identity))


def check_sidecar(info, dll_sha=None, *, expect=None, proof=None, root=None, label=None):
    """Validate a DLL sidecar and return the contract it establishes.

    The returned object carries the mode (``unproven``), the digest the exported
    JitRuleIdentity must show (``digest``), the expected feature mask, the sidecar
    flags and, for an unproven build, the ``rulesSha256`` binding.

    An explicit ``--proof`` (``proof`` is a loaded manifest or its digest) stays
    strict: ``arithmeticProof`` must declare the probe's digest and the identity
    must show a nonzero solver version.  Without one the unproven contract
    applies instead of a digest: ``arithmeticProof`` must be null and the
    top-level ``rulesSha256`` must be the real SHA-256 of
    ``tools/aot/formal/rules.json``.
    """
    require(isinstance(info, dict), 'DLL sidecar must be a JSON object')
    if dll_sha is not None:
        require(dll_sha == info.get('dllSha256'), 'DLL digest mismatch',
                expected=info.get('dllSha256'), actual=dll_sha)
    require(info.get('ruleStats') is True, 'incorrect diagnostic build: ruleStats must be true')
    for flag in RULE_FLAGS:
        require(isinstance(info.get(flag), bool),
                f'incorrect sidecar: {flag} must be a boolean')
    expected_features = (FEATURE_RULE_STATS
                         | (FEATURE_INCDEC_JCC if info['incdecJcc'] else 0)
                         | (FEATURE_ALU_JCC if info['aluJcc'] else 0)
                         | (FEATURE_SINGLE_PAGE if info['singlePage'] else 0))
    normalized = _normalize_expect(expect)
    if normalized is not None:
        for flag in RULE_FLAGS:
            require(info[flag] is normalized[flag],
                    f'{label}: {flag} must be {normalized[flag]}' if label
                    else f'{flag} must be {normalized[flag]}',
                    actual=info[flag])
    proof_info = info.get('arithmeticProof')
    unproven = proof is None or is_unproven(proof)
    rules_sha = None
    if unproven:
        require(proof_info is None,
                'sidecar arithmeticProof must be null for an unproven build',
                arithmeticProof=proof_info)
        rules_sha = info.get('rulesSha256')
        require(isinstance(rules_sha, str) and _SHA_RE.fullmatch(rules_sha),
                'unproven sidecar rulesSha256 missing or malformed', rulesSha256=rules_sha)
        expected_rules = rules_sha256(root)
        require(rules_sha == expected_rules,
                f'unproven sidecar rulesSha256 is not {RULES_SHA256_PATH}',
                expected=expected_rules, actual=rules_sha)
        digest = UNPROVEN_DIGEST
    else:
        require(isinstance(proof_info, dict), 'DLL sidecar lacks arithmeticProof')
        require(proof_info.get('ruleId') == RULE_ID,
                f'sidecar arithmeticProof.ruleId must be {RULE_ID}',
                ruleId=proof_info.get('ruleId'))
        require(proof_info.get('ruleIds') == list(RULE_IDS),
                'sidecar arithmeticProof.ruleIds must match the unified proof',
                ruleIds=proof_info.get('ruleIds'))
        digest = proof_info.get('manifestSha256')
        require(isinstance(digest, str) and _SHA_RE.fullmatch(digest),
                'sidecar arithmeticProof.manifestSha256 missing or malformed')
        if isinstance(proof, dict):
            proof_digest, proof_rules = proof.get('manifestSha256'), proof.get('ruleIds')
        else:
            proof_digest, proof_rules = proof, None
        if proof_digest is not None:
            require(digest == proof_digest, 'sidecar proof manifest does not match --proof',
                    expected=proof_digest, actual=digest)
        if proof_rules is not None:
            require(list(proof_rules) == list(RULE_IDS), 'proof ruleIds mismatch')
    return {'unproven': unproven, 'digest': digest, 'rulesSha256': rules_sha,
            'expected_features': expected_features,
            'flags': {flag: info[flag] for flag in RULE_FLAGS}}


def check_identity(identity, info, expected_features, digest, *, unproven):
    """Validate an exported JitRuleIdentity against its sidecar contract."""
    rule_abi, features, solver, build, manifest = parse_identity(identity)
    require(rule_abi == info.get('ruleAbi') == 1, 'DLL rule ABI mismatch')
    require(features == expected_features, 'DLL feature mask does not match the sidecar flags',
            expected=expected_features, actual=features)
    require(_HEX16_RE.fullmatch(str(info.get('buildId', ''))) is not None
            and build == int(info['buildId'], 16), 'DLL build identity mismatch')
    require(info.get('abiVersion') in (1, 2), 'unsupported DLL abiVersion')
    if unproven:
        require(solver == 0, 'unproven DLL rule solver identity must be zero', solver=solver)
        require(manifest == bytes(32), 'unproven DLL rule identity digest must be all zero',
                digest=manifest.hex())
    else:
        require(solver != 0, 'DLL rule solver identity is zero')
    require(manifest.hex() == digest, 'DLL rule identity manifest does not match the sidecar')
    return {'ruleAbi': rule_abi, 'features': features, 'solver': solver, 'buildId': build}


class Machine:
    """One DLL has one physical address space. Keep RAM and the DLL alive together.

    ``proof`` is the evidence record: a loaded manifest (or its digest) keeps the
    strict proof contract, while ``None`` -- or :func:`unproven_proof`, which is
    what ``--proof``-less runs pass -- applies the unproven contract instead.
    """
    def __init__(self, path, proof=None, *, expect=None):
        self.path = Path(path).resolve()
        require(self.path.is_file(), f'DLL not found: {self.path}')
        sidecar = self.path.with_suffix('.json')
        require(sidecar.is_file(), f'DLL sidecar missing: {sidecar}')
        try:
            info = strict_json(sidecar.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise ValueError(f'cannot read DLL sidecar {sidecar}: {exc}')
        actual_sha = sha(self.path.read_bytes())
        contract = check_sidecar(info, actual_sha, expect=expect, proof=proof,
                                 label=self.path.name)
        self.info = info
        self.sha256 = actual_sha
        self.flags = contract['flags']
        self.expected_features = contract['expected_features']
        self.unproven = contract['unproven']
        self.rules_sha256 = contract['rulesSha256']
        self.lib = C.CDLL(str(self.path))
        try:
            self.call = self.bind('run', C.c_int, C.POINTER(State))
            self.abi = self.bind('abi_version', U32)()
            frame_type = U64 if self.abi == 2 else U32
            self.mark = self.bind('mark_code_frame', None, U32, frame_type)
            self.invalidate = self.bind('invalidate_frame', None, frame_type)
            self.count = self.bind('incdec_stats', C.c_int, U32, PTR, PTR)
            self.rule_stats = self.bind('rule_stats', U32, U32, PTR, U32)
            self.jit_stats = self.bind('dynjit_stats', None, U32, PTR, PTR, PTR, PTR)
            self.cache = self.bind('set_jitcache_v2', U32, PTR, U32, PTR, U32, U64)
            self.cache_stats = self.bind('jitcache_stats', U32, PTR, U32)
            self.compile = self.bind('jitcache_compile_trace', C.c_int, PTR, U16, U16, PTR, U32, PTR)
            abi = self.bind('abi_version', U32)
            identity_fn = self.bind('rule_identity', C.c_int, PTR)
            enable = self.bind('enable_dynjit_ex', C.c_int, PTR, PTR, PTR, U32, PTR)
        except AttributeError as exc:
            raise ValueError(f'{self.path.name}: missing extended export ({exc})')
        require(C.sizeof(State) == 832 and State.ram_first.offset == 808 and State.vcpu_id.offset == 772
                and State.budget.offset == 680 and abi() in (1, 2), 'AotState ABI mismatch')
        identity = (U8 * 48)()
        require(identity_fn(identity) == 1, 'invalid DLL rule identity')
        self.identity = bytes(identity)
        parsed = check_identity(self.identity, info, self.expected_features, contract['digest'],
                                unproven=self.unproven)
        self.features = parsed['features']
        self.solver = parsed['solver']
        self.rule_abi = parsed['ruleAbi']
        self.build_id = parsed['buildId']
        self.manifest_sha256 = contract['digest']
        k32 = C.WinDLL('kernel32', use_last_error=True)
        require(enable(k32.VirtualAlloc, k32.VirtualProtect, k32.VirtualFree, 64,
                       k32.FlushInstructionCache) == 1, 'DynJIT disabled')
        self.ram = bytearray(PAGE * 32)
        self.origin = C.addressof(U8.from_buffer(self.ram))
        self.serial = 1
        self.frames = {}
        for n in (1, 2, 3):
            struct.pack_into('<Q', self.ram, PAGE * n, ((n + 1) << 10) | 1)
        for va, frame, rights in [(4, 5, 0x5b), (5, 7, 0x5b), (7, 6, 0xd7)]:
            self.map(va, frame, rights)
        for n in range(8, 32):
            self.map(n, n, 0x5b)
        self.base = State(pgd=PAGE, ram_origin=self.origin, legacy_first=PAGE, legacy_end=len(self.ram),
                          ram_first=PAGE, ram_end=len(self.ram),
                          ram_zero=0, mxcsr=0x1f80, fs=0x1100, gs=0x2200)
        self.base.r[:] = [0x5050505000000000 + i for i in range(16)]
        self.base.r[4] = 0x7800
        self.base.xmm[:] = range(32)
        self.base.ymmh[:] = range(32, 64)

    def bind(self, name, result, *args):
        fn = getattr(self.lib, 'chrix_aot_' + name)
        fn.restype, fn.argtypes = result, args
        return fn

    def record(self):
        """Cache identity of this DLL for replayable failure records."""
        return {
            'dllSha256': self.sha256,
            'dllBytes': self.path.stat().st_size,
            'buildId': self.info.get('buildId'),
            'ruleAbi': self.rule_abi,
            'features': self.features,
            'solver': self.solver,
            'flags': dict(self.flags),
            'manifestSha256': self.manifest_sha256,
        }

    def map(self, vpn, frame, rights):
        require(0 <= vpn < 512 and 0 <= frame < len(self.ram) // PAGE, 'invalid mapping')
        self.frames[vpn] = frame
        struct.pack_into('<Q', self.ram, 4 * PAGE + vpn * 8, (frame << 10) | rights)
        self.serial += 1

    def put(self, va, data, *, invalidate=False):
        while data:
            vpn, off = divmod(va, PAGE)
            frame = self.frames[vpn] * PAGE
            chunk = data[:PAGE - off]
            self.ram[frame + off:frame + off + len(chunk)] = chunk
            if invalidate:
                self.invalidate(frame)
            va += len(chunk)
            data = data[len(chunk):]

    def state(self, rip, rax=0, cf=0, limit=16, vid=0):
        require(0 <= limit <= 1024 and 0 <= vid < 16, 'bad slice')
        st = State.from_buffer_copy(self.base)
        st.rip, st.r[0], st.rflags = rip, rax, 0x202 | cf
        st.serial, st.vcpu_id, st.new_code_frame = self.serial, vid, 1
        st.budget, st.poll_at = 1024, 1024 - limit
        return st

    def run(self, st):
        retired = 0
        for _ in range(5):
            before = st.budget
            rc = self.call(C.byref(st))
            require(rc == st.exit_code, 'inconsistent exit code')
            require(st.steps_done == before - st.budget, 'retired steps disagree with budget')
            retired += st.steps_done
            if rc != MARKCODE:
                st.steps_done = retired
                return st
            frame = st.new_code_frame
            require(frame % PAGE == 0 and PAGE <= frame < len(self.ram), 'invalid markcode frame')
            self.mark(st.vcpu_id, frame)
            st.new_code_frame = 1
        raise RuntimeError('repeated MARKCODE without progress')

    def stats(self, vid=0):
        """13-reason INC/DEC decision counters plus the last fused rule bytes."""
        counts, code = (U64 * len(REASONS))(), (U8 * 32)()
        n = self.count(vid, counts, code)
        require(0 <= n <= 32, 'invalid statistics')
        return dict(zip(REASONS, (int(v) for v in counts))), bytes(code[:n])

    def extended(self, vid=0):
        """chrix_aot_rule_stats extended counters (8 keys, RS_COUNT)."""
        values = (U64 * len(RULE_STAT_KEYS))()
        require(self.rule_stats(vid, values, len(RULE_STAT_KEYS)) == len(RULE_STAT_KEYS),
                'invalid extended rule counters')
        return dict(zip(RULE_STAT_KEYS, (int(v) for v in values)))

    def totals(self, vid=0):
        vals = [U64() for _ in range(4)]
        self.jit_stats(vid, *(C.byref(x) for x in vals))
        return dict(zip(DYNJIT_STAT_KEYS, (x.value for x in vals)))


# ---------------------------------------------------------------------------
# Observations (plan 8.3) and counters
# ---------------------------------------------------------------------------

# Plan-8.3 observation keys of dynjit.observe (single contract for all runners).
OBSERVATION_KEYS = ('regs', 'rip', 'rflags', 'exit', 'exitReason', 'steps', 'budget',
                    'fault', 'smc', 'vector_dirty', 'xmm_bytes_digest',
                    'ymmh_bytes_digest', 'ram_bytes_digest', 'changed')


def changed_ranges(before, after):
    """Byte ranges [start, end) whose RAM content changed between two snapshots."""
    if before == after:
        return []
    ranges = []
    n = len(before)
    i = 0
    # Skip equal 4 KiB pages at C speed before the byte scan.
    first = 0
    while first < n and before[first:first + PAGE] == after[first:first + PAGE]:
        first += PAGE
    if first >= n:
        first = 0
    i = first
    start = None
    while i < n:
        if before[i] != after[i]:
            if start is None:
                start = i
        elif start is not None:
            ranges.append([start, i])
            start = None
        i += 1
    if start is not None:
        ranges.append([start, n])
    return ranges


def observe(machine, st, before_ram):
    """Capture the plan-8.3 observation record of one slice."""
    after = bytes(machine.ram)
    exit_code = int(st.exit_code)
    fault = None
    if exit_code == FAULT:
        fault = {'pc': int(st.rip), 'va': int(st.fault_va),
                 'access': int(st.fault_access), 'misaligned': int(st.misaligned)}
    smc = {'count': int(st.smc_count),
           'frame': int(st.fault_va) if exit_code == SMC else 0}
    record = {
        'regs': [int(v) for v in st.r],
        'rip': int(st.rip),
        'rflags': int(st.rflags),
        'exit': exit_code,
        'exitReason': EXIT_NAMES.get(exit_code, f'exit{exit_code}'),
        'steps': int(st.steps_done),
        'budget': int(st.budget),
        'fault': fault,
        'smc': smc,
        'vector_dirty': int(st.xmm_dirty),
        'xmm_bytes_digest': sha(bytes(st.xmm)),
        'ymmh_bytes_digest': sha(bytes(st.ymmh)),
        'ram_bytes_digest': sha(after),
        'changed': changed_ranges(before_ram, after),
    }
    require(tuple(record) == OBSERVATION_KEYS, 'observation record drifted from OBSERVATION_KEYS')
    return record


def snapshot_counters(machine, vid=0):
    counts, _ = machine.stats(vid)
    return {'rule': machine.extended(vid), 'incdec': counts, 'dynjit': machine.totals(vid)}


def counter_delta(before, after):
    return {group: {key: after[group][key] - before[group][key] for key in before[group]}
            for group in before}


def report_header(suite, rule_id, proof, on=None, off=None):
    report = {
        'schema': PROOF_SCHEMA, 'suite': suite, 'ruleId': rule_id, 'status': 'fail',
        'proof': proof_summary(proof), 'manifestSha256': proof['manifestSha256'],
        'proofFileSha256': proof['fileSha256'],
        'candidateSha256': None, 'baselineSha256': None, 'dlls': None,
        'hits': 0, 'counters': None,
        'error': None, 'failure': None, 'replay': None,
    }
    if is_unproven(proof):
        # Marks unproven mode: the reviewed rule digest replaces the proof digest and is
        # re-established per DLL by attach_dlls once both sidecars are validated.
        report['unprovenRulesSha256'] = proof.get('rulesSha256')
    if on is not None or off is not None:
        attach_dlls(report, on, off)
    return report


def attach_dlls(report, on, off):
    report['candidateSha256'] = on.sha256 if on is not None else None
    report['baselineSha256'] = off.sha256 if off is not None else None
    report['dlls'] = {
        'candidate': on.record() if on is not None else None,
        'baseline': off.record() if off is not None else None,
    }
    require(report['candidateSha256'] != report['baselineSha256'],
            'candidate and baseline must be two different DLL builds')
    modes = [getattr(machine, 'unproven', False)
             for machine in (on, off) if machine is not None]
    if any(modes):
        # An unproven run has no manifest digest; both DLLs must pin the same reviewed
        # rule file digest, which each machine already checked against the real file.
        require(on is not None and off is not None and all(modes),
                'candidate and baseline must both be unproven builds')
        bindings = [getattr(on, 'rules_sha256', None), getattr(off, 'rules_sha256', None)]
        require(isinstance(bindings[0], str) and bindings[0] == bindings[1],
                'candidate and baseline must pin the same rules file digest',
                candidate=bindings[0], baseline=bindings[1])
        report['unprovenRulesSha256'] = bindings[0]


def minimize(record, suggest, fails, max_trials=48):
    """Greedy bounded failure minimisation over simplified candidate inputs."""
    current = record
    attempts = 0
    improved = True
    while improved and attempts < max_trials:
        improved = False
        for candidate in suggest(current):
            if attempts >= max_trials:
                break
            attempts += 1
            if fails(candidate):
                current = candidate
                improved = True
                break
    return current, attempts


def add_random_arguments(parser):
    """Add the replayable randomized differential options to a runner parser."""
    parser.add_argument('--random-seed', type=int, default=DEFAULT_RANDOM_SEED,
                        help='non-negative seed of the replayable randomized differential '
                             f'(default: {DEFAULT_RANDOM_SEED})')
    parser.add_argument('--random-cases', type=int, default=DEFAULT_RANDOM_CASES,
                        help='number of randomized differential cases '
                             f'(default: {DEFAULT_RANDOM_CASES})')


def random_parameters(args):
    """Validate and return the (seed, cases) randomized differential options."""
    seed = getattr(args, 'random_seed', None)
    cases = getattr(args, 'random_cases', None)
    require(type(seed) is int and seed >= 0,
            '--random-seed must be a non-negative integer', seed=seed)
    require(type(cases) is int and cases > 0,
            '--random-cases must be a positive integer', cases=cases)
    return seed, cases


def randomized_summary(seed, cases, failures):
    """The top-level ``randomized`` report object: real counts only."""
    require(type(seed) is int and seed >= 0,
            'randomized seed must be a non-negative integer', seed=seed)
    require(type(cases) is int and cases > 0,
            'randomized cases must be a positive integer', cases=cases)
    require(type(failures) is int and failures >= 0,
            'randomized failures must be a non-negative integer', failures=failures)
    return {'seed': seed, 'cases': cases, 'failures': failures}


def execute_randomized(seed, cases, evaluate, report):
    """Run every generated case through ``evaluate`` and count what really ran.

    ``report['randomized']`` only ever holds actual counts: ``cases`` grows once
    per attempted case and ``failures`` once when an evaluator raises.  A clean
    pass records the exact ``{seed, cases, failures: 0}`` object.
    """
    require(type(seed) is int and seed >= 0,
            'randomized seed must be a non-negative integer', seed=seed)
    cases = list(cases)
    require(cases, 'randomized differential produced no cases')
    report['randomized'] = {'seed': seed, 'cases': 0, 'failures': 0}
    try:
        for case in cases:
            report['randomized']['cases'] += 1
            evaluate(case)
    except Exception:
        report['randomized']['failures'] += 1
        raise
    report['randomized'] = randomized_summary(seed, report['randomized']['cases'], 0)
    return report['randomized']


def load_replay(path):
    path = Path(path)
    require(path.is_file(), f'replay file not found: {path}')
    record = strict_json(path.read_text(encoding='utf-8'))
    require(isinstance(record, dict), 'replay record must be a JSON object')
    return record


def json_safe(value):
    """Convert bytes/tuples/sets/dicts into JSON-serialisable values for reports."""
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, (set, frozenset)):
        return sorted(json_safe(item) for item in value)
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return value
    if isinstance(value, float):
        return value
    if isinstance(value, Path):
        return str(value)
    return str(value)
