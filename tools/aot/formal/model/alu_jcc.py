# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite QF_BV obligations for a register CMP/TEST/ADD/SUB/AND/OR/XOR producer and one Jcc.

Scope, read off tools/aot/aot_dynjit.h: the dead-flags fusion (`fused_jcc[bi]`
with `prev->flags |= DF_SKIP`, reached when `!live`) and the live-flags fusion
(`jcc_mat[bi]` bits 0/1 per edge plus a kind of 1 = lahf+seto, 2 = lahf only,
reached when `live`).  Both only fire when the producer is a *register* form
without DF_DHI8/DF_SHI8 and without a memory operand; the memory producers
DOP_ALU_RM/MR/MI and DOP_TEST_MR/MI fault before the ALU executes and are
deliberately out of scope here, as are the high-byte forms.

One model covers every operation:

  op     guest result   save kind        destination
  cmp    x - y          lahf+seto (0xd5) unchanged
  add    x + y          lahf+seto (0xd5) written
  sub    x - y          lahf+seto (0xd5) written
  test   x & y          lahf only (0xc4) unchanged
  and    x & y          lahf only (0xc4) written
  or     x | y          lahf only (0xc4) written
  xor    x ^ y          lahf only (0xc4) written

Every obligation compares two independent formulations of the same instruction:

  guest  Intel SDM definitions: carry/borrow out of the MSB by one-bit widening,
         overflow from the sign of both operands and of the result, nibble
         carry/borrow for AF, explicit eight-bit count for PF.
  host   what the emitter actually observes: the result through the
         two's-complement identity or De Morgan, CF/OF by comparison forms, AF
         through the xor identity, PF through the 0x9669 lookup, and then the
         exact lahf/seto/and/or masks of em_save_flags_arith (0xd5, OF<<11) and
         em_save_flags_logic (0xc4) merged by em_update_rflags(..., 0x8d5, ...).
         No obligation relates a definition to itself: `saved` is built only from
         the h-flags, `guestFlags` only from the g-flags.

Liveness shapes per operation and width:

  dead-branch   flags dead on both edges: the Jcc reads the host hardware flags
                of the producer directly and nothing is written back.  All
                sixteen conditions are compared one by one, and the destination
                is compared when the producer writes one.
  live-taken    flags live: the branch is taken.  `taken` is the architectural
                condition selected by the free 4-bit `cc`, so the obligation is
                the implication "condition holds -> the materialised RFLAGS is
                the guest RFLAGS", for all sixteen conditions at once.
  live-fall     the same for the fallthrough edge (the condition does not hold).
  cold-exit     the edge leaves the trace: guest RFLAGS and the destination are
                materialised before the exit.

`reach-taken` / `reach-fall` are satisfiability witnesses that the selector
obligations are not vacuous.  TEST/AND/OR/XOR clear CF and OF, so the conditions
O and B can never be taken and NO and AE can never fall through: those four
edges are proved unreachable by `unreachable-taken-*` / `unreachable-fall-*`
instead of being counted as proved edges.

Nothing here claims anything about emitted machine code, trace scheduling, page
boundaries, the step budget or memory; those need the L2/L3 obligations.
"""

CC = ('O', 'NO', 'B', 'AE', 'E', 'NE', 'BE', 'A', 'S', 'NS', 'P', 'NP', 'L', 'GE', 'LE', 'G')
OPS = ('cmp', 'test', 'add', 'sub', 'and', 'or', 'xor')
WIDTHS = (1, 2, 4, 8)

ARITH = ('cmp', 'add', 'sub')             # lahf+seto save; AF is architecturally defined
LOGIC = ('test', 'and', 'or', 'xor')      # lahf-only save; guest and host AF are undefined
WRITES = ('add', 'sub', 'and', 'or', 'xor')   # the producer writes a result register

FLAG_MASK = 0x8D5                 # OF|SF|ZF|AF|PF|CF: bits em_update_rflags rewrites
AF_BIT = 0x10
KEEP_MASK = ((1 << 64) - 1) ^ FLAG_MASK
LOGIC_MASK = FLAG_MASK & ~AF_BIT  # AF is undefined for the logic group, everything else is fixed
INCDEC_MASK = 0x8D4               # em_save_flags_incdec keeps CF from the old RFLAGS

PROOF_KINDS = ('dead-branch', 'live-taken', 'live-fall', 'cold-exit')


def _bv(value, bits=64):
    return f'(_ bv{value} {bits})'


def _odd(vector):
    """True when the eight bits of `vector` hold an odd number of ones."""
    return '(xor ' + ' '.join(f'(= ((_ extract {i} {i}) {vector}) #b1)' for i in range(8)) + ')'


def _word(entries):
    """Twelve RFLAGS bits from bit 11 down to bit 0; None means constant zero."""
    parts, zeros = [], 0
    for entry in entries:
        if entry is None:
            zeros += 1
            continue
        if zeros:
            parts.append('#b' + '0' * zeros)
            zeros = 0
        parts.append(f'(ite {entry} #b1 #b0)')
    if zeros:
        parts.append('#b' + '0' * zeros)
    if len(parts) == 1:
        return parts[0]
    return '(concat ' + ' '.join(parts) + ')'


def _write(value, bits, wrong=False):
    """Destination register after a `bits`-wide write; wrong=True is the mutant rule."""
    if bits == 8:
        good, bad = f'(concat ((_ extract 63 8) r) {value})', f'((_ zero_extend 56) {value})'
    elif bits == 16:
        good, bad = f'(concat ((_ extract 63 16) r) {value})', f'((_ zero_extend 48) {value})'
    elif bits == 32:
        good, bad = f'((_ zero_extend 32) {value})', f'(concat ((_ extract 63 32) r) {value})'
    else:
        good, bad = value, f'((_ zero_extend 32) ((_ extract 31 0) {value}))'
    return bad if wrong else good


def _guest_cc(p):
    """Sixteen architectural branch conditions over a `p`-prefixed flag set."""
    return (f'{p}OF', f'(not {p}OF)', f'{p}CF', f'(not {p}CF)', f'{p}ZF', f'(not {p}ZF)',
            f'(or {p}CF {p}ZF)', f'(and (not {p}CF) (not {p}ZF))', f'{p}SF', f'(not {p}SF)',
            f'{p}PF', f'(not {p}PF)', f'(distinct {p}SF {p}OF)', f'(= {p}SF {p}OF)',
            f'(or {p}ZF (distinct {p}SF {p}OF))', f'(and (not {p}ZF) (= {p}SF {p}OF))')


def _native_cc(p):
    """The same sixteen conditions as the native x86 encoding: base[i>>1] ^ (i&1)."""
    base = (f'{p}OF', f'{p}CF', f'{p}ZF', f'(or {p}CF {p}ZF)', f'{p}SF', f'{p}PF',
            f'(xor {p}SF {p}OF)', f'(or {p}ZF (xor {p}SF {p}OF))')
    return tuple(base[i >> 1] if not i & 1 else f'(not {base[i >> 1]})' for i in range(16))


def _condition_values(cf, of, zf, sf, pf):
    """The sixteen conditions evaluated on one concrete flag tuple."""
    lt = sf != of
    return {'O': of, 'NO': not of, 'B': cf, 'AE': not cf, 'E': zf, 'NE': not zf,
            'BE': cf or zf, 'A': not cf and not zf, 'S': sf, 'NS': not sf,
            'P': pf, 'NP': not pf, 'L': lt, 'GE': not lt, 'LE': zf or lt,
            'G': not zf and not lt}


def constant_conditions(op):
    """Return (never, always): conditions fixed by the CF/OF the operation produces.

    TEST/AND/OR/XOR clear CF and OF, so a condition decided by CF and OF alone can
    never be taken, and its negation can never fall through.  The arithmetic
    operations leave CF and OF data dependent, so nothing is constant for them.
    """
    if op not in OPS:
        raise ValueError('unsupported operation')
    if op in ARITH:
        return (), ()
    rows = [_condition_values(False, False, zf, sf, pf)
            for zf in (False, True) for sf in (False, True) for pf in (False, True)]
    never = tuple(c for c in CC if not any(row[c] for row in rows))
    always = tuple(c for c in CC if all(row[c] for row in rows))
    return never, always


class _Model:
    """Definitions shared by every obligation of one operation and width."""

    def __init__(self, op, width, parity='#x9669', guest_only=False):
        if op not in OPS or width not in WIDTHS:
            raise ValueError('unsupported operation or width')
        self.op, self.width, self.parity = op, width, parity
        self.bits = width * 8
        self.arith = op in ARITH
        self.writes = op in WRITES
        self.guest_only = guest_only
        self.mask = FLAG_MASK if self.arith else LOGIC_MASK
        self.head = ['(set-logic QF_BV)',
                     '(declare-const r (_ BitVec 64))',
                     '(declare-const s (_ BitVec 64))',
                     '(declare-const flags (_ BitVec 64))',
                     '(declare-const cc (_ BitVec 4))']
        if not self.arith:
            self.head += ['(declare-const guestAF Bool)', '(declare-const hostAF Bool)']
        if not guest_only:
            self.head += ['(declare-const chargeA (_ BitVec 64))',
                          '(declare-const chargeB (_ BitVec 64))']
        self._guest()
        if not guest_only:
            self._host()

    def define(self, name, body, sort='Bool'):
        self.head.append(f'(define-fun {name} () {sort} {body})')

    def smt(self, assertion, note):
        return '\n'.join(self.head) + f'\n; {note}\n(assert {assertion})\n(check-sat)\n'

    def _guest(self):
        n, top, op = self.bits, self.bits - 1, self.op
        bv, zero = f'(_ BitVec {n})', _bv(0, n)
        define = self.define
        define('x', f'((_ extract {top} 0) r)', bv)
        define('y', f'((_ extract {top} 0) s)', bv)
        define('sx', f'((_ extract {top} {top}) x)', '(_ BitVec 1)')
        define('sy', f'((_ extract {top} {top}) y)', '(_ BitVec 1)')
        define('lx', '((_ extract 3 0) x)', '(_ BitVec 4)')
        define('ly', '((_ extract 3 0) y)', '(_ BitVec 4)')
        # ---- guest specification (Intel SDM) ----
        define('g', '(bvadd x y)' if op == 'add' else
                    '(bvor x y)' if op == 'or' else
                    '(bvxor x y)' if op == 'xor' else
                    '(bvand x y)' if op in ('test', 'and') else '(bvsub x y)', bv)
        define('glow', '((_ extract 7 0) g)', '(_ BitVec 8)')
        define('gSF', f'(= ((_ extract {top} {top}) g) #b1)')
        define('gZF', f'(= g {zero})')
        define('gPF', f'(not {_odd("glow")})')
        if op == 'add':
            define('gCF', f'(= ((_ extract {n} {n}) (bvadd ((_ zero_extend 1) x) ((_ zero_extend 1) y))) #b1)')
            define('gOF', f'(and (= sx sy) (distinct ((_ extract {top} {top}) g) sx))')
            define('gAF', '(= ((_ extract 4 4) (bvadd ((_ zero_extend 1) lx) ((_ zero_extend 1) ly))) #b1)')
        elif op in LOGIC:
            define('gCF', 'false')
            define('gOF', 'false')
            define('gAF', 'guestAF')          # architecturally undefined, unconstrained
        else:
            define('gCF', f'(= ((_ extract {n} {n}) (bvsub ((_ zero_extend 1) x) ((_ zero_extend 1) y))) #b1)')
            define('gOF', f'(and (distinct sx sy) (distinct ((_ extract {top} {top}) g) sx))')
            define('gAF', '(= ((_ extract 4 4) (bvsub ((_ zero_extend 1) lx) ((_ zero_extend 1) ly))) #b1)')
        # ---- the architectural RFLAGS word this instruction must produce ----
        define('wordGuest', _word(['gOF', None, None, None, 'gSF', 'gZF', None, 'gAF', None,
                                   'gPF', None, 'gCF']), '(_ BitVec 12)')
        define('guestFlags',
               f'(bvor (bvand flags (bvnot {_bv(FLAG_MASK)})) ((_ zero_extend 52) wordGuest))',
               '(_ BitVec 64)')
        define('guestDst', _write('g', n) if self.writes else 'r', '(_ BitVec 64)')
        # ---- which edge the machine takes: `cc` selects one of the sixteen conditions ----
        taken = _guest_cc('g')[-1]
        for index in range(14, -1, -1):
            taken = f'(ite (= cc #x{index:x}) {_guest_cc("g")[index]} {taken})'
        define('taken', taken)

    def _host(self):
        n, top, op = self.bits, self.bits - 1, self.op
        bv, zero = f'(_ BitVec {n})', _bv(0, n)
        define = self.define
        # ---- host side: what the emitter observes after the fused instruction ----
        define('h', '(bvsub x (bvneg y))' if op == 'add' else
                    '(bvnot (bvor (bvnot x) (bvnot y)))' if op in ('test', 'and') else
                    '(bvnot (bvand (bvnot x) (bvnot y)))' if op == 'or' else
                    '(bvor (bvand x (bvnot y)) (bvand (bvnot x) y))' if op == 'xor' else
                    '(bvadd x (bvneg y))', bv)
        define('hlow', '((_ extract 7 0) h)', '(_ BitVec 8)')
        define('hSF', f'(= ((_ extract {top} {top}) h) #b1)')
        define('hZF', f'(= h {zero})')
        define('fold', '(bvxor ((_ extract 7 4) hlow) ((_ extract 3 0) hlow))', '(_ BitVec 4)')
        define('hPF', f'(= (bvand (bvlshr {self.parity} ((_ zero_extend 12) fold)) #x0001) #x0001)')
        if op == 'add':
            define('hCF', '(bvult h x)')
            define('hOF', f'(or (and (bvsge y {zero}) (bvslt h x)) (and (bvslt y {zero}) (bvsgt h x)))')
            define('hAF', '(= ((_ extract 4 4) (bvxor x (bvxor y h))) #b1)')
        elif op in LOGIC:
            define('hCF', 'false')
            define('hOF', 'false')
            define('hAF', 'hostAF')           # undefined, the logic save never reads it
        else:
            define('hCF', '(bvult x y)')
            define('hOF', f'(or (and (bvsgt y {zero}) (bvsgt h x)) (and (bvslt y {zero}) (bvslt h x)))')
            define('hAF', '(= ((_ extract 4 4) (bvxor x (bvxor y h))) #b1)')

        # ---- flag words and the save sequences of the emitter ----
        define('wordArith', _word(['hOF', None, None, None, 'hSF', 'hZF', None, 'hAF', None,
                                   'hPF', None, 'hCF']), '(_ BitVec 12)')
        define('wordLogic', _word([None, None, None, None, 'hSF', 'hZF', None, None, None,
                                   'hPF', None, None]), '(_ BitVec 12)')
        define('wordIncdec', _word(['hOF', None, None, None, 'hSF', 'hZF', None, 'hAF', None,
                                    'hPF', None, None]), '(_ BitVec 12)')
        keep = f'(bvnot {_bv(FLAG_MASK)})'
        define('savedArith', f'(bvor (bvand flags {keep}) ((_ zero_extend 52) wordArith))', '(_ BitVec 64)')
        define('savedLogic', f'(bvor (bvand flags {keep}) ((_ zero_extend 52) wordLogic))', '(_ BitVec 64)')
        define('savedIncdec', f'(bvor (bvand flags (bvnot {_bv(INCDEC_MASK)})) '
                                '((_ zero_extend 52) wordIncdec))', '(_ BitVec 64)')
        define('saved', 'savedArith' if self.arith else 'savedLogic', '(_ BitVec 64)')
        define('sameFlags',
               f'(and (= (bvand saved {_bv(self.mask)}) (bvand guestFlags {_bv(self.mask)})) '
               f'(= (bvand saved {_bv(KEEP_MASK)}) (bvand guestFlags {_bv(KEEP_MASK)})))')

        # ---- destination register ----
        if self.writes:
            define('hostDst', _write('h', n), '(_ BitVec 64)')
            define('dstDiff', '(distinct guestDst hostDst)')
            define('dstWrong', _write('h', n, wrong=True), '(_ BitVec 64)')
        else:
            define('hostDst', 'r', '(_ BitVec 64)')
            define('dstWrong', _write('h', n), '(_ BitVec 64)')

        # ---- branch condition sets: guest, host hardware, stale, clobbered, charge ----
        for name, bit in (('preCF', 0), ('prePF', 2), ('preZF', 6), ('preSF', 7), ('preOF', 11)):
            define(name, f'(= ((_ extract {bit} {bit}) flags) #b1)')
        define('clobCF', 'false')             # the save ends in `or tmp, value`: CF = OF = 0
        define('clobOF', 'false')
        define('clobSF', '(= ((_ extract 7 7) saved) #b1)')
        define('clobZF', f'(= ((_ extract 31 0) saved) {_bv(0, 32)})')
        define('clobPF', f'(not {_odd("((_ extract 7 0) saved)")})')
        define('chg', '(bvsub chargeA chargeB)', '(_ BitVec 64)')
        define('chgCF', '(bvult chargeA chargeB)')
        define('chgSF', '(= ((_ extract 63 63) chg) #b1)')
        define('chgZF', f'(= chg {_bv(0, 64)})')
        define('chgOF', f'(or (and (bvsgt chargeB {_bv(0, 64)}) (bvsgt chg chargeA)) '
                         f'(and (bvslt chargeB {_bv(0, 64)}) (bvslt chg chargeA)))')
        define('chgPF', f'(not {_odd("((_ extract 7 0) chg)")})')
        for index, name in enumerate(CC):
            define(f'diff_{name}', f'(distinct {_guest_cc("g")[index]} {_native_cc("h")[index]})')
            define(f'stale_{name}', f'(distinct {_guest_cc("g")[index]} {_guest_cc("pre")[index]})')
            define(f'clob_{name}', f'(distinct {_guest_cc("g")[index]} {_native_cc("clob")[index]})')
            define(f'charge_{name}', f'(distinct {_guest_cc("g")[index]} {_native_cc("chg")[index]})')

        # ---- mutants that need their own flag word ----
        define('savedNoOf', f'(bvor (bvand flags {keep}) ((_ zero_extend 52) '
                             + _word([None, None, None, None, 'hSF', 'hZF', None, 'hAF', None,
                                      'hPF', None, 'hCF']) + '))', '(_ BitVec 64)')
        define('savedKeepOf', f'(bvor (bvand flags (bvnot {_bv(FLAG_MASK & ~0x800)})) '
                               '((_ zero_extend 52) wordLogic))', '(_ BitVec 64)')


def _cases(op, width):
    """Return [(kind, expected, model, assertion, note)] for one operation and width."""
    m = _Model(op, width)
    guest = _Model(op, width, guest_only=True)
    arith = op in ARITH
    writes = op in WRITES
    mask = _bv(m.mask)
    any_cc = lambda prefix: '(or ' + ' '.join(f'{prefix}_{c}' for c in CC) + ')'
    flags_changed = f'(distinct (bvand flags {mask}) (bvand guestFlags {mask}))'
    dead = '(or ' + ' '.join(f'diff_{c}' for c in CC) + (' dstDiff)' if writes else ')')
    out = [
        ('dead-branch', 'unsat', m, dead,
         'flags dead on both edges: the Jcc reads the host hardware flags of the producer'),
        ('live-taken', 'unsat', m, '(and taken (not sameFlags))',
         'flags live, branch taken: the taken edge materialises guest RFLAGS'),
        ('live-fall', 'unsat', m, '(and (not taken) (not sameFlags))',
         'flags live, branch not taken: the fallthrough edge materialises guest RFLAGS'),
        ('cold-exit', 'unsat', m,
         '(or (not sameFlags) dstDiff)' if writes else '(not sameFlags)',
         'cold exit leaves the trace: guest RFLAGS and the destination are materialised'),
        ('reach-taken', 'sat', guest, 'taken',
         'non-emptiness: some condition and some operand pair take the branch'),
        ('reach-fall', 'sat', guest, '(not taken)',
         'non-emptiness: some condition and some operand pair fall through'),
        ('witness-flags-change', 'sat', guest, flags_changed,
         'non-emptiness: the producer really changes guest flag bits'),
    ]
    never, always = constant_conditions(op)
    for cc in never:
        out.append((f'unreachable-taken-{cc}', 'unsat', guest, _guest_cc('g')[CC.index(cc)],
                    f'{cc} can never be taken: CF/OF are fixed by this operation'))
    for cc in always:
        out.append((f'unreachable-fall-{cc}', 'unsat', guest,
                    f'(not {_guest_cc("g")[CC.index(cc)]})',
                    f'{cc} always holds, so it can never fall through'))
    out += [
        ('mut-incdec-save', 'sat', m,
         f'(distinct (bvand savedIncdec {mask}) (bvand guestFlags {mask}))',
         'wrong save: the INC/DEC mask 0xd4 keeps the incoming CF'),
        ('mut-wrong-parity', 'sat', m, '(not sameFlags)',
         'wrong save: parity table 0x6996 instead of 0x9669'),
        ('mut-branch-stale', 'sat', m, any_cc('stale'),
         'wrong branch: the Jcc reads the incoming guest RFLAGS instead of the producer'),
        ('mut-no-save', 'sat', m, flags_changed,
         'missing materialisation on the live edge leaves stale guest RFLAGS'),
    ]
    if arith:
        out += [
            ('mut-logic-save', 'sat', m,
             f'(distinct (bvand savedLogic {mask}) (bvand guestFlags {mask}))',
             'wrong save: the lahf-only logic mask 0xc4 drops CF and AF'),
            ('mut-wrong-of', 'sat', m,
             f'(distinct (bvand savedNoOf {mask}) (bvand guestFlags {mask}))',
             'wrong save: seto ignored, OF always written as zero'),
        ]
    else:
        out += [
            ('mut-of-not-cleared', 'sat', m,
             f'(distinct (bvand savedKeepOf {mask}) (bvand guestFlags {mask}))',
             'wrong save: OF left at the incoming value instead of cleared'),
            ('mut-af-required', 'sat', m,
             '(distinct ((_ extract 4 4) saved) ((_ extract 4 4) guestFlags))',
             'AF is undefined for this operation: demanding AF equality is not provable'),
        ]
    if writes:
        out.append(('mut-dst-width', 'sat', m, '(distinct guestDst dstWrong)',
                    'wrong write-back width: the destination is extended the other way'))
    else:
        out.append(('mut-producer-writes-dst', 'sat', m, '(distinct guestDst dstWrong)',
                    'wrong producer: CMP/TEST must not write a result register'))
    # The parity mutant needs its own lookup table, so it carries its own model.
    wrong = _Model(op, width, parity='#x6996')
    return [(kind, expected, wrong if kind == 'mut-wrong-parity' else model, assertion, note)
            for kind, expected, model, assertion, note in out]


def obligations(op, width):
    """Yield (name, expected, standalone SMT-LIB 2) for one operation and width."""
    for kind, expected, model, assertion, note in _cases(op, width):
        yield f'{op}{width * 8}-{kind}', expected, model.smt(assertion, note)


def cases():
    """Yield (name, expected, standalone SMT-LIB 2) for every obligation."""
    for op in OPS:
        for width in WIDTHS:
            yield from obligations(op, width)


def kinds(op):
    """Ordered case kinds generated for `op`."""
    if op not in OPS:
        raise ValueError('unsupported operation')
    return tuple(kind for kind, _, _, _, _ in _cases(op, WIDTHS[0]))


if __name__ == '__main__':
    rows = list(cases())
    print(f'cases={len(rows)} unsat={sum(e == "unsat" for _, e, _ in rows)} '
          f'sat={sum(e == "sat" for _, e, _ in rows)}')
