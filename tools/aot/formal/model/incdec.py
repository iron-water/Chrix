# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate QF_BV obligations for a register producer and a dead-flags Jcc.

The guest observes the destination and branch. Host CF is unconstrained because
it need not equal the incoming guest CF. No claim about trace scheduling or
emitted bytes is made by this arithmetic model.
"""

CC = ('O', 'NO', 'B', 'AE', 'E', 'NE', 'BE', 'A', 'S', 'NS', 'P', 'NP', 'L', 'GE', 'LE', 'G')
FORBIDDEN = ('B', 'AE', 'BE', 'A')
ALLOWED = tuple(cc for cc in CC if cc not in FORBIDDEN)


def obligations(op, width):
    """Yield (name, expected, standalone SMT-LIB 2) for one operation/width."""
    if op not in ('inc', 'dec') or width not in (1, 2, 4, 8):
        raise ValueError('unsupported operation or width')
    inc = op == 'inc'
    n = width * 8
    top = n - 1
    signed_boundary = (1 << top) - int(inc)
    wrap = (1 << n) - 1 if inc else 1
    bit = f'(_ BitVec {n})'
    lines = ['(set-logic QF_BV)', '(declare-const r (_ BitVec 64))',
             '(declare-const flags (_ BitVec 64))', '(declare-const hostCarry Bool)']

    def define(name, expression, kind='Bool'):
        lines.append(f'(define-fun {name} () {kind} {expression})')

    # Guest specification: modular arithmetic and explicit boundary conditions.
    define('x', f'((_ extract {top} 0) r)', bit)
    define('g', f"({'bvadd' if inc else 'bvsub'} x (_ bv1 {n}))", bit)
    define('gCF', '(= ((_ extract 0 0) flags) #b1)')
    define('gOF', f'(= x (_ bv{signed_boundary} {n}))')
    define('gSF', f'(= ((_ extract {top} {top}) g) #b1)')
    define('gZF', f'(= g (_ bv0 {n}))')
    define('gAF', f"(= ((_ extract 3 0) x) {'#xf' if inc else '#x0'})")
    odd = ' '.join(f'(= ((_ extract {i} {i}) g) #b1)' for i in range(8))
    define('gPF', f'(not (xor {odd}))')

    # Native INC/DEC model via two's-complement identities and parity lookup.
    define('h', '(bvneg (bvnot x))' if inc else '(bvnot (bvneg x))', bit)
    define('savedCF', '(not (= (bvand flags (_ bv1 64)) (_ bv0 64)))')
    define('hSF', f'(bvslt h (_ bv0 {n}))')
    define('hZF', f'(= x (_ bv{wrap} {n}))')
    define('negative', f'(bvslt x (_ bv0 {n}))')
    define('hOF', '(and (not negative) hSF)' if inc else '(and negative (not hSF))')
    define('hAF', '(= ((_ extract 4 4) (bvxor h x)) #b1)')
    define('fold', '(bvxor ((_ extract 7 4) h) ((_ extract 3 0) h))', '(_ BitVec 4)')
    define('hPF', '(= (bvand (bvlshr #x9669 ((_ zero_extend 12) fold)) #x0001) #x0001)')
    if n in (8, 16):
        guest_dst = f'(concat ((_ extract 63 {n}) r) g)'
        host_dst = f'(bvor (bvand r (_ bv{(1 << 64) - (1 << n)} 64)) ((_ zero_extend {64-n}) h))'
    elif n == 32:
        guest_dst, host_dst = '(concat #x00000000 g)', '((_ zero_extend 32) h)'
    else:
        guest_dst, host_dst = 'g', 'h'
    define('guestDst', guest_dst, '(_ BitVec 64)')
    define('hostDst', host_dst, '(_ BitVec 64)')

    # Guest conditions are stated individually. Native Jcc uses the encoded
    # high three condition bits plus the low inversion bit.
    guest = ('gOF', '(not gOF)', 'gCF', '(not gCF)', 'gZF', '(not gZF)',
             '(or gCF gZF)', '(and (not gCF) (not gZF))', 'gSF', '(not gSF)',
             'gPF', '(not gPF)', '(distinct gSF gOF)', '(= gSF gOF)',
             '(or gZF (distinct gSF gOF))', '(and (not gZF) (= gSF gOF))')
    host = ('hOF', 'hostCarry', 'hZF', '(or hostCarry hZF)', 'hSF', 'hPF',
            '(xor hSF hOF)', '(or hZF (xor hSF hOF))')
    mismatch = ['(distinct guestDst hostDst)', '(distinct gCF savedCF)']
    mismatch += [f'(distinct g{f} h{f})' for f in ('PF', 'AF', 'ZF', 'SF', 'OF')]
    for i, name in enumerate(CC):
        base = host[i >> 1]
        native = f'(not {base})' if i & 1 else base
        define(f'diff_{name}', f'(distinct {guest[i]} {native})')
        if name in ALLOWED:
            mismatch.append(f'diff_{name}')
    common = '\n'.join(lines) + '\n'
    yield 'equivalence', 'unsat', common + '(assert (or ' + ' '.join(mismatch) + '))\n(check-sat)\n'
    for name in FORBIDDEN:
        yield 'reject-' + name, 'sat', common + f'(assert diff_{name})\n(check-sat)\n'
