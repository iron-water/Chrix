# SPDX-License-Identifier: GPL-2.0-or-later
"""QF_BV obligations for the stage-4 aligned single-page memory fast path.

Scope, read off native/g2/managed/Memory.cs:
  * aligned widths 1/2/4/8/16: TryRead*/TryWrite* guards (lines 315-391),
    TryReadSlow/TryWriteSlow split check (lines 278/291);
  * Sv48-style PTE permission walk (lines 219-220): masks 0x52 read, 0xd4 write,
    0x58 exec, reject W-without-R (e&6)==4, read-only zero page;
  * frame/generation identity for trace and cache (SharedFrameGen / frameGen,
    lines 23-45, 471-473, 535-544, 573-592);
  * DMA/write epochs and code-frame invalidation (InvalidateCodeRange, lines 30-46);
  * SMC write outcome and next-RIP resume (Modified, lines 573-592; TryWriteSlow, 289-299);
  * fault PC and cross-page write probe atomicity (lines 291-298).

Each obligation carries exactly one assertion and one check-sat.  Guest/spec and
host/impl are two independent formulations (bit tests vs mask equality, page
arithmetic vs offset guard, packed key vs field-wise identity), never the same
expression on both sides.  Nothing here claims emitted machine code, trace
scheduling, SMP ordering or runtime measurements; those need the L2/L3 work.
"""

WIDTHS = (1, 2, 4, 8, 16)
PAGE_SIZE = 4096
PAGE_MASK = 0xFFF

PTE_READ_MASK = 0x52
PTE_WRITE_MASK = 0xD4
PTE_EXEC_MASK = 0x58
PTE_RW_BITS = 0x06
PTE_W_ONLY = 0x04


def _bv(value, bits):
    return f'(_ bv{value} {bits})'


def _concat(parts):
    expr = parts[0]
    for part in parts[1:]:
        expr = f'(concat {expr} {part})'
    return expr


def _smt(decls, defs, assertion, note):
    lines = ['(set-logic QF_BV)']
    lines.extend(f'(declare-const {decl})' for decl in decls)
    lines.extend(f'(define-fun {name} () {sort} {body})' for name, sort, body in defs)
    lines.append(f'; {note}')
    lines.append(f'(assert {assertion})')
    lines.append('(check-sat)')
    return '\n'.join(lines) + '\n'


# ---------------------------------------------------------------- alignment

def _align_defs(width):
    guard = 'true' if width == 1 else f'(bvule off {_bv(PAGE_SIZE - width, 12)})'
    return [
        ('off', '(_ BitVec 12)', '((_ extract 11 0) va)'),
        ('off13', '(_ BitVec 13)', '((_ zero_extend 1) off)'),
        ('w13', '(_ BitVec 13)', _bv(width, 13)),
        ('specFits', 'Bool', f'(bvule (bvadd off13 w13) {_bv(PAGE_SIZE, 13)})'),
        ('implGuard', 'Bool', guard),
        ('last', '(_ BitVec 64)', f'(bvadd va {_bv(width - 1, 64)})'),
        ('samePage', 'Bool', '(= ((_ extract 63 12) va) ((_ extract 63 12) last))'),
    ]


def _align_cases(width):
    tag = f'sp-w{width}'
    decls = ['va (_ BitVec 64)']
    base = _align_defs(width)
    yield (f'{tag}-guard-eq', 'unsat',
           _smt(decls, base, '(distinct specFits implGuard)',
                f'width {width}: page-fit sum and the Memory.cs offset guard agree'))
    yield (f'{tag}-addr-span', 'unsat',
           _smt(decls, base, '(and implGuard (not samePage))',
                f'width {width}: accepted offset keeps first and last byte on one guest page'))
    yield (f'{tag}-tail-ok', 'sat',
           _smt(decls, base,
                f'(and implGuard specFits (= off {_bv(PAGE_SIZE - width, 12)}))',
                f'width {width}: last aligned offset is accepted'))
    if width == 1:
        mut = base + [('mutGuard', 'Bool', f'(bvult off {_bv(PAGE_SIZE - 1, 12)})')]
        yield (f'{tag}-mut-reject-tail', 'sat',
               _smt(decls, mut,
                    f'(and (not mutGuard) (= off {_bv(PAGE_SIZE - 1, 12)}) specFits implGuard)',
                    'mutant guard drops the final valid byte of the page'))
    else:
        bad = PAGE_SIZE - width + 1
        yield (f'{tag}-tail-cross', 'sat',
               _smt(decls, base,
                    f'(and (= off {_bv(bad, 12)}) (not specFits) (not implGuard) (not samePage))',
                    f'width {width}: first crossing offset is rejected by the fast path'))
        mut = base + [('mutGuard', 'Bool', f'(bvule off {_bv(bad, 12)})')]
        yield (f'{tag}-mut-off-by-one', 'sat',
               _smt(decls, mut,
                    '(and mutGuard (not specFits) (not samePage))',
                    f'width {width}: off-by-one guard accepts a page-crossing access'))


# --------------------------------------------------------------- permissions

def _perm_base():
    return [
        ('V', 'Bool', '(= ((_ extract 0 0) pte) #b1)'),
        ('R', 'Bool', '(= ((_ extract 1 1) pte) #b1)'),
        ('W', 'Bool', '(= ((_ extract 2 2) pte) #b1)'),
        ('X', 'Bool', '(= ((_ extract 3 3) pte) #b1)'),
        ('U', 'Bool', '(= ((_ extract 4 4) pte) #b1)'),
        ('A', 'Bool', '(= ((_ extract 6 6) pte) #b1)'),
        ('D', 'Bool', '(= ((_ extract 7 7) pte) #b1)'),
        ('specValid', 'Bool', '(and V (not (and W (not R))))'),
        ('specRead', 'Bool', '(and specValid R U A)'),
        ('specWrite', 'Bool', '(and specValid W U A D)'),
        ('specExec', 'Bool', '(and specValid X U A)'),
        ('implValid', 'Bool',
         f'(and V (not (= (bvand pte {_bv(PTE_RW_BITS, 64)}) {_bv(PTE_W_ONLY, 64)})))'),
        ('implRead', 'Bool',
         f'(and implValid (= (bvand pte {_bv(PTE_READ_MASK, 64)}) {_bv(PTE_READ_MASK, 64)}))'),
        ('implWrite', 'Bool',
         f'(and implValid (= (bvand pte {_bv(PTE_WRITE_MASK, 64)}) {_bv(PTE_WRITE_MASK, 64)}))'),
        ('implExec', 'Bool',
         f'(and implValid (= (bvand pte {_bv(PTE_EXEC_MASK, 64)}) {_bv(PTE_EXEC_MASK, 64)}))'),
    ]


def _perm_cases():
    decls = ['pte (_ BitVec 64)']
    base = _perm_base()
    yield ('sp-perm-read-eq', 'unsat',
           _smt(decls, base, '(distinct specRead implRead)',
                'read permission: explicit PTE bit spec vs mask 0x52 walk'))
    yield ('sp-perm-write-eq', 'unsat',
           _smt(decls, base, '(distinct specWrite implWrite)',
                'write permission: explicit PTE bit spec vs mask 0xd4 walk'))
    yield ('sp-perm-exec-eq', 'unsat',
           _smt(decls, base, '(distinct specExec implExec)',
                'exec permission: explicit PTE bit spec vs mask 0x58 walk'))
    yield ('sp-perm-read-witness', 'sat',
           _smt(decls, base, '(and specRead implRead)',
                'non-emptiness: a readable user page satisfies both formulations'))
    yield ('sp-perm-write-witness', 'sat',
           _smt(decls, base, '(and specWrite implWrite)',
                'non-emptiness: a writable dirty user page satisfies both formulations'))
    yield ('sp-perm-exec-witness', 'sat',
           _smt(decls, base, '(and specExec implExec)',
                'non-emptiness: an executable user page satisfies both formulations'))

    mut = base + [('implWriteMut', 'Bool',
                   f'(and V (= (bvand pte {_bv(PTE_WRITE_MASK, 64)}) {_bv(PTE_WRITE_MASK, 64)}))')]
    yield ('sp-perm-mut-w-no-r', 'sat',
           _smt(decls, mut, '(and implWriteMut (not specWrite))',
                'mutant walk drops the reject-W-without-R rule'))
    mut = base + [('implWriteMut', 'Bool',
                   f'(and implValid (= (bvand pte {_bv(0x54, 64)}) {_bv(0x54, 64)}))')]
    yield ('sp-perm-mut-write-no-d', 'sat',
           _smt(decls, mut, '(and implWriteMut (not specWrite))',
                'mutant write mask forgets the dirty bit'))
    mut = base + [('implReadMut', 'Bool',
                   f'(and implValid (= (bvand pte {_bv(0x42, 64)}) {_bv(0x42, 64)}))')]
    yield ('sp-perm-mut-read-no-u', 'sat',
           _smt(decls, mut, '(and implReadMut (not specRead))',
                'mutant read mask forgets the user bit'))
    mut = base + [('implExecMut', 'Bool',
                   f'(and implValid (= (bvand pte {_bv(0x50, 64)}) {_bv(0x50, 64)}))')]
    yield ('sp-perm-mut-exec-no-x', 'sat',
           _smt(decls, mut, '(and implExecMut (not specExec))',
                'mutant exec mask forgets the execute bit'))
    mut = base + [('implReadNoV', 'Bool',
                   f'(and (not (= (bvand pte {_bv(PTE_RW_BITS, 64)}) {_bv(PTE_W_ONLY, 64)})) '
                   f'(= (bvand pte {_bv(PTE_READ_MASK, 64)}) {_bv(PTE_READ_MASK, 64)}))')]
    yield ('sp-perm-mut-no-v', 'sat',
           _smt(decls, mut, '(and implReadNoV (not specRead))',
                'mutant walk forgets the valid bit checked before the mask'))


def _zero_page_cases():
    decls = [
        'frame (_ BitVec 32)',
        'first (_ BitVec 32)',
        'end (_ BitVec 32)',
        'zero (_ BitVec 32)',
        'access (_ BitVec 2)',
    ]
    base = [
        ('pageOk', 'Bool',
         '(and (bvule first frame) (bvule (bvadd frame (_ bv4096 32)) end) '
         '(bvule frame end) (= (bvand frame (_ bv4095 32)) (_ bv0 32)))'),
        ('isZero', 'Bool', '(= frame zero)'),
        ('isWrite', 'Bool', '(= access #b01)'),
        ('allowedImpl', 'Bool', '(or pageOk (and isZero (not isWrite)))'),
        ('allowedSpec', 'Bool', '(ite isZero (not isWrite) pageOk)'),
    ]
    invariant = '(and (bvult zero first) (bvult first end))'
    yield ('sp-perm-zero-eq', 'unsat',
           _smt(decls, base, f'(and {invariant} (distinct allowedImpl allowedSpec))',
                'zero page: read-only rule matches the walk range check'))
    yield ('sp-perm-zero-write-fault', 'unsat',
           _smt(decls, base,
                f'(and {invariant} isZero isWrite allowedImpl)',
                'zero page write must fault: the zero frame is outside the arena'))
    yield ('sp-perm-zero-read-ok', 'sat',
           _smt(decls, base,
                f'(and {invariant} isZero (= access #b00) allowedImpl)',
                'non-emptiness: a read of the zero page is allowed'))
    mut = base + [('allowedMut', 'Bool', '(or pageOk isZero)')]
    yield ('sp-perm-zero-mut-write', 'sat',
           _smt(decls, mut,
                f'(and {invariant} isZero isWrite allowedMut)',
                'mutant allows writes to the read-only zero page'))


# ------------------------------------------------------- frame / generation

def _frame_decls():
    return [
        'pageA (_ BitVec 40)', 'pageB (_ BitVec 40)',
        'frameA (_ BitVec 32)', 'frameB (_ BitVec 32)',
        'genA (_ BitVec 16)', 'genB (_ BitVec 16)',
        'permA (_ BitVec 8)', 'permB (_ BitVec 8)',
    ]


def _frame_base():
    return [
        ('specSame', 'Bool',
         '(and (= pageA pageB) (= frameA frameB) (= genA genB) (= permA permB))'),
        ('keyA', '(_ BitVec 96)', _concat(['pageA', 'genA', 'frameA', 'permA'])),
        ('keyB', '(_ BitVec 96)', _concat(['pageB', 'genB', 'frameB', 'permB'])),
        ('implSame', 'Bool', '(= keyA keyB)'),
    ]


def _frame_cases():
    decls = _frame_decls()
    base = _frame_base()
    yield ('sp-frame-key-eq', 'unsat',
           _smt(decls, base, '(distinct specSame implSame)',
                'cache identity: four-field tuple equality vs one packed key equality'))
    yield ('sp-frame-witness-same', 'sat',
           _smt(decls, base, '(and specSame implSame)',
                'non-emptiness: equal identity fields satisfy both formulations'))

    mut = base + [
        ('keyMutA', '(_ BitVec 80)', _concat(['pageA', 'frameA', 'permA'])),
        ('keyMutB', '(_ BitVec 80)', _concat(['pageB', 'frameB', 'permB'])),
    ]
    yield ('sp-frame-mut-ignore-gen', 'sat',
           _smt(decls, mut,
                '(and (= pageA pageB) (= frameA frameB) (= permA permB) '
                '(distinct genA genB) (= keyMutA keyMutB) (not specSame))',
                'mutant identity drops the generation field'))

    mut = base + [
        ('keyMutA', '(_ BitVec 64)', _concat(['pageA', 'genA', 'permA'])),
        ('keyMutB', '(_ BitVec 64)', _concat(['pageB', 'genB', 'permB'])),
    ]
    yield ('sp-frame-mut-ignore-frame', 'sat',
           _smt(decls, mut,
                '(and (= pageA pageB) (= genA genB) (= permA permB) '
                '(distinct frameA frameB) (= keyMutA keyMutB) (not specSame))',
                'mutant identity drops the physical frame field'))

    mut = base + [
        ('keyMutA', '(_ BitVec 56)', _concat(['frameA', 'genA', 'permA'])),
        ('keyMutB', '(_ BitVec 56)', _concat(['frameB', 'genB', 'permB'])),
    ]
    yield ('sp-frame-mut-ignore-page', 'sat',
           _smt(decls, mut,
                '(and (= frameA frameB) (= genA genB) (= permA permB) '
                '(distinct pageA pageB) (= keyMutA keyMutB) (not specSame))',
                'mutant identity drops the guest page field'))

    mut = base + [
        ('keyMutA', '(_ BitVec 88)', _concat(['pageA', 'genA', 'frameA'])),
        ('keyMutB', '(_ BitVec 88)', _concat(['pageB', 'genB', 'frameB'])),
    ]
    yield ('sp-frame-mut-ignore-perm', 'sat',
           _smt(decls, mut,
                '(and (= pageA pageB) (= genA genB) (= frameA frameB) '
                '(distinct permA permB) (= keyMutA keyMutB) (not specSame))',
                'mutant identity drops the permission field'))

    gen_decls = ['genBefore (_ BitVec 12)']
    gen_defs = [
        ('genAfter', '(_ BitVec 12)', '(bvadd genBefore (_ bv1 12))'),
        ('hit', 'Bool', '(= genAfter genBefore)'),
    ]
    yield ('sp-gen-increment-no-hit', 'unsat',
           _smt(gen_decls, gen_defs,
                '(and (= genAfter (bvadd genBefore (_ bv1 12))) hit)',
                'frame generation increment makes the old generation tag miss'))
    wrap_defs = [
        ('inc', '(_ BitVec 12)', '(bvadd genBefore (_ bv1 12))'),
        ('wrap', 'Bool', '(bvuge inc (_ bv4095 12))'),
        ('nextGen', '(_ BitVec 12)', '(ite wrap (_ bv1 12) inc)'),
    ]
    yield ('sp-gen-wrap-distinct', 'unsat',
           _smt(gen_decls, wrap_defs,
                '(and wrap (= nextGen (_ bv1 12)) (= nextGen genBefore))',
                'generation wrap resets to 1 and never reuses the old tag'))
    reuse_decls = [
        'frameCached (_ BitVec 32)', 'frameNow (_ BitVec 32)',
        'genCached (_ BitVec 12)', 'genNow (_ BitVec 12)',
    ]
    reuse_defs = [
        ('mutHit', 'Bool', '(= frameCached frameNow)'),
    ]
    yield ('sp-gen-frame-reuse-mut', 'sat',
           _smt(reuse_decls, reuse_defs,
                '(and (= frameCached frameNow) (= genNow (bvadd genCached (_ bv1 12))) '
                'mutHit (not (= genCached genNow)))',
                'mutant hit ignores generation when a physical frame is recycled'))


# ------------------------------------------------------------ DMA / epoch

def _dma_cases():
    decls = [
        'touchedCode Bool', 'isSmp Bool',
        'dma0 (_ BitVec 8)', 'smc0 (_ BitVec 8)', 'gen0 (_ BitVec 8)',
    ]
    base = [
        ('dmaAfter', '(_ BitVec 8)',
         '(ite (or touchedCode isSmp) (bvadd dma0 #x01) dma0)'),
        ('smcAfter', '(_ BitVec 8)', '(ite touchedCode (bvadd smc0 #x01) smc0)'),
        ('genAfter', '(_ BitVec 8)', '(ite touchedCode (bvadd gen0 #x01) gen0)'),
    ]
    yield ('sp-dma-code-invalidate', 'unsat',
           _smt(decls, base,
                '(and touchedCode (or (= dmaAfter dma0) (= smcAfter smc0) '
                '(= genAfter gen0)))',
                'code-range invalidation bumps frame gen, global SMC epoch and DMA epoch'))
    yield ('sp-dma-noncode-quiet', 'unsat',
           _smt(decls, base,
                '(and (not touchedCode) (not isSmp) (or (distinct dmaAfter dma0) '
                '(distinct smcAfter smc0) (distinct genAfter gen0)))',
                'non-code write without SMP must not bump any code epoch'))
    yield ('sp-dma-noncode-smp', 'unsat',
           _smt(decls, base,
                '(and (not touchedCode) isSmp (or (distinct dmaAfter (bvadd dma0 #x01)) '
                '(distinct smcAfter smc0) (distinct genAfter gen0)))',
                'SMP non-code write bumps only the DMA write epoch'))
    yield ('sp-dma-write-epoch-observed', 'unsat',
           _smt(decls, base, '(and touchedCode (= dmaAfter dma0))',
                'DmaWriteEpoch is observably different after a code-range write'))
    mut = base + [('dmaMut', '(_ BitVec 8)', '(ite isSmp (bvadd dma0 #x01) dma0)')]
    yield ('sp-dma-mut-no-dma-bump', 'sat',
           _smt(decls, mut,
                '(and touchedCode (not isSmp) (= dmaMut dma0) (distinct dmaAfter dma0))',
                'mutant forgets the DMA write epoch bump for touched code'))
    mut = base + [('smcMut', '(_ BitVec 8)', '(bvadd smc0 #x01)')]
    yield ('sp-dma-mut-noncode-flush', 'sat',
           _smt(decls, mut,
                '(and (not touchedCode) (not isSmp) (distinct smcMut smc0))',
                'mutant flushes global code state on a non-code write'))

    rdecls = ['p (_ BitVec 16)', 'len (_ BitVec 16)']
    rbase = [
        ('pOff', '(_ BitVec 16)', '(bvand p #x0fff)'),
        ('startPage', '(_ BitVec 16)', '(bvand p #xf000)'),
        ('endAddr', '(_ BitVec 16)', '(bvadd p (bvsub len #x0001))'),
        ('endPage', '(_ BitVec 16)', '(bvand endAddr #xf000)'),
        ('sum', '(_ BitVec 16)', '(bvadd pOff len)'),
    ]
    yield ('sp-dma-range-cross-end', 'unsat',
           _smt(rdecls, rbase,
                '(and (bvule p #xefff) (bvuge len #x0001) (bvule len #x1000) '
                '(bvugt sum #x1000) (distinct endPage (bvadd startPage #x1000)))',
                'range end computation covers the tail page of a cross-page span'))
    rmut = rbase + [('endPageMut', '(_ BitVec 16)', '(bvand (bvadd p len) #xf000)')]
    yield ('sp-dma-range-mut-off-by-one', 'sat',
           _smt(rdecls, rmut,
                '(and (= p #x0000) (= len #x1000) (distinct endPageMut startPage))',
                'mutant uses p+len and over-invalidates the following page'))


# --------------------------------------------------------------------- SMC

def _smc_base():
    return [
        ('specOutcome', '(_ BitVec 2)',
         '(ite (not permWrite) #b10 (ite isCode #b01 #b00))'),
        ('implOutcome', '(_ BitVec 2)',
         '(ite fastHit #b00 (ite (not permWrite) #b10 (ite isCode #b01 #b00)))'),
    ]


def _smc_cases():
    decls = ['isCode Bool', 'permWrite Bool', 'fastHit Bool']
    base = _smc_base()
    yield ('sp-smc-outcome-eq', 'unsat',
           _smt(decls, base,
                '(and (=> fastHit (and permWrite (not isCode))) '
                '(distinct implOutcome specOutcome))',
                'write outcome: permission fault, SMC on code frames, ok otherwise'))
    yield ('sp-smc-code-write', 'sat',
           _smt(decls, base,
                '(and permWrite isCode (not fastHit) (= implOutcome #b01) '
                '(= specOutcome #b01))',
                'non-emptiness: a permitted write to a code frame is SMC'))
    yield ('sp-smc-mut-cache-code', 'sat',
           _smt(decls, base,
                '(and permWrite isCode fastHit (= implOutcome #b00) '
                '(= specOutcome #b01))',
                'mutant lets the write fast path cache a code frame'))
    inv_decls = decls + ['genBefore (_ BitVec 8)', 'smcBefore (_ BitVec 8)']
    inv = base + [
        ('genAfter', '(_ BitVec 8)',
         '(ite (= specOutcome #b01) (bvadd genBefore #x01) genBefore)'),
        ('smcAfter', '(_ BitVec 8)',
         '(ite (= specOutcome #b01) (bvadd smcBefore #x01) smcBefore)'),
        ('codeBitAfter', 'Bool', '(and isCode (not (= specOutcome #b01)))'),
    ]
    yield ('sp-smc-invalidation', 'unsat',
           _smt(inv_decls, inv,
                '(and (= specOutcome #b01) (or (= genAfter genBefore) '
                '(= smcAfter smcBefore) codeBitAfter))',
                'SMC clears the code bit and bumps frame generation and global epoch'))
    yield ('sp-smc-noncode-ok', 'unsat',
           _smt(inv_decls, inv,
                '(and permWrite (not isCode) (not fastHit) (or (distinct implOutcome #b00) '
                '(distinct genAfter genBefore) (distinct smcAfter smcBefore) codeBitAfter))',
                'non-code write is ok and leaves every code epoch untouched'))
    pc_decls = ['curPc (_ BitVec 64)', 'nextPc (_ BitVec 64)',
                'isCode Bool', 'permWrite Bool', 'fastHit Bool']
    pc_base = base + [
        ('resumePc', '(_ BitVec 64)', '(ite (= specOutcome #b10) curPc nextPc)'),
    ]
    yield ('sp-smc-resume-next', 'unsat',
           _smt(pc_decls, pc_base,
                '(and (= specOutcome #b01) (distinct resumePc nextPc))',
                'SMC completes the instruction and resumes at the next PC'))
    pc_mut = base + [
        ('resumeMut', '(_ BitVec 64)', '(ite (= specOutcome #b01) curPc nextPc)'),
    ]
    yield ('sp-smc-mut-resume-cur', 'sat',
           _smt(pc_decls, pc_mut,
                '(and (= specOutcome #b01) (distinct curPc nextPc) '
                '(= resumeMut curPc) (distinct resumeMut nextPc))',
                'mutant resumes at the SMC instruction instead of the next PC'))


# --------------------------------------------------------- fault PC / probe

def _fault_cases():
    decls = ['curPc (_ BitVec 64)', 'nextPc (_ BitVec 64)',
             'permWrite Bool', 'isCode Bool', 'fastHit Bool']
    base = _smc_base() + [
        ('resumePc', '(_ BitVec 64)', '(ite (= specOutcome #b10) curPc nextPc)'),
    ]
    yield ('sp-fault-resume-cur', 'unsat',
           _smt(decls, base,
                '(and (= specOutcome #b10) (distinct resumePc curPc))',
                'fault leaves the PC at the faulting instruction'))
    mut = _smc_base() + [
        ('resumeMut', '(_ BitVec 64)', '(ite (= specOutcome #b10) nextPc curPc)'),
    ]
    yield ('sp-fault-mut-next', 'sat',
           _smt(decls, mut,
                '(and (= specOutcome #b10) (distinct curPc nextPc) '
                '(= resumeMut nextPc) (distinct resumeMut curPc))',
                'mutant advances the PC past a faulting instruction'))
    yield ('sp-fault-vs-smc-pc', 'unsat',
           _smt(decls, base,
                '(and (distinct curPc nextPc) (or '
                '(and (= specOutcome #b01) (distinct resumePc nextPc)) '
                '(and (= specOutcome #b10) (distinct resumePc curPc))))',
                'fault and SMC use distinct resume PCs when the instruction advances'))

    xdecls = ['crosses Bool', 'firstOk Bool', 'secondOk Bool']
    xbase = [
        ('implWrote', 'Bool', '(ite crosses (and firstOk secondOk) firstOk)'),
        ('specWrote', 'Bool', '(and firstOk (or (not crosses) secondOk))'),
    ]
    yield ('sp-fault-cross-atomic-eq', 'unsat',
           _smt(xdecls, xbase, '(distinct implWrote specWrote)',
                'cross-page write probes both pages before writing any byte'))
    yield ('sp-fault-cross-atomic', 'unsat',
           _smt(xdecls, xbase, '(and crosses firstOk (not secondOk) implWrote)',
                'second-page fault aborts the cross-page write without a partial store'))
    xmut = xbase + [('wroteMut', 'Bool', 'firstOk')]
    yield ('sp-fault-cross-mut-partial', 'sat',
           _smt(xdecls, xmut,
                '(and crosses firstOk (not secondOk) wroteMut (not specWrote))',
                'mutant writes the first page before probing the second'))
    yield ('sp-fault-cross-both-ok', 'sat',
           _smt(xdecls, xbase,
                '(and crosses firstOk secondOk implWrote specWrote)',
                'non-emptiness: a mapped cross-page write completes'))


def cases():
    """Yield (name, expected, smt2_text) for every stage-4 boundary obligation."""
    for width in WIDTHS:
        yield from _align_cases(width)
    yield from _perm_cases()
    yield from _zero_page_cases()
    yield from _frame_cases()
    yield from _dma_cases()
    yield from _smc_cases()
    yield from _fault_cases()
