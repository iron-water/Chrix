# SPDX-License-Identifier: GPL-2.0-or-later
"""QF_BV finite-state obligations for W^X publication and resource lifecycle.

Evidence read off the repository:
  * tools/aot/aot_dynjit.h lines 44-46: DYN_PAGE_NOACCESS 0x01,
    DYN_PAGE_READWRITE 0x04, DYN_PAGE_EXECUTE_READ 0x20;
    lines 2549-2557: dyn_vprotect flushes the sealed range with
    FlushInstructionCache before making it visible;
    lines 2745-2762 / 2372-2412: seal RW->RX and publish only after sealing.
  * 《Chrix 后续改进计划》 (2026-12-20), sections 13.1 and 13.2, listed in docs/HUMAN-FEEDBACK/README.md.
    emit buffer RW before publication and RX after; RX pages reject ordinary
    writes; W^X switch is followed by instruction-cache synchronisation;
    fallback/fault paths must not enter an unpublished code range; workspace
    states Free -> Leased -> Running -> Quiescing -> Released, Leased ->
    Revoked, Running -> Failed -> Retired; branch states Prepared -> Verified
    -> Promoted, Prepared -> Discarded, Running -> RollbackRefused; Promoted
    only from Verified; Released rejects old worker handles; Revoked disables
    network and secret capabilities; rollback leaves unauthorised workspaces
    unchanged and verifies the target digest first.
  * product/Branching.cs lines 223/238: snapshot and staged rollback disk
    digest mismatch are rejected; product/Workspace.cs line 37: AcquireLease.

Every obligation carries exactly one assertion and one check-sat.  State
machines use independent transition-relation formulations: one side is the
declared legal transition table, the other side is a deliberately mutated or
independently encoded relation.  This proves only the finite protocols; it
does not claim Windows file-system, network or kernel security.
"""

DYN_PAGE_NOACCESS = 0x01
DYN_PAGE_READWRITE = 0x04
DYN_PAGE_EXECUTE_READ = 0x20

WX_RESERVED, WX_RW, WX_RX_DIRTY, WX_RX_READY, WX_PUBLISHED, WX_FREED = range(6)
XA_COMMIT, XA_SEAL, XA_FLUSH, XA_PUBLISH, XA_REOPEN, XA_FREE = range(6)

WS_FREE, WS_LEASED, WS_RUNNING, WS_QUIESCING = 0, 1, 2, 3
WS_RELEASED, WS_REVOKED, WS_FAILED, WS_RETIRED = 4, 5, 6, 7
WA_ACQUIRE, WA_START, WA_QUIESCE, WA_RELEASE = 0, 1, 2, 3
WA_REVOKE, WA_FAIL, WA_RETIRE, WA_ROLLBACK = 4, 5, 6, 7

BR_PREPARED, BR_VERIFIED, BR_PROMOTED = 0, 1, 2
BR_DISCARDED, BR_RUNNING, BR_ROLLBACK_REFUSED = 3, 4, 5
BA_VERIFY, BA_PROMOTE, BA_DISCARD, BA_ROLLBACK = 0, 1, 2, 3


def _bv(value, bits):
    return f'(_ bv{value} {bits})'


def _smt(decls, defs, assertion, note):
    lines = ['(set-logic QF_BV)']
    lines.extend(f'(declare-const {decl})' for decl in decls)
    lines.extend(f'(define-fun {name} () {sort} {body})' for name, sort, body in defs)
    lines.append(f'; {note}')
    lines.append(f'(assert {assertion})')
    lines.append('(check-sat)')
    return '\n'.join(lines) + '\n'


def _cond(state_expr, action_expr, auth_expr, state_value, action_value, guard):
    parts = [
        auth_expr,
        f'(= {state_expr} {_bv(state_value, 3)})',
        f'(= {action_expr} {_bv(action_value, 3)})',
    ]
    if guard is not None:
        parts.append(guard)
    return '(and ' + ' '.join(parts) + ')'


def _step_expr(state_expr, action_expr, auth_expr, transitions):
    expr = state_expr
    for state_value, action_value, guard, target in reversed(transitions):
        cond = _cond(state_expr, action_expr, auth_expr, state_value, action_value, guard)
        expr = f'(ite {cond} {_bv(target, 3)} {expr})'
    return expr


# ------------------------------------------------------------ W^X publish

WX_TRANSITIONS = (
    (WX_RESERVED, XA_COMMIT, None, WX_RW),
    (WX_RW, XA_SEAL, None, WX_RX_DIRTY),
    (WX_RX_DIRTY, XA_FLUSH, None, WX_RX_READY),
    (WX_RX_READY, XA_PUBLISH, None, WX_PUBLISHED),
    (WX_RX_READY, XA_REOPEN, None, WX_RW),
    (WX_RESERVED, XA_FREE, None, WX_FREED),
    (WX_RW, XA_FREE, None, WX_FREED),
    (WX_PUBLISHED, XA_FREE, None, WX_FREED),
)


def _wx_prot(expr):
    return (
        '(ite (= %s %s) #x01 '
        '(ite (= %s %s) #x04 '
        '(ite (or (= %s %s) (= %s %s) (= %s %s)) #x20 #x00)))'
        % (
            expr, _bv(WX_RESERVED, 3),
            expr, _bv(WX_RW, 3),
            expr, _bv(WX_RX_DIRTY, 3), expr, _bv(WX_RX_READY, 3), expr, _bv(WX_PUBLISHED, 3),
        )
    )


def _wx_base_defs():
    return [
        ('prot', '(_ BitVec 8)', _wx_prot('state')),
        ('writeAllowedSpec', 'Bool', f'(= state {_bv(WX_RW, 3)})'),
        ('writable', 'Bool', f'(= prot #x04)'),
        ('executable', 'Bool', f'(= prot #x20)'),
        ('execAllowedSpec', 'Bool', f'(= state {_bv(WX_PUBLISHED, 3)})'),
    ]


def _wx_decls():
    return ['state (_ BitVec 3)', 'action (_ BitVec 3)', 'auth Bool']


def _wx_state_defs(transitions=WX_TRANSITIONS, auth_expr='auth'):
    defs = _wx_base_defs()
    defs.append(('nextState', '(_ BitVec 3)',
                 _step_expr('state', 'action', auth_expr, transitions)))
    return defs


def _wx_cases():
    decls = _wx_decls()
    base = _wx_state_defs()
    yield ('wx-valid-closed', 'unsat',
           _smt(decls, base, '(and (bvule state #b101) (bvugt nextState #b101))',
                'every W^X transition stays inside the six declared states'))
    yield ('wx-wx-exclusive', 'unsat',
           _smt(decls, base, '(and writeAllowedSpec execAllowedSpec)',
                'the spec never allows an ordinary write and execution together'))
    yield ('wx-prot-exclusive', 'unsat',
           _smt(decls, base, '(and writable executable)',
                'protection code is never both PAGE_READWRITE and PAGE_EXECUTE_READ'))
    yield ('wx-write-perm-eq', 'unsat',
           _smt(decls, base, '(distinct writeAllowedSpec writable)',
                'ordinary write permission agrees with PAGE_READWRITE'))
    yield ('wx-rx-no-write', 'unsat',
           _smt(decls, base, f'(and (= state {_bv(WX_PUBLISHED, 3)}) writable)',
                'a published RX code page rejects the ordinary write path'))
    yield ('wx-published-executable', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(WX_PUBLISHED, 3)}) (not executable))',
                'a published entry carries PAGE_EXECUTE_READ protection'))
    yield ('wx-publish-needs-ready', 'unsat',
           _smt(decls, base,
                f'(and (distinct nextState state) (= nextState {_bv(WX_PUBLISHED, 3)}) '
                f'(distinct state {_bv(WX_RX_READY, 3)}))',
                'publication is only entered from the flushed RX-ready state'))
    yield ('wx-seal-only-rw', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(XA_SEAL, 3)}) auth (distinct nextState state) '
                f'(= nextState {_bv(WX_RX_DIRTY, 3)}) (distinct state {_bv(WX_RW, 3)}))',
                'VirtualProtect to RX is only issued from the RW emit state'))
    yield ('wx-flush-only-dirty', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(XA_FLUSH, 3)}) auth (distinct nextState state) '
                f'(= nextState {_bv(WX_RX_READY, 3)}) (distinct state {_bv(WX_RX_DIRTY, 3)}))',
                'instruction-cache flush is only reached after sealing RX'))
    yield ('wx-reopen-only-ready', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(XA_REOPEN, 3)}) auth (distinct nextState state) '
                f'(= nextState {_bv(WX_RW, 3)}) (distinct state {_bv(WX_RX_READY, 3)}))',
                'reopening RW is only allowed for the unpublished private tail page'))
    yield ('wx-published-no-reopen', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(WX_PUBLISHED, 3)}) (= action {_bv(XA_REOPEN, 3)}) '
                f'(= nextState {_bv(WX_RW, 3)}))',
                'a published RX page cannot be reopened through the transition table'))
    yield ('wx-unauthorized-noop', 'unsat',
           _smt(decls, base, '(and (not auth) (distinct nextState state))',
                'every W^X transition requires authorisation'))
    yield ('wx-publish-mut-skip-flush', 'sat',
           _smt(decls,
                _wx_base_defs() + [
                    ('nextMut', '(_ BitVec 3)',
                     _step_expr('state', 'action', 'true',
                                WX_TRANSITIONS + ((WX_RX_DIRTY, XA_PUBLISH, None, WX_PUBLISHED),))),
                ],
                f'(and (= state {_bv(WX_RX_DIRTY, 3)}) (= action {_bv(XA_PUBLISH, 3)}) '
                f'auth (= nextMut {_bv(WX_PUBLISHED, 3)}))',
                'mutant publishes straight from RX-dirty without flushing icache'))
    yield ('wx-mut-unauthorized-publish', 'sat',
           _smt(decls,
                _wx_base_defs() + [
                    ('nextMut', '(_ BitVec 3)',
                     _step_expr('state', 'action', 'true', WX_TRANSITIONS)),
                ],
                f'(and (not auth) (= state {_bv(WX_RX_READY, 3)}) '
                f'(= action {_bv(XA_PUBLISH, 3)}) (= nextMut {_bv(WX_PUBLISHED, 3)}))',
                'mutant publication ignores the authorisation gate'))
    yield ('wx-write-mut-rx', 'sat',
           _smt(decls,
                _wx_base_defs() + [
                    ('writeAllowedMut', 'Bool',
                     f'(or writable (= state {_bv(WX_PUBLISHED, 3)}))'),
                ],
                f'(and (= state {_bv(WX_PUBLISHED, 3)}) writeAllowedMut (not writable))',
                'mutant allows the ordinary write path on a published RX page'))

    target_decls = ['target (_ BitVec 3)']
    target_defs = [
        ('protTarget', '(_ BitVec 8)', _wx_prot('target')),
        ('enterableSpec', 'Bool', f'(= target {_bv(WX_PUBLISHED, 3)})'),
    ]
    yield ('wx-fault-enter-unpublished', 'unsat',
           _smt(target_decls, target_defs,
                f'(and (= target {_bv(WX_RX_READY, 3)}) (= protTarget #x20) enterableSpec)',
                'an RX-protected but unpublished entry is not enterable'))
    yield ('wx-fault-mut-unpublished-rx', 'sat',
           _smt(target_decls, target_defs + [
                    ('enterMut', 'Bool',
                     '(and (= protTarget #x20) '
                     f'(or (= target {_bv(WX_RX_DIRTY, 3)}) (= target {_bv(WX_RX_READY, 3)}) '
                     f'(= target {_bv(WX_PUBLISHED, 3)})))'),
                ],
                f'(and (= target {_bv(WX_RX_READY, 3)}) enterMut '
                f'(not (= target {_bv(WX_PUBLISHED, 3)})))',
                'mutant fault path checks only RX protection and enters unpublished code'))
    yield ('wx-fault-enter-published', 'sat',
           _smt(target_decls, target_defs,
                f'(and (= target {_bv(WX_PUBLISHED, 3)}) (= protTarget #x20) enterableSpec)',
                'non-emptiness: a published RX entry is enterable'))

    chain_decls = _wx_decls() + ['a0 (_ BitVec 3)', 'a1 (_ BitVec 3)',
                                 'a2 (_ BitVec 3)', 'a3 (_ BitVec 3)']
    chain_defs = [
        ('s1', '(_ BitVec 3)',
         _step_expr(_bv(WX_RESERVED, 3), 'a0', 'true', WX_TRANSITIONS)),
        ('s2', '(_ BitVec 3)', _step_expr('s1', 'a1', 'true', WX_TRANSITIONS)),
        ('s3', '(_ BitVec 3)', _step_expr('s2', 'a2', 'true', WX_TRANSITIONS)),
        ('s4', '(_ BitVec 3)', _step_expr('s3', 'a3', 'true', WX_TRANSITIONS)),
    ]
    yield ('wx-chain-publish', 'sat',
           _smt(chain_decls, chain_defs,
                f'(and (= s1 {_bv(WX_RW, 3)}) (= s2 {_bv(WX_RX_DIRTY, 3)}) '
                f'(= s3 {_bv(WX_RX_READY, 3)}) (= s4 {_bv(WX_PUBLISHED, 3)}))',
                'non-emptiness: commit, seal, flush, publish reaches RX-published'))
    yield ('wx-chain-reopen', 'sat',
           _smt(chain_decls, chain_defs,
                f'(and (= s1 {_bv(WX_RW, 3)}) (= s2 {_bv(WX_RX_DIRTY, 3)}) '
                f'(= s3 {_bv(WX_RX_READY, 3)}) (= s4 {_bv(WX_RW, 3)}))',
                'non-emptiness: commit, seal, flush, reopen returns to RW'))


# ------------------------------------------------------- workspace lifecycle

WS_TRANSITIONS = (
    (WS_FREE, WA_ACQUIRE, None, WS_LEASED),
    (WS_LEASED, WA_START, None, WS_RUNNING),
    (WS_RUNNING, WA_QUIESCE, None, WS_QUIESCING),
    (WS_QUIESCING, WA_RELEASE, None, WS_RELEASED),
    (WS_LEASED, WA_REVOKE, None, WS_REVOKED),
    (WS_RUNNING, WA_FAIL, None, WS_FAILED),
    (WS_FAILED, WA_RETIRE, None, WS_RETIRED),
    (WS_RELEASED, WA_ROLLBACK, 'digestVerified', WS_RELEASED),
    (WS_REVOKED, WA_ROLLBACK, 'digestVerified', WS_RELEASED),
    (WS_FAILED, WA_ROLLBACK, 'digestVerified', WS_RELEASED),
    (WS_RETIRED, WA_ROLLBACK, 'digestVerified', WS_RELEASED),
)


def _ws_decls():
    return [
        'state (_ BitVec 3)', 'action (_ BitVec 3)', 'auth Bool',
        'epoch (_ BitVec 4)', 'handleEpoch (_ BitVec 4)',
        'digest (_ BitVec 8)', 'targetDigest (_ BitVec 8)',
        'digestVerified Bool', 'netGrant Bool', 'secretGrant Bool',
    ]


def _ws_defs(transitions=WS_TRANSITIONS, auth_expr='auth'):
    return [
        ('nextState', '(_ BitVec 3)',
         _step_expr('state', 'action', auth_expr, transitions)),
        ('leaseActiveSpec', 'Bool',
         f'(or (= state {_bv(WS_LEASED, 3)}) (= state {_bv(WS_RUNNING, 3)}) '
         f'(= state {_bv(WS_QUIESCING, 3)}))'),
        ('leaseActiveImpl', 'Bool',
         f'(and (bvuge state {_bv(WS_LEASED, 3)}) (bvule state {_bv(WS_QUIESCING, 3)}))'),
        ('leaseActiveNext', 'Bool',
         f'(and (bvuge nextState {_bv(WS_LEASED, 3)}) '
         f'(bvule nextState {_bv(WS_QUIESCING, 3)}))'),
        ('leftLease', 'Bool',
         f'(and (or (= state {_bv(WS_LEASED, 3)}) (= state {_bv(WS_RUNNING, 3)}) '
         f'(= state {_bv(WS_QUIESCING, 3)})) '
         f'(or (= nextState {_bv(WS_RELEASED, 3)}) (= nextState {_bv(WS_REVOKED, 3)}) '
         f'(= nextState {_bv(WS_FAILED, 3)})))'),
        ('epochAfter', '(_ BitVec 4)', '(ite leftLease (bvadd epoch (_ bv1 4)) epoch)'),
        ('rollbackApplied', 'Bool',
         '(and auth digestVerified '
         f'(= action {_bv(WA_ROLLBACK, 3)}) '
         f'(or (= state {_bv(WS_RELEASED, 3)}) (= state {_bv(WS_REVOKED, 3)}) '
         f'(= state {_bv(WS_FAILED, 3)}) (= state {_bv(WS_RETIRED, 3)})))'),
        ('digestAfter', '(_ BitVec 8)', '(ite rollbackApplied targetDigest digest)'),
        ('revokedNow', 'Bool', f'(= nextState {_bv(WS_REVOKED, 3)})'),
        ('netAfter', 'Bool', '(and netGrant (not revokedNow))'),
        ('secretAfter', 'Bool', '(and secretGrant (not revokedNow))'),
        ('netUsable', 'Bool', 'netAfter'),
        ('secretUsable', 'Bool', 'secretAfter'),
        ('canExecAfter', 'Bool',
         f'(and (= nextState {_bv(WS_RUNNING, 3)}) (= handleEpoch epochAfter))'),
    ]


def _ws_cases():
    decls = _ws_decls()
    base = _ws_defs()
    yield ('ws-lease-set-eq', 'unsat',
           _smt(decls, base, '(distinct leaseActiveSpec leaseActiveImpl)',
                'lease-active set: explicit states vs the 1..3 range check'))
    yield ('ws-unauthorized-noop', 'unsat',
           _smt(decls, base,
                '(and (not auth) (or (distinct nextState state) '
                '(distinct epochAfter epoch) (distinct digestAfter digest)))',
                'an unauthorised action changes neither state, epoch nor digest'))
    yield ('ws-no-skip-free-running', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(WS_FREE, 3)}) (= nextState {_bv(WS_RUNNING, 3)}))',
                'Free cannot jump directly to Running; it must pass Leased'))
    yield ('ws-no-skip-leased-released', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(WS_LEASED, 3)}) (= nextState {_bv(WS_RELEASED, 3)}))',
                'Leased cannot jump directly to Released; it must pass Running/Quiescing'))
    yield ('ws-revoke-only-leased', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(WA_REVOKE, 3)}) auth '
                f'(distinct state {_bv(WS_LEASED, 3)}) (distinct state {_bv(WS_REVOKED, 3)}) '
                f'(= nextState {_bv(WS_REVOKED, 3)}))',
                'Revoked is only entered from Leased'))
    yield ('ws-retire-only-failed', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(WA_RETIRE, 3)}) auth '
                f'(distinct state {_bv(WS_FAILED, 3)}) (distinct state {_bv(WS_RETIRED, 3)}) '
                f'(= nextState {_bv(WS_RETIRED, 3)}))',
                'Retired is only entered from Failed'))
    yield ('ws-release-epoch-bump', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(WS_QUIESCING, 3)}) (= action {_bv(WA_RELEASE, 3)}) '
                f'auth (= nextState {_bv(WS_RELEASED, 3)}) '
                '(distinct epochAfter (bvadd epoch (_ bv1 4))))',
                'releasing a lease increments the lease epoch'))
    yield ('ws-released-handle-dead', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(WS_QUIESCING, 3)}) (= action {_bv(WA_RELEASE, 3)}) '
                f'auth (= nextState {_bv(WS_RELEASED, 3)}) (= handleEpoch epoch) '
                'canExecAfter)',
                'after Released the old worker handle cannot execute commands'))
    yield ('ws-failed-handle-dead', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(WS_RUNNING, 3)}) (= action {_bv(WA_FAIL, 3)}) '
                f'auth (= nextState {_bv(WS_FAILED, 3)}) (= handleEpoch epoch) '
                'canExecAfter)',
                'after a worker crash or timeout the old handle cannot execute'))
    yield ('ws-crash-reclaims-lease', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(WS_RUNNING, 3)}) (= action {_bv(WA_FAIL, 3)}) '
                f'auth (= nextState {_bv(WS_FAILED, 3)}) leaseActiveNext)',
                'crash or timeout moves to Failed where no lease is active'))
    yield ('ws-revoked-caps-dead', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(WS_LEASED, 3)}) (= action {_bv(WA_REVOKE, 3)}) '
                f'auth (= nextState {_bv(WS_REVOKED, 3)}) (or netUsable secretUsable))',
                'after Revoked neither network nor secret capability remains usable'))
    yield ('ws-rollback-unauthorized-noop', 'unsat',
           _smt(decls, base,
                f'(and (not auth) (= action {_bv(WA_ROLLBACK, 3)}) '
                '(or (distinct nextState state) (distinct digestAfter digest)))',
                'rollback of an unauthorised workspace changes nothing'))
    yield ('ws-rollback-unverified-refused', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(WA_ROLLBACK, 3)}) auth (not digestVerified) '
                '(or (distinct nextState state) (distinct digestAfter digest)))',
                'rollback refuses a target whose disk digest was not verified'))
    yield ('ws-rollback-leased-refused', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(WA_ROLLBACK, 3)}) auth digestVerified '
                f'(or (= state {_bv(WS_LEASED, 3)}) (= state {_bv(WS_RUNNING, 3)}) '
                f'(= state {_bv(WS_QUIESCING, 3)})) '
                '(or (distinct nextState state) (distinct digestAfter digest)))',
                'an active lease refuses destructive rollback'))
    yield ('ws-rollback-allowed-witness', 'sat',
           _smt(decls, base,
                f'(and (= state {_bv(WS_RELEASED, 3)}) (= action {_bv(WA_ROLLBACK, 3)}) '
                'auth digestVerified (not leaseActiveSpec) (distinct targetDigest digest) '
                f'(= nextState {_bv(WS_RELEASED, 3)}) (= digestAfter targetDigest))',
                'non-emptiness: an authorised verified rollback on a released workspace'))
    yield ('ws-mut-unauthorized-acquire', 'sat',
           _smt(decls,
                _ws_defs(auth_expr='true'),
                f'(and (not auth) (= state {_bv(WS_FREE, 3)}) '
                f'(= action {_bv(WA_ACQUIRE, 3)}) (= nextState {_bv(WS_LEASED, 3)}))',
                'mutant acquire ignores the authorisation gate'))
    yield ('ws-mut-revoke-keeps-secret', 'sat',
           _smt(decls, base + [
                    ('secretAfterMut', 'Bool', 'secretGrant'),
                    ('secretUsableMut', 'Bool', 'secretAfterMut'),
                ],
                f'(and (= state {_bv(WS_LEASED, 3)}) (= action {_bv(WA_REVOKE, 3)}) '
                f'auth (= nextState {_bv(WS_REVOKED, 3)}) secretGrant secretUsableMut)',
                'mutant revocation clears network but keeps the secret capability'))
    yield ('ws-mut-rollback-unauthorized', 'sat',
           _smt(decls, base + [
                    ('rollbackMut', 'Bool',
                     '(and digestVerified '
                     f'(= action {_bv(WA_ROLLBACK, 3)}) '
                     f'(or (= state {_bv(WS_RELEASED, 3)}) (= state {_bv(WS_REVOKED, 3)}) '
                     f'(= state {_bv(WS_FAILED, 3)}) (= state {_bv(WS_RETIRED, 3)})))'),
                    ('digestAfterMut', '(_ BitVec 8)',
                     '(ite rollbackMut targetDigest digest)'),
                ],
                f'(and (not auth) (= state {_bv(WS_RELEASED, 3)}) '
                f'(= action {_bv(WA_ROLLBACK, 3)}) digestVerified '
                '(distinct targetDigest digest) (= digestAfterMut targetDigest))',
                'mutant rollback writes the target digest without authorisation'))
    yield ('ws-mut-stale-handle', 'sat',
           _smt(decls, base + [
                    ('canExecMut', 'Bool',
                     f'(and (or (= nextState {_bv(WS_RUNNING, 3)}) '
                     f'(= nextState {_bv(WS_RELEASED, 3)})) (= handleEpoch epoch))'),
                ],
                f'(and (= state {_bv(WS_QUIESCING, 3)}) (= action {_bv(WA_RELEASE, 3)}) '
                f'auth (= nextState {_bv(WS_RELEASED, 3)}) (= handleEpoch epoch) canExecMut)',
                'mutant allows an old handle after release and skips the epoch bump'))
    yield ('ws-mut-skip-quiesce', 'sat',
           _smt(decls,
                _ws_defs(transitions=WS_TRANSITIONS + (
                    (WS_RUNNING, WA_RELEASE, None, WS_RELEASED),
                )),
                f'(and (= state {_bv(WS_RUNNING, 3)}) (= action {_bv(WA_RELEASE, 3)}) '
                f'auth (= nextState {_bv(WS_RELEASED, 3)}))',
                'mutant allows Running to release without Quiescing'))

    chain_decls = _ws_decls() + [
        'a0 (_ BitVec 3)', 'a1 (_ BitVec 3)', 'a2 (_ BitVec 3)', 'a3 (_ BitVec 3)',
    ]
    chain_defs = [
        ('s1', '(_ BitVec 3)',
         _step_expr(_bv(WS_FREE, 3), 'a0', 'true', WS_TRANSITIONS)),
        ('s2', '(_ BitVec 3)', _step_expr('s1', 'a1', 'true', WS_TRANSITIONS)),
        ('s3', '(_ BitVec 3)', _step_expr('s2', 'a2', 'true', WS_TRANSITIONS)),
        ('s4', '(_ BitVec 3)', _step_expr('s3', 'a3', 'true', WS_TRANSITIONS)),
    ]
    yield ('ws-chain-release', 'sat',
           _smt(chain_decls, chain_defs,
                f'(and (= s1 {_bv(WS_LEASED, 3)}) (= s2 {_bv(WS_RUNNING, 3)}) '
                f'(= s3 {_bv(WS_QUIESCING, 3)}) (= s4 {_bv(WS_RELEASED, 3)}))',
                'non-emptiness: Free, Leased, Running, Quiescing, Released'))
    yield ('ws-chain-revoke', 'sat',
           _smt(chain_decls, chain_defs,
                f'(and (= s1 {_bv(WS_LEASED, 3)}) (= s2 {_bv(WS_REVOKED, 3)}))',
                'non-emptiness: Free, Leased, Revoked'))
    yield ('ws-chain-retire', 'sat',
           _smt(chain_decls, chain_defs,
                f'(and (= s1 {_bv(WS_LEASED, 3)}) (= s2 {_bv(WS_RUNNING, 3)}) '
                f'(= s3 {_bv(WS_FAILED, 3)}) (= s4 {_bv(WS_RETIRED, 3)}))',
                'non-emptiness: Free, Leased, Running, Failed, Retired'))


# ------------------------------------------------------------ branch lifecycle

BR_TRANSITIONS = (
    (BR_PREPARED, BA_VERIFY, None, BR_VERIFIED),
    (BR_VERIFIED, BA_PROMOTE, None, BR_PROMOTED),
    (BR_PREPARED, BA_DISCARD, None, BR_DISCARDED),
    (BR_RUNNING, BA_ROLLBACK, None, BR_ROLLBACK_REFUSED),
)


def _br_decls():
    return ['state (_ BitVec 3)', 'action (_ BitVec 3)', 'auth Bool']


def _br_defs(transitions=BR_TRANSITIONS, auth_expr='auth'):
    return [('nextState', '(_ BitVec 3)',
             _step_expr('state', 'action', auth_expr, transitions))]


def _br_cases():
    decls = _br_decls()
    base = _br_defs()
    yield ('br-valid-closed', 'unsat',
           _smt(decls, base, '(and (bvule state #b101) (bvugt nextState #b101))',
                'every branch transition stays inside the six declared states'))
    yield ('br-promote-from-verified', 'unsat',
           _smt(decls, base,
                f'(and (distinct nextState state) (= nextState {_bv(BR_PROMOTED, 3)}) '
                f'(distinct state {_bv(BR_VERIFIED, 3)}))',
                'Promoted is only entered from Verified'))
    yield ('br-promote-requires-auth', 'unsat',
           _smt(decls, base,
                f'(and (= state {_bv(BR_VERIFIED, 3)}) (= action {_bv(BA_PROMOTE, 3)}) '
                f'(not auth) (= nextState {_bv(BR_PROMOTED, 3)}))',
                'promotion requires authorisation'))
    yield ('br-unauthorized-noop', 'unsat',
           _smt(decls, base, '(and (not auth) (distinct nextState state))',
                'every branch transition requires authorisation'))
    yield ('br-discard-only-prepared', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(BA_DISCARD, 3)}) auth (distinct nextState state) '
                f'(= nextState {_bv(BR_DISCARDED, 3)}) '
                f'(distinct state {_bv(BR_PREPARED, 3)}))',
                'Discarded is only entered from Prepared'))
    yield ('br-verify-only-prepared', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(BA_VERIFY, 3)}) auth (distinct nextState state) '
                f'(= nextState {_bv(BR_VERIFIED, 3)}) '
                f'(distinct state {_bv(BR_PREPARED, 3)}))',
                'Verified is only entered from Prepared'))
    yield ('br-rollback-only-running', 'unsat',
           _smt(decls, base,
                f'(and (= action {_bv(BA_ROLLBACK, 3)}) auth (distinct nextState state) '
                f'(= nextState {_bv(BR_ROLLBACK_REFUSED, 3)}) '
                f'(distinct state {_bv(BR_RUNNING, 3)}))',
                'RollbackRefused is only entered from Running'))
    yield ('br-promote-mut-from-prepared', 'sat',
           _smt(decls,
                _br_defs(transitions=BR_TRANSITIONS + (
                    (BR_PREPARED, BA_PROMOTE, None, BR_PROMOTED),
                )),
                f'(and (= state {_bv(BR_PREPARED, 3)}) (= action {_bv(BA_PROMOTE, 3)}) '
                f'auth (= nextState {_bv(BR_PROMOTED, 3)}))',
                'mutant promotes an unverified Prepared branch'))
    yield ('br-mut-rollback-from-prepared', 'sat',
           _smt(decls,
                _br_defs(transitions=BR_TRANSITIONS + (
                    (BR_PREPARED, BA_ROLLBACK, None, BR_ROLLBACK_REFUSED),
                )),
                f'(and (= state {_bv(BR_PREPARED, 3)}) (= action {_bv(BA_ROLLBACK, 3)}) '
                f'auth (= nextState {_bv(BR_ROLLBACK_REFUSED, 3)}))',
                'mutant refuses rollback outside the Running state'))

    chain_decls = _br_decls() + ['a0 (_ BitVec 3)', 'a1 (_ BitVec 3)']
    chain_defs = [
        ('s1', '(_ BitVec 3)',
         _step_expr(_bv(BR_PREPARED, 3), 'a0', 'true', BR_TRANSITIONS)),
        ('s2', '(_ BitVec 3)', _step_expr('s1', 'a1', 'true', BR_TRANSITIONS)),
    ]
    yield ('br-chain-promote', 'sat',
           _smt(chain_decls, chain_defs,
                f'(and (= s1 {_bv(BR_VERIFIED, 3)}) (= s2 {_bv(BR_PROMOTED, 3)}))',
                'non-emptiness: Prepared, Verified, Promoted'))
    yield ('br-chain-discard', 'sat',
           _smt(chain_decls, chain_defs,
                f'(and (= s1 {_bv(BR_DISCARDED, 3)}))',
                'non-emptiness: Prepared, Discarded'))
    rollback_defs = [
        ('r1', '(_ BitVec 3)',
         _step_expr(_bv(BR_RUNNING, 3), 'a0', 'true', BR_TRANSITIONS)),
    ]
    yield ('br-chain-rollback-refused', 'sat',
           _smt(chain_decls, rollback_defs,
                f'(and (= r1 {_bv(BR_ROLLBACK_REFUSED, 3)}))',
                'non-emptiness: Running, RollbackRefused'))


def cases():
    """Yield (name, expected, smt2_text) for W^X and lifecycle obligations."""
    yield from _wx_cases()
    yield from _ws_cases()
    yield from _br_cases()
