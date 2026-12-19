# SPDX-License-Identifier: GPL-2.0-or-later
"""INC/DEC + Jcc DynJIT differential corpus and pure-Python architectural model.

This is the Reference / Candidate / Independent-decoder bridge for rule
``x64.incdec-reg.jcc.dead.v1`` (plan 8.2/8.3):

  * every case is a guest fragment placed in the RX code page at 0x4000;
  * positive cases (``hit`` / ``budget``) carry an independent Intel-SDM model
    of INC/DEC + Jcc + the CMP EDX,EDX flag-kill edge, including the exact
    RFLAGS defined/preserved masks, the retired step prefix, the budget
    remaining and the exit reason;
  * negative shapes (CF-dependent Jcc, high-8 registers, memory/LOCK forms,
    live flags, page-crossing targets and non-immediate flag kills) must never
    fuse: candidate and baseline must agree and the decision counter must show
    the matching rejection reason;
  * positive cases with RAX destination also carry the C# one-instruction
    reference probe line (``width op cc rax cf``).

Nothing in this module talks to the DLL; it only describes inputs and
expected architecture state.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import dynjit  # noqa: E402

CODE_VA = 0x4000
MEM_VA = 0x7000          # stack page, RW (rights 0xd7)
PAGE_TAIL_VA = 0x4000 + 0xFF6
INCDEC_RULE = dynjit.INCDEC_RULE
ALU_RULE = dynjit.ALU_RULE
MEMORY_RULE = dynjit.MEMORY_RULE
LIFECYCLE_RULE = dynjit.LIFECYCLE_RULE
MASK64 = (1 << 64) - 1
FLAG_MASK = 0x8d5         # CF|PF|AF|ZF|SF|OF (CMP EDX,EDX defines all of them)
INCDEC_MASK = 0x8d4       # INC/DEC defines everything except CF
CMP_SELF_FLAGS = 0x44     # CMP EDX,EDX: PF=1 (parity of zero is even), ZF=1
NON_CF_CCS = (0, 1, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15)
CF_CCS = (2, 3, 6, 7)
CC_NAMES = ('jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja',
            'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle', 'jg')


def condition(cc, flags):
    """Decoded Jcc predicate from architectural RFLAGS bits (CF/PF/ZF/SF/OF)."""
    cf = bool(flags & 0x001)
    pf = bool(flags & 0x004)
    zf = bool(flags & 0x040)
    sf = bool(flags & 0x080)
    of = bool(flags & 0x800)
    base = (of, cf, zf, cf or zf, sf, pf, sf != of, zf or (sf != of))
    value = base[cc >> 1]
    return (not value) if (cc & 1) else value


def incdec_flags(width, op, x, cf_in):
    """Intel-SDM flags of INC/DEC (CF preserved, PF/AF/ZF/SF/OF defined)."""
    bits = width * 8
    mask = (1 << bits) - 1
    sign = 1 << (bits - 1)
    x &= mask
    delta = 1 if op == 'inc' else -1
    y = (x + delta) & mask
    sf = bool(y & sign)
    zf = y == 0
    of = x == (sign - 1 if delta > 0 else sign)
    af = ((x & 0xf) + delta) not in range(16)
    pf = (y & 0xff).bit_count() % 2 == 0
    word = (int(cf_in) | (int(pf) << 2) | (int(af) << 4) | (int(zf) << 6)
            | (int(sf) << 7) | (int(of) << 11))
    return y, word


def read_reg(regs, reg, width):
    mask = (1 << (width * 8)) - 1
    return regs[reg] & mask


def write_reg(regs, reg, width, value):
    if width == 8:
        regs[reg] = value & MASK64
    elif width == 4:
        regs[reg] = value & 0xFFFFFFFF
    elif width == 2:
        regs[reg] = (regs[reg] & ~0xFFFF) | (value & 0xFFFF)
    else:
        regs[reg] = (regs[reg] & ~0xFF) | (value & 0xFF)


def _snapshot(rip, regs, flags):
    return {'regs': list(regs), 'rip': rip, 'rflags': flags}


def simulate(case):
    """Architectural states after 0..3 retired instructions (hit/budget shapes)."""
    if case.get('spec_kind') != 'dead':
        return None
    regs = list(case['initial_regs'])
    flags = case['initial_rflags']
    va = case['va']
    states = [_snapshot(va, regs, flags)]
    width, op, reg = case['width'], case['op'], case['reg']
    x = read_reg(regs, reg, width)
    y, word = incdec_flags(width, op, x, flags & 1)
    flags = (flags & ~INCDEC_MASK) | (word & INCDEC_MASK)
    write_reg(regs, reg, width, y)
    states.append(_snapshot(va + case['jcc_off'], regs, flags))
    taken = condition(case['cc'], flags)
    edge_va = va + (case['taken_off'] if taken else case['fall_off'])
    states.append(_snapshot(edge_va, regs, flags))
    flags = (flags & ~FLAG_MASK) | CMP_SELF_FLAGS
    states.append(_snapshot(edge_va + 2, regs, flags))
    return {
        'states': states,
        'taken': taken,
        'total': 3,
        'masks': [0xFFFFFFFF, INCDEC_MASK, INCDEC_MASK, FLAG_MASK],
        'ud2': edge_va + 2,
    }


def expected_exit(steps, total, limit, full_exit=dynjit.FALLBACK):
    """Budget exits whenever the slice ends before the full path or exactly on it."""
    return full_exit if (steps == total and limit > total) else dynjit.BUDGET


def _pattern_regs(seed):
    mix = (seed * 0x9E3779B97F4A7C15) & MASK64
    return [((0x5050505000000000 + i * 0x010101010101) ^ mix) & MASK64 for i in range(16)]


def _seed(name):
    import hashlib
    return int.from_bytes(hashlib.sha256(name.encode('ascii')).digest()[:8], 'little')


def _base_values(width):
    bits = width * 8
    mask = (1 << bits) - 1
    values = [0, 1, 2, 0x0F, 0x10, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF,
              0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, (1 << 63) - 1, 1 << 63, MASK64]
    out = []
    for value in values:
        value &= mask
        if value not in out:
            out.append(value)
    return out


def _alu_bytes(width, op, reg=0, high=False, mem=False, lock=False):
    if lock:
        require(width in (1, 2, 4, 8), 'bad width')
    prefix = b'\xf0' if lock else b''
    if width == 2:
        prefix += b'\x66'
    rex_w = width == 8
    if mem:
        modrm = 0x00 | ((1 if op == 'dec' else 0) << 3) | 0  # [rax], mod=00
        rex = 0x40 | (8 if rex_w else 0)
        body = bytes([rex]) if rex != 0x40 else b''
        return prefix + body + bytes([0xFE if width == 1 else 0xFF, modrm])
    if high:
        dynjit.require(width == 1 and 0 <= reg < 4, 'invalid high byte')
        modrm = 0xC0 | ((1 if op == 'dec' else 0) << 3) | (reg | 4)
        return prefix + bytes([0xFE, modrm])
    rex = 0x40 | (8 if rex_w else 0) | (reg >> 3)
    body = bytes([rex]) if (rex != 0x40 or (width == 1 and reg >= 4)) else b''
    modrm = 0xC0 | ((1 if op == 'dec' else 0) << 3) | (reg & 7)
    return prefix + body + bytes([0xFE if width == 1 else 0xFF, modrm])


def require(ok, why, **detail):
    if not ok:
        raise ValueError(f'{why}: {detail}' if detail else str(why))


def _case(name, kind, width, op, cc, reg=0, high=False, live=False, limit=8,
          va=CODE_VA, x=0, cf=0, rflags_extra=0, mem_bytes=None, lock=False,
          mem=False, fall_edge=None, taken_edge=None, fragment=None, spec_kind='dead',
          reason=None, expect='hit'):
    seed = _seed(name)
    regs = _pattern_regs(seed)
    if mem or lock:
        regs[0] = MEM_VA
    else:
        base = regs[reg] & ~((1 << (width * 8)) - 1)
        regs[reg] = (base | (x & ((1 << (width * 8)) - 1))) & MASK64
    rflags = (0x202 | (cf & 1) | rflags_extra) & 0xFFFFFFFF
    edge = b'\x39\xd2\x0f\x0b'
    if fall_edge is None:
        fall_edge = b'\x0f\x0b' if live else edge
    if taken_edge is None:
        taken_edge = b'\x0f\x0b' if live else edge
    if fragment is None:
        alu = _alu_bytes(width, op, reg=reg, high=high, mem=(mem or lock), lock=lock)
        fragment = dynjit.compose_fragment(alu, cc, fall_edge, taken_edge)
        jcc_off = len(alu)
        fall_off = jcc_off + 2
        taken_off = fall_off + len(fall_edge)
    else:
        jcc_off = len(fragment) - 2 - len(fall_edge) - len(taken_edge)
        fall_off = jcc_off + 2
        taken_off = fall_off + len(fall_edge)
    case = {
        'id': None, 'name': name, 'kind': kind, 'expect': expect,
        'reason': reason or kind,
        'op': op, 'width': width, 'cc': cc, 'reg': reg, 'high': high, 'live': live,
        'va': va, 'limit': limit,
        'fragment': fragment, 'jcc_off': jcc_off, 'fall_off': fall_off,
        'taken_off': taken_off,
        'initial_regs': regs, 'initial_rflags': rflags,
        'mem': ([MEM_VA, bytes(mem_bytes)] if mem_bytes is not None else None),
        'extra_code': [],
        'spec_kind': spec_kind,
    }
    case['spec'] = simulate(case)
    if (case['spec'] is not None and reg == 0 and not (mem or lock)
            and (case['initial_rflags'] & ~0x203) == 0):
        # IncDecProbe accepts only CF in its initial RFLAGS field. Keep cases
        # with preserved non-CF bits in the independent Python/ON/OFF corpus.
        case['probe'] = (f'{width} {op} {cc} {regs[0]:x} {rflags & 1}')
    else:
        case['probe'] = None
    return case


def build_cases():
    """Deterministic corpus covering plan 8.2 shapes for the INC/DEC rule."""
    cases = []

    def add(case, name):
        case['name'] = name
        case['id'] = f'{len(cases):04d}-{name}'
        cases.append(case)
        return case

    # 1. Core matrix: every width x op x non-CF cc, plus every CF cc rejected.
    for width in (1, 2, 4, 8):
        values = _base_values(width)
        mask = (1 << (width * 8)) - 1
        for op in ('inc', 'dec'):
            for index, cc in enumerate(NON_CF_CCS):
                x = values[(index + (0 if op == 'inc' else 3)) % len(values)]
                cf = (index + (1 if op == 'dec' else 0)) & 1
                extra = 0x400 if index % 5 == 0 else 0  # DF preserved bit
                add(_case(f'{op}{width * 8}-cc{cc}-x{x:x}', 'hit', width, op, cc,
                          limit=8, x=x, cf=cf, rflags_extra=extra, expect='hit'),
                    f'{op}{width * 8}-cc{cc}-x{x:x}')
            # Both branch outcomes must be reachable for every width/op.
            seen = {c['spec']['taken'] for c in cases
                    if c['width'] == width and c['op'] == op and c['kind'] == 'hit'}
            require(seen == {True, False}, f'{op}{width * 8} lacks a branch outcome',
                    seen=sorted(seen), mask=mask)
            for cc in CF_CCS:
                add(_case(f'{op}{width * 8}-cc{cc}-carry', 'carry', width, op, cc,
                          limit=8, x=values[cc % len(values)], cf=cc & 1, spec_kind=None,
                          reason='carry', expect='reject'),
                    f'{op}{width * 8}-cc{cc}-carry')

    # 2. Register spread: pinned registers, low-byte REX forms and writebacks.
    spread = ((4, 1), (5, 5), (8, 8), (12, 15), (14, 6), (15, 13))
    for width in (1, 2, 4, 8):
        values = _base_values(width)
        for oi, op in enumerate(('inc', 'dec')):
            for k, (cc, reg) in enumerate(spread):
                x = values[(oi * 5 + k * 3) % len(values)]
                add(_case(f'{op}{width * 8}-cc{cc}-r{reg}', 'hit', width, op, cc,
                          reg=reg, limit=8, x=x, cf=k & 1, expect='hit'),
                    f'{op}{width * 8}-cc{cc}-r{reg}')

    # 3. Budget boundaries: zero, one and two steps exercise em_incdec_poll;
    #    three steps is the exact trace prefix.
    for width in (1, 2, 4, 8):
        values = _base_values(width)
        for op in ('inc', 'dec'):
            for limit in (0, 1, 2, 3):
                x = values[(limit * 5 + (1 if op == 'dec' else 0)) % len(values)]
                add(_case(f'{op}{width * 8}-lim{limit}', 'budget', width, op, 5,
                          limit=limit, x=x, cf=limit & 1, expect='hit',
                          reason='hit' if limit >= 3 else 'budget'),
                    f'{op}{width * 8}-lim{limit}')

    # 4. High-8 registers (width 1, AH/CH/DH/BH) are rejected.
    for op in ('inc', 'dec'):
        for reg in range(4):
            add(_case(f'{op}8-high8-r{reg}', 'high8', 1, op, 5, reg=reg, high=True,
                      limit=8, x=0x7F, cf=1, spec_kind=None, reason='high8',
                      expect='reject'),
                f'{op}8-high8-r{reg}')

    # 5. Memory forms and LOCK forms are rejected (readable RW stack page).
    mem_bytes = bytes((i * 29 + 7) & 0xFF for i in range(64))
    for width in (1, 2, 4, 8):
        for op in ('inc', 'dec'):
            add(_case(f'{op}{width * 8}-mem', 'memory', width, op, 5, limit=8,
                      mem=True, mem_bytes=mem_bytes, spec_kind=None, reason='memory',
                      expect='reject'),
                f'{op}{width * 8}-mem')
    for width, op in ((1, 'inc'), (4, 'dec'), (8, 'inc')):
        add(_case(f'{op}{width * 8}-lock', 'lock', width, op, 5, limit=8,
                  lock=True, mem_bytes=mem_bytes, spec_kind=None, reason='memory',
                  expect='reject'),
            f'{op}{width * 8}-lock')

    # 6. Live flags on both edges (UD2 only) are rejected as live.
    for width in (1, 2, 4, 8):
        for op in ('inc', 'dec'):
            for cc in (5, 8):
                add(_case(f'{op}{width * 8}-cc{cc}-live', 'live', width, op, cc,
                          live=True, limit=8, x=1, cf=0, spec_kind=None, reason='live',
                          expect='reject'),
                    f'{op}{width * 8}-cc{cc}-live')

    # 7. Non-immediate flag kill: the first instruction of one edge is MOV.
    restart_fall = b'\x89\xc9\x39\xd2\x0f\x0b'  # mov ecx,ecx; cmp edx,edx; ud2
    restart_taken = b'\x39\xd2\x0f\x0b'
    for width in (1, 2, 4, 8):
        for op in ('inc', 'dec'):
            add(_case(f'{op}{width * 8}-restart', 'restart', width, op, 5, limit=8,
                      x=0x7F, cf=1, spec_kind=None, reason='restart', expect='reject',
                      fall_edge=restart_fall, taken_edge=restart_taken),
                f'{op}{width * 8}-restart')

    # 8. Jcc target crossing the 4 KiB page boundary is rejected as page.
    for op in ('inc', 'dec'):
        alu = _alu_bytes(1, op, reg=0)
        tail = alu + bytes([0x70 + 5, 8]) + b'\x39\xd2\x0f\x0b\x0f\x0b'
        require(len(tail) == 10, 'page-tail fragment layout changed')
        case = _case(f'{op}8-page-tail', 'page', 1, op, 5, limit=8, va=PAGE_TAIL_VA,
                     x=0x7F, cf=0, spec_kind=None, reason='page', expect='reject',
                     fragment=tail, fall_edge=b'\x39\xd2\x0f\x0b',
                     taken_edge=b'\x0f\x0b')
        case['extra_code'] = [(0x5002, b'\x0f\x0b')]  # taken target sits in the next page
        add(case, f'{op}8-page-tail')

    check_coverage(cases)
    return cases


def check_coverage(cases):
    matrix = set()
    outcomes = {}
    kinds = set()
    limits = set()
    for case in cases:
        kinds.add(case['kind'])
        limits.add(case['limit'])
        if case['spec'] is not None:
            matrix.add((case['width'], case['op'], case['cc']))
            key = (case['width'], case['op'], case['cc'])
            outcomes.setdefault(key, set()).add(case['spec']['taken'])
    for width in (1, 2, 4, 8):
        for op in ('inc', 'dec'):
            for cc in NON_CF_CCS:
                require((width, op, cc) in matrix, 'corpus misses a hit condition',
                        width=width, op=op, cc=cc)
            both = set()
            for cc in NON_CF_CCS:
                both |= outcomes.get((width, op, cc), set())
            require(both == {True, False}, 'corpus lacks both branch outcomes',
                    width=width, op=op, seen=sorted(both))
    require({'carry', 'high8', 'memory', 'lock', 'live', 'restart', 'page'} <= kinds,
            'corpus lacks a rejection shape', kinds=sorted(kinds))
    require({0, 1, 2, 3, 8} <= limits, 'corpus lacks budget boundaries', limits=sorted(limits))


def case_record(case):
    """JSON-serialisable replay record of one DynJIT case."""
    record = {
        'id': case['id'], 'name': case['name'], 'kind': case['kind'],
        'expect': case['expect'], 'reason': case['reason'],
        'op': case['op'], 'width': case['width'], 'cc': case['cc'], 'reg': case['reg'],
        'high': case['high'], 'live': case['live'], 'va': case['va'],
        'limit': case['limit'], 'fragment': case['fragment'].hex(),
        'jcc_off': case['jcc_off'], 'fall_off': case['fall_off'],
        'taken_off': case['taken_off'],
        'initial_regs': list(case['initial_regs']),
        'initial_rflags': case['initial_rflags'],
        'mem': [case['mem'][0], case['mem'][1].hex()] if case['mem'] else None,
        'extra_code': [[va, data.hex()] for va, data in case['extra_code']],
        'spec_kind': case['spec_kind'],
        'probe': case['probe'],
    }
    return record


def case_from_record(record):
    """Rebuild a runnable case (and its independent spec) from a replay record."""
    case = dict(record)
    case['fragment'] = bytes.fromhex(record['fragment'])
    case['mem'] = ([record['mem'][0], bytes.fromhex(record['mem'][1])]
                   if record.get('mem') else None)
    case['extra_code'] = [(va, bytes.fromhex(data)) for va, data in record.get('extra_code', [])]
    case['initial_regs'] = list(record['initial_regs'])
    case['spec'] = simulate(case)
    return case


def corpus_record(case):
    record = case_record(case)
    return record
