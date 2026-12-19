#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent objdump verifier for DynJIT fused host INC/DEC + Jcc emissions.

``verify_emissions(rows, distro='Ubuntu-26.04')`` takes a non-empty list of
row dicts::

    {'op': 'inc'|'dec', 'width': 1|2|4|8, 'cc': 0..15, 'hex': '<bytes>',
     'inverted': bool}   # 'inverted' is optional, default False

``hex`` is the DynJIT-produced byte span that starts at the contiguous host
``inc``/``dec`` register instruction and ends at the end of the Jcc that
immediately follows it, optionally with a flag-preserving writeback (MOV
register/spill writeback) and/or the single flag-neutral path-A budget adjust
``lea r12,[r12-N]`` (1 <= N <= 128, emitted by ``em_lea64(HR_REM, HR_REM,
-(idx + 1))`` before a forward Jcc) in between.

All rows are decoded in a single batch by GNU objdump inside WSL
(``/usr/bin/objdump -D -b binary -mi386:x86-64 -M intel``); the supplied bytes
are only disassembled, never executed.  Verification checks:

* the first instruction is a host ``inc``/``dec`` on a GPR whose width matches
  ``width``; high-8 registers (AH/CH/DH/BH) are rejected;
* every instruction between INC/DEC and the Jcc is flag-preserving: a MOV
  family writeback, or exactly the r12 budget adjust ``lea r12,[r12-N]`` with
  1 <= N <= 128; any other arithmetic/unknown intermediate (including other
  LEA forms) or any flag-clobbering instruction (e.g. the LAHF/SETO
  flag-materialisation sequence, ALU/TEST/CMP ops) is rejected;
* the last instruction is a Jcc whose condition matches ``cc``, or ``cc ^ 1``
  when the optional row field ``inverted=True`` is set;
* conditions that depend on CF (JB/JAE/JBE/JA -> cc 2/3/6/7) are rejected
  explicitly: host INC/DEC preserves CF rather than defining it, so DynJIT
  must never fuse INC/DEC with a CF-conditioned Jcc.

Schema, decode, coverage/count and semantic mismatches raise ``ValueError``
(``EmissionError`` is a ``ValueError`` subclass).  Success returns a compact
JSON-serialisable dict of counts and summaries.
"""
from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path
from typing import NamedTuple

OBJDUMP = '/usr/bin/objdump'
OBJDUMP_ARGS = ('-D', '-b', 'binary', '-mi386:x86-64', '-M', 'intel')
DEFAULT_DISTRO = 'Ubuntu-26.04'
_REPO_ROOT = Path(__file__).resolve().parents[3]


class EmissionError(ValueError):
    """Invalid row schema, undecodable bytes or a semantic mismatch."""


# ---------------------------------------------------------------------------
# x86-64 register / condition tables
# ---------------------------------------------------------------------------

_LEGACY64 = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi')
_LEGACY32 = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
_LEGACY16 = ('ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di')
_LEGACY8 = ('al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil')
_HIGH8 = frozenset({'ah', 'ch', 'dh', 'bh'})

REG_WIDTH: dict[str, int] = {}
for _names, _width in ((_LEGACY64, 8), (_LEGACY32, 4), (_LEGACY16, 2),
                       (_LEGACY8, 1), (_HIGH8, 1)):
    for _name in _names:
        REG_WIDTH[_name] = _width
for _n in range(8, 16):
    REG_WIDTH[f'r{_n}'] = 8
    REG_WIDTH[f'r{_n}d'] = 4
    REG_WIDTH[f'r{_n}w'] = 2
    REG_WIDTH[f'r{_n}b'] = 1

JCC_CC: dict[str, int] = {
    'jo': 0, 'jno': 1,
    'jb': 2, 'jc': 2, 'jnae': 2,
    'jae': 3, 'jnb': 3, 'jnc': 3,
    'je': 4, 'jz': 4,
    'jne': 5, 'jnz': 5,
    'jbe': 6, 'jna': 6,
    'ja': 7, 'jnbe': 7,
    'js': 8, 'jns': 9,
    'jp': 10, 'jpe': 10,
    'jnp': 11, 'jpo': 11,
    'jl': 12, 'jnge': 12,
    'jge': 13, 'jnl': 13,
    'jle': 14, 'jng': 14,
    'jg': 15, 'jnle': 15,
}
CC_NAMES = ('O', 'NO', 'B', 'AE', 'E', 'NE', 'BE', 'A',
            'S', 'NS', 'P', 'NP', 'L', 'GE', 'LE', 'G')
CF_CCS = frozenset({2, 3, 6, 7})  # JB/JAE/JBE/JA depend on CF
# Instructions that never modify RFLAGS.
MOV_FAMILY = frozenset({'mov', 'movzx', 'movsx', 'movsxd', 'movabs'})
# The only allowed LEA intermediate is DynJIT's path-A budget adjust
# em_lea64(HR_REM, HR_REM, -(idx + 1)): `lea r12,[r12-N]` with the Jcc at
# 0-based block index idx, so N = idx + 1 is in 1..DYN_MAX_INSNS (128).
BUDGET_LEA_MAX_STEPS = 128
_BUDGET_LEA_RE = re.compile(r'^r12,\[r12-0x([0-9a-f]+)\]$')


# ---------------------------------------------------------------------------
# objdump output parsing
# ---------------------------------------------------------------------------

_INSN_LINE = re.compile(r'^[ \t]+([0-9a-fA-F]+):\s*(.*)$')
_HEX2 = re.compile(r'^[0-9a-fA-F]{2}$')
_REG_TOKEN = re.compile(r'[a-z][a-z0-9]*')


class Insn(NamedTuple):
    addr: int
    raw: bytes
    mnemonic: str
    operands: str

    @property
    def text(self) -> str:
        return f'{self.mnemonic} {self.operands}'.strip()


def _parse_objdump(stdout: str) -> list[Insn]:
    """Parse `objdump -D -b binary -mi386:x86-64 -M intel` output into insns."""
    insns: list[Insn] = []
    for line in stdout.splitlines():
        match = _INSN_LINE.match(line)
        if not match:
            continue  # headers, section banners, blank lines
        addr = int(match.group(1), 16)
        rest = match.group(2)
        if '\t' in rest:
            byte_field, _, text = rest.partition('\t')
        else:
            tokens = rest.split()
            cut = 0
            while cut < len(tokens) and _HEX2.match(tokens[cut]):
                cut += 1
            byte_field = ' '.join(tokens[:cut])
            text = ' '.join(tokens[cut:])
        byte_tokens = byte_field.split()
        if not byte_tokens or any(not _HEX2.match(tok) for tok in byte_tokens):
            raise EmissionError(f'cannot parse objdump byte field: {line!r}')
        raw = bytes(int(tok, 16) for tok in byte_tokens)
        text = text.strip()
        if not text:
            # Continuation line of a >7-byte instruction.
            if not insns:
                raise EmissionError(f'objdump continuation without an instruction: {line!r}')
            prev = insns[-1]
            if prev.addr + len(prev.raw) != addr:
                raise EmissionError(f'objdump continuation at unexpected address: {line!r}')
            insns[-1] = Insn(prev.addr, prev.raw + raw, prev.mnemonic, prev.operands)
            continue
        parts = text.split(None, 1)
        insns.append(Insn(addr, raw, parts[0].lower(),
                          parts[1].strip() if len(parts) > 1 else ''))
    if not insns:
        raise EmissionError('objdump produced no decodable instructions')
    return insns


def _decode_batch(blob: bytes, distro: str) -> list[Insn]:
    """Decode all rows' concatenated bytes with a single objdump invocation."""
    if not isinstance(distro, str) or not distro.strip():
        raise EmissionError('distro must be a non-empty string')
    # The scratch file lives in the repo's gitignored .work directory; WSL keeps a
    # handle on its --cd directory, so we cd to the repo root and delete the file
    # afterwards (deleting the file is safe, deleting a WSL cwd directory is not).
    work = _REPO_ROOT / '.work'
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=work, prefix='incdec-', suffix='.bin',
                                     delete=False) as handle:
        path = Path(handle.name)
        handle.write(blob)
    try:
        rel = path.relative_to(_REPO_ROOT).as_posix()
        cmd = ['wsl', '-d', distro, '--cd', str(_REPO_ROOT), '--exec', OBJDUMP,
               *OBJDUMP_ARGS, rel]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=180)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EmissionError(
                f'failed to invoke objdump via WSL {distro!r}: {exc}') from exc
    finally:
        try:
            path.unlink()
        except OSError:
            pass
    stdout = proc.stdout.decode('utf-8', 'replace')
    stderr = proc.stderr.decode('utf-8', 'replace')
    if proc.returncode != 0:
        detail = (stderr.strip() or stdout.strip())[-500:]
        raise EmissionError(
            f'objdump via WSL {distro!r} failed (exit {proc.returncode}): {detail}')
    insns = _parse_objdump(stdout)
    pos = 0
    for insn in insns:
        if insn.addr != pos:
            raise EmissionError(
                f'objdump output is not contiguous: instruction at 0x{insn.addr:x}, '
                f'expected 0x{pos:x}')
        pos += len(insn.raw)
    if pos != len(blob):
        raise EmissionError(
            f'objdump decoded {pos} bytes but the batch contains {len(blob)}')
    return insns


# ---------------------------------------------------------------------------
# Row schema validation
# ---------------------------------------------------------------------------

def _parse_hex(raw: object, idx: int) -> bytes:
    if not isinstance(raw, str):
        raise EmissionError(f'row {idx}: hex must be a string')
    text = ''.join(raw.split())
    if not text:
        raise EmissionError(f'row {idx}: hex must not be empty')
    if len(text) % 2:
        raise EmissionError(f'row {idx}: hex must have an even number of digits')
    if any(ch not in '0123456789abcdefABCDEF' for ch in text):
        raise EmissionError(f'row {idx}: hex contains non-hex characters')
    return bytes.fromhex(text)


def _validate_rows(rows: object) -> list[dict]:
    if isinstance(rows, (str, bytes, dict)) or not isinstance(rows, (list, tuple)):
        raise EmissionError('rows must be a non-empty list of row dicts')
    if not rows:
        raise EmissionError('rows must be a non-empty list of row dicts')
    parsed: list[dict] = []
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            raise EmissionError(
                f'row {idx}: expected a dict, got {type(row).__name__}')
        for key in ('op', 'width', 'cc', 'hex'):
            if key not in row:
                raise EmissionError(f'row {idx}: missing key {key!r}')
        op = row['op']
        if not isinstance(op, str) or op not in ('inc', 'dec'):
            raise EmissionError(f"row {idx}: op must be 'inc' or 'dec', got {op!r}")
        width = row['width']
        if isinstance(width, bool) or not isinstance(width, int) or width not in (1, 2, 4, 8):
            raise EmissionError(f'row {idx}: width must be 1, 2, 4 or 8, got {width!r}')
        cc = row['cc']
        if isinstance(cc, bool) or not isinstance(cc, int) or not 0 <= cc <= 15:
            raise EmissionError(f'row {idx}: cc must be an integer in 0..15, got {cc!r}')
        if cc in CF_CCS:
            raise EmissionError(
                f'row {idx}: cc={cc} ({CC_NAMES[cc]}) depends on CF; host INC/DEC '
                'preserves CF and DynJIT must not fuse CF-conditioned Jcc emissions')
        inverted = row.get('inverted', False)
        if not isinstance(inverted, bool):
            raise EmissionError(
                f'row {idx}: inverted must be a bool, got {inverted!r}')
        data = _parse_hex(row['hex'], idx)
        parsed.append({'index': idx, 'op': op, 'width': width, 'cc': cc,
                       'inverted': inverted, 'data': data})
    return parsed


# ---------------------------------------------------------------------------
# Per-row semantic verification
# ---------------------------------------------------------------------------

def _row_instructions(by_addr: dict[int, Insn], start: int, end: int,
                      idx: int) -> list[Insn]:
    out: list[Insn] = []
    cur = start
    while cur < end:
        insn = by_addr.get(cur)
        if insn is None:
            raise EmissionError(f'row {idx}: no decoded instruction at offset 0x{cur:x}')
        nxt = cur + len(insn.raw)
        if nxt > end:
            raise EmissionError(
                f'row {idx}: instruction {insn.text!r} at 0x{cur:x} crosses the '
                f'row boundary (ends at 0x{nxt:x} > 0x{end:x})')
        out.append(insn)
        cur = nxt
    if cur != end:
        raise EmissionError(f'row {idx}: decoded instructions do not cover the row exactly')
    return out


def _check_intermediate(mid: Insn, idx: int) -> None:
    """Allow a flag-preserving MOV writeback or the exact r12 budget LEA."""
    if mid.mnemonic == 'lea':
        operand = mid.operands.strip().lower().replace(' ', '')
        match = _BUDGET_LEA_RE.match(operand)
        if not match:
            raise EmissionError(
                f'row {idx}: LEA intermediate {mid.text!r} is not the allowed '
                'flag-neutral budget adjust lea r12,[r12-N]')
        steps = int(match.group(1), 16)
        if not 1 <= steps <= BUDGET_LEA_MAX_STEPS:
            raise EmissionError(
                f'row {idx}: budget LEA {mid.text!r} has {steps} steps; allowed '
                f'range is 1..{BUDGET_LEA_MAX_STEPS}')
        return
    if mid.mnemonic not in MOV_FAMILY:
        raise EmissionError(
            f'row {idx}: intermediate instruction {mid.text!r} may clobber flags; '
            'only flag-preserving MOV writeback or lea r12,[r12-N] is allowed')
    for tok in _REG_TOKEN.findall(mid.operands.lower()):
        if tok in _HIGH8:
            raise EmissionError(
                f'row {idx}: intermediate instruction {mid.text!r} uses high-8 '
                f'register {tok!r}')


def _verify_row(row: dict, insns: list[Insn], idx: int) -> dict:
    first = insns[0]
    if first.mnemonic not in ('inc', 'dec'):
        raise EmissionError(
            f'row {idx}: expected a host INC/DEC instruction first, got {first.text!r}')
    if first.mnemonic != row['op']:
        raise EmissionError(
            f'row {idx}: op mismatch: row declares {row["op"]!r} but decoded {first.text!r}')

    operand = first.operands.strip()
    if not operand or ',' in operand:
        raise EmissionError(
            f'row {idx}: {first.text!r} is not a single register operation')
    reg = operand.lower()
    if reg in _HIGH8:
        raise EmissionError(
            f'row {idx}: high-8 register {reg!r} is rejected ({first.text!r})')
    if reg not in REG_WIDTH:
        raise EmissionError(
            f'row {idx}: {first.text!r} does not operate on a GPR register')
    if REG_WIDTH[reg] != row['width']:
        raise EmissionError(
            f'row {idx}: width mismatch: row declares width={row["width"]} but '
            f'{first.text!r} operates on a {REG_WIDTH[reg]}-bit register {reg!r}')

    if len(insns) < 2:
        raise EmissionError(f'row {idx}: missing trailing Jcc after {first.text!r}')
    last = insns[-1]
    cc = JCC_CC.get(last.mnemonic)
    if cc is None:
        raise EmissionError(f'row {idx}: expected a trailing Jcc, got {last.text!r}')

    for mid in insns[1:-1]:
        _check_intermediate(mid, idx)

    if cc in CF_CCS:
        raise EmissionError(
            f'row {idx}: Jcc {last.mnemonic!r} (cc={cc}, {CC_NAMES[cc]}) depends on '
            'CF; CF-condition branches are rejected')
    expected = row['cc'] ^ (1 if row['inverted'] else 0)
    if cc != expected:
        mode = 'inverted' if row['inverted'] else 'direct'
        raise EmissionError(
            f'row {idx}: Jcc condition mismatch: row cc={row["cc"]} ({mode}) expects '
            f'cc={expected} ({CC_NAMES[expected]}), decoded {last.text!r} '
            f'(cc={cc}, {CC_NAMES[cc]})')

    target = last.operands.strip()
    if not target or ',' in target or not target.startswith('0x'):
        raise EmissionError(
            f'row {idx}: trailing Jcc {last.text!r} has no single relative target')

    return {
        'register': reg,
        'jcc': last.mnemonic,
        'cc': cc,
        'writebacks': [mid.mnemonic for mid in insns[1:-1]],
        'instructions': len(insns),
        'bytes': sum(len(insn.raw) for insn in insns),
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def verify_emissions(rows, distro=DEFAULT_DISTRO):
    """Verify DynJIT INC/DEC + Jcc emissions via one batch objdump decode.

    See the module docstring for the row schema and the verification rules.
    Raises ``ValueError`` (``EmissionError``) on any schema, decode, coverage,
    count or semantic mismatch.  Returns a compact JSON-serialisable summary.
    """
    parsed = _validate_rows(rows)
    blob = bytearray()
    spans: list[tuple[int, int]] = []
    for row in parsed:
        start = len(blob)
        blob += row['data']
        spans.append((start, len(blob)))
    insns = _decode_batch(bytes(blob), distro)
    by_addr = {insn.addr: insn for insn in insns}
    infos = []
    for row, (start, end) in zip(parsed, spans):
        row_insns = _row_instructions(by_addr, start, end, row['index'])
        infos.append(_verify_row(row, row_insns, row['index']))

    ops = {'inc': 0, 'dec': 0}
    widths = {'1': 0, '2': 0, '4': 0, '8': 0}
    conditions: dict[str, int] = {}
    registers: dict[str, int] = {}
    jcc: dict[str, int] = {}
    writeback_mnemonics: dict[str, int] = {}
    inverted = 0
    writeback_rows = 0
    writeback_insns = 0
    total_insns = 0
    total_bytes = 0
    for row, info in zip(parsed, infos):
        ops[row['op']] += 1
        widths[str(row['width'])] += 1
        key = str(row['cc'])
        conditions[key] = conditions.get(key, 0) + 1
        registers[info['register']] = registers.get(info['register'], 0) + 1
        jcc[info['jcc']] = jcc.get(info['jcc'], 0) + 1
        inverted += int(row['inverted'])
        if info['writebacks']:
            writeback_rows += 1
        writeback_insns += len(info['writebacks'])
        for name in info['writebacks']:
            writeback_mnemonics[name] = writeback_mnemonics.get(name, 0) + 1
        total_insns += info['instructions']
        total_bytes += info['bytes']

    return {
        'ok': True,
        'distro': distro,
        'rows': len(parsed),
        'bytes': total_bytes,
        'instructions': total_insns,
        'ops': ops,
        'widths': widths,
        'conditions': dict(sorted(conditions.items(), key=lambda kv: int(kv[0]))),
        'inverted': inverted,
        'writebackRows': writeback_rows,
        'writebackInstructions': writeback_insns,
        'writebackMnemonics': dict(sorted(writeback_mnemonics.items())),
        'registers': dict(sorted(registers.items())),
        'jcc': dict(sorted(jcc.items())),
    }
