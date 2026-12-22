#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Chrix Offline Whole-Function x86-64 -> C17 -> Clang -O2 Win64 DLL AOT Compiler (v6).

Takes one or more x86-64 ELF binaries (e.g. libc.so.6, ld-linux-x86-64.so.2, libstdc++, node)
and an optional hot-page SHA-256 profile, decodes complete functions (including x86-64-v3
VEX/AVX/AVX2/BMI1/BMI2/FMA3/F16C/MOVBE/TZCNT/LZCNT, SHA-NI, AES-NI, LOCK RMW, REP MOVS/STOS)
into safe freestanding C using offset-0 L1d 1-branch checked Sv48 soft-MMU helpers, L1d PMD
cache, zero-spill 3/4-arg slow paths, hardware lahf/seto RFLAGS (aot_runtime.h), direct
intra-module calls, shared L1i-hot indirect call/musttail jump dispatchers, and PIC .rodata
jump-table + endbr64 entry extraction. Shards compile in parallel with Clang 22 and link
into a self-contained Win64 DLL (chrix-aot.dll) with lld-link (/DLL /NOENTRY /CETCOMPAT
/OPT:REF, no DLL imports). The default DynJIT-only build uses the native Windows
clang + lld-link toolchain (no WSL, no Z3 replay, no profile build); offline ELF AOT and
explicit --rootfs/--llvm-prefix/--proof-manifest options keep the WSL LLVM-22 path; explicit
--clang/--lld-link/--windows-toolchain paths select the native Windows toolchain. The
adjacent chrix-aot.json sidecar records abiVersion 2, compilerVersion 10 and the verifiable
build toolchain identity (compiler/linker versions, SHA-256 digests and flags digest).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_H = Path(__file__).resolve().parent / "aot_runtime.h"
DYNJIT_H = Path(__file__).resolve().parent / "aot_dynjit.h"
JITCACHE_H = Path(__file__).resolve().parent / "aot_jitcache.h"
EXEC_HINTS_H = RUNTIME_H.with_name("aot_exec_hints.h")
RULES_JSON = Path(__file__).resolve().parent / "formal" / "rules.json"

AOT_COMPILER_VERSION = 10
AOT_TARGET_TRIPLE = "x86_64-pc-windows-msvc"
# Shared by the native Windows build and the WSL LLVM-22 scripts so both paths emit
# identical freestanding code with no CRT/DLL imports.
AOT_COMPILE_FLAGS = (
    "--target=x86_64-pc-windows-msvc -msse4.2 -maes -mpclmul -mavx2 -mfma -mbmi -mbmi2 -mf16c "
    "-ffreestanding -fno-builtin -mno-stack-arg-probe -fno-exceptions "
    "-fno-asynchronous-unwind-tables -Wno-unused-label"
)
AOT_LINK_FLAGS = ("/DLL", "/NOENTRY", "/CETCOMPAT", "/OPT:REF")
REQUIRED_LLVM_MAJOR = 22
WINDOWS_CLANG_ENV = "CHRIX_AOT_CLANG"
WINDOWS_LLD_ENV = "CHRIX_AOT_LLD_LINK"
WINDOWS_TOOLCHAIN_ENV = "CHRIX_AOT_WINDOWS_TOOLCHAIN"


def resolve_wsl_rootfs(explicit: Optional[str] = None) -> str:
    cand = (explicit or os.environ.get("CHRIX_AOT_ROOTFS", "")).strip()
    if cand:
        return cand
    script = 'for d in "$HOME/.cache"/chrix-native-*/rootfs; do [ -x "$d/usr/lib/llvm-22/bin/clang" ] && printf "%s\\n" "$d"; done | sort | tail -n 1\n'
    proc = subprocess.run(
        ["wsl", "--", "bash", "-l"],
        input=script, capture_output=True, text=True, check=False,
    )
    found = proc.stdout.strip().splitlines()[-1].strip() if proc.stdout.strip() else ""
    if found:
        return found
    raise RuntimeError("WSL LLVM-22 rootfs not found; set CHRIX_AOT_ROOTFS or pass --rootfs <path>")

# Keywords for XFP4/AVX2/SHA/zlib hot routines inside filtered ELFs (like node)
# so they are ALWAYS compiled even when hotpages-npm.log was captured on XFP3.
ALWAYS_HOT_SYMBOL_PATTERNS = (
    "sha256_block", "sha512_block", "sha1_block", "inflate_fast", "inflate", "adler32", "crc32_",
    "_pyeval_evalframedefault", "pyobject_", "evaltree", "expandarg",
)
HOT_LIBC_SYMBOL_PATTERNS = (
    "memcpy", "memmove", "memset", "memcmp", "memchr", "strlen", "strnlen", "strcmp", "strncmp",
    "strchr", "strrchr", "strcpy", "strncpy", "malloc", "free", "calloc", "realloc", "_int_malloc",
    "_int_free", "vfprintf", "vsnprintf", "fwrite", "fread", "read", "write",
)


# ---------- ELF64 Reader ----------

@dataclass
class ExecSeg:
    vaddr: int
    offset: int
    filesz: int
    memsz: int
    data: bytes


@dataclass
class ElfFunc:
    start: int   # offset relative to ELF load base (vaddr - min_vaddr)
    end: int     # exclusive offset relative to ELF load base
    name: str


def _read_page_slice(pages: Dict[int, bytes], start: int, end: int) -> Optional[Tuple[int, bytes]]:
    p_lo = start & ~4095
    p_hi = (end - 1) & ~4095
    buf = bytearray()
    for p in range(p_lo, p_hi + 1, 4096):
        ch = pages.get(p)
        if ch is None:
            return None
        buf.extend(ch)
    return p_lo, bytes(buf)


def read_ro_i32(ro_segs: List[Tuple[int, bytes]], rel_va: int) -> Optional[int]:
    for base, data in ro_segs:
        if base <= rel_va and rel_va + 4 <= base + len(data):
            return struct.unpack_from("<i", data, rel_va - base)[0]
    return None


def parse_elf(path: Path) -> Tuple[int, List[ExecSeg], Dict[int, bytes], List[ElfFunc], List[Tuple[int, bytes]], List[Tuple[int, int]]]:
    raw = path.read_bytes()
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise ValueError(f"{path}: not ELF64 LE")
    e_phoff, e_shoff = struct.unpack_from("<QQ", raw, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", raw, 54)

    segs: List[ExecSeg] = []
    ro_raw: List[Tuple[int, int, int]] = []
    min_vaddr = None
    for i in range(e_phnum):
        p_type, p_flags, p_off, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", raw, e_phoff + i * e_phentsize
        )
        if p_type == 1:  # PT_LOAD
            base_aligned = p_vaddr & ~4095
            if min_vaddr is None or base_aligned < min_vaddr:
                min_vaddr = base_aligned
            if (p_flags & 1) and p_filesz > 0:  # PF_X
                segs.append(ExecSeg(p_vaddr, p_off, p_filesz, p_memsz, raw[p_off : p_off + p_filesz]))
            elif (p_flags & 4) and not (p_flags & 2) and p_filesz > 0:  # PF_R & !PF_W (rodata)
                ro_raw.append((p_vaddr, p_off, p_filesz))
    if min_vaddr is None or not segs:
        raise ValueError(f"{path}: no executable PT_LOAD segments")
    ro_segs: List[Tuple[int, bytes]] = sorted((va - min_vaddr, raw[fo : fo + fsz]) for va, fo, fsz in ro_raw)

    # Build 4 KiB page map (page_rel_vaddr -> exact 4096 bytes as Linux maps the ELF file)
    pages: Dict[int, bytes] = {}
    for seg in segs:
        file_page_start = seg.offset & ~4095
        va_page_start = seg.vaddr & ~4095
        end_va = seg.vaddr + seg.filesz
        va = va_page_start
        fo = file_page_start
        while va < end_va:
            chunk = raw[fo : min(len(raw), fo + 4096)]
            if len(chunk) < 4096:
                chunk = chunk + bytes(4096 - len(chunk))
            pages[va - min_vaddr] = chunk
            va += 4096
            fo += 4096

    secs = []
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        secs.append(sh)
    shstr_off, shstr_sz = secs[e_shstrndx][4], secs[e_shstrndx][5]
    shstr = raw[shstr_off : shstr_off + shstr_sz]

    def sec_name(idx: int) -> str:
        end = shstr.find(b"\0", idx)
        return shstr[idx : end if end >= 0 else None].decode("ascii", "replace")

    exec_ranges: List[Tuple[int, int]] = []
    for sh in secs:
        flags, addr, size = sh[2], sh[3], sh[5]
        if (flags & 6) == 6 and size > 0:  # SHF_ALLOC | SHF_EXECINSTR
            exec_ranges.append((addr - min_vaddr, addr + size - min_vaddr))

    def in_exec(rel_va: int) -> bool:
        for lo, hi in exec_ranges:
            if lo <= rel_va < hi:
                return True
        return False

    func_map: Dict[int, Tuple[int, str]] = {}
    for sh in secs:
        sh_type, sh_off, sh_size, sh_link, sh_entsize = sh[1], sh[4], sh[5], sh[6], sh[9]
        if sh_type not in (2, 11) or sh_entsize < 24:  # SHT_SYMTAB or SHT_DYNSYM
            continue
        str_off, str_sz = secs[sh_link][4], secs[sh_link][5]
        strtab = raw[str_off : str_off + str_sz]
        n = sh_size // sh_entsize
        for i in range(n):
            st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", raw, sh_off + i * sh_entsize
            )
            if (st_info & 0xF) != 2 or st_shndx == 0 or st_value < min_vaddr:
                continue
            rel = st_value - min_vaddr
            if not in_exec(rel):
                continue
            end_s = strtab.find(b"\0", st_name)
            nm = strtab[st_name : end_s if end_s >= 0 else None].decode("ascii", "replace")
            prev = func_map.get(rel)
            if prev is None or st_size > prev[0]:
                func_map[rel] = (st_size, nm)

    # Also add .plt / .plt.sec entries (16-byte stubs)
    for sh in secs:
        nm = sec_name(sh[0])
        if nm in (".plt", ".plt.sec", ".plt.got") and sh[5] > 0:
            base = sh[3] - min_vaddr
            step = sh[9] if sh[9] in (8, 16) else 16
            for off in range(0, sh[5], step):
                func_map.setdefault(base + off, (step, f"plt_{base + off:x}"))

    starts = sorted(func_map.keys())
    funcs: List[ElfFunc] = []
    for idx, st in enumerate(starts):
        sz, nm = func_map[st]
        nxt = starts[idx + 1] if idx + 1 < len(starts) else st + max(sz, 16)
        hi_lim = nxt
        for lo, hi in exec_ranges:
            if lo <= st < hi:
                hi_lim = min(hi, nxt)
                break
        end = st + sz if (sz > 0 and st + sz <= hi_lim) else hi_lim
        if end > st:
            funcs.append(ElfFunc(st, end, nm))

    # Fill uncovered gaps in exec ranges (e.g. stripped ld-linux-x86-64.so.2 internal functions)
    covered = sorted((f.start, f.end) for f in funcs)
    for lo, hi in exec_ranges:
        cur = lo
        for cs, ce in covered:
            if ce <= cur:
                continue
            if cs >= hi:
                break
            if cs > cur:
                p = cur
                while p < cs:
                    chunk_end = min(cs, ((p // 4096) + 1) * 4096)
                    funcs.append(ElfFunc(p, chunk_end, f"gap_{p:x}"))
                    p = chunk_end
            cur = max(cur, ce)
        while cur < hi:
            chunk_end = min(hi, ((cur // 4096) + 1) * 4096)
            funcs.append(ElfFunc(cur, chunk_end, f"gap_{cur:x}"))
            cur = chunk_end
    funcs.sort(key=lambda f: f.start)
    return min_vaddr, segs, pages, funcs, ro_segs, exec_ranges


def split_oversized_funcs(funcs: List[ElfFunc], pages: Dict[int, bytes], max_bytes: int = 8192) -> List[ElfFunc]:
    """Split ONLY oversized selected functions (> max_bytes) strictly at decoded instruction boundaries."""
    split_funcs: List[ElfFunc] = []
    for f in funcs:
        if f.end - f.start <= max_bytes:
            split_funcs.append(f)
            continue
        sl = _read_page_slice(pages, f.start, f.end)
        if sl is None:
            cur = f.start
            part = 0
            while cur < f.end:
                nxt = min(f.end, cur + max_bytes)
                split_funcs.append(ElfFunc(cur, nxt, f.name if part == 0 else f"{f.name}_p{part}"))
                cur = nxt
                part += 1
            continue
        p_lo, mem = sl
        rel_end = f.end - p_lo
        chunk_start = f.start
        cur = f.start
        part = 0
        while cur < f.end:
            ins = decode_one(mem, p_lo, cur - p_lo, rel_end)
            cur = ins.end
            span = cur - chunk_start
            if cur >= f.end or span >= max_bytes or (span >= max_bytes - 768 and ins.op in ("RET", "JMP", "JMP_IND", "NOP")):
                split_funcs.append(ElfFunc(chunk_start, cur, f.name if part == 0 else f"{f.name}_p{part}"))
                chunk_start = cur
                part += 1
    return split_funcs


# ---------- x86-64 + v3 Instruction Decoder (Aligned 1:1 with Engine.cs + Engine.V3.cs) ----------

@dataclass
class Insn:
    off: int       # offset relative to module base
    end: int       # next instruction offset relative to module base
    op: str
    w: int = 8
    dst: int = -1
    src: int = -1
    sub: int = 0
    base: int = -1
    index: int = -1
    scale: int = 0
    seg: int = 0   # 0=none, 1=fs, 2=gs
    is_mem: bool = False
    rip_rel: bool = False
    disp: int = 0
    imm: int = 0
    target: int = -1
    locked: bool = False
    hi_mask: int = 0
    vvvv: int = 0
    vex_l: int = 0
    vex_pp: int = 0
    vex_w: int = 0
    vex_map: int = 0


def sign_ext(v: int, n: int) -> int:
    bits = n * 8
    mask = (1 << bits) - 1
    v &= mask
    if v & (1 << (bits - 1)):
        return v - (1 << bits)
    return v


def decode_one(mem: bytes, base_off: int, pos: int, limit: int) -> Insn:
    """Decode one x86-64 (v2+v3+SHA+AES+LOCK+REP) instruction. Unsupported forms return op='FALLBACK'."""
    start = pos
    mod_off = base_off + start

    def fb(end_p: Optional[int] = None) -> Insn:
        return Insn(mod_off, base_off + (end_p if end_p is not None else min(limit, start + 1)), "FALLBACK")

    def take() -> Optional[int]:
        nonlocal pos
        if pos >= limit or pos - start >= 15:
            return None
        b = mem[pos]
        pos += 1
        return b

    def imm_u(n: int) -> Optional[int]:
        nonlocal pos
        if pos + n > limit or (pos - start) + n > 15:
            return None
        v = int.from_bytes(mem[pos : pos + n], "little")
        pos += n
        return v

    rex = 0
    has_rex = False
    p66 = False
    f2 = False
    f3 = False
    locked = False
    seg = 0
    addr32 = False
    repeat66 = False

    b = take()
    if b is None:
        return fb()
    while True:
        if 0x40 <= b <= 0x4F:
            has_rex = True
            rex = b - 0x40
            b = take()
            if b is None:
                return fb()
            continue
        if b == 0xF0:
            locked = True
        elif b == 0xF3:
            f3 = True
            f2 = False
        elif b == 0xF2:
            f2 = True
            f3 = False
        elif b == 0x67:
            addr32 = True
        elif b == 0x66:
            repeat66 = repeat66 or p66
            p66 = True
        elif b == 0x64:
            seg = 1
        elif b == 0x65:
            seg = 2
        elif b in (0x26, 0x2E, 0x36, 0x3E):
            seg = b
        else:
            break
        has_rex = False
        rex = 0
        b = take()
        if b is None:
            return fb()

    op = b
    # Multi-byte alignment NOPs
    if not locked and not f2 and not f3 and not addr32:
        if op == 0x90 and (rex & 1) == 0 and (seg == 0 or seg in (0x26, 0x2E, 0x36, 0x3E)):
            return Insn(mod_off, base_off + pos, "NOP")
        if op == 0x0F and (seg == 0 or seg in (0x26, 0x2E, 0x36, 0x3E)) and pos < limit and mem[pos] == 0x1F:
            pos += 1
            spec = take()
            if spec is not None and (spec & 56) == 0:
                mod = spec >> 6
                rm = spec & 7
                ok_ea = True
                if mod != 3:
                    if rm == 4:
                        sib = take()
                        if sib is None:
                            ok_ea = False
                        elif (sib & 7) == 5 and mod == 0:
                            if imm_u(4) is None:
                                ok_ea = False
                    elif rm == 5 and mod == 0:
                        if imm_u(4) is None:
                            ok_ea = False
                    if ok_ea:
                        if mod == 1 and imm_u(1) is None:
                            ok_ea = False
                        elif mod == 2 and imm_u(4) is None:
                            ok_ea = False
                if ok_ea:
                    return Insn(mod_off, base_off + pos, "NOP")
            return fb()
    notrack = (seg == 0x3E and op == 0xFF and not p66 and not f3 and not f2 and not locked)
    if notrack:
        seg = 0
    if seg > 2 or addr32 or repeat66:
        return fb()
    if not locked and not f2 and not f3 and p66 and ((op == 0x8D and (rex & 8)) or op == 0xE8):
        p66 = False

    w = 8 if (rex & 8) else (2 if p66 else 4)
    ext_b = (rex & 1) << 3

    def is_hi(reg: int) -> bool:
        return (not has_rex) and (4 <= reg <= 7)

    def parse_ea(spec: int, cur_rex: int = -1):
        rx = rex if cur_rex < 0 else cur_rex
        mod = spec >> 6
        rm = spec & 7
        if mod == 3:
            return (rm + ((rx & 1) << 3), -1, -1, 0, 0, False, False)
        base_r = -1
        idx_r = -1
        sc = 0
        disp = 0
        rip_rel = False
        if rm == 4:
            sib = take()
            if sib is None:
                return None
            idx = ((sib >> 3) & 7) + ((rx & 2) << 2)
            bp = sib & 7
            sc = sib >> 6
            if idx != 4:
                idx_r = idx
            if bp == 5 and mod == 0:
                d = imm_u(4)
                if d is None:
                    return None
                disp = sign_ext(d, 4)
            else:
                base_r = bp + ((rx & 1) << 3)
        elif rm == 5 and mod == 0:
            d = imm_u(4)
            if d is None:
                return None
            disp = sign_ext(d, 4)
            rip_rel = True
        else:
            base_r = rm + ((rx & 1) << 3)
        if mod == 1:
            d = imm_u(1)
            if d is None:
                return None
            disp = (disp + sign_ext(d, 1)) & 0xFFFFFFFFFFFFFFFF
            if disp >= (1 << 63):
                disp -= 1 << 64
        elif mod == 2:
            d = imm_u(4)
            if d is None:
                return None
            disp = (disp + sign_ext(d, 4)) & 0xFFFFFFFFFFFFFFFF
            if disp >= (1 << 63):
                disp -= 1 << 64
        return (-1, base_r, idx_r, sc, disp, True, rip_rel)

    def make(name: str, **kw) -> Insn:
        return Insn(mod_off, base_off + pos, name, **kw)

    # ---------- VEX 2-byte (0xC5) & 3-byte (0xC4) (x86-64-v3: BMI1/2, F16C, FMA3, AVX, AVX2) ----------
    if not locked and not p66 and not f2 and not f3 and not has_rex and op in (0xC4, 0xC5):
        if op == 0xC5:
            b1 = take()
            if b1 is None:
                return fb()
            vr = ((b1 >> 7) ^ 1) & 1
            vx = 0
            vb = 0
            vmap = 1
            vw = 0
            vvvv = (~b1 >> 3) & 15
            vl = (b1 >> 2) & 1
            vpp = b1 & 3
        else:
            b1 = take()
            b2 = take()
            if b1 is None or b2 is None:
                return fb()
            vr = ((b1 >> 7) ^ 1) & 1
            vx = ((b1 >> 6) ^ 1) & 1
            vb = ((b1 >> 5) ^ 1) & 1
            vmap = b1 & 31
            vw = (b2 >> 7) & 1
            vvvv = (~b2 >> 3) & 15
            vl = (b2 >> 2) & 1
            vpp = b2 & 3
        if vmap < 1 or vmap > 3:
            return fb()
        vrex = (vw << 3) | (vr << 2) | (vx << 1) | vb
        v_op = take()
        if v_op is None:
            return fb()

        # VZEROUPPER / VZEROALL
        if vmap == 1 and vpp == 0 and v_op == 0x77:
            return make("VEX_ZERO", vex_l=vl)

        spec = take()
        if spec is None:
            return fb()
        ea = parse_ea(spec, vrex)
        if ea is None:
            return fb()
        rm, eb, ei, es, ed, im, rr = ea
        sub3 = (spec >> 3) & 7
        rg = sub3 + ((vrex & 4) << 1)
        gw = 8 if vw else 4

        # BMI1 & BMI2 (vl == 0)
        if vl == 0:
            if vmap == 2 and vpp == 0 and v_op == 0xF2:  # ANDN
                return make("VEX_BMI", w=gw, dst=rg, src=rm, vvvv=vvvv, sub=0, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if vmap == 2 and vpp == 0 and v_op == 0xF3 and sub3 in (1, 2, 3):  # BLSR/BLSMSK/BLSI
                return make("VEX_BMI", w=gw, dst=vvvv, src=rm, sub=sub3, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if vmap == 2 and vpp == 0 and v_op == 0xF7:  # BEXTR
                return make("VEX_BMI", w=gw, dst=rg, src=rm, vvvv=vvvv, sub=4, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if vmap == 2 and vpp == 0 and v_op == 0xF5:  # BZHI
                return make("VEX_BMI", w=gw, dst=rg, src=rm, vvvv=vvvv, sub=5, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if vmap == 2 and vpp == 3 and v_op == 0xF6:  # MULX
                return make("VEX_BMI_NF", w=gw, dst=rg, src=rm, vvvv=vvvv, sub=6, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if vmap == 2 and v_op == 0xF5 and vpp in (2, 3):  # PEXT / PDEP
                return make("VEX_BMI_NF", w=gw, dst=rg, src=rm, vvvv=vvvv, sub=7 if vpp == 2 else 8, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if vmap == 2 and v_op == 0xF7 and vpp in (1, 2, 3):  # SHLX / SARX / SHRX
                return make("VEX_BMI_NF", w=gw, dst=rg, src=rm, vvvv=vvvv, sub=8 + vpp, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if vmap == 3 and vpp == 3 and v_op == 0xF0:  # RORX
                iv = imm_u(1)
                if iv is None:
                    return fb()
                return make("VEX_BMI_NF", w=gw, dst=rg, src=rm, sub=12, imm=iv, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)

        # F16C
        if vmap == 2 and vpp == 1 and vw == 0 and v_op == 0x13:
            return make("VEX_F16C", w=32 if vl else 16, dst=rg, src=rm, sub=0, vex_l=vl, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if vmap == 3 and vpp == 1 and vw == 0 and v_op == 0x1D:
            iv = imm_u(1)
            if iv is None:
                return fb()
            return make("VEX_F16C", w=32 if vl else 16, dst=rm, src=rg, sub=1, imm=iv, vex_l=vl, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)

        # FMA3 (map 2, pp=1, 0x96..0xBF)
        if vmap == 2 and vpp == 1 and 0x96 <= v_op <= 0xBF:
            lo_n = v_op & 0x0F
            if lo_n in (6, 7, 8, 9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF):
                return make("VEX_FMA", w=32 if vl else 16, dst=rg, src=rm, vvvv=vvvv, sub=v_op, vex_l=vl, vex_w=vw,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)

        # VEX map 1 (0F)
        if vmap == 1:
            # VMOVUPS/D/APS/D/DQU/DQA
            if (vpp in (0, 1) and v_op in (0x10, 0x11, 0x28, 0x29)) or (vpp in (1, 2) and v_op in (0x6F, 0x7F)):
                store = v_op in (0x11, 0x29, 0x7F)
                aligned = (v_op in (0x28, 0x29)) or (vpp == 1 and v_op in (0x6F, 0x7F))
                sk = (1 if store else 0) | (2 if aligned else 0)
                return make("VEX_MOV", w=32 if vl else 16, dst=rm if store else rg, src=rg if store else rm, sub=sk, vex_l=vl,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # VMOVSS / VMOVSD
            if vpp in (2, 3) and v_op in (0x10, 0x11):
                store = v_op == 0x11
                is_d = vpp == 3
                sk = 4 + (2 if is_d else 0) + (1 if store else 0)
                return make("VEX_MOV", w=8 if is_d else 4, dst=rm if store else rg, src=rg if store else rm, vvvv=vvvv, sub=sk,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # VMOVD / VMOVQ
            if (vpp == 1 and v_op in (0x6E, 0x7E, 0xD6)) or (vpp == 2 and v_op == 0x7E):
                if vpp == 2 and v_op == 0x7E:
                    sk, mw, dst_r, src_r = 8, 8, rg, rm
                elif v_op == 0xD6:
                    sk, mw, dst_r, src_r = 9, 8, rm, rg
                elif v_op == 0x6E:
                    sk, mw, dst_r, src_r = 10, gw, rg, rm
                else:
                    sk, mw, dst_r, src_r = 11, gw, rm, rg
                return make("VEX_MOV", w=mw, dst=dst_r, src=src_r, sub=sk, vex_w=vw,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # VMOVDDUP / VMOVSLDUP / VMOVSHDUP / VMOVLPS/HPS
            if (vpp == 3 and v_op == 0x12) or (vpp == 2 and v_op in (0x12, 0x16)):
                sk = 12 if vpp == 3 else (13 if v_op == 0x12 else 14)
                return make("VEX_MOV", w=32 if vl else 16, dst=rg, src=rm, sub=sk, vex_l=vl,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if vpp in (0, 1) and v_op in (0x12, 0x13, 0x16, 0x17) and vl == 0:
                sk = {0x12: 15, 0x13: 16, 0x16: 17, 0x17: 18}[v_op]
                return make("VEX_MOV", w=8, dst=rm if v_op in (0x13, 0x17) else rg, src=rg if v_op in (0x13, 0x17) else rm,
                            vvvv=vvvv, sub=sk, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # VPMOVMSKB / VMOVMSKPS / VMOVMSKPD
            if (v_op == 0x50 and vpp in (0, 1)) or (vpp == 1 and v_op == 0xD7):
                if im:
                    return fb()
                sk = 0 if v_op == 0xD7 else (1 if vpp == 0 else 2)
                return make("VEX_MOVMSK", w=4, dst=rg, src=rm, sub=sk, vex_l=vl)
            # VUCOMISS/D, VCOMISS/D
            if vpp in (0, 1) and v_op in (0x2E, 0x2F):
                sk = (0 if vpp == 1 else 2) + (1 if v_op == 0x2F else 0)
                return make("VEX_UCOMI", w=8 if vpp == 1 else 4, dst=rg, src=rm, sub=sk,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # Scalar FP arithmetic (F3/F2 51/58/59/5C/5D/5E/5F/C2)
            if vpp in (2, 3) and v_op in (0x51, 0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F, 0xC2):
                iv = imm_u(1) if v_op == 0xC2 else 0
                if iv is None:
                    return fb()
                return make("VEX_SCALAR_FP", w=8 if vpp == 3 else 4, dst=rg, src=rm, vvvv=vvvv, sub=v_op, imm=iv, vex_pp=vpp,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # Scalar conversions (F3/F2 2A/2C/2D/5A)
            if vpp in (2, 3) and v_op in (0x2A, 0x2C, 0x2D, 0x5A):
                return make("VEX_SCALAR_CVT", w=gw, dst=rg, src=rm, vvvv=vvvv, sub=v_op, vex_pp=vpp, vex_w=vw,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # Packed conversions (5B, 5A pp=0/1, E6 pp=1/2/3)
            if (v_op == 0x5B and vpp in (0, 1, 2)) or (v_op == 0x5A and vpp in (0, 1)) or (v_op == 0xE6 and vpp in (1, 2, 3)):
                return make("VEX_PACKED_CVT", w=32 if vl else 16, dst=rg, src=rm, sub=v_op, vex_l=vl, vex_pp=vpp,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # Immediate shifts (66 71/72/73)
            if vpp == 1 and v_op in (0x71, 0x72, 0x73) and not im:
                if (v_op == 0x71 and sub3 in (2, 4, 6)) or (v_op == 0x72 and sub3 in (2, 4, 6)) or (v_op == 0x73 and sub3 in (2, 3, 6, 7)):
                    iv = imm_u(1)
                    if iv is None:
                        return fb()
                    return make("VEX_SHIFT_IMM", w=32 if vl else 16, dst=vvvv, src=rm, sub=(v_op << 3) | sub3, imm=iv, vex_l=vl)
            # VPINSRW / VPEXTRW
            if vpp == 1 and v_op in (0xC4, 0xC5) and vl == 0:
                if v_op == 0xC5 and im:
                    return fb()
                iv = imm_u(1)
                if iv is None:
                    return fb()
                return make("VEX_EXTINS", w=2, dst=rg, src=rm, vvvv=vvvv, sub=v_op, imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # Shuffles with imm8 (70, C6)
            if (v_op == 0x70 and vpp in (1, 2, 3)) or (v_op == 0xC6 and vpp in (0, 1)):
                iv = imm_u(1)
                if iv is None:
                    return fb()
                return make("VEX_SHUF", w=32 if vl else 16, dst=rg, src=rm, vvvv=vvvv, sub=v_op, imm=iv, vex_l=vl, vex_pp=vpp,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            # Packed binary/unary int & FP ops on 0F map
            if (vpp in (0, 1) and v_op in (0x51, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F, 0xC2, 0x14, 0x15)) or \
               (vpp == 0 and v_op in (0x52, 0x53)) or (vpp in (1, 3) and v_op in (0x7C, 0x7D)) or \
               (vpp == 1 and v_op in (0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D,
                                      0x74, 0x75, 0x76, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD,
                                      0xDE, 0xDF, 0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED,
                                      0xEE, 0xEF, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE)):
                iv = imm_u(1) if v_op == 0xC2 else 0
                if iv is None:
                    return fb()
                return make("VEX_OP_0F", w=32 if vl else 16, dst=rg, src=rm, vvvv=vvvv, sub=v_op, imm=iv, vex_l=vl, vex_pp=vpp,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            return fb()

        # VEX map 2 (0F 38, pp == 1)
        if vmap == 2 and vpp == 1:
            if v_op in (0x17, 0x0E, 0x0F):  # VPTEST / VTESTPS / VTESTPD
                return make("VEX_TEST", w=32 if vl else 16, dst=rg, src=rm, sub=v_op, vex_l=vl,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if v_op in (0x18, 0x19, 0x1A, 0x5A, 0x58, 0x59, 0x78, 0x79):
                if v_op in (0x1A, 0x5A) and (vl == 0 or not im):
                    return fb()
                return make("VEX_BCAST", w=32 if vl else 16, dst=rg, src=rm, sub=v_op, vex_l=vl,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if (0x20 <= v_op <= 0x25) or (0x30 <= v_op <= 0x35):
                return make("VEX_MOVX", w=32 if vl else 16, dst=rg, src=rm, sub=v_op, vex_l=vl,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if v_op in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
                        0x1C, 0x1D, 0x1E, 0x28, 0x29, 0x2B, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
                        0x40, 0x45, 0x46, 0x47) or (vl == 1 and v_op in (0x16, 0x36)) or (vl == 0 and v_op in (0xDB, 0xDC, 0xDD, 0xDE, 0xDF)):
                return make("VEX_OP_38", w=32 if vl else 16, dst=rg, src=rm, vvvv=vvvv, sub=v_op, vex_l=vl, vex_w=vw,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            return fb()

        # VEX map 3 (0F 3A, pp == 1)
        if vmap == 3 and vpp == 1:
            iv = imm_u(1)
            if iv is None:
                return fb()
            if vl == 1 and v_op in (0x18, 0x38, 0x19, 0x39, 0x06, 0x46, 0x00, 0x01):
                return make("VEX_OP_3A", w=32, dst=rm if v_op in (0x19, 0x39) else rg, src=rg if v_op in (0x19, 0x39) else rm,
                            vvvv=vvvv, sub=v_op, imm=iv, vex_l=1, vex_w=vw, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if vl == 0 and v_op in (0x14, 0x15, 0x16, 0x20, 0x22):
                return make("VEX_EXTINS", w=gw if v_op in (0x16, 0x22) else (1 if v_op in (0x14, 0x20) else 2),
                            dst=rm if v_op in (0x14, 0x15, 0x16) else rg, src=rg if v_op in (0x14, 0x15, 0x16) else rm,
                            vvvv=vvvv, sub=v_op, imm=iv, vex_w=vw, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if v_op in (0x02, 0x04, 0x05, 0x08, 0x09, 0x0C, 0x0D, 0x0E, 0x0F, 0x4A, 0x4B, 0x4C) or (vl == 0 and v_op in (0x0A, 0x0B, 0x44)):
                return make("VEX_OP_3A", w=32 if vl else 16, dst=rg, src=rm, vvvv=vvvv, sub=v_op, imm=iv, vex_l=vl, vex_w=vw,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            return fb()

        return fb()

    # ---------- F3 prefixed forms ----------
    if f3:
        if locked:
            return fb()
        if op == 0xA4 and not p66 and seg == 0:
            return make("REP_MOVS", w=1)
        if op == 0xA5 and seg == 0:
            return make("REP_MOVS", w=w)
        if op == 0xAA and not p66 and seg == 0:
            return make("REP_STOS", w=1)
        if op == 0xAB and seg == 0:
            return make("REP_STOS", w=w)
        if p66:
            if op == 0x0F:
                s2 = take()
                if s2 in (0xB8, 0xBC, 0xBD):
                    spec = take()
                    if spec is None:
                        return fb()
                    ea = parse_ea(spec)
                    if ea is None:
                        return fb()
                    rm, eb, ei, es, ed, im, rr = ea
                    rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                    if s2 == 0xB8:
                        return make("POPCNT", w=2, dst=rg, src=rm, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
                    return make("TZCNT_LZCNT", w=2, dst=rg, src=rm, sub=1 if s2 == 0xBD else 0,
                                base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            return fb()
        if op == 0x90 and (rex & 1) == 0:
            return make("NOP")
        if op == 0xC3:
            return make("RET", imm=0)
        if op == 0x0F:
            s2 = take()
            if s2 is None:
                return fb()
            if s2 == 0x1E:
                spec = take()
                if spec is None:
                    return fb()
                if (spec == 0xFA and not has_rex) or ((spec & 0xF8) == 0xC8):
                    return make("NOP")
                return fb()
            if s2 in (0xB8, 0xBC, 0xBD):  # POPCNT, TZCNT, LZCNT
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                if s2 == 0xB8:
                    return make("POPCNT", w=w, dst=rg, src=rm, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
                return make("TZCNT_LZCNT", w=w, dst=rg, src=rm, sub=1 if s2 == 0xBD else 0,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 in (0x6F, 0x7F, 0x10, 0x11, 0x7E):
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                st_f = s2 in (0x7F, 0x11)
                sk = {0x6F: 0, 0x7F: 1, 0x7E: 4, 0x10: 8, 0x11: 9}[s2]
                mw = 16 if s2 in (0x6F, 0x7F) else (8 if s2 == 0x7E else 4)
                return make("SIMD_MOV", w=mw, dst=rm if st_f else rg, src=rg if st_f else rm, sub=sk,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 in (0x58, 0x59, 0x5C, 0x5E, 0x51, 0x5D, 0x5F, 0x2A, 0x2C, 0x2D, 0x5A, 0xC2):
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                iv = imm_u(1) if s2 == 0xC2 else 0
                if iv is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                fp_map = {0x58: 0, 0x5C: 1, 0x59: 2, 0x5E: 3, 0x51: 4, 0x5D: 5, 0x5F: 6, 0x2A: 7, 0x2C: 8, 0x2D: 9, 0x5A: 10, 0xC2: 11}
                fw = (8 if (rex & 8) else 4) if s2 in (0x2A, 0x2C, 0x2D) else 4
                return make("SCALAR_FP", w=fw, dst=rg, src=rm, sub=fp_map[s2], imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 in (0x5B, 0xE6):  # CVTTPS2DQ (F3 5B), CVTDQ2PD (F3 E6)
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                return make("SSE_PACKED_CVT", w=8 if s2 == 0xE6 else 16, dst=rg, src=rm, sub=2 if s2 == 0x5B else 5,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0x70:  # PSHUFHW
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                iv = imm_u(1)
                if iv is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                return make("SIMD_SHUF", w=16, dst=rg, src=rm, sub=2, imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        return fb()

    # ---------- F2 prefixed forms ----------
    if f2:
        if locked:
            return fb()
        if op == 0x0F:
            s2 = take()
            if s2 is None:
                return fb()
            if s2 in (0x10, 0x11) and not p66:
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                st_f = s2 == 0x11
                return make("SIMD_MOV", w=8, dst=rm if st_f else rg, src=rg if st_f else rm, sub=7 if st_f else 6,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 in (0x58, 0x59, 0x5C, 0x5E, 0x51, 0x5D, 0x5F, 0x2A, 0x2C, 0x2D, 0x5A, 0xC2) and not p66:
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                iv = imm_u(1) if s2 == 0xC2 else 0
                if iv is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                fp_map = {0x58: 16, 0x5C: 17, 0x59: 18, 0x5E: 19, 0x51: 20, 0x5D: 21, 0x5F: 22, 0x2A: 23, 0x2C: 24, 0x2D: 25, 0x5A: 26, 0xC2: 27}
                fw = (8 if (rex & 8) else 4) if s2 in (0x2A, 0x2C, 0x2D) else 8
                return make("SCALAR_FP", w=fw, dst=rg, src=rm, sub=fp_map[s2], imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0xE6 and not p66:  # CVTPD2DQ (F2 E6)
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                return make("SSE_PACKED_CVT", w=16, dst=rg, src=rm, sub=6,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0x70 and not p66:  # PSHUFLW
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                iv = imm_u(1)
                if iv is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                return make("SIMD_SHUF", w=16, dst=rg, src=rm, sub=1, imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0x38:
                s3 = take()
                if s3 in (0xF0, 0xF1):  # CRC32
                    spec = take()
                    if spec is None:
                        return fb()
                    ea = parse_ea(spec)
                    if ea is None:
                        return fb()
                    rm, eb, ei, es, ed, im, rr = ea
                    rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                    cw = 1 if s3 == 0xF0 else (2 if p66 else (8 if (rex & 8) else 4))
                    if cw == 1 and not im and is_hi(rm):
                        return fb()
                    return make("CRC32", w=cw, dst=rg, src=rm, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        return fb()

    # ---------- LOCK prefix (full SMP atomic RMW) ----------
    if locked:
        if op == 0x0F:
            s2 = take()
            if s2 in (0xB0, 0xB1, 0xC0, 0xC1):
                spec = take()
                if spec is None or spec >= 0xC0:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                cw = 1 if (s2 & 1) == 0 else w
                if cw == 1 and is_hi(rg):
                    return fb()
                return make("CMPXCHG" if s2 <= 0xB1 else "XADD", w=cw, dst=-1, src=rg,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, locked=True)
            if s2 in (0xBA, 0xAB, 0xB3, 0xBB):
                spec = take()
                if spec is None or spec >= 0xC0:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                sub2 = (spec >> 3) & 7
                rg = sub2 + ((rex & 4) << 1)
                if s2 == 0xBA:
                    if sub2 < 5:
                        return fb()
                    bimm = imm_u(1)
                    if bimm is None:
                        return fb()
                    return make("LOCK_RMW_IMM", w=w, sub=12 + (sub2 - 5), imm=1 << (bimm & (w * 8 - 1)),
                                base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, locked=True)
                rop = {0xAB: 12, 0xB3: 13, 0xBB: 14}[s2]
                return make("LOCK_BT_REG", w=w, src=rg, sub=rop,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, locked=True)
            return fb()
        if op in (0x86, 0x87):
            spec = take()
            if spec is None or spec >= 0xC0:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            xw = 1 if op == 0x86 else w
            if xw == 1 and is_hi(rg):
                return fb()
            return make("XCHG_MEM", w=xw, src=rg, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, locked=True)
        if op <= 0x31 and (op & 7) <= 1:
            k = op >> 3
            if k in (0, 1, 4, 5, 6):
                spec = take()
                if spec is None or spec >= 0xC0:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                cw = 1 if (op & 1) == 0 else w
                if cw == 1 and is_hi(rg):
                    return fb()
                return make("LOCK_RMW_REG", w=cw, src=rg, sub=k,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, locked=True)
        if op in (0x80, 0x81, 0x83):
            spec = take()
            if spec is None or spec >= 0xC0:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            k = (spec >> 3) & 7
            if k not in (0, 1, 4, 5, 6):
                return fb()
            cw = 1 if op == 0x80 else w
            ib = 1 if op in (0x80, 0x83) else min(4, cw)
            iv = imm_u(ib)
            if iv is None:
                return fb()
            val = iv if op == 0x80 else sign_ext(iv, ib)
            return make("LOCK_RMW_IMM", w=cw, sub=k, imm=val,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, locked=True)
        if op in (0xFE, 0xFF):
            spec = take()
            if spec is None or spec >= 0xC0:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            sub2 = (spec >> 3) & 7
            if sub2 > 1:
                return fb()
            cw = 1 if op == 0xFE else w
            return make("LOCK_RMW_IMM", w=cw, sub=8 + sub2, imm=1,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, locked=True)
        return fb()

    # ---------- Single-byte & common x86-64 instructions ----------
    if op == 0x90 and (rex & 1) == 0:
        return make("NOP")
    if 0x50 <= op <= 0x57 and not p66:
        return make("PUSH", w=8, src=(op & 7) + ext_b)
    if 0x58 <= op <= 0x5F and not p66:
        return make("POP", w=8, dst=(op & 7) + ext_b)
    if op in (0x68, 0x6A) and not p66:
        n = 4 if op == 0x68 else 1
        iv = imm_u(n)
        if iv is None:
            return fb()
        return make("PUSH_IMM", w=8, imm=sign_ext(iv, n))
    if op == 0xC9 and not p66:
        return make("LEAVE", w=8)
    if op in (0xC3, 0xC2) and not p66:
        iv = imm_u(2) if op == 0xC2 else 0
        if iv is None:
            return fb()
        return make("RET", w=8, imm=iv)
    if op == 0x98:
        return make("SIGNEXT", w=w, sub=0)
    if op == 0x99:
        return make("SIGNEXT", w=w, sub=1)
    if op in (0xE8, 0xE9, 0xEB) or (0x70 <= op <= 0x7F):
        if p66 and op != 0xE8:
            return fb()
        n = 4 if op in (0xE8, 0xE9) else 1
        d = imm_u(n)
        if d is None:
            return fb()
        tgt = base_off + pos + sign_ext(d, n)
        if op == 0xE8:
            return make("CALL_REL", w=8, target=tgt)
        if op in (0xE9, 0xEB):
            return make("JMP", w=8, target=tgt)
        return make("JCC", w=8, sub=op & 15, target=tgt)
    if 0xB0 <= op <= 0xB7:
        reg = (op & 7) + ext_b
        if is_hi(reg):
            return fb()
        iv = imm_u(1)
        if iv is None:
            return fb()
        return make("IMM", w=1, dst=reg, imm=iv)
    if 0xB8 <= op <= 0xBF:
        iv = imm_u(w)
        if iv is None:
            return fb()
        return make("IMM", w=w, dst=(op & 7) + ext_b, imm=iv)
    if op <= 0x3D and (op & 7) in (4, 5):
        b8 = (op & 1) == 0
        aw = 1 if b8 else w
        ib = 1 if b8 else min(4, aw)
        iv = imm_u(ib)
        if iv is None:
            return fb()
        return make("ALU_IMM", w=aw, dst=0, sub=op >> 3, imm=iv if b8 else sign_ext(iv, ib))
    if op in (0xA8, 0xA9):
        tw = 1 if op == 0xA8 else w
        ib = 1 if op == 0xA8 else min(4, tw)
        iv = imm_u(ib)
        if iv is None:
            return fb()
        return make("TEST_IMM", w=tw, dst=0, imm=iv if op == 0xA8 else sign_ext(iv, ib))

    # ---------- 0x0F two-byte & three-byte opcodes ----------
    if op == 0x0F:
        s2 = take()
        if s2 is None:
            return fb()
        if s2 == 0x05 and not p66:
            return make("SYSCALL")
        if 0x80 <= s2 <= 0x8F and not p66:
            d = imm_u(4)
            if d is None:
                return fb()
            return make("JCC", w=8, sub=s2 & 15, target=base_off + pos + sign_ext(d, 4))
        if s2 == 0x1F:
            spec = take()
            if spec is None or (spec & 56) != 0:
                return fb()
            if parse_ea(spec) is None:
                return fb()
            return make("NOP")
        if s2 == 0x18 and not p66:
            spec = take()
            if spec is None or spec >= 0xC0 or (spec & 0x20) != 0:
                return fb()
            if parse_ea(spec) is None:
                return fb()
            return make("NOP")
        if 0xC8 <= s2 <= 0xCF and w != 2:
            return make("BSWAP", w=w, dst=(s2 & 7) + ext_b)
        if s2 in (0xB0, 0xB1, 0xC0, 0xC1):
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            cw = 1 if (s2 & 1) == 0 else w
            if cw == 1 and (is_hi(rg) or (not im and is_hi(rm))):
                return fb()
            return make("CMPXCHG" if s2 <= 0xB1 else "XADD", w=cw, dst=rm, src=rg,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if s2 in (0xA4, 0xA5, 0xAC, 0xAD):  # SHLD / SHRD
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            iv = 0
            if (s2 & 1) == 0:
                iv_opt = imm_u(1)
                if iv_opt is None:
                    return fb()
                iv = iv_opt
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            sk = (1 if (s2 & 8) else 0) | (2 if (s2 & 1) else 0)
            return make("SHLD_SHRD", w=w, dst=rm, src=rg, sub=sk, imm=iv,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if (0x40 <= s2 <= 0x4F) or (0x90 <= s2 <= 0x9F) or s2 in (0xB6, 0xB7, 0xBE, 0xBF, 0xAF, 0xBC, 0xBD, 0xA3, 0xAB, 0xB3, 0xBB, 0xBA):
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            sub2 = (spec >> 3) & 7
            rg = sub2 + ((rex & 4) << 1)
            if s2 == 0xBA:
                if sub2 < 4:
                    return fb()
                bimm = imm_u(1)
                if bimm is None:
                    return fb()
                return make("BT_REG" if not im else "BT_MEM", w=w, dst=rm, sub=sub2 | 0x80,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed, imm=bimm)
            if s2 in (0xA3, 0xAB, 0xB3, 0xBB):
                bk = {0xA3: 4, 0xAB: 5, 0xB3: 6, 0xBB: 7}[s2]
                return make("BT_REG" if not im else "BT_MEM", w=w, dst=rm, src=rg, sub=bk,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 in (0xBC, 0xBD):
                return make("BSF_BSR", w=w, dst=rg, src=rm, sub=1 if s2 == 0xBD else 0,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if 0x90 <= s2 <= 0x9F:
                if p66 or (not im and is_hi(rm)):
                    return fb()
                return make("SETCC", w=1, dst=rm, sub=s2 & 15, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if 0x40 <= s2 <= 0x4F:
                return make("CMOV", w=w, dst=rg, src=rm, sub=s2 & 15,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0xAF:
                return make("IMUL_REG", w=w, dst=rg, src=rm,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            sw = 1 if (s2 & 1) == 0 else 2
            if sw == 1 and not im and is_hi(rm):
                if (s2 & 8) == 0:
                    return make("MOVZX", w=w, dst=rg, src=rm - 4, sub=0x81)
                return fb()
            return make("MOVZX" if (s2 & 8) == 0 else "MOVSX", w=w, dst=rg, src=rm, sub=sw,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        # 0F 38 (SHA-NI, MOVBE, SSSE3/SSE4.1, AES-NI)
        if s2 == 0x38:
            s3 = take()
            if s3 is None:
                return fb()
            if not p66 and 0xC8 <= s3 <= 0xCD:  # SHA-NI
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                return make("SHA_OP", w=16, dst=rg, src=rm, sub=s3 - 0xC8,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s3 in (0xF0, 0xF1):  # MOVBE
                spec = take()
                if spec is None or spec >= 0xC0:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                return make("MOVBE", w=w, dst=rg if s3 == 0xF0 else -1, src=-1 if s3 == 0xF0 else rg, sub=s3 - 0xF0,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
            if p66:
                spec = take()
                if spec is None:
                    return fb()
                ea = parse_ea(spec)
                if ea is None:
                    return fb()
                rm, eb, ei, es, ed, im, rr = ea
                rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
                if 0xDB <= s3 <= 0xDF:  # AES-NI
                    return make("AES_OP", w=16, dst=rg, src=rm, sub=s3 - 0xDB,
                                base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
                if s3 == 0x17:  # PTEST
                    return make("SSE_PTEST", w=16, dst=rg, src=rm,
                                base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
                if (0x20 <= s3 <= 0x25) or (0x30 <= s3 <= 0x35):  # PMOVSX/ZX
                    return make("SSE_MOVX", w=16, dst=rg, src=rm, sub=s3,
                                base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
                if s3 in (0x1C, 0x1D, 0x1E):  # PABSB/W/D
                    return make("SSE_UNARY", w=16, dst=rg, src=rm, sub=s3 - 0x1C,
                                base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
                sse38_map = {
                    0x00: 40, 0x29: 41, 0x40: 42, 0x2B: 43,
                    0x38: 44, 0x39: 45, 0x3A: 46, 0x3B: 47,
                    0x3C: 48, 0x3D: 49, 0x3E: 50, 0x3F: 51,
                }
                if s3 in sse38_map:
                    return make("SIMD_OP", w=16, dst=rg, src=rm, sub=sse38_map[s3],
                                base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            return fb()
        # 0F 3A (SHA1RNDS4, PALIGNR, PCLMULQDQ)
        if s2 == 0x3A:
            s3 = take()
            if s3 is None:
                return fb()
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            iv = imm_u(1)
            if iv is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            if not p66 and s3 == 0xCC:
                return make("SHA_OP", w=16, dst=rg, src=rm, sub=6, imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if p66 and s3 == 0x44:
                return make("AES_OP", w=16, dst=rg, src=rm, sub=5, imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if p66 and s3 == 0x0F:
                return make("SIMD_SHUF", w=16, dst=rg, src=rm, sub=3, imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if p66 and s3 in (0x08, 0x09, 0x0A, 0x0B):  # ROUNDPS/PD/SS/SD
                mw = 16 if s3 <= 0x09 else (4 if s3 == 0x0A else 8)
                return make("SSE_ROUND", w=mw, dst=rg, src=rm, sub=s3 - 0x08, imm=iv,
                            base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            return fb()
        # Legacy SSE2 moves & packed ops
        if s2 in (0x10, 0x11, 0x28, 0x29) or (p66 and s2 in (0x6F, 0x7F)):
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            st_f = s2 in (0x11, 0x29, 0x7F)
            sk = 0 if s2 == 0x10 else (1 if s2 == 0x11 else (3 if st_f else 2))
            return make("SIMD_MOV", w=16, dst=rm if st_f else rg, src=rg if st_f else rm, sub=sk,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if p66 and s2 in (0x6E, 0x7E, 0xD6):
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            mw = 8 if (rex & 8) else 4
            if s2 == 0xD6:
                return make("SIMD_MOV", w=8, dst=rm, src=rg, sub=5, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            if s2 == 0x6E:
                return make("SIMD_MOV", w=mw, dst=rg, src=rm, sub=10, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
            return make("SIMD_MOV", w=mw, dst=rm, src=rg, sub=11, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if p66 and s2 in (0x71, 0x72, 0x73):
            spec = take()
            if spec is None or spec < 0xC0:
                return fb()
            sub2 = (spec >> 3) & 7
            rm = (spec & 7) + ((rex & 1) << 3)
            if (s2 in (0x71, 0x72) and sub2 in (2, 4, 6)) or (s2 == 0x73 and sub2 in (2, 3, 6, 7)):
                iv = imm_u(1)
                if iv is None:
                    return fb()
                return make("SSE_SHIFT_IMM", w=16, dst=rm, sub=(s2 << 3) | sub2, imm=iv)
            return fb()
        if s2 in (0x51, 0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F):  # Packed SSE FP (PS / 66 PD)
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            return make("SIMD_FP", w=16, dst=rg, src=rm, sub=s2 | (0x100 if p66 else 0),
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if s2 in (0x54, 0x55, 0x56, 0x57) or (p66 and s2 in (
            0xDB, 0xDF, 0xEB, 0xEF, 0x74, 0x75, 0x76, 0x64, 0x65, 0x66, 0xFC, 0xFD, 0xFE, 0xD4,
            0xF8, 0xF9, 0xFA, 0xFB, 0xDA, 0xDE, 0xEA, 0xEE,
            0x60, 0x61, 0x62, 0x6C, 0x68, 0x69, 0x6A, 0x6D, 0x63, 0x67, 0x6B, 0xD5,
        )):
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            sk_map = {
                0x54: 0, 0xDB: 0, 0x55: 1, 0xDF: 1, 0x56: 2, 0xEB: 2, 0x57: 3, 0xEF: 3,
                0x74: 4, 0x75: 5, 0x76: 6, 0x64: 8, 0x65: 9, 0x66: 10,
                0xFC: 12, 0xFD: 13, 0xFE: 14, 0xD4: 15, 0xF8: 16, 0xF9: 17, 0xFA: 18, 0xFB: 19,
                0xDA: 20, 0xDE: 21, 0xEA: 22, 0xEE: 23,
                0x60: 28, 0x61: 29, 0x62: 24, 0x6C: 26, 0x68: 30, 0x69: 31, 0x6A: 25, 0x6D: 27,
                0x63: 32, 0x67: 33, 0x6B: 34, 0xD5: 35,
            }
            return make("SIMD_OP", w=16, dst=rg, src=rm, sub=sk_map[s2],
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if p66 and s2 == 0x70:  # PSHUFD
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            iv = imm_u(1)
            if iv is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            return make("SIMD_SHUF", w=16, dst=rg, src=rm, sub=0, imm=iv,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if s2 in (0x14, 0x15):
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            sk = (24 if s2 == 0x14 else 25) if not p66 else (26 if s2 == 0x14 else 27)
            return make("SIMD_OP", w=16, dst=rg, src=rm, sub=sk,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if s2 in (0x12, 0x13, 0x16, 0x17):  # MOVLPS/MOVHLPS/MOVHPS/MOVLHPS & 66 MOVLPD/MOVHPD
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            if (s2 in (0x13, 0x17) and not im) or (p66 and not im):
                return fb()
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            st_f = s2 in (0x13, 0x17)
            sk = {0x12: 12, 0x13: 13, 0x16: 14, 0x17: 15}[s2]
            return make("SIMD_MOV", w=8, dst=rm if st_f else rg, src=rg if st_f else rm, sub=sk,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if s2 in (0x5A, 0x5B) or (p66 and s2 == 0xE6):  # CVTPS2PD/PD2PS/DQ2PS/PS2DQ/TTPD2DQ
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            if s2 == 0x5B:
                sk, mw = (1 if p66 else 0), 16
            elif s2 == 0x5A:
                sk, mw = (4 if p66 else 3), (16 if p66 else 8)
            else:
                sk, mw = 7, 16
            return make("SSE_PACKED_CVT", w=mw, dst=rg, src=rm, sub=sk,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if s2 == 0xC6:  # SHUFPS / 66 SHUFPD
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            iv = imm_u(1)
            if iv is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            return make("SIMD_SHUF", w=16, dst=rg, src=rm, sub=5 if p66 else 4, imm=iv,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        if s2 == 0x50 or (p66 and s2 == 0xD7):  # MOVMSKPS / 66 MOVMSKPD / 66 PMOVMSKB
            spec = take()
            if spec is None or spec < 0xC0:
                return fb()
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            rm = (spec & 7) + ((rex & 1) << 3)
            sk = 0 if s2 == 0xD7 else (2 if p66 else 1)
            return make("PMOVMSKB", w=4, dst=rg, src=rm, sub=sk)
        if s2 in (0x2E, 0x2F):  # UCOMISD/COMISD/UCOMISS/COMISS
            spec = take()
            if spec is None:
                return fb()
            ea = parse_ea(spec)
            if ea is None:
                return fb()
            rm, eb, ei, es, ed, im, rr = ea
            rg = ((spec >> 3) & 7) + ((rex & 4) << 1)
            sk = (0 if p66 else 2) + (1 if s2 == 0x2F else 0)
            return make("UCOMI", w=8 if p66 else 4, dst=rg, src=rm, sub=sk,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        return fb()

    # ---------- ModR/M instructions ----------
    if op not in (0x63, 0x69, 0x6B, 0x8D, 0x8F, 0x86, 0x87, 0x89, 0x8B, 0x88, 0x8A, 0xC6, 0xC7,
                  0x80, 0x81, 0x83, 0x84, 0x85, 0xF6, 0xF7, 0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3,
                  0xFE, 0xFF) and not (op < 0x3C and (op & 7) < 4):
        return fb()

    spec = take()
    if spec is None:
        return fb()
    ea = parse_ea(spec)
    if ea is None:
        return fb()
    rm, eb, ei, es, ed, im, rr = ea
    sub = (spec >> 3) & 7
    rg = sub + ((rex & 4) << 1)

    if op == 0x63:
        return make("MOVSX", w=w, dst=rg, src=rm, sub=4, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
    if op in (0x69, 0x6B):
        ib = 1 if op == 0x6B else min(4, w)
        iv = imm_u(ib)
        if iv is None:
            return fb()
        return make("IMUL_IMM", w=w, dst=rg, src=rm, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed, imm=sign_ext(iv, ib))
    if op == 0x8D:
        if not im:
            return fb()
        return make("LEA", w=w, dst=rg, base=eb, index=ei, scale=es, seg=0, is_mem=True, rip_rel=rr, disp=ed)
    if op == 0x8F:
        if sub != 0 or p66:
            return fb()
        if not im:
            return make("POP", w=8, dst=rm)
        return make("POP_MEM", w=8, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0x86, 0x87):
        xw = 1 if op == 0x86 else w
        if xw == 1 and (is_hi(rg) or (not im and is_hi(rm))):
            return fb()
        if not im:
            return make("XCHG_REG", w=xw, dst=rm, src=rg)
        return make("XCHG_MEM", w=xw, src=rg, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0x89, 0x8B):
        if not im:
            return make("MOV", w=w, dst=rm if op == 0x89 else rg, src=rg if op == 0x89 else rm)
        return make("STORE" if op == 0x89 else "LOAD", w=w, dst=-1 if op == 0x89 else rg, src=rg if op == 0x89 else -1,
                    base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0x88, 0x8A):
        if not im:
            if is_hi(rg) or is_hi(rm):
                return fb()
            return make("MOV", w=1, dst=rm if op == 0x88 else rg, src=rg if op == 0x88 else rm)
        if op == 0x88:
            hi = is_hi(rg)
            return make("STORE", w=1, src=rg - 4 if hi else rg, sub=1 if hi else 0,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        if is_hi(rg):
            return fb()
        return make("LOAD", w=1, dst=rg, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0xC6, 0xC7):
        if sub != 0:
            return fb()
        iw = 1 if op == 0xC6 else w
        ib = 1 if op == 0xC6 else min(4, iw)
        iv = imm_u(ib)
        if iv is None:
            return fb()
        val = iv if op == 0xC6 else sign_ext(iv, ib)
        if not im:
            if iw == 1 and is_hi(rm):
                return fb()
            return make("IMM", w=iw, dst=rm, imm=val)
        return make("STORE_IMM", w=iw, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, imm=val)
    if op < 0x3C and (op & 7) < 4:
        b8 = (op & 1) == 0
        aw = 1 if b8 else w
        if b8 and (is_hi(rg) or (not im and is_hi(rm))):
            return fb()
        rev = (op & 2) != 0
        k = op >> 3
        if not im:
            return make("ALU_REG", w=aw, dst=rg if rev else rm, src=rm if rev else rg, sub=k)
        if rev:
            return make("ALU_LOAD", w=aw, dst=rg, sub=k, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        if k == 7:
            return make("CMP_MEM_REG", w=aw, src=rg, sub=7, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        return make("ALU_MEM_REG", w=aw, src=rg, sub=k, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op == 0x80:
        iv = imm_u(1)
        if iv is None:
            return fb()
        if not im:
            if is_hi(rm):
                return fb()
            return make("ALU_IMM", w=1, dst=rm, sub=sub, imm=iv)
        return make("CMP_MEM_IMM" if sub == 7 else "ALU_MEM_IMM", w=1, sub=sub,
                    base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, imm=iv)
    if op in (0x81, 0x83):
        ib = 1 if op == 0x83 else min(4, w)
        iv = imm_u(ib)
        if iv is None:
            return fb()
        val = sign_ext(iv, ib)
        if not im:
            return make("ALU_IMM", w=w, dst=rm, sub=sub, imm=val)
        return make("CMP_MEM_IMM" if sub == 7 else "ALU_MEM_IMM", w=w, sub=sub,
                    base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, imm=val)
    if op in (0x84, 0x85):
        tw = 1 if op == 0x84 else w
        if not im:
            hm = ((1 if is_hi(rm) else 0) | (2 if is_hi(rg) else 0)) if tw == 1 else 0
            return make("TEST_REG", w=tw, dst=rm - 4 if (hm & 1) else rm, src=rg - 4 if (hm & 2) else rg, hi_mask=hm)
        hg = tw == 1 and is_hi(rg)
        return make("TEST_MEM_REG", w=tw, src=rg - 4 if hg else rg, hi_mask=2 if hg else 0,
                    base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op in (0xF6, 0xF7):
        tw = 1 if op == 0xF6 else w
        if sub == 0:
            ib = 1 if op == 0xF6 else min(4, tw)
            iv = imm_u(ib)
            if iv is None:
                return fb()
            val = iv if op == 0xF6 else sign_ext(iv, ib)
            if not im:
                if tw == 1 and is_hi(rm):
                    return fb()
                return make("TEST_IMM", w=tw, dst=rm, imm=val)
            return make("TEST_MEM_IMM", w=tw, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed, imm=val)
        if not im and sub in (2, 3) and not (tw == 1 and is_hi(rm)):
            return make("NOT" if sub == 2 else "NEG", w=tw, dst=rm)
        if 4 <= sub <= 7 and not (tw == 1 and not im and is_hi(rm)):
            return make("MULDIV", w=tw, src=rm, sub=sub, base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
        return fb()
    if op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3) and not im and sub in (0, 1, 4, 5, 7):
        sw = 1 if (op & 1) == 0 else w
        if sw == 1 and is_hi(rm):
            return fb()
        k = 1
        if op in (0xC0, 0xC1):
            k = imm_u(1)
            if k is None:
                return fb()
        return make("SHIFT_CL" if op in (0xD2, 0xD3) else "SHIFT", w=sw, dst=rm, sub=sub, imm=k)
    if op == 0xFE and sub < 2:
        if not im:
            if is_hi(rm):
                return fb()
            return make("INC" if sub == 0 else "DEC", w=1, dst=rm)
        return make("INCDEC_MEM", w=1, sub=sub, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
    if op == 0xFF:
        if sub < 2:
            if not im:
                return make("INC" if sub == 0 else "DEC", w=w, dst=rm)
            return make("INCDEC_MEM", w=w, sub=sub, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        if sub == 6 and not p66:
            if not im:
                return make("PUSH", w=8, src=rm)
            return make("PUSH_MEM", w=8, base=eb, index=ei, scale=es, seg=seg, is_mem=True, rip_rel=rr, disp=ed)
        if sub in (2, 4) and not p66:
            return make("CALL_IND" if sub == 2 else "JMP_IND", w=8, src=rm,
                        base=eb, index=ei, scale=es, seg=seg, is_mem=im, rip_rel=rr, disp=ed)
    return fb()


# ---------- Two-Pass Whole-Function CFG Lifter & C17 Emitter ----------

READS_FLAGS = {"JCC", "CMOV", "SETCC", "REP_MOVS", "REP_STOS"}
DEFINES_ALL_FLAGS = {
    "ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM",
    "CMP_MEM_REG", "CMP_MEM_IMM", "TEST_REG", "TEST_IMM", "TEST_MEM_REG", "TEST_MEM_IMM",
    "NEG", "POPCNT", "UCOMI", "VEX_UCOMI", "CMPXCHG", "XADD", "SSE_PTEST", "VEX_TEST",
    "VEX_BMI", "TZCNT_LZCNT",
}
PURE_READ_OPS = {
    "LOAD", "MOVZX", "MOVSX", "POP", "LEAVE", "ALU_LOAD",
    "CMP_MEM_REG", "CMP_MEM_IMM", "TEST_MEM_REG", "TEST_MEM_IMM",
}
TERMINATORS = {"JMP", "JCC", "CALL_REL", "CALL_IND", "JMP_IND", "RET", "SYSCALL", "FALLBACK"}
MAY_EXIT_OPS = TERMINATORS | {
    "MULDIV", "REP_MOVS", "REP_STOS", "LOCK_RMW_REG", "LOCK_RMW_IMM", "LOCK_BT_REG",
    "SHA_OP", "AES_OP", "MOVBE", "SCALAR_FP", "SIMD_FP", "SSE_PACKED_CVT", "SSE_ROUND",
    "UCOMI", "VEX_UCOMI", "VEX_SCALAR_FP", "VEX_SCALAR_CVT", "VEX_PACKED_CVT", "VEX_FMA",
    "VEX_F16C", "VEX_OP_0F", "VEX_OP_38", "VEX_OP_3A", "VEX_MOV", "VEX_SHUF",
    "VEX_SHIFT_IMM", "VEX_BCAST", "VEX_MOVX", "VEX_EXTINS", "VEX_TEST", "VEX_MOVMSK",
    "VEX_BMI", "VEX_BMI_NF", "VEX_ZERO",
}


def u64_hex(v: int) -> str:
    return f"0x{v & 0xFFFFFFFFFFFFFFFF:x}ULL"


def emit_ea(ins: Insn) -> str:
    parts: List[str] = []
    if ins.rip_rel:
        parts.append(f"(base_va + {u64_hex(ins.end + ins.disp)})")
    else:
        if ins.base >= 0:
            parts.append(f"r{ins.base}")
        if ins.index >= 0:
            parts.append(f"(r{ins.index} << {ins.scale})" if ins.scale else f"r{ins.index}")
        if ins.disp != 0 or not parts:
            parts.append(u64_hex(ins.disp))
    if ins.seg == 1:
        parts.append("fs")
    elif ins.seg == 2:
        parts.append("gs")
    return "(" + " + ".join(parts) + ")"


def emit_put_reg(dst: int, w: int, expr: str) -> str:
    if w == 8:
        return f"r{dst} = ({expr});"
    if w == 4:
        return f"r{dst} = (uint64_t)(uint32_t)({expr});"
    if w == 2:
        return f"r{dst} = (r{dst} & ~0xffffULL) | (uint16_t)({expr});"
    return f"r{dst} = (r{dst} & ~0xffULL) | (uint8_t)({expr});"


@dataclass
class PreLiftedFunc:
    fn_idx: int
    fname: str
    mod_id: int
    fn_start: int
    fn_end: int
    span_lo: int
    span_hi: int
    insns: Dict[int, Insn]
    order: List[int]
    labels: Set[int]
    entry_offs: Set[int]
    valid_entries: List[int] = field(default_factory=list)
    entry_id_map: Dict[int, int] = field(default_factory=dict)


def prelift_function(
    fn_idx: int,
    mod_id: int,
    fn_start: int,
    fn_end: int,
    pages: Dict[int, bytes],
    page_to_global_idx: Dict[int, int],
    ext_targets: Set[int],
    ro_segs: Optional[List[Tuple[int, bytes]]] = None,
    exec_ranges: Optional[List[Tuple[int, int]]] = None,
    *, architectural_steps: bool = False,
) -> Optional[PreLiftedFunc]:
    p_lo = fn_start & ~4095
    p_hi = (fn_end - 1) & ~4095
    if (p_hi - p_lo) > 64 * 4096:
        fn_end = fn_start + 64 * 4096
        p_hi = (fn_end - 1) & ~4095
    buf = bytearray()
    span_idxs: List[int] = []
    for p in range(p_lo, p_hi + 1, 4096):
        if p not in pages or p not in page_to_global_idx:
            return None
        buf.extend(pages[p])
        span_idxs.append(page_to_global_idx[p])
    if span_idxs != list(range(span_idxs[0], span_idxs[0] + len(span_idxs))):
        return None
    span_lo, span_hi = span_idxs[0], span_idxs[-1]
    mem = bytes(buf)

    insns: Dict[int, Insn] = {}
    order: List[int] = []
    endbr_offs: List[int] = []
    cur = fn_start
    rel_end = fn_end - p_lo
    while cur < fn_end:
        pos = cur - p_lo
        if pos + 4 <= rel_end and (
            (mem[pos] == 0xF3 and mem[pos + 1] == 0x0F and mem[pos + 2] == 0x1E and mem[pos + 3] == 0xFA) or
            (mem[pos] == 0x55 and mem[pos + 1] == 0x48 and mem[pos + 2] == 0x89 and mem[pos + 3] == 0xE5)
        ):
            endbr_offs.append(cur)
        ins = decode_one(mem, p_lo, pos, rel_end)
        if architectural_steps and ins.op in ("REP_MOVS", "REP_STOS"):
            # Keep the decoded length so the next entry remains correctly aligned.
            # StringMove commits one step after the last successful iteration.
            ins = Insn(ins.off, ins.end, "FALLBACK")
        insns[cur] = ins
        order.append(cur)
        cur = ins.end
        if len(order) > 16384:
            break
    if not order:
        return None
    if sum(1 for o in order if insns[o].op != "FALLBACK") == 0:
        return None

    labels: Set[int] = {fn_start}
    entry_offs: Set[int] = {fn_start}
    for eo in endbr_offs:
        labels.add(eo)
        entry_offs.add(eo)
    has_jmp_ind = False
    rip_leas: List[int] = []
    for o in order:
        ins = insns[o]
        if ins.op in ("JCC", "JMP"):
            if ins.target in insns:
                labels.add(ins.target)
                # Loop back-edges MUST be valid entry points so AOT_EXIT_BUDGET re-enters AOT cleanly!
                if ins.target <= o:
                    entry_offs.add(ins.target)
                if ins.op == "JCC" and ins.end in insns:
                    labels.add(ins.end)
                elif ins.op == "JMP" and ins.end in insns:
                    # Target after unconditional JMP is often a switch case / jump-table target
                    labels.add(ins.end)
                    entry_offs.add(ins.end)
            else:
                ext_targets.add(ins.target)
                if ins.op == "JCC" and ins.end in insns:
                    labels.add(ins.end)
                elif ins.op == "JMP" and ins.end in insns:
                    labels.add(ins.end)
                    entry_offs.add(ins.end)
        elif ins.op == "CALL_REL":
            ext_targets.add(ins.target)
            if ins.end in insns:
                labels.add(ins.end)
                entry_offs.add(ins.end)
        elif ins.op in ("CALL_IND", "SYSCALL", "FALLBACK", "JMP_IND", "RET"):
            if ins.op == "JMP_IND":
                has_jmp_ind = True
            if ins.end in insns:
                labels.add(ins.end)
                entry_offs.add(ins.end)
        elif ins.op == "LEA" and ins.rip_rel:
            # PIC jump-table base or function/label pointer
            tva = ins.end + ins.disp
            ext_targets.add(tva)
            rip_leas.append(tva)
    if has_jmp_ind:
        # Resolve PIC .rodata int32 relative switch jump tables (GCC/Clang x86-64 PIE/DSO pattern)
        if ro_segs and rip_leas:
            def _in_exec(va: int) -> bool:
                if not exec_ranges:
                    return True
                for lo, hi in exec_ranges:
                    if lo <= va < hi:
                        return True
                return False
            lo_win = fn_start - 65536
            hi_win = fn_end + 65536
            for tbl in rip_leas:
                if read_ro_i32(ro_segs, tbl) is None:
                    continue
                for k in range(512):
                    d = read_ro_i32(ro_segs, tbl + k * 4)
                    if d is None:
                        break
                    tgt = tbl + d
                    if tgt in insns:
                        labels.add(tgt)
                        entry_offs.add(tgt)
                    elif lo_win <= tgt < hi_win and _in_exec(tgt):
                        ext_targets.add(tgt)
                    else:
                        break
        if len(labels) <= 64:
            entry_offs.update(labels)
    last_ins = insns[order[-1]]
    if last_ins.op not in TERMINATORS:
        ext_targets.add(last_ins.end)

    return PreLiftedFunc(fn_idx, f"aot_fn_{fn_idx}", mod_id, fn_start, fn_end, span_lo, span_hi, insns, order, labels, entry_offs)


def emit_lifted_function(
    lf: PreLiftedFunc,
    mod_targets: Dict[int, Tuple[str, int, int, int]],
    section_attr: str = "",
) -> Tuple[str, List[Tuple[int, int, int, int]], Set[str]]:
    """Emit C17 code for a pre-lifted function with direct intra-module calls & musttail jumps."""
    insns = lf.insns
    fn_end = lf.fn_end
    fname = lf.fname
    mod_id = lf.mod_id
    my_slo, my_shi = lf.span_lo, lf.span_hi
    extern_calls: Set[str] = set()

    bb_starts = sorted(lf.labels)
    bb_idx_map = {off: i for i, off in enumerate(bb_starts)}
    bbs: List[List[Insn]] = []
    for bi, bstart in enumerate(bb_starts):
        next_b = bb_starts[bi + 1] if bi + 1 < len(bb_starts) else fn_end
        block: List[Insn] = []
        o = bstart
        while o < next_b and o in insns:
            ins = insns[o]
            block.append(ins)
            o = ins.end
            if ins.op in TERMINATORS:
                break
        bbs.append(block)

    # Inter-block backward RFLAGS liveness analysis
    succs: List[List[int]] = []
    for bi, block in enumerate(bbs):
        if not block:
            succs.append([])
            continue
        last = block[-1]
        s: List[int] = []
        if last.op == "JMP":
            if last.target in bb_idx_map:
                s.append(bb_idx_map[last.target])
        elif last.op == "JCC":
            if last.target in bb_idx_map:
                s.append(bb_idx_map[last.target])
            if last.end in bb_idx_map:
                s.append(bb_idx_map[last.end])
        elif last.op not in TERMINATORS:
            if last.end in bb_idx_map:
                s.append(bb_idx_map[last.end])
        succs.append(s)

    def bb_flag_summary(block: List[Insn]) -> Tuple[bool, bool]:
        for ins in block:
            op = ins.op
            reads = (op in READS_FLAGS) or (op in ("ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM") and ins.sub in (2, 3))
            if reads:
                return (True, False)
            if (ins.is_mem and op not in PURE_READ_OPS) or op in MAY_EXIT_OPS:
                return (True, False)
            if op in DEFINES_ALL_FLAGS:
                return (False, True)
        return (False, False)

    bb_gen = [False] * len(bbs)
    bb_kill = [False] * len(bbs)
    bb_has_ext_exit = [False] * len(bbs)
    for bi, block in enumerate(bbs):
        g, k = bb_flag_summary(block)
        bb_gen[bi] = g
        bb_kill[bi] = k
        if not block:
            bb_has_ext_exit[bi] = True
        else:
            last = block[-1]
            if last.op in ("CALL_REL", "CALL_IND", "JMP_IND", "RET", "SYSCALL", "FALLBACK"):
                bb_has_ext_exit[bi] = True
            elif last.op == "JMP" and last.target not in bb_idx_map:
                bb_has_ext_exit[bi] = True
            elif last.op == "JCC" and (last.target not in bb_idx_map or last.end not in bb_idx_map):
                bb_has_ext_exit[bi] = True
            elif last.op not in TERMINATORS and last.end not in bb_idx_map:
                bb_has_ext_exit[bi] = True

    bb_live_in = [True] * len(bbs)
    bb_live_out = [True] * len(bbs)
    changed = True
    while changed:
        changed = False
        for bi in range(len(bbs) - 1, -1, -1):
            lo_out = bb_has_ext_exit[bi] or any(bb_live_in[s] for s in succs[bi])
            lo_in = bb_gen[bi] or (lo_out and not bb_kill[bi])
            if lo_out != bb_live_out[bi] or lo_in != bb_live_in[bi]:
                bb_live_out[bi] = lo_out
                bb_live_in[bi] = lo_in
                changed = True

    dead_flags: Set[int] = set()
    fused_jcc: Dict[int, Tuple[str, Insn, Insn]] = {}
    for bi, block in enumerate(bbs):
        live = bb_live_out[bi]
        skip_idx = -1
        if not live and len(block) >= 2 and block[-1].op == "JCC":
            prev = block[-2]
            jcc = block[-1]
            c = jcc.sub
            if prev.w in (1, 2, 4, 8) and ((prev.op in ("ALU_REG", "ALU_IMM", "ALU_LOAD") and prev.sub == 7) or prev.op in ("CMP_MEM_REG", "CMP_MEM_IMM")) and c in (2, 3, 4, 5, 6, 7, 12, 13, 14, 15):
                fused_jcc[jcc.off] = ("CMP", prev, jcc)
                skip_idx = len(block) - 2
            elif prev.w in (1, 2, 4, 8) and prev.op in ("TEST_REG", "TEST_IMM", "TEST_MEM_REG", "TEST_MEM_IMM") and c in (4, 5, 8, 9, 14, 15):
                fused_jcc[jcc.off] = ("TEST", prev, jcc)
                skip_idx = len(block) - 2
        for idx in range(len(block) - 1, -1, -1):
            ins = block[idx]
            if idx == skip_idx:
                live = False
                continue
            op = ins.op
            reads = (op in READS_FLAGS) or (op in ("ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM") and ins.sub in (2, 3))
            may_exit = (ins.is_mem and op not in PURE_READ_OPS) or op in MAY_EXIT_OPS
            defines_all = (op in DEFINES_ALL_FLAGS) and not (op in ("ALU_REG", "ALU_IMM", "ALU_LOAD", "ALU_MEM_REG", "ALU_MEM_IMM") and ins.sub in (2, 3))
            if not live and not may_exit and op in ("ALU_REG", "ALU_IMM", "ALU_LOAD", "NEG", "INC", "DEC", "SHIFT"):
                if op in ("ALU_REG", "ALU_IMM", "ALU_LOAD") and ins.sub in (0, 1, 4, 5, 6):
                    dead_flags.add(ins.off)
                elif op in ("INC", "DEC", "NEG"):
                    dead_flags.add(ins.off)
                elif op == "SHIFT" and ins.w >= 4 and ins.sub in (4, 5, 7):
                    dead_flags.add(ins.off)
            if reads or may_exit:
                live = True
            elif defines_all:
                live = False

    valid_entries = lf.valid_entries
    entry_id_map = lf.entry_id_map
    lines: List[str] = []

    def direct_ok_expr(t_slo: int, t_shi: int) -> Optional[str]:
        if mod_id >= 32 or t_shi >= 16384:
            return None
        need = [p for p in range(t_slo, t_shi + 1) if not (my_slo <= p <= my_shi)]
        if not need:
            return "1"
        if len(need) == 1:
            return f"aot_pages_ok1(ctx, {mod_id}u, base_va, {need[0]}u)"
        if len(need) == 2:
            return f"aot_pages_ok2(ctx, {mod_id}u, base_va, {need[0]}u, {need[1]}u)"
        if len(need) == 3:
            return f"aot_pages_ok3(ctx, {mod_id}u, base_va, {need[0]}u, {need[1]}u, {need[2]}u)"
        return None

    def emit_tail_jump(target_off: int, extra_steps: int, indent: str = "    ") -> None:
        info = mod_targets.get(target_off)
        if info is not None:
            tfn, teid, t_slo, t_shi = info
            ok_e = direct_ok_expr(t_slo, t_shi)
            if ok_e is not None:
                if tfn != fname:
                    extern_calls.add(tfn)
                lines.append(f"{indent}if (__builtin_expect(({ok_e}) && steps + {extra_steps}u < max_steps, 1)) {{")
                lines.append(f"{indent}    AOT_FLUSH_STATE();")
                lines.append(f"{indent}    {{ uint64_t _d = steps + {extra_steps}u; st->steps_done += _d; st->budget -= _d; }}")
                lines.append(f"{indent}    AOT_MUSTTAIL return {tfn}(st, ctx, base_va, {teid}u);")
                lines.append(f"{indent}}}")
        if 0 <= target_off <= 0xFFFFFFFF:
            lines.append(f"{indent}EXIT_OFF({target_off}u, {extra_steps}u, AOT_CONT);")
        else:
            lines.append(f"{indent}EXIT_AT(base_va + {u64_hex(target_off)}, {extra_steps}u, AOT_CONT);")

    def emit_read(w: int, ea_expr: str, var: str, fault_off: int, step_in_bb: int) -> None:
        lines.append(f"    if (__builtin_expect(!aot_read{w}_g(st, ctx, rgen, {ea_expr}, &{var}), 0)) EXIT_OFF({fault_off}u, {step_in_bb}u, AOT_EXIT_FAULT);")

    def emit_write(w: int, ea_expr: str, val_expr: str, fault_off: int, next_off: int, step_in_bb: int, post_stmt: str = "", smc_rip_expr: Optional[str] = None) -> None:
        lines.append(f"    wr_st = aot_write{w}_g(st, ctx, wgen, {ea_expr}, {val_expr});")
        lines.append("    if (__builtin_expect(wr_st != 0, 0)) {")
        lines.append(f"        if (wr_st == AOT_WR_FAULT) EXIT_OFF({fault_off}u, {step_in_bb}u, AOT_EXIT_FAULT);")
        if post_stmt:
            lines.append(f"        {post_stmt}")
        if smc_rip_expr is not None:
            lines.append(f"        EXIT_AT({smc_rip_expr}, {step_in_bb + 1}u, AOT_EXIT_SMC);")
        else:
            lines.append(f"        EXIT_OFF({next_off}u, {step_in_bb + 1}u, AOT_EXIT_SMC);")
        lines.append("    }")
        if post_stmt:
            lines.append(f"    {post_stmt}")

    def emit_read_v128(ins: Insn, var: str, idx: int, aligned: bool = False) -> None:
        if ins.is_mem:
            lines.append(f"    ea = {emit_ea(ins)};")
            if aligned:
                lines.append(f"    if (__builtin_expect((ea & 15u) != 0, 0)) {{ st->fault_va=ea; st->fault_access=0; st->misaligned=1; EXIT_OFF({ins.off}u, {idx}u, AOT_EXIT_ALIGN); }}")
            lines.append(f"    if (__builtin_expect(!aot_read16v(st, ctx, ea, &{var}), 0)) EXIT_OFF({ins.off}u, {idx}u, AOT_EXIT_FAULT);")
        else:
            lines.append(f"    {var} = aot_get_xmm(st, {ins.src});")

    def emit_read_v256(ins: Insn, var: str, idx: int, aligned: bool = False) -> None:
        if ins.is_mem:
            lines.append(f"    ea = {emit_ea(ins)};")
            if aligned:
                lines.append(f"    if (__builtin_expect((ea & 31u) != 0, 0)) {{ st->fault_va=ea; st->fault_access=0; st->misaligned=1; EXIT_OFF({ins.off}u, {idx}u, AOT_EXIT_ALIGN); }}")
            lines.append(f"    if (__builtin_expect(!aot_read32v(st, ctx, ea, &{var}), 0)) EXIT_OFF({ins.off}u, {idx}u, AOT_EXIT_FAULT);")
        else:
            lines.append(f"    {var} = aot_get_ymm(st, {ins.src});")

    def emit_v3_guard(ins: Insn, idx: int) -> None:
        lines.append(f"    if (__builtin_expect(!v3, 0)) EXIT_OFF({ins.off}u, {idx}u, AOT_EXIT_FALLBACK);")

    def emit_mxcsr_guard(ins: Insn, idx: int) -> None:
        lines.append(f"    if (__builtin_expect((st->mxcsr & 0xffc0u) != 0x1f80u, 0)) EXIT_OFF({ins.off}u, {idx}u, AOT_EXIT_FALLBACK);")

    def emit_alu_expr(sub: int, w: int, lhs: str, rhs: str, dead: bool) -> str:
        ut = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
        if dead:
            if sub == 0: return f"(({ut})({lhs}) + ({ut})({rhs}))"
            if sub == 1: return f"(({ut})({lhs}) | ({ut})({rhs}))"
            if sub == 4: return f"(({ut})({lhs}) & ({ut})({rhs}))"
            if sub == 5: return f"(({ut})({lhs}) - ({ut})({rhs}))"
            if sub == 6: return f"(({ut})({lhs}) ^ ({ut})({rhs}))"
        fn_s = {1: "8", 2: "16", 4: "32", 8: "64"}[w]
        if sub == 0: return f"aot_add{fn_s}_f(({ut})({lhs}), ({ut})({rhs}), &fl)"
        if sub == 1: return f"aot_logic{fn_s}_f((({ut})({lhs}) | ({ut})({rhs})), &fl)"
        if sub == 4: return f"aot_logic{fn_s}_f((({ut})({lhs}) & ({ut})({rhs})), &fl)"
        if sub in (5, 7): return f"aot_sub{fn_s}_f(({ut})({lhs}), ({ut})({rhs}), &fl)"
        if sub == 6: return f"aot_logic{fn_s}_f((({ut})({lhs}) ^ ({ut})({rhs})), &fl)"
        if sub == 2 and w in (4, 8): return f"aot_adc{fn_s}_f(({ut})({lhs}), ({ut})({rhs}), &fl)"
        if sub == 3 and w in (4, 8): return f"aot_sbb{fn_s}_f(({ut})({lhs}), ({ut})({rhs}), &fl)"
        return ""

    def emit_cmp_cond(c: int, w: int, lhs: str, rhs: str) -> str:
        ut = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
        st_t = {1: "int8_t", 2: "int16_t", 4: "int32_t", 8: "int64_t"}[w]
        return {
            2: f"({ut})({lhs}) < ({ut})({rhs})",
            3: f"({ut})({lhs}) >= ({ut})({rhs})",
            4: f"({ut})({lhs}) == ({ut})({rhs})",
            5: f"({ut})({lhs}) != ({ut})({rhs})",
            6: f"({ut})({lhs}) <= ({ut})({rhs})",
            7: f"({ut})({lhs}) > ({ut})({rhs})",
            12: f"({st_t})({lhs}) < ({st_t})({rhs})",
            13: f"({st_t})({lhs}) >= ({st_t})({rhs})",
            14: f"({st_t})({lhs}) <= ({st_t})({rhs})",
            15: f"({st_t})({lhs}) > ({st_t})({rhs})",
        }[c]

    def emit_test_cond(c: int, w: int, lhs: str, rhs: str) -> str:
        ut = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
        st_t = {1: "int8_t", 2: "int16_t", 4: "int32_t", 8: "int64_t"}[w]
        expr = f"(({ut})({lhs}) & ({ut})({rhs}))"
        return {
            4: f"({expr} == 0)",
            5: f"({expr} != 0)",
            8: f"(({st_t}){expr} < 0)",
            9: f"(({st_t}){expr} >= 0)",
            14: f"(({st_t}){expr} <= 0)",
            15: f"(({st_t}){expr} > 0)",
        }[c]

    for bi, block in enumerate(bbs):
        if not block:
            continue
        lines.append(f"L_{block[0].off:x}:")
        n_ins = len(block)
        has_fused = (n_ins >= 2 and block[-1].op == "JCC" and block[-1].off in fused_jcc)
        for idx, ins in enumerate(block):
            if has_fused and idx == n_ins - 2:
                continue
            op = ins.op
            w = ins.w
            dead = ins.off in dead_flags

            if op == "NOP":
                continue
            elif op == "MOV":
                lines.append("    " + emit_put_reg(ins.dst, w, f"r{ins.src}"))
            elif op == "IMM":
                lines.append("    " + emit_put_reg(ins.dst, w, u64_hex(ins.imm)))
            elif op == "LEA":
                lines.append("    " + emit_put_reg(ins.dst, w, emit_ea(ins)))
            elif op == "LOAD":
                emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                lines.append("    " + emit_put_reg(ins.dst, w, "tmp"))
            elif op == "STORE":
                val = f"(r{ins.src} >> 8)" if ins.sub else f"r{ins.src}"
                emit_write(w, emit_ea(ins), val, ins.off, ins.end, idx)
            elif op == "STORE_IMM":
                emit_write(w, emit_ea(ins), u64_hex(ins.imm), ins.off, ins.end, idx)
            elif op == "MOVZX":
                if ins.is_mem:
                    emit_read(ins.sub, emit_ea(ins), "tmp", ins.off, idx)
                    lines.append("    " + emit_put_reg(ins.dst, w, "tmp"))
                elif ins.sub == 0x81:
                    lines.append("    " + emit_put_reg(ins.dst, w, f"(uint8_t)(r{ins.src} >> 8)"))
                else:
                    ut = "uint8_t" if ins.sub == 1 else "uint16_t"
                    lines.append("    " + emit_put_reg(ins.dst, w, f"({ut})r{ins.src}"))
            elif op == "MOVSX":
                if ins.is_mem:
                    emit_read(ins.sub, emit_ea(ins), "tmp", ins.off, idx)
                    src_e = "tmp"
                else:
                    src_e = f"r{ins.src}"
                st_t = {1: "int8_t", 2: "int16_t", 4: "int32_t"}[ins.sub]
                lines.append("    " + emit_put_reg(ins.dst, w, f"(uint64_t)(int64_t)({st_t})({src_e})"))
            elif op == "MOVBE":
                emit_v3_guard(ins, idx)
                bswap = {2: "__builtin_bswap16((uint16_t)", 4: "__builtin_bswap32((uint32_t)", 8: "__builtin_bswap64((uint64_t)"}[w]
                if ins.sub == 0:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    lines.append("    " + emit_put_reg(ins.dst, w, f"{bswap}(tmp))"))
                else:
                    emit_write(w, emit_ea(ins), f"(uint64_t){bswap}(r{ins.src}))", ins.off, ins.end, idx)
            elif op == "PUSH":
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", f"r{ins.src}", ins.off, ins.end, idx, "r4 = ea;")
            elif op == "PUSH_IMM":
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", u64_hex(ins.imm), ins.off, ins.end, idx, "r4 = ea;")
            elif op == "PUSH_MEM":
                emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", "tmp", ins.off, ins.end, idx, "r4 = ea;")
            elif op == "POP":
                emit_read(8, "r4", "tmp", ins.off, idx)
                lines.append(f"    r4 += 8ULL; r{ins.dst} = tmp;")
            elif op == "POP_MEM":
                emit_read(8, "r4", "tmp", ins.off, idx)
                lines.append("    tmp2 = r4; r4 += 8ULL;")
                lines.append(f"    ea = {emit_ea(ins)};")
                lines.append("    wr_st = aot_write8(st, ctx, ea, tmp);")
                lines.append("    if (__builtin_expect(wr_st != 0, 0)) {")
                lines.append(f"        if (wr_st == AOT_WR_FAULT) {{ r4 = tmp2; EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); }}")
                lines.append(f"        EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC);")
                lines.append("    }")
            elif op == "LEAVE":
                emit_read(8, "r5", "tmp", ins.off, idx)
                lines.append("    r4 = r5 + 8ULL; r5 = tmp;")
            elif op in ("ALU_REG", "ALU_IMM"):
                rhs = f"r{ins.src}" if op == "ALU_REG" else u64_hex(ins.imm)
                if ins.sub in (2, 3) and w < 4:
                    lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK);")
                    break
                expr = emit_alu_expr(ins.sub, w, f"r{ins.dst}", rhs, dead)
                if ins.sub == 7:
                    if not dead:
                        lines.append(f"    (void)({expr});")
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, expr))
            elif op == "ALU_LOAD":
                if ins.sub in (2, 3) and w < 4:
                    lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK);")
                    break
                emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                expr = emit_alu_expr(ins.sub, w, f"r{ins.dst}", "tmp", dead)
                if ins.sub == 7:
                    if not dead:
                        lines.append(f"    (void)({expr});")
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, expr))
            elif op in ("CMP_MEM_REG", "CMP_MEM_IMM"):
                rhs = f"r{ins.src}" if op == "CMP_MEM_REG" else u64_hex(ins.imm)
                emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                lines.append(f"    (void)({emit_alu_expr(7, w, 'tmp', rhs, False)});")
            elif op in ("ALU_MEM_REG", "ALU_MEM_IMM"):
                if ins.sub in (2, 3) and w < 4:
                    lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK);")
                    break
                rhs = f"r{ins.src}" if op == "ALU_MEM_REG" else u64_hex(ins.imm)
                lines.append(f"    ea = {emit_ea(ins)};")
                lines.append(f"    if (__builtin_expect(!aot_probe_write(st, ctx, ea, {w}), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT);")
                emit_read(w, "ea", "tmp", ins.off, idx)
                expr = emit_alu_expr(ins.sub, w, "tmp", rhs, False)
                lines.append(f"    tmp2 = (uint64_t)({expr});")
                emit_write(w, "ea", "tmp2", ins.off, ins.end, idx)
            elif op in ("LOCK_RMW_REG", "LOCK_RMW_IMM"):
                arg = f"r{ins.src}" if op == "LOCK_RMW_REG" else u64_hex(ins.imm)
                lines.append(f"    ea = {emit_ea(ins)};")
                lines.append(f"    wr_st = aot_lock_rmw_mem(st, ctx, ea, {w}, {ins.sub}u, {arg}, &fl);")
                lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
            elif op == "LOCK_BT_REG":
                sh = 6 if w == 8 else (5 if w == 4 else 4)
                st_t = "int64_t" if w == 8 else ("int32_t" if w == 4 else "int16_t")
                lines.append(f"    {{ int64_t _bw = (int64_t)({st_t})r{ins.src} >> {sh}; ea = {emit_ea(ins)} + (uint64_t)(_bw * {w});")
                lines.append(f"      wr_st = aot_lock_rmw_mem(st, ctx, ea, {w}, {ins.sub}u, 1ULL << ((uint32_t)r{ins.src} & {w * 8 - 1}u), &fl); }}")
                lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
            elif op in ("REP_MOVS", "REP_STOS"):
                lines.append(f"    {{ uint64_t _rem = (max_steps > steps + {idx}u) ? (max_steps - steps - {idx}u) : 1ULL; uint64_t _done = 0;")
                if op == "REP_MOVS":
                    lines.append(f"      int _rrc = aot_rep_movs(st, ctx, {w}, &r7, &r6, &r1, fl, _rem, &_done);")
                else:
                    lines.append(f"      int _rrc = aot_rep_stos(st, ctx, {w}, &r7, r0, &r1, fl, _rem, &_done);")
                lines.append(f"      if (__builtin_expect(_rrc != AOT_CONT, 0)) {{")
                lines.append(f"          uint64_t _rr = (_rrc == AOT_EXIT_SMC && r1 == 0) ? (base_va + {u64_hex(ins.end)}) : (base_va + {u64_hex(ins.off)});")
                lines.append(f"          EXIT_AT(_rr, {idx}u + _done, _rrc);")
                lines.append("      }")
                lines.append("      if (_done > 1ULL) steps += _done - 1ULL; }")
            elif op in ("TEST_REG", "TEST_IMM"):
                lhs = f"(r{ins.dst} >> 8)" if (ins.hi_mask & 1) else f"r{ins.dst}"
                rhs = (f"(r{ins.src} >> 8)" if (ins.hi_mask & 2) else f"r{ins.src}") if op == "TEST_REG" else u64_hex(ins.imm)
                lines.append(f"    (void)({emit_alu_expr(4, w, lhs, rhs, False)});")
            elif op in ("TEST_MEM_REG", "TEST_MEM_IMM"):
                rhs = (f"(r{ins.src} >> 8)" if (ins.hi_mask & 2) else f"r{ins.src}") if op == "TEST_MEM_REG" else u64_hex(ins.imm)
                emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                lines.append(f"    (void)({emit_alu_expr(4, w, 'tmp', rhs, False)});")
            elif op in ("INC", "DEC"):
                if dead:
                    ut = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
                    s = "-" if op == "DEC" else "+"
                    lines.append("    " + emit_put_reg(ins.dst, w, f"({ut})(r{ins.dst} {s} 1u)"))
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, f"aot_incdec_f({1 if op == 'DEC' else 0}, {w}, r{ins.dst}, &fl)"))
            elif op == "INCDEC_MEM":
                lines.append(f"    ea = {emit_ea(ins)};")
                lines.append(f"    if (__builtin_expect(!aot_probe_write(st, ctx, ea, {w}), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT);")
                emit_read(w, "ea", "tmp", ins.off, idx)
                lines.append(f"    tmp2 = aot_incdec_f({1 if ins.sub else 0}, {w}, tmp, &fl);")
                emit_write(w, "ea", "tmp2", ins.off, ins.end, idx)
            elif op == "NOT":
                lines.append("    " + emit_put_reg(ins.dst, w, f"~r{ins.dst}"))
            elif op == "NEG":
                if dead:
                    ut = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
                    lines.append("    " + emit_put_reg(ins.dst, w, f"({ut})(0u - ({ut})r{ins.dst})"))
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, emit_alu_expr(5, w, "0ULL", f"r{ins.dst}", False)))
            elif op in ("SHIFT", "SHIFT_CL"):
                cnt_e = "(int)(r1 & 255u)" if op == "SHIFT_CL" else str(ins.imm & (63 if w == 8 else 31))
                if op == "SHIFT" and dead and w in (4, 8) and ins.sub in (4, 5, 7):
                    c = ins.imm & (63 if w == 8 else 31)
                    if c == 0:
                        if w == 4:
                            lines.append(f"    r{ins.dst} = (uint32_t)r{ins.dst};")
                    elif w == 8:
                        se = f"(r{ins.dst} << {c})" if ins.sub == 4 else (f"(r{ins.dst} >> {c})" if ins.sub == 5 else f"(uint64_t)((int64_t)r{ins.dst} >> {c})")
                        lines.append(f"    r{ins.dst} = {se};")
                    else:
                        se = f"((uint32_t)r{ins.dst} << {c})" if ins.sub == 4 else (f"((uint32_t)r{ins.dst} >> {c})" if ins.sub == 5 else f"(uint32_t)((int32_t)r{ins.dst} >> {c})")
                        lines.append(f"    r{ins.dst} = {se};")
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, f"aot_shift_f({ins.sub}, {w}, r{ins.dst}, {cnt_e}, &fl)"))
            elif op == "SHLD_SHRD":
                is_right = ins.sub & 1
                uses_cl = (ins.sub & 2) != 0
                cmask = 63 if w == 8 else 31
                cnt_e = f"(int)(r1 & {cmask}u)" if uses_cl else str(ins.imm & cmask)
                if ins.is_mem:
                    lines.append(f"    ea = {emit_ea(ins)};")
                    lines.append(f"    {{ int _cn = {cnt_e};")
                    lines.append(f"      if (_cn == 0) {{ if (__builtin_expect(!aot_read{w}(st, ctx, ea, &tmp), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); }}")
                    lines.append("      else {")
                    lines.append(f"          if (__builtin_expect(!aot_probe_write(st, ctx, ea, {w}), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT);")
                    lines.append(f"          if (__builtin_expect(!aot_read{w}(st, ctx, ea, &tmp), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT);")
                    lines.append(f"          tmp2 = aot_shld_shrd_f({is_right}, {w}, tmp, r{ins.src}, _cn, &fl);")
                    lines.append(f"          wr_st = aot_write{w}(st, ctx, ea, tmp2);")
                    lines.append(f"          if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
                    lines.append("      } }")
                else:
                    lines.append("    " + emit_put_reg(ins.dst, w, f"aot_shld_shrd_f({is_right}, {w}, r{ins.dst}, r{ins.src}, {cnt_e}, &fl)"))
            elif op == "IMUL_REG":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    rhs = "tmp"
                else:
                    rhs = f"r{ins.src}"
                lines.append("    " + emit_put_reg(ins.dst, w, f"aot_imul_f({w}, r{ins.dst}, {rhs}, &fl)"))
            elif op == "IMUL_IMM":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    lhs = "tmp"
                else:
                    lhs = f"r{ins.src}"
                lines.append("    " + emit_put_reg(ins.dst, w, f"aot_imul_f({w}, {lhs}, {u64_hex(ins.imm)}, &fl)"))
            elif op == "MULDIV":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    opv = "tmp"
                else:
                    opv = f"r{ins.src}"
                lines.append(f"    if (__builtin_expect(aot_muldiv({ins.sub}, {w}, &r0, &r2, {opv}, &fl), 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_DE);")
            elif op == "CMOV":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                if w == 4:
                    lines.append(f"    r{ins.dst} = aot_cond(fl, {ins.sub}) ? (uint64_t)(uint32_t)({sv}) : (uint64_t)(uint32_t)r{ins.dst};")
                else:
                    lines.append(f"    if (aot_cond(fl, {ins.sub})) {{ {emit_put_reg(ins.dst, w, sv)} }}")
            elif op == "SETCC":
                if ins.is_mem:
                    emit_write(1, emit_ea(ins), f"(uint64_t)(aot_cond(fl, {ins.sub}) ? 1u : 0u)", ins.off, ins.end, idx)
                else:
                    lines.append(f"    r{ins.dst} = (r{ins.dst} & ~0xffULL) | (uint64_t)(aot_cond(fl, {ins.sub}) ? 1u : 0u);")
            elif op == "BSWAP":
                if w == 8:
                    lines.append(f"    r{ins.dst} = __builtin_bswap64(r{ins.dst});")
                else:
                    lines.append(f"    r{ins.dst} = (uint64_t)__builtin_bswap32((uint32_t)r{ins.dst});")
            elif op == "SIGNEXT":
                if ins.sub == 0:
                    if w == 2: lines.append("    r0 = (r0 & ~0xffffULL) | (uint16_t)(int16_t)(int8_t)r0;")
                    elif w == 4: lines.append("    r0 = (uint64_t)(uint32_t)(int32_t)(int16_t)r0;")
                    else: lines.append("    r0 = (uint64_t)(int64_t)(int32_t)r0;")
                else:
                    if w == 2: lines.append("    r2 = (r2 & ~0xffffULL) | (uint16_t)(((int16_t)r0) >> 15);")
                    elif w == 4: lines.append("    r2 = (uint64_t)(uint32_t)(((int32_t)r0) >> 31);")
                    else: lines.append("    r2 = (uint64_t)(((int64_t)r0) >> 63);")
            elif op == "BSF_BSR":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                mask = "0xffffULL" if w == 2 else ("0xffffffffULL" if w == 4 else "~0ULL")
                lines.append(f"    tmp2 = ({sv}) & {mask};")
                lines.append("    if (tmp2 == 0) { fl |= RFL_ZF; } else { fl &= ~RFL_ZF;")
                bit_e = "(uint64_t)(63 - __builtin_clzll(tmp2))" if ins.sub else "(uint64_t)__builtin_ctzll(tmp2)"
                lines.append("        " + emit_put_reg(ins.dst, w, bit_e) + " }")
            elif op == "TZCNT_LZCNT":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                bits = w * 8
                mask = "0xffffULL" if w == 2 else ("0xffffffffULL" if w == 4 else "~0ULL")
                lines.append(f"    tmp2 = ({sv}) & {mask};")
                lines.append("    if (__builtin_expect(v3, 1)) {")
                cnt_e = f"(uint64_t)(__builtin_clzll(tmp2) - {64 - bits})" if ins.sub else "(uint64_t)__builtin_ctzll(tmp2)"
                lines.append(f"        uint64_t _c = (tmp2 == 0) ? {bits}ULL : {cnt_e};")
                lines.append("        " + emit_put_reg(ins.dst, w, "_c"))
                lines.append("        fl = (fl & ~RFL_ARITH) | (tmp2 == 0 ? RFL_CF : 0u) | (_c == 0 ? RFL_ZF : 0u);")
                lines.append("    } else {")
                bit_e = "(uint64_t)(63 - __builtin_clzll(tmp2))" if ins.sub else "(uint64_t)__builtin_ctzll(tmp2)"
                lines.append("        if (tmp2 == 0) { fl |= RFL_ZF; } else { fl &= ~RFL_ZF; " + emit_put_reg(ins.dst, w, bit_e) + " }")
                lines.append("    }")
            elif op == "POPCNT":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                mask = "0xffffULL" if w == 2 else ("0xffffffffULL" if w == 4 else "~0ULL")
                lines.append(f"    tmp2 = ({sv}) & {mask};")
                lines.append("    fl = (fl & ~RFL_ARITH) | (tmp2 == 0 ? RFL_ZF : 0u);")
                lines.append("    " + emit_put_reg(ins.dst, w, "(uint64_t)__builtin_popcountll(tmp2)"))
            elif op == "XCHG_REG":
                lines.append(f"    tmp = r{ins.dst}; tmp2 = r{ins.src};")
                lines.append("    " + emit_put_reg(ins.dst, w, "tmp2"))
                lines.append("    " + emit_put_reg(ins.src, w, "tmp"))
            elif op == "XCHG_MEM":
                lines.append(f"    ea = {emit_ea(ins)};")
                lines.append(f"    wr_st = aot_xchg_mem(st, ctx, ea, {w}, &r{ins.src});")
                lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
            elif op == "CMPXCHG":
                if ins.is_mem:
                    lines.append(f"    ea = {emit_ea(ins)};")
                    lines.append(f"    wr_st = aot_cmpxchg_mem(st, ctx, ea, {w}, &r0, r{ins.src}, &fl);")
                    lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
                else:
                    mask = {1: "0xffULL", 2: "0xffffULL", 4: "0xffffffffULL", 8: "~0ULL"}[w]
                    lines.append(f"    tmp = r{ins.dst} & {mask}; (void)({emit_alu_expr(7, w, 'r0', 'tmp', False)});")
                    lines.append(f"    if ((r0 & {mask}) == tmp) {{ {emit_put_reg(ins.dst, w, f'r{ins.src}')} }} else {{ {emit_put_reg(0, w, 'tmp')} }}")
            elif op == "XADD":
                if ins.is_mem:
                    lines.append(f"    ea = {emit_ea(ins)};")
                    lines.append(f"    wr_st = aot_xadd_mem(st, ctx, ea, {w}, &r{ins.src}, &fl);")
                    lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
                else:
                    lines.append(f"    tmp = r{ins.dst}; tmp2 = (uint64_t)({emit_alu_expr(0, w, f'r{ins.dst}', f'r{ins.src}', False)});")
                    lines.append("    " + emit_put_reg(ins.dst, w, "tmp2"))
                    if ins.dst != ins.src:
                        lines.append("    " + emit_put_reg(ins.src, w, "tmp"))
            elif op == "BT_REG":
                k = ins.sub & 7
                bits = w * 8
                idx_e = f"({ins.imm}u & {bits - 1}u)" if (ins.sub & 0x80) else f"((uint32_t)r{ins.src} & {bits - 1}u)"
                lines.append(f"    {{ uint32_t _b = {idx_e}; uint64_t _m = 1ULL << _b; fl = (fl & ~RFL_CF) | (uint32_t)((r{ins.dst} >> _b) & 1u);")
                if k == 5: lines.append("      " + emit_put_reg(ins.dst, w, f"r{ins.dst} | _m") + " }")
                elif k == 6: lines.append("      " + emit_put_reg(ins.dst, w, f"r{ins.dst} & ~_m") + " }")
                elif k == 7: lines.append("      " + emit_put_reg(ins.dst, w, f"r{ins.dst} ^ _m") + " }")
                else: lines.append("    }")
            elif op == "CRC32":
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                if w == 1: lines.append(f"    r{ins.dst} = (uint64_t)_mm_crc32_u8((uint32_t)r{ins.dst}, (uint8_t){sv});")
                elif w == 2: lines.append(f"    r{ins.dst} = (uint64_t)_mm_crc32_u16((uint32_t)r{ins.dst}, (uint16_t){sv});")
                elif w == 4: lines.append(f"    r{ins.dst} = (uint64_t)_mm_crc32_u32((uint32_t)r{ins.dst}, (uint32_t){sv});")
                else: lines.append(f"    r{ins.dst} = _mm_crc32_u64(r{ins.dst}, {sv});")
            elif op in ("SHA_OP", "AES_OP"):
                fn_h = "aot_sha_op" if op == "SHA_OP" else "aot_aes_op"
                if ins.is_mem:
                    lines.append(f"    ea = {emit_ea(ins)};")
                    lines.append(f"    {{ int _crc = {fn_h}(st, ctx, {ins.sub}, {ins.dst}, 0, {ins.imm & 255}u, ea, 1); if (__builtin_expect(_crc != AOT_CONT, 0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, _crc); }}")
                else:
                    lines.append(f"    (void){fn_h}(st, ctx, {ins.sub}, {ins.dst}, {ins.src}, {ins.imm & 255}u, 0ULL, 0);")
            elif op == "SSE_PTEST":
                lines.append("    { __m128i _a = aot_get_xmm(st, " + str(ins.dst) + "), _b;")
                emit_read_v128(ins, "_b", idx, aligned=True)
                lines.append("      fl = (fl & ~RFL_ARITH) | (_mm_testz_si128(_a, _b) ? RFL_ZF : 0u) | (_mm_testc_si128(_a, _b) ? RFL_CF : 0u); }")
            elif op == "SSE_SHIFT_IMM":
                s2, sub2 = ins.sub >> 3, ins.sub & 7
                imm = ins.imm & 255
                lines.append(f"    {{ __m128i _a = aot_get_xmm(st, {ins.dst}), _r;")
                if s2 == 0x73 and sub2 in (3, 7):
                    if imm >= 16:
                        lines.append("      _r = _mm_setzero_si128();")
                    else:
                        fn = "_mm_srli_si128" if sub2 == 3 else "_mm_slli_si128"
                        lines.append(f"      _r = {fn}(_a, {imm});")
                else:
                    fn = {(0x71, 2): "_mm_srli_epi16", (0x71, 4): "_mm_srai_epi16", (0x71, 6): "_mm_slli_epi16",
                          (0x72, 2): "_mm_srli_epi32", (0x72, 4): "_mm_srai_epi32", (0x72, 6): "_mm_slli_epi32",
                          (0x73, 2): "_mm_srli_epi64", (0x73, 6): "_mm_slli_epi64"}[(s2, sub2)]
                    lines.append(f"      _r = {fn}(_a, {imm});")
                lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _r); }}")
            elif op == "SSE_MOVX":
                nb = 8 if ins.sub in (0x20, 0x30, 0x23, 0x33, 0x25, 0x35) else (4 if ins.sub in (0x21, 0x31, 0x24, 0x34) else 2)
                lines.append("    { __m128i _s;")
                if ins.is_mem:
                    emit_read(nb, emit_ea(ins), "tmp", ins.off, idx)
                    lines.append("      _s = _mm_cvtsi64_si128((long long)tmp);")
                else:
                    lines.append(f"      _s = aot_get_xmm(st, {ins.src});")
                mxfn = {0x20: "_mm_cvtepi8_epi16", 0x21: "_mm_cvtepi8_epi32", 0x22: "_mm_cvtepi8_epi64",
                        0x23: "_mm_cvtepi16_epi32", 0x24: "_mm_cvtepi16_epi64", 0x25: "_mm_cvtepi32_epi64",
                        0x30: "_mm_cvtepu8_epi16", 0x31: "_mm_cvtepu8_epi32", 0x32: "_mm_cvtepu8_epi64",
                        0x33: "_mm_cvtepu16_epi32", 0x34: "_mm_cvtepu16_epi64", 0x35: "_mm_cvtepu32_epi64"}[ins.sub]
                lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, {mxfn}(_s)); }}")
            elif op == "SIMD_MOV":
                sk = ins.sub
                if sk in (0, 2):
                    if ins.is_mem:
                        lines.append("    { __m128i _v;")
                        emit_read_v128(ins, "_v", idx, aligned=(sk == 2))
                        lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _v); }}")
                    else:
                        lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, aot_get_xmm(st, {ins.src}));")
                elif sk in (1, 3):
                    if ins.is_mem:
                        lines.append(f"    ea = {emit_ea(ins)};")
                        if sk == 3:
                            lines.append(f"    if (__builtin_expect((ea & 15u) != 0, 0)) {{ st->fault_va=ea; st->fault_access=1; st->misaligned=1; EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_ALIGN); }}")
                        lines.append(f"    wr_st = aot_write16v(st, ctx, ea, aot_get_xmm(st, {ins.src}));")
                        lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
                    else:
                        lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, aot_get_xmm(st, {ins.src}));")
                elif sk in (4, 6):
                    if ins.is_mem:
                        emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                        lines.append(f"    st->xmm[{ins.dst}][0] = tmp; st->xmm[{ins.dst}][1] = 0ULL; st->xmm_dirty |= 1u;")
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = st->xmm[{ins.src}][0];" + (f" st->xmm[{ins.dst}][1] = 0ULL;" if sk == 4 else "") + " st->xmm_dirty |= 1u;")
                elif sk in (5, 7):
                    if ins.is_mem:
                        emit_write(8, emit_ea(ins), f"st->xmm[{ins.src}][0]", ins.off, ins.end, idx)
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = st->xmm[{ins.src}][0];" + (f" st->xmm[{ins.dst}][1] = 0ULL;" if sk == 5 else "") + " st->xmm_dirty |= 1u;")
                elif sk == 8:
                    if ins.is_mem:
                        emit_read(4, emit_ea(ins), "tmp", ins.off, idx)
                        lines.append(f"    st->xmm[{ins.dst}][0] = (uint32_t)tmp; st->xmm[{ins.dst}][1] = 0ULL; st->xmm_dirty |= 1u;")
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = (st->xmm[{ins.dst}][0] & 0xffffffff00000000ULL) | (uint32_t)st->xmm[{ins.src}][0]; st->xmm_dirty |= 1u;")
                elif sk == 9:
                    if ins.is_mem:
                        emit_write(4, emit_ea(ins), f"(uint32_t)st->xmm[{ins.src}][0]", ins.off, ins.end, idx)
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = (st->xmm[{ins.dst}][0] & 0xffffffff00000000ULL) | (uint32_t)st->xmm[{ins.src}][0]; st->xmm_dirty |= 1u;")
                elif sk == 10:
                    if ins.is_mem:
                        emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "tmp"
                    else:
                        sv = f"r{ins.src}" if w == 8 else f"(uint32_t)r{ins.src}"
                    lines.append(f"    st->xmm[{ins.dst}][0] = {sv}; st->xmm[{ins.dst}][1] = 0ULL; st->xmm_dirty |= 1u;")
                elif sk == 11:
                    if ins.is_mem:
                        emit_write(w, emit_ea(ins), f"st->xmm[{ins.src}][0]", ins.off, ins.end, idx)
                    else:
                        lines.append("    " + emit_put_reg(ins.dst, w, f"st->xmm[{ins.src}][0]"))
                elif sk in (13, 15):  # MOVLPS/HPS/LPD/HPD store
                    slot = 1 if sk == 15 else 0
                    emit_write(8, emit_ea(ins), f"st->xmm[{ins.src}][{slot}]", ins.off, ins.end, idx)
                elif sk == 12:  # MOVLPS/LPD mem load or MOVHLPS reg
                    if ins.is_mem:
                        emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                        lines.append(f"    st->xmm[{ins.dst}][0] = tmp; st->xmm_dirty |= 1u;")
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][0] = st->xmm[{ins.src}][1]; st->xmm_dirty |= 1u;")
                elif sk == 14:  # MOVHPS/HPD mem load or MOVLHPS reg
                    if ins.is_mem:
                        emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                        lines.append(f"    st->xmm[{ins.dst}][1] = tmp; st->xmm_dirty |= 1u;")
                    else:
                        lines.append(f"    st->xmm[{ins.dst}][1] = st->xmm[{ins.src}][0]; st->xmm_dirty |= 1u;")
            elif op == "SSE_UNARY":
                ufn = {0: "_mm_abs_epi8", 1: "_mm_abs_epi16", 2: "_mm_abs_epi32"}[ins.sub]
                lines.append("    { __m128i _s;")
                emit_read_v128(ins, "_s", idx, aligned=True)
                lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, {ufn}(_s)); }}")
            elif op == "SSE_ROUND":
                emit_mxcsr_guard(ins, idx)
                imm = ins.imm & 15
                if ins.sub == 0:  # ROUNDPS
                    lines.append("    { __m128i _s;")
                    emit_read_v128(ins, "_s", idx, aligned=True)
                    lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128(_mm_round_ps(_mm_castsi128_ps(_s), {imm}))); }}")
                elif ins.sub == 1:  # ROUNDPD
                    lines.append("    { __m128i _s;")
                    emit_read_v128(ins, "_s", idx, aligned=True)
                    lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_castpd_si128(_mm_round_pd(_mm_castsi128_pd(_s), {imm}))); }}")
                elif ins.sub == 2:  # ROUNDSS
                    if ins.is_mem:
                        emit_read(4, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "_mm_castsi128_ps(_mm_cvtsi32_si128((int)tmp))"
                    else:
                        sv = f"_mm_castsi128_ps(aot_get_xmm(st, {ins.src}))"
                    lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128(_mm_round_ss(_mm_castsi128_ps(aot_get_xmm(st, {ins.dst})), {sv}, {imm})));")
                else:  # ROUNDSD
                    if ins.is_mem:
                        emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "_mm_castsi128_pd(_mm_cvtsi64_si128((long long)tmp))"
                    else:
                        sv = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.src}))"
                    lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castpd_si128(_mm_round_sd(_mm_castsi128_pd(aot_get_xmm(st, {ins.dst})), {sv}, {imm})));")
            elif op == "SSE_PACKED_CVT":
                emit_mxcsr_guard(ins, idx)
                sk = ins.sub
                lines.append("    { __m128i _s;")
                if sk in (3, 5):  # 8B mem read (CVTPS2PD, CVTDQ2PD)
                    if ins.is_mem:
                        emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                        lines.append("      _s = _mm_cvtsi64_si128((long long)tmp);")
                    else:
                        lines.append(f"      _s = aot_get_xmm(st, {ins.src});")
                    expr = "_mm_castpd_si128(_mm_cvtps_pd(_mm_castsi128_ps(_s)))" if sk == 3 else "_mm_castpd_si128(_mm_cvtepi32_pd(_s))"
                else:
                    emit_read_v128(ins, "_s", idx, aligned=True)
                    expr = {
                        0: "_mm_castps_si128(_mm_cvtepi32_ps(_s))",
                        1: "_mm_cvtps_epi32(_mm_castsi128_ps(_s))",
                        2: "_mm_cvttps_epi32(_mm_castsi128_ps(_s))",
                        4: "_mm_castps_si128(_mm_cvtpd_ps(_mm_castsi128_pd(_s)))",
                        6: "_mm_cvtpd_epi32(_mm_castsi128_pd(_s))",
                        7: "_mm_cvttpd_epi32(_mm_castsi128_pd(_s))",
                    }[sk]
                lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, {expr}); }}")
            elif op == "SIMD_FP":
                emit_mxcsr_guard(ins, idx)
                is_pd = (ins.sub & 0x100) != 0
                fop = ins.sub & 0xFF
                lines.append("    { __m128i _b;")
                emit_read_v128(ins, "_b", idx, aligned=True)
                if is_pd:
                    if fop == 0x51:
                        lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_castpd_si128(_mm_sqrt_pd(_mm_castsi128_pd(_b)))); }}")
                    else:
                        fn = {0x58: "_mm_add_pd", 0x59: "_mm_mul_pd", 0x5C: "_mm_sub_pd", 0x5D: "_mm_min_pd", 0x5E: "_mm_div_pd", 0x5F: "_mm_max_pd"}[fop]
                        lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_castpd_si128({fn}(_mm_castsi128_pd(aot_get_xmm(st, {ins.dst})), _mm_castsi128_pd(_b)))); }}")
                else:
                    if fop == 0x51:
                        lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128(_mm_sqrt_ps(_mm_castsi128_ps(_b)))); }}")
                    else:
                        fn = {0x58: "_mm_add_ps", 0x59: "_mm_mul_ps", 0x5C: "_mm_sub_ps", 0x5D: "_mm_min_ps", 0x5E: "_mm_div_ps", 0x5F: "_mm_max_ps"}[fop]
                        lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128({fn}(_mm_castsi128_ps(aot_get_xmm(st, {ins.dst})), _mm_castsi128_ps(_b)))); }}")
            elif op == "SIMD_OP":
                intr = {
                    0: "_mm_and_si128", 1: "_mm_andnot_si128", 2: "_mm_or_si128", 3: "_mm_xor_si128",
                    4: "_mm_cmpeq_epi8", 5: "_mm_cmpeq_epi16", 6: "_mm_cmpeq_epi32",
                    8: "_mm_cmpgt_epi8", 9: "_mm_cmpgt_epi16", 10: "_mm_cmpgt_epi32",
                    12: "_mm_add_epi8", 13: "_mm_add_epi16", 14: "_mm_add_epi32", 15: "_mm_add_epi64",
                    16: "_mm_sub_epi8", 17: "_mm_sub_epi16", 18: "_mm_sub_epi32", 19: "_mm_sub_epi64",
                    20: "_mm_min_epu8", 21: "_mm_max_epu8", 22: "_mm_min_epi16", 23: "_mm_max_epi16",
                    24: "_mm_unpacklo_epi32", 25: "_mm_unpackhi_epi32", 26: "_mm_unpacklo_epi64", 27: "_mm_unpackhi_epi64",
                    28: "_mm_unpacklo_epi8", 29: "_mm_unpacklo_epi16", 30: "_mm_unpackhi_epi8", 31: "_mm_unpackhi_epi16",
                    32: "_mm_packs_epi16", 33: "_mm_packus_epi16", 34: "_mm_packs_epi32", 35: "_mm_mullo_epi16",
                    40: "_mm_shuffle_epi8", 41: "_mm_cmpeq_epi64", 42: "_mm_mullo_epi32", 43: "_mm_packus_epi32",
                    44: "_mm_min_epi8", 45: "_mm_min_epi32", 46: "_mm_min_epu16", 47: "_mm_min_epu32",
                    48: "_mm_max_epi8", 49: "_mm_max_epi32", 50: "_mm_max_epu16", 51: "_mm_max_epu32",
                }[ins.sub]
                lines.append(f"    {{ __m128i _a = aot_get_xmm(st, {ins.dst}), _b;")
                emit_read_v128(ins, "_b", idx, aligned=True)
                lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, {intr}(_a, _b)); }}")
            elif op == "SIMD_SHUF":
                lines.append("    { __m128i _s;")
                emit_read_v128(ins, "_s", idx, aligned=True)
                if ins.sub == 3:  # PALIGNR
                    imm = ins.imm & 255
                    if imm >= 32:
                        lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_setzero_si128()); }}")
                    else:
                        lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_alignr_epi8(aot_get_xmm(st, {ins.dst}), _s, {imm})); }}")
                elif ins.sub == 4:  # SHUFPS
                    lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps(aot_get_xmm(st, {ins.dst})), _mm_castsi128_ps(_s), {ins.imm & 255}))); }}")
                elif ins.sub == 5:  # SHUFPD
                    lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, _mm_castpd_si128(_mm_shuffle_pd(_mm_castsi128_pd(aot_get_xmm(st, {ins.dst})), _mm_castsi128_pd(_s), {ins.imm & 255}))); }}")
                else:
                    sfn = {0: "_mm_shuffle_epi32", 1: "_mm_shufflelo_epi16", 2: "_mm_shufflehi_epi16"}[ins.sub]
                    lines.append(f"      aot_set_xmm_sse(st, {ins.dst}, {sfn}(_s, {ins.imm & 255})); }}")
            elif op == "SCALAR_FP":
                emit_mxcsr_guard(ins, idx)
                is_f64 = ins.sub >= 16
                kind = ins.sub & 15
                if kind <= 6 or kind == 11:
                    if ins.is_mem:
                        emit_read(8 if is_f64 else 4, emit_ea(ins), "tmp", ins.off, idx)
                        b_vec = "_mm_castsi128_pd(_mm_cvtsi64_si128((long long)tmp))" if is_f64 else "_mm_castsi128_ps(_mm_cvtsi32_si128((int)tmp))"
                    else:
                        b_vec = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.src}))" if is_f64 else f"_mm_castsi128_ps(aot_get_xmm(st, {ins.src}))"
                    a_vec = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.dst}))" if is_f64 else f"_mm_castsi128_ps(aot_get_xmm(st, {ins.dst}))"
                    if is_f64:
                        if kind == 11:
                            lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castpd_si128(_mm_cmp_sd({a_vec}, {b_vec}, {ins.imm & 7})));")
                        else:
                            fn = ["_mm_add_sd", "_mm_sub_sd", "_mm_mul_sd", "_mm_div_sd", "_mm_sqrt_sd", "_mm_min_sd", "_mm_max_sd"][kind]
                            lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castpd_si128({fn}({a_vec}, {b_vec})));")
                    else:
                        if kind == 11:
                            lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128(_mm_cmp_ss({a_vec}, {b_vec}, {ins.imm & 7})));")
                        elif kind == 4:
                            lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128(_mm_move_ss({a_vec}, _mm_sqrt_ss({b_vec}))));")
                        else:
                            fn = ["_mm_add_ss", "_mm_sub_ss", "_mm_mul_ss", "_mm_div_ss", "", "_mm_min_ss", "_mm_max_ss"][kind]
                            lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128({fn}({a_vec}, {b_vec})));")
                elif kind == 7:
                    if ins.is_mem:
                        emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                        iv = "tmp"
                    else:
                        iv = f"r{ins.src}"
                    if is_f64:
                        a_vec = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.dst}))"
                        cfn = f"_mm_cvtsi64_sd({a_vec}, (long long){iv})" if w == 8 else f"_mm_cvtsi32_sd({a_vec}, (int)(uint32_t){iv})"
                        lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castpd_si128({cfn}));")
                    else:
                        a_vec = f"_mm_castsi128_ps(aot_get_xmm(st, {ins.dst}))"
                        cfn = f"_mm_cvtsi64_ss({a_vec}, (long long){iv})" if w == 8 else f"_mm_cvtsi32_ss({a_vec}, (int)(uint32_t){iv})"
                        lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128({cfn}));")
                elif kind in (8, 9):
                    trunc = (kind == 8)
                    if ins.is_mem:
                        emit_read(8 if is_f64 else 4, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "_mm_castsi128_pd(_mm_cvtsi64_si128((long long)tmp))" if is_f64 else "_mm_castsi128_ps(_mm_cvtsi32_si128((int)tmp))"
                    else:
                        sv = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.src}))" if is_f64 else f"_mm_castsi128_ps(aot_get_xmm(st, {ins.src}))"
                    if is_f64:
                        fn = ("_mm_cvttsd_si64" if w == 8 else "_mm_cvttsd_si32") if trunc else ("_mm_cvtsd_si64" if w == 8 else "_mm_cvtsd_si32")
                    else:
                        fn = ("_mm_cvttss_si64" if w == 8 else "_mm_cvttss_si32") if trunc else ("_mm_cvtss_si64" if w == 8 else "_mm_cvtss_si32")
                    res_e = f"(uint64_t){fn}({sv})" if w == 8 else f"(uint64_t)(uint32_t){fn}({sv})"
                    lines.append("    " + emit_put_reg(ins.dst, w, res_e))
                else:  # kind == 10: CVTSS2SD (f3 5a, is_f64=False) / CVTSD2SS (f2 5a, is_f64=True)
                    if is_f64:
                        if ins.is_mem:
                            emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                            sv = "_mm_castsi128_pd(_mm_cvtsi64_si128((long long)tmp))"
                        else:
                            sv = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.src}))"
                        lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castps_si128(_mm_cvtsd_ss(_mm_castsi128_ps(aot_get_xmm(st, {ins.dst})), {sv})));")
                    else:
                        if ins.is_mem:
                            emit_read(4, emit_ea(ins), "tmp", ins.off, idx)
                            sv = "_mm_castsi128_ps(_mm_cvtsi32_si128((int)tmp))"
                        else:
                            sv = f"_mm_castsi128_ps(aot_get_xmm(st, {ins.src}))"
                        lines.append(f"    aot_set_xmm_sse(st, {ins.dst}, _mm_castpd_si128(_mm_cvtss_sd(_mm_castsi128_pd(aot_get_xmm(st, {ins.dst})), {sv})));")
            elif op == "PMOVMSKB":
                me = {
                    0: f"_mm_movemask_epi8(aot_get_xmm(st, {ins.src}))",
                    1: f"_mm_movemask_ps(_mm_castsi128_ps(aot_get_xmm(st, {ins.src})))",
                    2: f"_mm_movemask_pd(_mm_castsi128_pd(aot_get_xmm(st, {ins.src})))",
                }[ins.sub]
                lines.append(f"    r{ins.dst} = (uint64_t)(uint32_t){me};")
            elif op in ("UCOMI", "VEX_UCOMI"):
                if op == "VEX_UCOMI":
                    emit_v3_guard(ins, idx)
                is_f64 = ins.sub < 2
                quiet = (ins.sub & 1) == 0
                if ins.is_mem:
                    emit_read(8 if is_f64 else 4, emit_ea(ins), "tmp", ins.off, idx)
                    b_bits = "tmp"
                else:
                    b_bits = f"st->xmm[{ins.src}][0]"
                if is_f64:
                    lines.append(f"    {{ double _fa, _fb; uint64_t _ba = st->xmm[{ins.dst}][0], _bb = {b_bits}; __builtin_memcpy(&_fa,&_ba,8); __builtin_memcpy(&_fb,&_bb,8); int _xm=0; aot_ucomi_f64(_fa,_fb,{1 if quiet else 0},&fl,&st->mxcsr,&_xm); if (__builtin_expect(_xm,0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK); }}")
                else:
                    lines.append(f"    {{ float _fa, _fb; uint32_t _ba = (uint32_t)st->xmm[{ins.dst}][0], _bb = (uint32_t){b_bits}; __builtin_memcpy(&_fa,&_ba,4); __builtin_memcpy(&_fb,&_bb,4); int _xm=0; aot_ucomi_f32(_fa,_fb,{1 if quiet else 0},&fl,&st->mxcsr,&_xm); if (__builtin_expect(_xm,0)) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK); }}")

            # ---------- VEX / AVX2 / BMI / FMA / F16C Emitters ----------
            elif op == "VEX_ZERO":
                emit_v3_guard(ins, idx)
                if ins.vex_l:
                    lines.append("    __builtin_memset(st->xmm, 0, sizeof(st->xmm)); __builtin_memset(st->ymmh, 0, sizeof(st->ymmh)); st->xmm_dirty |= 3u;")
                else:
                    lines.append("    __builtin_memset(st->ymmh, 0, sizeof(st->ymmh)); st->xmm_dirty |= 2u;")
            elif op in ("VEX_BMI", "VEX_BMI_NF"):
                emit_v3_guard(ins, idx)
                if ins.is_mem:
                    emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                    sv = "tmp"
                else:
                    sv = f"r{ins.src}"
                w64 = (w == 8)
                sk = ins.sub
                sbit = "63" if w64 else "31"
                ut = "uint64_t" if w64 else "uint32_t"
                st_t = "int64_t" if w64 else "int32_t"
                if sk == 0:  # ANDN
                    lines.append(f"    {{ {ut} _res = (~({ut})r{ins.vvvv}) & ({ut})({sv}); {emit_put_reg(ins.dst, w, '_res')} fl = (fl & ~RFL_ARITH) | (_res == 0 ? RFL_ZF : 0u) | ((_res >> {sbit}) ? RFL_SF : 0u); }}")
                elif sk in (1, 2, 3):  # BLSR/BLSMSK/BLSI
                    op_e = "(_a & (_a - 1u))" if sk == 1 else ("(_a ^ (_a - 1u))" if sk == 2 else "(_a & (0u - _a))")
                    cf_e = "(_a != 0 ? RFL_CF : 0u)" if sk == 3 else "(_a == 0 ? RFL_CF : 0u)"
                    lines.append(f"    {{ {ut} _a = ({ut})({sv}), _res = {op_e}; {emit_put_reg(ins.dst, w, '_res')} fl = (fl & ~RFL_ARITH) | {cf_e} | (_res == 0 ? RFL_ZF : 0u) | ((_res >> {sbit}) ? RFL_SF : 0u); }}")
                elif sk == 4:  # BEXTR
                    bfn = "_bextr_u64" if w64 else "_bextr_u32"
                    lines.append(f"    {{ {ut} _c = ({ut})r{ins.vvvv}, _res = {bfn}(({ut})({sv}), (unsigned)(_c & 0xffu), (unsigned)((_c >> 8) & 0xffu)); {emit_put_reg(ins.dst, w, '_res')} fl = (fl & ~RFL_ARITH) | (_res == 0 ? RFL_ZF : 0u); }}")
                elif sk == 5:  # BZHI
                    bfn = "_bzhi_u64" if w64 else "_bzhi_u32"
                    lim = 64 if w64 else 32
                    lines.append(f"    {{ unsigned _idx = (unsigned)(r{ins.vvvv} & 0xffu); {ut} _res = {bfn}(({ut})({sv}), _idx); {emit_put_reg(ins.dst, w, '_res')} fl = (fl & ~RFL_ARITH) | (_idx >= {lim}u ? RFL_CF : 0u) | (_res == 0 ? RFL_ZF : 0u) | ((_res >> {sbit}) ? RFL_SF : 0u); }}")
                elif sk == 6:  # MULX
                    if w64:
                        lines.append(f"    {{ __uint128_t _p = (__uint128_t)r2 * (__uint128_t)({sv}); r{ins.vvvv} = (uint64_t)_p; r{ins.dst} = (uint64_t)(_p >> 64); }}")
                    else:
                        lines.append(f"    {{ uint64_t _p = (uint64_t)(uint32_t)r2 * (uint64_t)(uint32_t)({sv}); r{ins.vvvv} = (uint32_t)_p; r{ins.dst} = (uint32_t)(_p >> 32); }}")
                elif sk in (7, 8):  # PEXT / PDEP
                    bfn = ("_pext_u64" if w64 else "_pext_u32") if sk == 7 else ("_pdep_u64" if w64 else "_pdep_u32")
                    lines.append("    " + emit_put_reg(ins.dst, w, f"{bfn}(({ut})r{ins.vvvv}, ({ut})({sv}))"))
                elif sk in (9, 10, 11):  # SHLX / SARX / SHRX
                    mask_c = 63 if w64 else 31
                    if sk == 9:
                        re_s = f"(({ut})({sv}) << (r{ins.vvvv} & {mask_c}u))"
                    elif sk == 10:
                        re_s = f"({ut})(({st_t})({ut})({sv}) >> (r{ins.vvvv} & {mask_c}u))"
                    else:
                        re_s = f"(({ut})({sv}) >> (r{ins.vvvv} & {mask_c}u))"
                    lines.append("    " + emit_put_reg(ins.dst, w, re_s))
                elif sk == 12:  # RORX
                    c = ins.imm & (63 if w64 else 31)
                    bits = 64 if w64 else 32
                    if c == 0:
                        lines.append("    " + emit_put_reg(ins.dst, w, f"({ut})({sv})"))
                    else:
                        lines.append(f"    {{ {ut} _a = ({ut})({sv}); {emit_put_reg(ins.dst, w, f'(_a >> {c}) | (_a << {bits - c})')} }}")
            elif op == "VEX_F16C":
                emit_v3_guard(ins, idx)
                emit_mxcsr_guard(ins, idx)
                is256 = ins.vex_l != 0
                if ins.sub == 0:  # VCVTPH2PS
                    lines.append("    { __m128i _h;")
                    if ins.is_mem:
                        if is256:
                            emit_read_v128(ins, "_h", idx, aligned=False)
                        else:
                            emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                            lines.append("      _h = _mm_cvtsi64_si128((long long)tmp);")
                    else:
                        lines.append(f"      _h = aot_get_xmm(st, {ins.src});")
                    if is256:
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_castps_si256(_mm256_cvtph_ps(_h))); }}")
                    else:
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128(_mm_cvtph_ps(_h))); }}")
                else:  # VCVTPS2PH
                    imm = ins.imm & 255
                    if is256:
                        lines.append(f"    {{ __m128i _h = _mm256_cvtps_ph(_mm256_castsi256_ps(aot_get_ymm(st, {ins.src})), {imm});")
                        if ins.is_mem:
                            lines.append(f"      wr_st = aot_write16v(st, ctx, {emit_ea(ins)}, _h);")
                            lines.append(f"      if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }} }}")
                        else:
                            lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _h); }}")
                    else:
                        lines.append(f"    {{ __m128i _h = _mm_cvtps_ph(_mm_castsi128_ps(aot_get_xmm(st, {ins.src})), {imm});")
                        if ins.is_mem:
                            lines.append("      tmp = (uint64_t)_mm_cvtsi128_si64(_h);")
                            emit_write(8, emit_ea(ins), "tmp", ins.off, ins.end, idx)
                            lines.append("    }")
                        else:
                            lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _h); }}")
            elif op == "VEX_FMA":
                emit_v3_guard(ins, idx)
                emit_mxcsr_guard(ins, idx)
                vop = ins.sub
                is_d = ins.vex_w != 0
                is256 = ins.vex_l != 0
                lo_n = vop & 0x0F
                scalar = (lo_n in (9, 0xB, 0xD, 0xF))
                order = 132 if vop <= 0x9F else (213 if vop <= 0xAF else 231)
                args_ord = "(_a, _c, _b)" if order == 132 else ("(_b, _a, _c)" if order == 213 else "(_b, _c, _a)")
                if scalar:
                    suf = "sd" if is_d else "ss"
                    vty = "__m128d" if is_d else "__m128"
                    cast_to = "_mm_castsi128_pd" if is_d else "_mm_castsi128_ps"
                    cast_fr = "_mm_castpd_si128" if is_d else "_mm_castps_si128"
                    mv_fn = "_mm_move_sd" if is_d else "_mm_move_ss"
                    base_fn = {9: "_mm_fmadd_", 0xB: "_mm_fmsub_", 0xD: "_mm_fnmadd_", 0xF: "_mm_fnmsub_"}[lo_n] + suf
                    lines.append(f"    {{ {vty} _a = {cast_to}(aot_get_xmm(st, {ins.dst})), _b = {cast_to}(aot_get_xmm(st, {ins.vvvv})), _c;")
                    if ins.is_mem:
                        emit_read(8 if is_d else 4, emit_ea(ins), "tmp", ins.off, idx)
                        lines.append(f"      _c = {cast_to}(" + ("_mm_cvtsi64_si128((long long)tmp)" if is_d else "_mm_cvtsi32_si128((int)tmp)") + ");")
                    else:
                        lines.append(f"      _c = {cast_to}(aot_get_xmm(st, {ins.src}));")
                    lines.append(f"      {vty} _r = {mv_fn}(_a, {base_fn}{args_ord}); aot_set_xmm_vex(st, {ins.dst}, {cast_fr}(_r)); }}")
                elif is256:
                    suf = "pd" if is_d else "ps"
                    vty = "__m256d" if is_d else "__m256"
                    cast_to = "_mm256_castsi256_pd" if is_d else "_mm256_castsi256_ps"
                    cast_fr = "_mm256_castpd_si256" if is_d else "_mm256_castps_si256"
                    base_fn = {6: "_mm256_fmaddsub_", 7: "_mm256_fmsubadd_", 8: "_mm256_fmadd_", 0xA: "_mm256_fmsub_", 0xC: "_mm256_fnmadd_", 0xE: "_mm256_fnmsub_"}[lo_n] + suf
                    lines.append(f"    {{ __m256i _ci; {vty} _a = {cast_to}(aot_get_ymm(st, {ins.dst})), _b = {cast_to}(aot_get_ymm(st, {ins.vvvv}));")
                    emit_read_v256(ins, "_ci", idx, aligned=False)
                    lines.append(f"      {vty} _c = {cast_to}(_ci); aot_set_ymm(st, {ins.dst}, {cast_fr}({base_fn}{args_ord})); }}")
                else:
                    suf = "pd" if is_d else "ps"
                    vty = "__m128d" if is_d else "__m128"
                    cast_to = "_mm_castsi128_pd" if is_d else "_mm_castsi128_ps"
                    cast_fr = "_mm_castpd_si128" if is_d else "_mm_castps_si128"
                    base_fn = {6: "_mm_fmaddsub_", 7: "_mm_fmsubadd_", 8: "_mm_fmadd_", 0xA: "_mm_fmsub_", 0xC: "_mm_fnmadd_", 0xE: "_mm_fnmsub_"}[lo_n] + suf
                    lines.append(f"    {{ __m128i _ci; {vty} _a = {cast_to}(aot_get_xmm(st, {ins.dst})), _b = {cast_to}(aot_get_xmm(st, {ins.vvvv}));")
                    emit_read_v128(ins, "_ci", idx, aligned=False)
                    lines.append(f"      {vty} _c = {cast_to}(_ci); aot_set_xmm_vex(st, {ins.dst}, {cast_fr}({base_fn}{args_ord})); }}")
            elif op == "VEX_MOV":
                emit_v3_guard(ins, idx)
                sk = ins.sub
                is256 = ins.vex_l != 0
                if sk in (0, 2):  # load 128/256
                    al = (sk == 2)
                    if is256:
                        lines.append("    { __m256i _v;")
                        emit_read_v256(ins, "_v", idx, aligned=al)
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, _v); }}")
                    else:
                        lines.append("    { __m128i _v;")
                        emit_read_v128(ins, "_v", idx, aligned=al)
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _v); }}")
                elif sk in (1, 3):  # store 128/256
                    al = (sk == 3)
                    if ins.is_mem:
                        lines.append(f"    ea = {emit_ea(ins)};")
                        if al:
                            am = 31 if is256 else 15
                            lines.append(f"    if (__builtin_expect((ea & {am}u) != 0, 0)) {{ st->fault_va=ea; st->fault_access=1; st->misaligned=1; EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_ALIGN); }}")
                        if is256:
                            lines.append(f"    wr_st = aot_write32v(st, ctx, ea, aot_get_ymm(st, {ins.src}));")
                        else:
                            lines.append(f"    wr_st = aot_write16v(st, ctx, ea, aot_get_xmm(st, {ins.src}));")
                        lines.append(f"    if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }}")
                    else:
                        if is256:
                            lines.append(f"    aot_set_ymm(st, {ins.dst}, aot_get_ymm(st, {ins.src}));")
                        else:
                            lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, aot_get_xmm(st, {ins.src}));")
                elif sk in (4, 5, 6, 7):  # VMOVSS/SD
                    is_d = sk >= 6
                    store = (sk & 1) != 0
                    if not store:
                        if ins.is_mem:
                            emit_read(8 if is_d else 4, emit_ea(ins), "tmp", ins.off, idx)
                            lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, " + ("_mm_cvtsi64_si128((long long)tmp)" if is_d else "_mm_cvtsi32_si128((int)tmp)") + ");")
                        else:
                            if is_d:
                                lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set_epi64x((long long)st->xmm[{ins.vvvv}][1], (long long)st->xmm[{ins.src}][0]));")
                            else:
                                lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128(_mm_move_ss(_mm_castsi128_ps(aot_get_xmm(st, {ins.vvvv})), _mm_castsi128_ps(aot_get_xmm(st, {ins.src})))));")
                    else:
                        if ins.is_mem:
                            emit_write(8 if is_d else 4, emit_ea(ins), f"st->xmm[{ins.src}][0]" if is_d else f"(uint32_t)st->xmm[{ins.src}][0]", ins.off, ins.end, idx)
                        else:
                            if is_d:
                                lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set_epi64x((long long)st->xmm[{ins.vvvv}][1], (long long)st->xmm[{ins.src}][0]));")
                            else:
                                lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128(_mm_move_ss(_mm_castsi128_ps(aot_get_xmm(st, {ins.vvvv})), _mm_castsi128_ps(aot_get_xmm(st, {ins.src})))));")
                elif sk == 8:  # VMOVQ ld (F3 7E)
                    if ins.is_mem:
                        emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "tmp"
                    else:
                        sv = f"st->xmm[{ins.src}][0]"
                    lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_cvtsi64_si128((long long){sv}));")
                elif sk == 9:  # VMOVQ st (66 D6)
                    if ins.is_mem:
                        emit_write(8, emit_ea(ins), f"st->xmm[{ins.src}][0]", ins.off, ins.end, idx)
                    else:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_cvtsi64_si128((long long)st->xmm[{ins.src}][0]));")
                elif sk == 10:  # VMOVD/Q gpr/m -> xmm
                    if ins.is_mem:
                        emit_read(w, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "tmp"
                    else:
                        sv = f"r{ins.src}" if w == 8 else f"(uint32_t)r{ins.src}"
                    lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_cvtsi64_si128((long long){sv}));")
                elif sk == 11:  # VMOVD/Q xmm -> gpr/m
                    if ins.is_mem:
                        emit_write(w, emit_ea(ins), f"st->xmm[{ins.src}][0]", ins.off, ins.end, idx)
                    else:
                        lines.append("    " + emit_put_reg(ins.dst, w, f"st->xmm[{ins.src}][0]"))
                elif sk == 12:  # VMOVDDUP
                    if is256:
                        lines.append("    { __m256i _v;")
                        emit_read_v256(ins, "_v", idx, aligned=False)
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_castpd_si256(_mm256_movedup_pd(_mm256_castsi256_pd(_v)))); }}")
                    else:
                        if ins.is_mem:
                            emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                            sv = "tmp"
                        else:
                            sv = f"st->xmm[{ins.src}][0]"
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set1_epi64x((long long){sv}));")
                elif sk in (13, 14):  # VMOVSLDUP / VMOVSHDUP
                    if is256:
                        fn = "_mm256_moveldup_ps" if sk == 13 else "_mm256_movehdup_ps"
                        lines.append("    { __m256i _v;")
                        emit_read_v256(ins, "_v", idx, aligned=False)
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_castps_si256({fn}(_mm256_castsi256_ps(_v)))); }}")
                    else:
                        fn = "_mm_moveldup_ps" if sk == 13 else "_mm_movehdup_ps"
                        lines.append("    { __m128i _v;")
                        emit_read_v128(ins, "_v", idx, aligned=False)
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128({fn}(_mm_castsi128_ps(_v)))); }}")
                elif sk in (16, 18):  # VMOVLPS/HPS store
                    slot = 1 if sk == 18 else 0
                    emit_write(8, emit_ea(ins), f"st->xmm[{ins.src}][{slot}]", ins.off, ins.end, idx)
                elif sk in (15, 17):  # VMOVLPS/HLPS (15) / VMOVHPS/LHPS (17)
                    if ins.is_mem:
                        emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                        if sk == 15:
                            lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set_epi64x((long long)st->xmm[{ins.vvvv}][1], (long long)tmp));")
                        else:
                            lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set_epi64x((long long)tmp, (long long)st->xmm[{ins.vvvv}][0]));")
                    else:
                        if sk == 15:
                            lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set_epi64x((long long)st->xmm[{ins.vvvv}][1], (long long)st->xmm[{ins.src}][1]));")
                        else:
                            lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set_epi64x((long long)st->xmm[{ins.src}][0], (long long)st->xmm[{ins.vvvv}][0]));")
            elif op == "VEX_MOVMSK":
                emit_v3_guard(ins, idx)
                if ins.vex_l:
                    e = {0: f"_mm256_movemask_epi8(aot_get_ymm(st, {ins.src}))",
                         1: f"_mm256_movemask_ps(_mm256_castsi256_ps(aot_get_ymm(st, {ins.src})))",
                         2: f"_mm256_movemask_pd(_mm256_castsi256_pd(aot_get_ymm(st, {ins.src})))"}[ins.sub]
                else:
                    e = {0: f"_mm_movemask_epi8(aot_get_xmm(st, {ins.src}))",
                         1: f"_mm_movemask_ps(_mm_castsi128_ps(aot_get_xmm(st, {ins.src})))",
                         2: f"_mm_movemask_pd(_mm_castsi128_pd(aot_get_xmm(st, {ins.src})))"}[ins.sub]
                lines.append(f"    r{ins.dst} = (uint64_t)(uint32_t){e};")
            elif op == "VEX_SCALAR_FP":
                emit_v3_guard(ins, idx)
                emit_mxcsr_guard(ins, idx)
                is_d = ins.vex_pp == 3
                if ins.is_mem:
                    emit_read(8 if is_d else 4, emit_ea(ins), "tmp", ins.off, idx)
                    b_v = "_mm_castsi128_pd(_mm_cvtsi64_si128((long long)tmp))" if is_d else "_mm_castsi128_ps(_mm_cvtsi32_si128((int)tmp))"
                else:
                    b_v = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.src}))" if is_d else f"_mm_castsi128_ps(aot_get_xmm(st, {ins.src}))"
                a_v = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.vvvv}))" if is_d else f"_mm_castsi128_ps(aot_get_xmm(st, {ins.vvvv}))"
                if is_d:
                    if ins.sub == 0xC2:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castpd_si128(_mm_cmp_sd({a_v}, {b_v}, {ins.imm & 31})));")
                    else:
                        fn = {0x51: "_mm_sqrt_sd", 0x58: "_mm_add_sd", 0x59: "_mm_mul_sd", 0x5C: "_mm_sub_sd", 0x5D: "_mm_min_sd", 0x5E: "_mm_div_sd", 0x5F: "_mm_max_sd"}[ins.sub]
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castpd_si128({fn}({a_v}, {b_v})));")
                else:
                    if ins.sub == 0xC2:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128(_mm_cmp_ss({a_v}, {b_v}, {ins.imm & 31})));")
                    elif ins.sub == 0x51:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128(_mm_move_ss({a_v}, _mm_sqrt_ss({b_v}))));")
                    else:
                        fn = {0x58: "_mm_add_ss", 0x59: "_mm_mul_ss", 0x5C: "_mm_sub_ss", 0x5D: "_mm_min_ss", 0x5E: "_mm_div_ss", 0x5F: "_mm_max_ss"}[ins.sub]
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128({fn}({a_v}, {b_v})));")
            elif op == "VEX_SCALAR_CVT":
                emit_v3_guard(ins, idx)
                emit_mxcsr_guard(ins, idx)
                is_d = ins.vex_pp == 3
                w64 = ins.vex_w != 0
                if ins.sub == 0x2A:
                    if ins.is_mem:
                        emit_read(8 if w64 else 4, emit_ea(ins), "tmp", ins.off, idx)
                        iv = "tmp"
                    else:
                        iv = f"r{ins.src}"
                    if is_d:
                        av = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.vvvv}))"
                        cfn = f"_mm_cvtsi64_sd({av}, (long long){iv})" if w64 else f"_mm_cvtsi32_sd({av}, (int)(uint32_t){iv})"
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castpd_si128({cfn}));")
                    else:
                        av = f"_mm_castsi128_ps(aot_get_xmm(st, {ins.vvvv}))"
                        cfn = f"_mm_cvtsi64_ss({av}, (long long){iv})" if w64 else f"_mm_cvtsi32_ss({av}, (int)(uint32_t){iv})"
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128({cfn}));")
                elif ins.sub in (0x2C, 0x2D):
                    trunc = ins.sub == 0x2C
                    if ins.is_mem:
                        emit_read(8 if is_d else 4, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "_mm_castsi128_pd(_mm_cvtsi64_si128((long long)tmp))" if is_d else "_mm_castsi128_ps(_mm_cvtsi32_si128((int)tmp))"
                    else:
                        sv = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.src}))" if is_d else f"_mm_castsi128_ps(aot_get_xmm(st, {ins.src}))"
                    if is_d:
                        fn = ("_mm_cvttsd_si64" if w64 else "_mm_cvttsd_si32") if trunc else ("_mm_cvtsd_si64" if w64 else "_mm_cvtsd_si32")
                    else:
                        fn = ("_mm_cvttss_si64" if w64 else "_mm_cvttss_si32") if trunc else ("_mm_cvtss_si64" if w64 else "_mm_cvtss_si32")
                    lines.append("    " + emit_put_reg(ins.dst, 8 if w64 else 4, f"(uint64_t){fn}({sv})"))
                else:  # 0x5A
                    if is_d:
                        if ins.is_mem:
                            emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                            sv = "_mm_castsi128_pd(_mm_cvtsi64_si128((long long)tmp))"
                        else:
                            sv = f"_mm_castsi128_pd(aot_get_xmm(st, {ins.src}))"
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128(_mm_cvtsd_ss(_mm_castsi128_ps(aot_get_xmm(st, {ins.vvvv})), {sv})));")
                    else:
                        if ins.is_mem:
                            emit_read(4, emit_ea(ins), "tmp", ins.off, idx)
                            sv = "_mm_castsi128_ps(_mm_cvtsi32_si128((int)tmp))"
                        else:
                            sv = f"_mm_castsi128_ps(aot_get_xmm(st, {ins.src}))"
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_castpd_si128(_mm_cvtss_sd(_mm_castsi128_pd(aot_get_xmm(st, {ins.vvvv})), {sv})));")
            elif op == "VEX_PACKED_CVT":
                emit_v3_guard(ins, idx)
                emit_mxcsr_guard(ins, idx)
                is256 = ins.vex_l != 0
                pp = ins.vex_pp
                if ins.sub == 0x5B:
                    if is256:
                        lines.append("    { __m256i _s;")
                        emit_read_v256(ins, "_s", idx, aligned=False)
                        expr = {0: "_mm256_castps_si256(_mm256_cvtepi32_ps(_s))",
                                1: "_mm256_cvtps_epi32(_mm256_castsi256_ps(_s))",
                                2: "_mm256_cvttps_epi32(_mm256_castsi256_ps(_s))"}[pp]
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, {expr}); }}")
                    else:
                        lines.append("    { __m128i _s;")
                        emit_read_v128(ins, "_s", idx, aligned=False)
                        expr = {0: "_mm_castps_si128(_mm_cvtepi32_ps(_s))",
                                1: "_mm_cvtps_epi32(_mm_castsi128_ps(_s))",
                                2: "_mm_cvttps_epi32(_mm_castsi128_ps(_s))"}[pp]
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, {expr}); }}")
                elif ins.sub == 0x5A and pp == 0:  # VCVTPS2PD
                    if is256:
                        lines.append("    { __m128i _s;")
                        emit_read_v128(ins, "_s", idx, aligned=False)
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_castpd_si256(_mm256_cvtps_pd(_mm_castsi128_ps(_s)))); }}")
                    else:
                        lines.append("    { __m128i _s;")
                        if ins.is_mem:
                            emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                            lines.append("      _s = _mm_cvtsi64_si128((long long)tmp);")
                        else:
                            lines.append(f"      _s = aot_get_xmm(st, {ins.src});")
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _mm_castpd_si128(_mm_cvtps_pd(_mm_castsi128_ps(_s)))); }}")
                elif ins.sub == 0x5A and pp == 1:  # VCVTPD2PS
                    if is256:
                        lines.append("    { __m256i _s;")
                        emit_read_v256(ins, "_s", idx, aligned=False)
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128(_mm256_cvtpd_ps(_mm256_castsi256_pd(_s)))); }}")
                    else:
                        lines.append("    { __m128i _s;")
                        emit_read_v128(ins, "_s", idx, aligned=False)
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128(_mm_cvtpd_ps(_mm_castsi128_pd(_s)))); }}")
                else:  # 0xE6
                    if pp == 2:  # VCVTDQ2PD
                        if is256:
                            lines.append("    { __m128i _s;")
                            emit_read_v128(ins, "_s", idx, aligned=False)
                            lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_castpd_si256(_mm256_cvtepi32_pd(_s))); }}")
                        else:
                            lines.append("    { __m128i _s;")
                            if ins.is_mem:
                                emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                                lines.append("      _s = _mm_cvtsi64_si128((long long)tmp);")
                            else:
                                lines.append(f"      _s = aot_get_xmm(st, {ins.src});")
                            lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _mm_castpd_si128(_mm_cvtepi32_pd(_s))); }}")
                    else:  # pp==3 VCVTPD2DQ, pp==1 VCVTTPD2DQ
                        if is256:
                            fn = "_mm256_cvtpd_epi32" if pp == 3 else "_mm256_cvttpd_epi32"
                            lines.append("    { __m256i _s;")
                            emit_read_v256(ins, "_s", idx, aligned=False)
                            lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, {fn}(_mm256_castsi256_pd(_s))); }}")
                        else:
                            fn = "_mm_cvtpd_epi32" if pp == 3 else "_mm_cvttpd_epi32"
                            lines.append("    { __m128i _s;")
                            emit_read_v128(ins, "_s", idx, aligned=False)
                            lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, {fn}(_mm_castsi128_pd(_s))); }}")
            elif op == "VEX_SHIFT_IMM":
                emit_v3_guard(ins, idx)
                s2, sub2 = ins.sub >> 3, ins.sub & 7
                imm = ins.imm & 255
                if ins.vex_l:
                    lines.append(f"    {{ __m256i _a = aot_get_ymm(st, {ins.src}), _r;")
                    if s2 == 0x73 and sub2 in (3, 7):
                        if imm >= 16:
                            lines.append("      _r = _mm256_setzero_si256();")
                        else:
                            fn = "_mm256_srli_si256" if sub2 == 3 else "_mm256_slli_si256"
                            lines.append(f"      _r = {fn}(_a, {imm});")
                    else:
                        fn = {(0x71, 2): "_mm256_srli_epi16", (0x71, 4): "_mm256_srai_epi16", (0x71, 6): "_mm256_slli_epi16",
                              (0x72, 2): "_mm256_srli_epi32", (0x72, 4): "_mm256_srai_epi32", (0x72, 6): "_mm256_slli_epi32",
                              (0x73, 2): "_mm256_srli_epi64", (0x73, 6): "_mm256_slli_epi64"}[(s2, sub2)]
                        lines.append(f"      _r = {fn}(_a, {imm});")
                    lines.append(f"      aot_set_ymm(st, {ins.dst}, _r); }}")
                else:
                    lines.append(f"    {{ __m128i _a = aot_get_xmm(st, {ins.src}), _r;")
                    if s2 == 0x73 and sub2 in (3, 7):
                        if imm >= 16:
                            lines.append("      _r = _mm_setzero_si128();")
                        else:
                            fn = "_mm_srli_si128" if sub2 == 3 else "_mm_slli_si128"
                            lines.append(f"      _r = {fn}(_a, {imm});")
                    else:
                        fn = {(0x71, 2): "_mm_srli_epi16", (0x71, 4): "_mm_srai_epi16", (0x71, 6): "_mm_slli_epi16",
                              (0x72, 2): "_mm_srli_epi32", (0x72, 4): "_mm_srai_epi32", (0x72, 6): "_mm_slli_epi32",
                              (0x73, 2): "_mm_srli_epi64", (0x73, 6): "_mm_slli_epi64"}[(s2, sub2)]
                        lines.append(f"      _r = {fn}(_a, {imm});")
                    lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _r); }}")
            elif op == "VEX_EXTINS":
                emit_v3_guard(ins, idx)
                vop = ins.sub
                imm = ins.imm & 255
                if vop == 0xC5:  # VPEXTRW reg, xmm, imm
                    lines.append(f"    r{ins.dst} = (uint64_t)(uint16_t)_mm_extract_epi16(aot_get_xmm(st, {ins.src}), {imm & 7});")
                elif vop == 0xC4:  # VPINSRW xmm, vvvv, r/m16, imm
                    if ins.is_mem:
                        emit_read(2, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "tmp"
                    else:
                        sv = f"r{ins.src}"
                    lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_insert_epi16(aot_get_xmm(st, {ins.vvvv}), (int)(uint16_t){sv}, {imm & 7}));")
                elif vop in (0x14, 0x15, 0x16):  # VPEXTRB/W/D/Q
                    if vop == 0x14:
                        ex = f"(uint64_t)(uint8_t)_mm_extract_epi8(aot_get_xmm(st, {ins.src}), {imm & 15})"
                        sz = 1
                    elif vop == 0x15:
                        ex = f"(uint64_t)(uint16_t)_mm_extract_epi16(aot_get_xmm(st, {ins.src}), {imm & 7})"
                        sz = 2
                    elif ins.vex_w:
                        ex = f"(uint64_t)_mm_extract_epi64(aot_get_xmm(st, {ins.src}), {imm & 1})"
                        sz = 8
                    else:
                        ex = f"(uint64_t)(uint32_t)_mm_extract_epi32(aot_get_xmm(st, {ins.src}), {imm & 3})"
                        sz = 4
                    if ins.is_mem:
                        emit_write(sz, emit_ea(ins), ex, ins.off, ins.end, idx)
                    else:
                        lines.append(f"    r{ins.dst} = {ex};")
                else:  # 0x20 VPINSRB / 0x22 VPINSRD/Q
                    sz = 1 if vop == 0x20 else (8 if ins.vex_w else 4)
                    if ins.is_mem:
                        emit_read(sz, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "tmp"
                    else:
                        sv = f"r{ins.src}"
                    if vop == 0x20:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_insert_epi8(aot_get_xmm(st, {ins.vvvv}), (int)(uint8_t){sv}, {imm & 15}));")
                    elif ins.vex_w:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_insert_epi64(aot_get_xmm(st, {ins.vvvv}), (long long){sv}, {imm & 1}));")
                    else:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_insert_epi32(aot_get_xmm(st, {ins.vvvv}), (int)(uint32_t){sv}, {imm & 3}));")
            elif op == "VEX_SHUF":
                emit_v3_guard(ins, idx)
                imm = ins.imm & 255
                if ins.vex_l:
                    lines.append("    { __m256i _b;")
                    emit_read_v256(ins, "_b", idx, aligned=False)
                    if ins.sub == 0x70:
                        fn = {1: "_mm256_shuffle_epi32", 2: "_mm256_shufflehi_epi16", 3: "_mm256_shufflelo_epi16"}[ins.vex_pp]
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, {fn}(_b, {imm})); }}")
                    elif ins.vex_pp == 0:
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps(aot_get_ymm(st, {ins.vvvv})), _mm256_castsi256_ps(_b), {imm}))); }}")
                    else:
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_castpd_si256(_mm256_shuffle_pd(_mm256_castsi256_pd(aot_get_ymm(st, {ins.vvvv})), _mm256_castsi256_pd(_b), {imm}))); }}")
                else:
                    lines.append("    { __m128i _b;")
                    emit_read_v128(ins, "_b", idx, aligned=False)
                    if ins.sub == 0x70:
                        fn = {1: "_mm_shuffle_epi32", 2: "_mm_shufflehi_epi16", 3: "_mm_shufflelo_epi16"}[ins.vex_pp]
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, {fn}(_b, {imm})); }}")
                    elif ins.vex_pp == 0:
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps(aot_get_xmm(st, {ins.vvvv})), _mm_castsi128_ps(_b), {imm}))); }}")
                    else:
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _mm_castpd_si128(_mm_shuffle_pd(_mm_castsi128_pd(aot_get_xmm(st, {ins.vvvv})), _mm_castsi128_pd(_b), {imm}))); }}")
            elif op == "VEX_OP_0F":
                emit_v3_guard(ins, idx)
                vop, pp, is256 = ins.sub, ins.vex_pp, ins.vex_l != 0
                is_fp_arith = (vop in (0x51, 0x52, 0x53, 0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F, 0xC2, 0x7C, 0x7D))
                if is_fp_arith:
                    emit_mxcsr_guard(ins, idx)
                is_vec_shift_cnt = (pp == 1 and vop in (0xD1, 0xD2, 0xD3, 0xE1, 0xE2, 0xF1, 0xF2, 0xF3))
                if is256:
                    lines.append(f"    {{ __m256i _a = aot_get_ymm(st, {ins.vvvv});")
                    if is_vec_shift_cnt:
                        lines.append("      __m128i _bc;")
                        emit_read_v128(ins, "_bc", idx, aligned=False)
                        sfn = {0xD1: "_mm256_srl_epi16", 0xD2: "_mm256_srl_epi32", 0xD3: "_mm256_srl_epi64",
                               0xE1: "_mm256_sra_epi16", 0xE2: "_mm256_sra_epi32",
                               0xF1: "_mm256_sll_epi16", 0xF2: "_mm256_sll_epi32", 0xF3: "_mm256_sll_epi64"}[vop]
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, {sfn}(_a, _bc)); }}")
                    else:
                        lines.append("      __m256i _b;")
                        emit_read_v256(ins, "_b", idx, aligned=False)
                        expr = _vex0f_expr(pp, vop, True, ins.imm & 31)
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, {expr}); }}")
                else:
                    lines.append(f"    {{ __m128i _a = aot_get_xmm(st, {ins.vvvv}), _b;")
                    emit_read_v128(ins, "_b", idx, aligned=False)
                    expr = _vex0f_expr(pp, vop, False, ins.imm & 31)
                    lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, {expr}); }}")
            elif op == "VEX_TEST":
                emit_v3_guard(ins, idx)
                if ins.vex_l:
                    lines.append(f"    {{ __m256i _a = aot_get_ymm(st, {ins.dst}), _b;")
                    emit_read_v256(ins, "_b", idx, aligned=False)
                    if ins.sub == 0x17:
                        tz, tc = "_mm256_testz_si256(_a, _b)", "_mm256_testc_si256(_a, _b)"
                    elif ins.sub == 0x0E:
                        tz, tc = "_mm256_testz_ps(_mm256_castsi256_ps(_a), _mm256_castsi256_ps(_b))", "_mm256_testc_ps(_mm256_castsi256_ps(_a), _mm256_castsi256_ps(_b))"
                    else:
                        tz, tc = "_mm256_testz_pd(_mm256_castsi256_pd(_a), _mm256_castsi256_pd(_b))", "_mm256_testc_pd(_mm256_castsi256_pd(_a), _mm256_castsi256_pd(_b))"
                    lines.append(f"      fl = (fl & ~RFL_ARITH) | ({tz} ? RFL_ZF : 0u) | ({tc} ? RFL_CF : 0u); }}")
                else:
                    lines.append(f"    {{ __m128i _a = aot_get_xmm(st, {ins.dst}), _b;")
                    emit_read_v128(ins, "_b", idx, aligned=False)
                    if ins.sub == 0x17:
                        tz, tc = "_mm_testz_si128(_a, _b)", "_mm_testc_si128(_a, _b)"
                    elif ins.sub == 0x0E:
                        tz, tc = "_mm_testz_ps(_mm_castsi128_ps(_a), _mm_castsi128_ps(_b))", "_mm_testc_ps(_mm_castsi128_ps(_a), _mm_castsi128_ps(_b))"
                    else:
                        tz, tc = "_mm_testz_pd(_mm_castsi128_pd(_a), _mm_castsi128_pd(_b))", "_mm_testc_pd(_mm_castsi128_pd(_a), _mm_castsi128_pd(_b))"
                    lines.append(f"      fl = (fl & ~RFL_ARITH) | ({tz} ? RFL_ZF : 0u) | ({tc} ? RFL_CF : 0u); }}")
            elif op == "VEX_BCAST":
                emit_v3_guard(ins, idx)
                vop, is256 = ins.sub, ins.vex_l != 0
                if vop in (0x1A, 0x5A):
                    lines.append("    { __m128i _v;")
                    emit_read_v128(ins, "_v", idx, aligned=False)
                    lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_broadcastsi128_si256(_v)); }}")
                elif vop in (0x18, 0x58):
                    if ins.is_mem:
                        emit_read(4, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "(int)(uint32_t)tmp"
                    else:
                        sv = f"(int)(uint32_t)st->xmm[{ins.src}][0]"
                    if is256:
                        lines.append(f"    aot_set_ymm(st, {ins.dst}, _mm256_set1_epi32({sv}));")
                    else:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set1_epi32({sv}));")
                elif vop in (0x19, 0x59):
                    if ins.is_mem:
                        emit_read(8, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "(long long)tmp"
                    else:
                        sv = f"(long long)st->xmm[{ins.src}][0]"
                    if is256:
                        lines.append(f"    aot_set_ymm(st, {ins.dst}, _mm256_set1_epi64x({sv}));")
                    else:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set1_epi64x({sv}));")
                elif vop == 0x78:
                    if ins.is_mem:
                        emit_read(1, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "(char)(uint8_t)tmp"
                    else:
                        sv = f"(char)(uint8_t)st->xmm[{ins.src}][0]"
                    if is256:
                        lines.append(f"    aot_set_ymm(st, {ins.dst}, _mm256_set1_epi8({sv}));")
                    else:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set1_epi8({sv}));")
                else:  # 0x79
                    if ins.is_mem:
                        emit_read(2, emit_ea(ins), "tmp", ins.off, idx)
                        sv = "(short)(uint16_t)tmp"
                    else:
                        sv = f"(short)(uint16_t)st->xmm[{ins.src}][0]"
                    if is256:
                        lines.append(f"    aot_set_ymm(st, {ins.dst}, _mm256_set1_epi16({sv}));")
                    else:
                        lines.append(f"    aot_set_xmm_vex(st, {ins.dst}, _mm_set1_epi16({sv}));")
            elif op == "VEX_MOVX":
                emit_v3_guard(ins, idx)
                vop, is256 = ins.sub, ins.vex_l != 0
                if is256:
                    nb = 16 if vop in (0x20, 0x30, 0x23, 0x33, 0x25, 0x35) else (8 if vop in (0x21, 0x31, 0x24, 0x34) else 4)
                else:
                    nb = 8 if vop in (0x20, 0x30, 0x23, 0x33, 0x25, 0x35) else (4 if vop in (0x21, 0x31, 0x24, 0x34) else 2)
                lines.append("    { __m128i _s;")
                if ins.is_mem:
                    if nb == 16:
                        emit_read_v128(ins, "_s", idx, aligned=False)
                    else:
                        emit_read(nb, emit_ea(ins), "tmp", ins.off, idx)
                        lines.append("      _s = _mm_cvtsi64_si128((long long)tmp);")
                else:
                    lines.append(f"      _s = aot_get_xmm(st, {ins.src});")
                pfx = "_mm256_" if is256 else "_mm_"
                suf = {0x20: "cvtepi8_epi16", 0x21: "cvtepi8_epi32", 0x22: "cvtepi8_epi64",
                       0x23: "cvtepi16_epi32", 0x24: "cvtepi16_epi64", 0x25: "cvtepi32_epi64",
                       0x30: "cvtepu8_epi16", 0x31: "cvtepu8_epi32", 0x32: "cvtepu8_epi64",
                       0x33: "cvtepu16_epi32", 0x34: "cvtepu16_epi64", 0x35: "cvtepu32_epi64"}[vop]
                if is256:
                    lines.append(f"      aot_set_ymm(st, {ins.dst}, {pfx}{suf}(_s)); }}")
                else:
                    lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, {pfx}{suf}(_s)); }}")
            elif op == "VEX_OP_38":
                emit_v3_guard(ins, idx)
                vop, is256, vw = ins.sub, ins.vex_l != 0, ins.vex_w != 0
                if is256:
                    lines.append(f"    {{ __m256i _a = aot_get_ymm(st, {ins.vvvv}), _b;")
                    emit_read_v256(ins, "_b", idx, aligned=False)
                    expr = _vex38_expr(vop, True, vw)
                    lines.append(f"      aot_set_ymm(st, {ins.dst}, {expr}); }}")
                else:
                    lines.append(f"    {{ __m128i _a = aot_get_xmm(st, {ins.vvvv}), _b;")
                    emit_read_v128(ins, "_b", idx, aligned=False)
                    expr = _vex38_expr(vop, False, vw)
                    lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, {expr}); }}")
            elif op == "VEX_OP_3A":
                emit_v3_guard(ins, idx)
                vop, is256, imm = ins.sub, ins.vex_l != 0, ins.imm & 255
                if vop in (0x08, 0x09, 0x0A, 0x0B):
                    emit_mxcsr_guard(ins, idx)
                if vop in (0x18, 0x38):  # VINSERTF128/I128
                    lines.append("    { __m128i _b;")
                    emit_read_v128(ins, "_b", idx, aligned=False)
                    lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_inserti128_si256(aot_get_ymm(st, {ins.vvvv}), _b, {imm & 1})); }}")
                elif vop in (0x19, 0x39):  # VEXTRACTF128/I128
                    lines.append(f"    {{ __m128i _v = _mm256_extracti128_si256(aot_get_ymm(st, {ins.src}), {imm & 1});")
                    if ins.is_mem:
                        lines.append(f"      wr_st = aot_write16v(st, ctx, {emit_ea(ins)}, _v);")
                        lines.append(f"      if (__builtin_expect(wr_st != 0, 0)) {{ if (wr_st == AOT_WR_FAULT) EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FAULT); EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SMC); }} }}")
                    else:
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, _v); }}")
                elif vop in (0x06, 0x46):  # VPERM2F128/I128
                    lines.append(f"    {{ __m256i _a = aot_get_ymm(st, {ins.vvvv}), _b;")
                    emit_read_v256(ins, "_b", idx, aligned=False)
                    lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_permute2x128_si256(_a, _b, {imm})); }}")
                elif vop in (0x00, 0x01):  # VPERMQ / VPERMPD
                    lines.append("    { __m256i _b;")
                    emit_read_v256(ins, "_b", idx, aligned=False)
                    lines.append(f"      aot_set_ymm(st, {ins.dst}, _mm256_permute4x64_epi64(_b, {imm})); }}")
                elif vop in (0x4A, 0x4B, 0x4C):  # VBLENDVPS/PD/PBLENDVB
                    mreg = (imm >> 4) & 15
                    if is256:
                        lines.append(f"    {{ __m256i _a = aot_get_ymm(st, {ins.vvvv}), _b, _m = aot_get_ymm(st, {mreg});")
                        emit_read_v256(ins, "_b", idx, aligned=False)
                        expr = {0x4A: "_mm256_castps_si256(_mm256_blendv_ps(_mm256_castsi256_ps(_a), _mm256_castsi256_ps(_b), _mm256_castsi256_ps(_m)))",
                                0x4B: "_mm256_castpd_si256(_mm256_blendv_pd(_mm256_castsi256_pd(_a), _mm256_castsi256_pd(_b), _mm256_castsi256_pd(_m)))",
                                0x4C: "_mm256_blendv_epi8(_a, _b, _m)"}[vop]
                        lines.append(f"      aot_set_ymm(st, {ins.dst}, {expr}); }}")
                    else:
                        lines.append(f"    {{ __m128i _a = aot_get_xmm(st, {ins.vvvv}), _b, _m = aot_get_xmm(st, {mreg});")
                        emit_read_v128(ins, "_b", idx, aligned=False)
                        expr = {0x4A: "_mm_castps_si128(_mm_blendv_ps(_mm_castsi128_ps(_a), _mm_castsi128_ps(_b), _mm_castsi128_ps(_m)))",
                                0x4B: "_mm_castpd_si128(_mm_blendv_pd(_mm_castsi128_pd(_a), _mm_castsi128_pd(_b), _mm_castsi128_pd(_m)))",
                                0x4C: "_mm_blendv_epi8(_a, _b, _m)"}[vop]
                        lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, {expr}); }}")
                elif is256:
                    lines.append(f"    {{ __m256i _a = aot_get_ymm(st, {ins.vvvv}), _b;")
                    emit_read_v256(ins, "_b", idx, aligned=False)
                    expr = _vex3a_expr(vop, True, imm)
                    lines.append(f"      aot_set_ymm(st, {ins.dst}, {expr}); }}")
                else:
                    lines.append(f"    {{ __m128i _a = aot_get_xmm(st, {ins.vvvv}), _b;")
                    emit_read_v128(ins, "_b", idx, aligned=False)
                    expr = _vex3a_expr(vop, False, imm)
                    lines.append(f"      aot_set_xmm_vex(st, {ins.dst}, {expr}); }}")

            # ---------- Control Flow (with Direct Intra-Module CALL & AOT_MUSTTAIL!) ----------
            elif op == "JMP":
                if ins.target in bb_idx_map:
                    lines.append(f"    steps += {idx + 1}u;")
                    if ins.target <= block[0].off:
                        lines.append(f"    if (__builtin_expect(steps >= max_steps, 0)) EXIT_AT(base_va + {u64_hex(ins.target)}, 0u, AOT_EXIT_BUDGET);")
                    lines.append(f"    goto L_{ins.target:x};")
                else:
                    emit_tail_jump(ins.target, idx + 1)
            elif op == "JCC":
                if has_fused:
                    fkind, prev, _ = fused_jcc[ins.off]
                    if fkind == "CMP":
                        if prev.op == "ALU_LOAD":
                            emit_read(prev.w, emit_ea(prev), "tmp", prev.off, idx - 1)
                            cond_e = emit_cmp_cond(ins.sub, prev.w, f"r{prev.dst}", "tmp")
                        elif prev.op in ("CMP_MEM_REG", "CMP_MEM_IMM"):
                            emit_read(prev.w, emit_ea(prev), "tmp", prev.off, idx - 1)
                            rhs = f"r{prev.src}" if prev.op == "CMP_MEM_REG" else u64_hex(prev.imm)
                            cond_e = emit_cmp_cond(ins.sub, prev.w, "tmp", rhs)
                        else:
                            rhs = f"r{prev.src}" if prev.op == "ALU_REG" else u64_hex(prev.imm)
                            cond_e = emit_cmp_cond(ins.sub, prev.w, f"r{prev.dst}", rhs)
                    else:
                        if prev.op in ("TEST_MEM_REG", "TEST_MEM_IMM"):
                            emit_read(prev.w, emit_ea(prev), "tmp", prev.off, idx - 1)
                            rhs = (f"(r{prev.src} >> 8)" if (prev.hi_mask & 2) else f"r{prev.src}") if prev.op == "TEST_MEM_REG" else u64_hex(prev.imm)
                            cond_e = emit_test_cond(ins.sub, prev.w, "tmp", rhs)
                        else:
                            lhs = f"(r{prev.dst} >> 8)" if (prev.hi_mask & 1) else f"r{prev.dst}"
                            rhs = (f"(r{prev.src} >> 8)" if (prev.hi_mask & 2) else f"r{prev.src}") if prev.op == "TEST_REG" else u64_hex(prev.imm)
                            cond_e = emit_test_cond(ins.sub, prev.w, lhs, rhs)
                else:
                    cond_e = f"aot_cond(fl, {ins.sub})"
                lines.append(f"    if ({cond_e}) {{")
                if ins.target in bb_idx_map:
                    lines.append(f"        steps += {idx + 1}u;")
                    if ins.target <= block[0].off:
                        lines.append(f"        if (__builtin_expect(steps >= max_steps, 0)) EXIT_AT(base_va + {u64_hex(ins.target)}, 0u, AOT_EXIT_BUDGET);")
                    lines.append(f"        goto L_{ins.target:x};")
                else:
                    emit_tail_jump(ins.target, idx + 1, "        ")
                lines.append("    }")
                if ins.end in bb_idx_map:
                    lines.append(f"    steps += {idx + 1}u;")
                    lines.append(f"    goto L_{ins.end:x};")
                else:
                    emit_tail_jump(ins.end, idx + 1)
            elif op == "CALL_REL":
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", f"(base_va + {u64_hex(ins.end)})", ins.off, ins.end, idx, "r4 = ea;", f"base_va + {u64_hex(ins.target)}")
                tinfo = mod_targets.get(ins.target)
                if tinfo is not None and ins.end in bb_idx_map:
                    tfn, teid, t_slo, t_shi = tinfo
                    ok_e = direct_ok_expr(t_slo, t_shi)
                    if ok_e is not None:
                        if tfn != fname:
                            extern_calls.add(tfn)
                        lines.append(f"    if (__builtin_expect(({ok_e}) && ctx->call_depth < AOT_MAX_CALL_DEPTH && steps + {idx + 1}u < max_steps, 1)) {{")
                        lines.append("        AOT_FLUSH_STATE();")
                        lines.append(f"        {{ uint64_t _d = steps + {idx + 1}u; st->steps_done += _d; st->budget -= _d; }}")
                        lines.append("        steps = 0;")
                        lines.append("        ctx->call_depth++;")
                        lines.append(f"        int _crc = {tfn}(st, ctx, base_va, {teid}u);")
                        lines.append("        ctx->call_depth--;")
                        lines.append(f"        if (__builtin_expect(_crc == AOT_CONT && st->rip == base_va + {u64_hex(ins.end)} && st->budget > st->poll_at && st->budget >= 512ULL, 1)) {{")
                        lines.append("            AOT_RELOAD_STATE();")
                        lines.append("            max_steps = st->budget - st->poll_at;")
                        lines.append(f"            goto L_{ins.end:x};")
                        lines.append("        }")
                        lines.append("        return _crc;")
                        lines.append("    }")
                lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.target)}, {idx + 1}u, AOT_CONT);")
            elif op == "CALL_IND":
                if ins.is_mem:
                    emit_read(8, emit_ea(ins), "tmp2", ins.off, idx)
                else:
                    lines.append(f"    tmp2 = r{ins.src};")
                lines.append("    ea = r4 - 8ULL;")
                emit_write(8, "ea", f"(base_va + {u64_hex(ins.end)})", ins.off, ins.end, idx, "r4 = ea;", "tmp2")
                if ins.end in bb_idx_map:
                    lines.append(f"    if (__builtin_expect(steps + {idx + 1}u < max_steps, 1)) {{")
                    lines.append("        AOT_FLUSH_STATE();")
                    lines.append(f"        {{ uint64_t _d = steps + {idx + 1}u; st->steps_done += _d; st->budget -= _d; }}")
                    lines.append("        steps = 0;")
                    lines.append("        int _crc = aot_call_ind_dispatch(st, ctx, tmp2, 0u);")
                    lines.append(f"        if (__builtin_expect(_crc == AOT_CONT && st->rip == base_va + {u64_hex(ins.end)} && st->budget > st->poll_at && st->budget >= 512ULL, 1)) {{")
                    lines.append("            AOT_RELOAD_STATE();")
                    lines.append("            max_steps = st->budget - st->poll_at;")
                    lines.append(f"            goto L_{ins.end:x};")
                    lines.append("        }")
                    lines.append("        return _crc;")
                    lines.append("    }")
                lines.append(f"    EXIT_AT(tmp2, {idx + 1}u, AOT_CONT);")
            elif op == "JMP_IND":
                if ins.is_mem:
                    emit_read(8, emit_ea(ins), "tmp2", ins.off, idx)
                else:
                    lines.append(f"    tmp2 = r{ins.src};")
                lines.append(f"    if (__builtin_expect(steps + {idx + 1}u < max_steps, 1)) {{")
                lines.append("        AOT_FLUSH_STATE();")
                lines.append(f"        {{ uint64_t _d = steps + {idx + 1}u; st->steps_done += _d; st->budget -= _d; }}")
                lines.append("        AOT_MUSTTAIL return aot_jmp_ind_dispatch(st, ctx, tmp2, 0u);")
                lines.append("    }")
                lines.append(f"    EXIT_AT(tmp2, {idx + 1}u, AOT_CONT);")
            elif op == "RET":
                emit_read(8, "r4", "tmp2", ins.off, idx)
                lines.append(f"    r4 += {8 + ins.imm}ULL;")
                lines.append(f"    EXIT_AT(tmp2, {idx + 1}u, AOT_CONT);")
            elif op == "SYSCALL":
                lines.append(f"    r1 = base_va + {u64_hex(ins.end)}; r11 = fl;")
                lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.end)}, {idx + 1}u, AOT_EXIT_SYSCALL);")
            else:
                lines.append(f"    EXIT_AT(base_va + {u64_hex(ins.off)}, {idx}u, AOT_EXIT_FALLBACK);")
                break
        else:
            last = block[-1]
            if last.op not in TERMINATORS:
                if last.end in bb_idx_map:
                    lines.append(f"    steps += {n_ins}u; goto L_{last.end:x};")
                else:
                    emit_tail_jump(last.end, n_ins)

    body_text = "\n".join(lines)
    used_regs = sorted({int(m) for m in re.findall(r"\br(1[0-5]|[0-9])\b", body_text)})
    written_regs = sorted({int(m) for grp in re.findall(r"(?:\b|&)r(1[0-5]|[0-9])\s*(?:=(?!=)|\+=|-=)|&r(1[0-5]|[0-9])\b", body_text) for m in grp if m})
    uses_fl = bool(re.search(r"\bfl\b", body_text))
    writes_fl = bool(re.search(r"&fl\b|\bfl\s*(?:=(?!=)|\|=|&=)", body_text))
    uses_fs = bool(re.search(r"\bfs\b", body_text))
    uses_gs = bool(re.search(r"\bgs\b", body_text))
    uses_v3 = bool(re.search(r"\bv3\b", body_text))
    uses_rgen = "rgen" in body_text
    uses_wgen = "wgen" in body_text
    uses_exit_off = "EXIT_OFF(" in body_text
    uses_max_steps = "max_steps" in body_text

    flush_parts = [f"st->r[{k}]=r{k};" for k in written_regs]
    if writes_fl:
        flush_parts.append("st->rflags=fl;")
    reload_parts = [f"r{k}=st->r[{k}];" for k in used_regs]
    if uses_fl:
        reload_parts.append("fl=st->rflags;")
    if uses_rgen:
        reload_parts.append("rgen=ctx->gen_shift;")
    if uses_wgen:
        reload_parts.append("wgen=ctx->write_gen_shift;")

    sec_pfx = f"{section_attr} " if section_attr else ""
    pro: List[str] = [
        f"{sec_pfx}int {fname}(AotState * __restrict st, AotCtx * __restrict ctx, uint64_t base_va, uint32_t entry_id) {{"
    ]
    if used_regs:
        pro.append("    uint64_t " + ",".join(f"r{k}=st->r[{k}]" for k in used_regs) + ";")
    if uses_fl:
        pro.append("    uint32_t fl = st->rflags;")
    if uses_fs:
        pro.append("    const uint64_t fs = st->fs;")
    if uses_gs:
        pro.append("    const uint64_t gs = st->gs;")
    if uses_v3:
        pro.append("    const uint32_t v3 = st->v3_active;")
    if uses_rgen:
        pro.append("    uint64_t rgen = ctx->gen_shift;")
    if uses_wgen:
        pro.append("    uint64_t wgen = ctx->write_gen_shift;")
    if uses_max_steps:
        pro.append("    uint64_t max_steps = st->budget - st->poll_at;")
    pro.append("    uint64_t steps = 0, tmp = 0, tmp2 = 0, ea = 0, exit_rip = 0;")
    pro.append("    uint32_t exit_off = 0;")
    pro.append("    int wr_st = 0, exit_rc = AOT_CONT;")
    pro.append("    (void)ctx; (void)tmp; (void)tmp2; (void)ea; (void)wr_st; (void)exit_off;")
    pro.append(f"#define AOT_FLUSH_STATE() do {{ {''.join(flush_parts)} }} while(0)")
    pro.append(f"#define AOT_RELOAD_STATE() do {{ {''.join(reload_parts)} }} while(0)")
    pro.append("#define EXIT_AT(nrip, extra, code) do { exit_rip=(nrip); steps+=(extra); exit_rc=(code); goto L_exit; } while(0)")
    pro.append("#define EXIT_OFF(off32, extra, code) do { exit_off=(uint32_t)(off32); steps+=(extra); exit_rc=(code); goto L_exit_off; } while(0)")
    if len(entry_id_map) == 1:
        only_off = next(iter(entry_id_map.keys()))
        pro.append(f"    (void)entry_id; goto L_{only_off:x};")
    else:
        pro.append("    switch (entry_id) {")
        for off, eid in entry_id_map.items():
            pro.append(f"        case {eid}u: goto L_{off:x};")
        pro.append("        default: return AOT_EXIT_FALLBACK;")
        pro.append("    }")

    epi: List[str] = []
    if uses_exit_off:
        epi.append("L_exit_off:")
        epi.append("    exit_rip = base_va + (uint64_t)exit_off;")
    epi.append("L_exit:")
    epi.append("    AOT_FLUSH_STATE();")
    epi.append("    st->rip=exit_rip; st->steps_done+=steps;")
    epi.append("    st->budget = (st->budget > steps) ? (st->budget - steps) : 0ULL;")
    epi.append("    return exit_rc;")
    epi.append("#undef EXIT_OFF")
    epi.append("#undef EXIT_AT")
    epi.append("#undef AOT_FLUSH_STATE")
    epi.append("#undef AOT_RELOAD_STATE")
    epi.append("}")
    entries_out = [(off, entry_id_map[off], lf.span_lo, lf.span_hi) for off in valid_entries]
    return ("\n".join(pro + lines + epi), entries_out, extern_calls)


def _vex0f_expr(pp: int, op: int, is256: bool, imm: int) -> str:
    p = "_mm256_" if is256 else "_mm_"
    st = "si256" if is256 else "si128"
    cps = f"{p}cast{st}_ps"
    cpd = f"{p}cast{st}_pd"
    fps = f"{p}castps_{st}"
    fpd = f"{p}castpd_{st}"
    if (pp in (0, 1) and op == 0x54) or (pp == 1 and op == 0xDB):
        return f"{p}and_{st}(_a, _b)"
    if (pp in (0, 1) and op == 0x55) or (pp == 1 and op == 0xDF):
        return f"{p}andnot_{st}(_a, _b)"
    if (pp in (0, 1) and op == 0x56) or (pp == 1 and op == 0xEB):
        return f"{p}or_{st}(_a, _b)"
    if (pp in (0, 1) and op == 0x57) or (pp == 1 and op == 0xEF):
        return f"{p}xor_{st}(_a, _b)"
    if pp == 0:
        if op == 0x51: return f"{fps}({p}sqrt_ps({cps}(_b)))"
        if op == 0x52: return f"{fps}({p}rsqrt_ps({cps}(_b)))"
        if op == 0x53: return f"{fps}({p}rcp_ps({cps}(_b)))"
        if op == 0xC2: return f"{fps}({p}cmp_ps({cps}(_a), {cps}(_b), {imm}))"
        m = {0x58: "add_ps", 0x59: "mul_ps", 0x5C: "sub_ps", 0x5D: "min_ps", 0x5E: "div_ps", 0x5F: "max_ps", 0x14: "unpacklo_ps", 0x15: "unpackhi_ps"}
        return f"{fps}({p}{m[op]}({cps}(_a), {cps}(_b)))"
    if pp == 3:
        m = {0x7C: "hadd_ps", 0x7D: "hsub_ps"}
        return f"{fps}({p}{m[op]}({cps}(_a), {cps}(_b)))"
    # pp == 1
    if op == 0x51: return f"{fpd}({p}sqrt_pd({cpd}(_b)))"
    if op == 0xC2: return f"{fpd}({p}cmp_pd({cpd}(_a), {cpd}(_b), {imm}))"
    if op in (0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F, 0x14, 0x15, 0x7C, 0x7D):
        m = {0x58: "add_pd", 0x59: "mul_pd", 0x5C: "sub_pd", 0x5D: "min_pd", 0x5E: "div_pd", 0x5F: "max_pd",
             0x14: "unpacklo_pd", 0x15: "unpackhi_pd", 0x7C: "hadd_pd", 0x7D: "hsub_pd"}
        return f"{fpd}({p}{m[op]}({cpd}(_a), {cpd}(_b)))"
    im = {
        0x60: "unpacklo_epi8", 0x61: "unpacklo_epi16", 0x62: "unpacklo_epi32", 0x6C: "unpacklo_epi64",
        0x68: "unpackhi_epi8", 0x69: "unpackhi_epi16", 0x6A: "unpackhi_epi32", 0x6D: "unpackhi_epi64",
        0x63: "packs_epi16", 0x67: "packus_epi16", 0x6B: "packs_epi32",
        0x64: "cmpgt_epi8", 0x65: "cmpgt_epi16", 0x66: "cmpgt_epi32",
        0x74: "cmpeq_epi8", 0x75: "cmpeq_epi16", 0x76: "cmpeq_epi32",
        0xD1: "srl_epi16", 0xD2: "srl_epi32", 0xD3: "srl_epi64",
        0xE1: "sra_epi16", 0xE2: "sra_epi32",
        0xF1: "sll_epi16", 0xF2: "sll_epi32", 0xF3: "sll_epi64",
        0xD4: "add_epi64", 0xFC: "add_epi8", 0xFD: "add_epi16", 0xFE: "add_epi32",
        0xDC: "adds_epu8", 0xDD: "adds_epu16", 0xEC: "adds_epi8", 0xED: "adds_epi16",
        0xD8: "subs_epu8", 0xD9: "subs_epu16", 0xE8: "subs_epi8", 0xE9: "subs_epi16",
        0xF8: "sub_epi8", 0xF9: "sub_epi16", 0xFA: "sub_epi32", 0xFB: "sub_epi64",
        0xD5: "mullo_epi16", 0xE4: "mulhi_epu16", 0xE5: "mulhi_epi16",
        0xF4: "mul_epu32", 0xF5: "madd_epi16", 0xF6: "sad_epu8",
        0xDA: "min_epu8", 0xDE: "max_epu8", 0xEA: "min_epi16", 0xEE: "max_epi16",
        0xE0: "avg_epu8", 0xE3: "avg_epu16",
    }
    return f"{p}{im[op]}(_a, _b)"


def _vex38_expr(op: int, is256: bool, vw: bool) -> str:
    p = "_mm256_" if is256 else "_mm_"
    st = "si256" if is256 else "si128"
    if op == 0x0C:
        return f"{p}castps_{st}({p}permutevar_ps({p}cast{st}_ps(_a), _b))"
    if op == 0x0D:
        return f"{p}castpd_{st}({p}permutevar_pd({p}cast{st}_pd(_a), _b))"
    if op == 0x16:
        return "_mm256_castps_si256(_mm256_permutevar8x32_ps(_mm256_castsi256_ps(_b), _a))"
    if op == 0x36:
        return "_mm256_permutevar8x32_epi32(_b, _a)"
    if op in (0x1C, 0x1D, 0x1E):
        m = {0x1C: "abs_epi8", 0x1D: "abs_epi16", 0x1E: "abs_epi32"}
        return f"{p}{m[op]}(_b)"
    if op == 0x45:
        return f"{p}{'srlv_epi64' if vw else 'srlv_epi32'}(_a, _b)"
    if op == 0x46:
        return f"{p}srav_epi32(_a, _b)"
    if op == 0x47:
        return f"{p}{'sllv_epi64' if vw else 'sllv_epi32'}(_a, _b)"
    if not is256 and op in (0xDB, 0xDC, 0xDD, 0xDE, 0xDF):
        if op == 0xDB: return "_mm_aesimc_si128(_b)"
        m = {0xDC: "_mm_aesenc_si128", 0xDD: "_mm_aesenclast_si128", 0xDE: "_mm_aesdec_si128", 0xDF: "_mm_aesdeclast_si128"}
        return f"{m[op]}(_a, _b)"
    m = {
        0x00: "shuffle_epi8", 0x01: "hadd_epi16", 0x02: "hadd_epi32", 0x03: "hadds_epi16",
        0x04: "maddubs_epi16", 0x05: "hsub_epi16", 0x06: "hsub_epi32", 0x07: "hsubs_epi16",
        0x08: "sign_epi8", 0x09: "sign_epi16", 0x0A: "sign_epi32", 0x0B: "mulhrs_epi16",
        0x28: "mul_epi32", 0x29: "cmpeq_epi64", 0x2B: "packus_epi32", 0x37: "cmpgt_epi64",
        0x38: "min_epi8", 0x39: "min_epi32", 0x3A: "min_epu16", 0x3B: "min_epu32",
        0x3C: "max_epi8", 0x3D: "max_epi32", 0x3E: "max_epu16", 0x3F: "max_epu32",
        0x40: "mullo_epi32",
    }
    return f"{p}{m[op]}(_a, _b)"


def _vex3a_expr(op: int, is256: bool, imm: int) -> str:
    p = "_mm256_" if is256 else "_mm_"
    st = "si256" if is256 else "si128"
    if op == 0x02: return f"{p}blend_epi32(_a, _b, {imm})"
    if op == 0x04: return f"{p}castps_{st}({p}permute_ps({p}cast{st}_ps(_b), {imm}))"
    if op == 0x05: return f"{p}castpd_{st}({p}permute_pd({p}cast{st}_pd(_b), {imm}))"
    if op == 0x08: return f"{p}castps_{st}({p}round_ps({p}cast{st}_ps(_b), {imm & 15}))"
    if op == 0x09: return f"{p}castpd_{st}({p}round_pd({p}cast{st}_pd(_b), {imm & 15}))"
    if op == 0x0A: return f"_mm_castps_si128(_mm_round_ss(_mm_castsi128_ps(_a), _mm_castsi128_ps(_b), {imm & 15}))"
    if op == 0x0B: return f"_mm_castpd_si128(_mm_round_sd(_mm_castsi128_pd(_a), _mm_castsi128_pd(_b), {imm & 15}))"
    if op == 0x0C: return f"{p}castps_{st}({p}blend_ps({p}cast{st}_ps(_a), {p}cast{st}_ps(_b), {imm}))"
    if op == 0x0D: return f"{p}castpd_{st}({p}blend_pd({p}cast{st}_pd(_a), {p}cast{st}_pd(_b), {imm}))"
    if op == 0x0E: return f"{p}blend_epi16(_a, _b, {imm})"
    if op == 0x0F:
        if imm >= 32:
            return f"{p}setzero_{st}()"
        return f"{p}alignr_epi8(_a, _b, {imm})"
    if op == 0x44:
        return f"_mm_clmulepi64_si128(_a, _b, {imm})"
    raise ValueError(f"unsupported vex3a op 0x{op:x}")


# ---------- Multi-Shard Build Pipeline (Clang 22 -O2 -> lld-link Win64 DLL) ----------

def win_to_wsl(p: Path) -> str:
    r = p.resolve()
    s = r.as_posix()
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def runtime_abi_version() -> int:
    text = RUNTIME_H.read_text(encoding="utf-8")
    m = re.search(r"#define\s+AOT_ABI_VERSION\s+(\d+)u?\b", text)
    if not m:
        raise RuntimeError(f"AOT_ABI_VERSION is missing from {RUNTIME_H}")
    return int(m.group(1))


@dataclass
class WindowsToolchain:
    """Resolved native Windows clang + lld-link toolchain (default DynJIT path)."""
    clang: Path
    lld_link: Path
    clang_version: str
    clang_sha256: str
    lld_version: str
    lld_sha256: str
    mode: str = "windows-native"


def _locate_windows_toolchain_bin(root: Path) -> Path:
    """Locate clang.exe/lld-link.exe inside a Windows LLVM bin directory or prefix."""
    if not root.is_dir():
        raise RuntimeError(
            f"windows toolchain directory not found at {root} (from --windows-toolchain / {WINDOWS_TOOLCHAIN_ENV}); "
            f"pass the LLVM {REQUIRED_LLVM_MAJOR} bin directory (contains clang.exe and lld-link.exe) or its prefix"
        )
    for bin_dir in (root, root / "bin"):
        if (bin_dir / "clang.exe").is_file() and (bin_dir / "lld-link.exe").is_file():
            return bin_dir
    raise RuntimeError(
        f"windows toolchain at {root} is missing clang.exe/lld-link.exe "
        f"(checked {root} and {root / 'bin'}); pass the LLVM {REQUIRED_LLVM_MAJOR} bin directory or prefix"
    )


def _resolve_windows_tool(
    tool: str, explicit: str, env_name: str, env: Mapping[str, str], which, toolchain_bin: Optional[Path] = None,
) -> Path:
    raw = (explicit or env.get(env_name, "")).strip()
    if raw:
        p = Path(raw)
        if not p.is_absolute():
            raise RuntimeError(f"{tool} path must be an absolute full path (got {raw!r} from --{tool} / {env_name})")
        if not p.is_file():
            raise RuntimeError(f"{tool} not found at {p} (from --{tool} / {env_name}); point it at the existing {tool}.exe")
        return p
    if toolchain_bin is not None:
        cand = toolchain_bin / f"{tool}.exe"
        if not cand.is_file():
            raise RuntimeError(f"{tool}.exe not found in windows toolchain {toolchain_bin}")
        return cand
    found = which(tool)
    if not found:
        raise RuntimeError(
            f"{tool} not found: pass --{tool} <full path> or --windows-toolchain <LLVM {REQUIRED_LLVM_MAJOR} dir>, "
            f"set {env_name} / {WINDOWS_TOOLCHAIN_ENV}, or add the LLVM bin directory to PATH. The default DynJIT "
            f"build uses the native Windows clang + lld-link toolchain and does not need WSL."
        )
    return Path(found)


def _probe_tool_version(exe: Path, tool: str, runner) -> str:
    try:
        proc = runner([str(exe), "--version"], capture_output=True, text=True, check=False)
    except OSError as exc:
        raise RuntimeError(f"failed to run {tool} at {exe}: {exc}") from exc
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode != 0:
        raise RuntimeError(f"{tool} at {exe} --version failed (exit {proc.returncode}): {(err or out)[-400:]}")
    line = next((ln.strip() for ln in out.splitlines() if ln.strip()), "")
    if not line:
        raise RuntimeError(f"{tool} at {exe} --version produced no version output")
    return line


def _require_llvm_major(tool: str, exe: Path, version_line: str, env_name: str) -> None:
    pattern = r"clang version (\d+)\." if tool == "clang" else r"\bLLD\s+(\d+)\."
    m = re.search(pattern, version_line)
    if not m:
        raise RuntimeError(f"unrecognized {tool} version output at {exe}: {version_line!r}")
    major = int(m.group(1))
    if major != REQUIRED_LLVM_MAJOR:
        raise RuntimeError(
            f"{tool} at {exe} reports {version_line!r} but LLVM {REQUIRED_LLVM_MAJOR} is required "
            f"(install LLVM {REQUIRED_LLVM_MAJOR}.x or set {env_name} to the matching {tool}.exe)"
        )


def resolve_windows_toolchain(
    clang: str = "",
    lld_link: str = "",
    windows_toolchain: str = "",
    env: Optional[Mapping[str, str]] = None,
    which=None,
    runner=None,
) -> WindowsToolchain:
    """Resolve the native Windows clang/lld-link from explicit paths, a toolchain directory or PATH."""
    env = os.environ if env is None else env
    which = shutil.which if which is None else which
    runner = subprocess.run if runner is None else runner
    toolchain_bin: Optional[Path] = None
    raw_toolchain = (windows_toolchain or env.get(WINDOWS_TOOLCHAIN_ENV, "")).strip()
    if raw_toolchain:
        toolchain_bin = _locate_windows_toolchain_bin(Path(raw_toolchain).expanduser().resolve())
    clang_path = _resolve_windows_tool("clang", clang, WINDOWS_CLANG_ENV, env, which, toolchain_bin).resolve()
    lld_path = _resolve_windows_tool("lld-link", lld_link, WINDOWS_LLD_ENV, env, which, toolchain_bin).resolve()
    clang_version = _probe_tool_version(clang_path, "clang", runner)
    lld_version = _probe_tool_version(lld_path, "lld-link", runner)
    _require_llvm_major("clang", clang_path, clang_version, WINDOWS_CLANG_ENV)
    _require_llvm_major("lld-link", lld_path, lld_version, WINDOWS_LLD_ENV)
    return WindowsToolchain(
        clang=clang_path,
        lld_link=lld_path,
        clang_version=clang_version,
        clang_sha256=sha256_file(clang_path),
        lld_version=lld_version,
        lld_sha256=sha256_file(lld_path),
    )


def make_toolchain_metadata(
    mode: str,
    clang_path,
    clang_version: str,
    clang_sha256: str,
    lld_path,
    lld_version: str,
    lld_sha256: str,
    opt_level: str,
    cold_opt_level: str,
) -> Dict[str, object]:
    """Build the verifiable toolchain identity recorded in the AOT sidecar."""
    identity: Dict[str, object] = {
        "mode": mode,
        "target": AOT_TARGET_TRIPLE,
        "compiler": {"name": "clang", "path": str(clang_path), "version": clang_version, "sha256": clang_sha256},
        "linker": {"name": "lld-link", "path": str(lld_path), "version": lld_version, "sha256": lld_sha256},
        "flags": {
            "common": AOT_COMPILE_FLAGS,
            "hot": opt_level,
            "cold": cold_opt_level,
            "link": list(AOT_LINK_FLAGS),
        },
    }
    identity["identitySha256"] = hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return identity


def windows_toolchain_metadata(tc: WindowsToolchain, opt_level: str, cold_opt_level: str) -> Dict[str, object]:
    return make_toolchain_metadata(
        tc.mode, tc.clang, tc.clang_version, tc.clang_sha256,
        tc.lld_link, tc.lld_version, tc.lld_sha256, opt_level, cold_opt_level,
    )


def _pe_section_rva_to_offset(raw: bytes, rva: int) -> Optional[int]:
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise ValueError("not a PE image (missing MZ header)")
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe + 24 > len(raw) or raw[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE image (missing PE signature)")
    nsect = struct.unpack_from("<H", raw, pe + 6)[0]
    opt_size = struct.unpack_from("<H", raw, pe + 20)[0]
    opt = pe + 24
    if opt + 2 > len(raw) or struct.unpack_from("<H", raw, opt)[0] != 0x20B:
        raise ValueError("not a PE32+ (x64) image")
    sect = opt + opt_size
    for i in range(nsect):
        off = sect + i * 40
        if off + 40 > len(raw):
            break
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", raw, off + 8)
        span = max(vsize, rawsize)
        if vaddr <= rva < vaddr + span:
            return rawptr + (rva - vaddr)
    return None


def pe_import_count(path: Path) -> int:
    """Count non-empty DLL import descriptors in a PE32+ image."""
    raw = path.read_bytes()
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise ValueError(f"{path}: not a PE image")
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe + 24 > len(raw) or raw[pe:pe + 4] != b"PE\0\0":
        raise ValueError(f"{path}: not a PE image")
    opt = pe + 24
    if opt + 112 + 16 > len(raw) or struct.unpack_from("<H", raw, opt)[0] != 0x20B:
        raise ValueError(f"{path}: not a PE32+ image")
    imp_rva, imp_size = struct.unpack_from("<II", raw, opt + 112 + 8)
    if imp_rva == 0 or imp_size == 0:
        return 0
    off = _pe_section_rva_to_offset(raw, imp_rva)
    if off is None:
        raise ValueError(f"{path}: import directory RVA 0x{imp_rva:x} is not mapped by any section")
    count = 0
    while off + 20 <= len(raw):
        if struct.unpack_from("<IIIII", raw, off) == (0, 0, 0, 0, 0):
            break
        count += 1
        off += 20
        if count > 4096:
            raise ValueError(f"{path}: import descriptor table is malformed")
    return count


def verify_no_dll_imports(path: Path) -> None:
    """Fail closed when the freestanding AOT DLL would import any host DLL."""
    count = pe_import_count(path)
    if count:
        raise RuntimeError(f"{path}: linked DLL has {count} DLL import descriptor(s); the freestanding AOT DLL must have no DLL imports")


def compile_dll_windows(
    work_dir: Path,
    hot_c_files: List[Path],
    cold_c_files: List[Path],
    out_dll: Path,
    jobs: int,
    opt_level: str = "-O2",
    cold_opt_level: str = "-Os -fno-unroll-loops",
    toolchain: Optional[WindowsToolchain] = None,
    runner=None,
) -> None:
    """Compile C17 hot (-O2 .text$h) and cold (-Os .text$z) shards with native Windows clang and link with lld-link."""
    if toolchain is None:
        raise RuntimeError("compile_dll_windows requires a resolved WindowsToolchain")
    runner = subprocess.run if runner is None else runner
    work_dir.mkdir(parents=True, exist_ok=True)
    hot_flags = shlex.split(AOT_COMPILE_FLAGS + " " + opt_level)
    cold_flags = shlex.split(AOT_COMPILE_FLAGS + " " + cold_opt_level)
    shards = [(f, hot_flags) for f in hot_c_files] + [(f, cold_flags) for f in cold_c_files]
    if not shards:
        raise RuntimeError("no C shards to compile")
    objs = {cfile: work_dir / (cfile.name + ".obj") for cfile, _ in shards}
    clang = str(toolchain.clang)
    max_workers = max(1, min(jobs, len(shards)))

    def compile_one(item):
        cfile, flags = item
        obj = objs[cfile]
        cmd = [clang, *flags, "-c", str(cfile), "-o", str(obj)]
        proc = runner(cmd, capture_output=True, text=True, check=False)
        return cfile, proc

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            results = list(pool.map(compile_one, shards))
    except OSError as exc:
        raise RuntimeError(f"failed to start Windows clang at {clang}: {exc}") from exc
    failures = []
    for cfile, proc in results:
        if proc.returncode != 0:
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            failures.append(f"{cfile.name} (exit {proc.returncode}):\n{out[-4000:]}")
        elif not objs[cfile].is_file():
            failures.append(f"{cfile.name}: clang reported success but {objs[cfile]} is missing")
    if failures:
        raise RuntimeError("Windows clang compilation failed:\n" + "\n".join(failures))

    out_dll.parent.mkdir(parents=True, exist_ok=True)
    link_cmd = [str(toolchain.lld_link), *AOT_LINK_FLAGS, f"/OUT:{out_dll}", *[str(objs[c]) for c, _ in shards]]
    try:
        proc = runner(link_cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise RuntimeError(f"failed to start lld-link at {toolchain.lld_link}: {exc}") from exc
    if proc.returncode != 0:
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        raise RuntimeError(f"lld-link failed (exit {proc.returncode}):\n{out[-4000:]}")
    if not out_dll.is_file():
        raise RuntimeError(f"lld-link reported success but {out_dll} is missing")
    verify_no_dll_imports(out_dll)


def _read_toolchain_env(path: Path) -> Dict[str, str]:
    data: Dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            data[key.strip()] = value.strip()
    return data


def _load_wsl_toolchain_identity(work_dir: Path, mode: str, opt_level: str, cold_opt_level: str) -> Dict[str, object]:
    path = work_dir / "toolchain.env"
    if not path.is_file():
        raise RuntimeError(f"WSL compiler did not report a toolchain identity ({path} is missing)")
    data = _read_toolchain_env(path)
    required = ("clang.path", "clang.version", "clang.sha256", "lld-link.path", "lld-link.version", "lld-link.sha256")
    missing = [key for key in required if not data.get(key)]
    if missing:
        raise RuntimeError(f"WSL toolchain identity is incomplete ({', '.join(missing)} missing from {path})")
    for key in ("clang.sha256", "lld-link.sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", data[key]):
            raise RuntimeError(f"WSL toolchain identity has a malformed {key} in {path}")
    return make_toolchain_metadata(
        mode, data["clang.path"], data["clang.version"], data["clang.sha256"],
        data["lld-link.path"], data["lld-link.version"], data["lld-link.sha256"],
        opt_level, cold_opt_level,
    )


def compile_dll_wsl(
    work_dir: Path,
    hot_c_files: List[Path],
    cold_c_files: List[Path],
    out_dll: Path,
    jobs: int,
    rootfs: str,
    opt_level: str = "-O2",
    cold_opt_level: str = "-Os -fno-unroll-loops",
    llvm_prefix: str = "",
) -> Dict[str, object]:
    """Compile C17 hot (-O2 .text$h) and cold (-Os .text$z) shards in parallel with Clang 22 and link Win64 DLL.

    Returns the verifiable build toolchain identity recorded in the adjacent manifest.
    """
    wsl_work = win_to_wsl(work_dir)
    hot_names = [f.name for f in hot_c_files]
    cold_names = [f.name for f in cold_c_files]
    all_objs = [n + ".obj" for n in hot_names] + [n + ".obj" for n in cold_names]
    lines = ['#!/usr/bin/env bash', 'set -euo pipefail', 'cd -- "$(dirname -- "$0")"']
    if llvm_prefix:
        # A private, unpacked Ubuntu prefix needs no mount, chroot or system packages.
        lines += [f'prefix={shlex.quote(llvm_prefix)}',
                  'bin="$prefix/usr/lib/llvm-22/bin"',
                  'export LD_LIBRARY_PATH="$prefix/usr/lib/x86_64-linux-gnu"',
                  'test -x "$bin/clang" && test -x "$bin/lld-link" || exit 1',
                  'export PATH="$bin:$PATH"']
    lines += ['clang --version | grep -E "clang version 22[.]" >/dev/null',
              'lld-link --version | grep -E "LLD 22[.]" >/dev/null']
    for names, options in ((hot_names, opt_level), (cold_names, cold_opt_level)):
        if names:
            flags = shlex.join(shlex.split(AOT_COMPILE_FLAGS + ' ' + options))
            lines.append(f'for f in {shlex.join(names)}; do echo "$f"; done | xargs -P {jobs} -I{{}} clang {flags} -c {{}} -o {{}}.obj')
    lines.append(f'lld-link {" ".join(AOT_LINK_FLAGS)} /OUT:chrix-aot.dll {" ".join(all_objs)}')
    lines += [
        'clang_real=$(readlink -f "$(command -v clang)")',
        'lld_real=$(readlink -f "$(command -v lld-link)")',
        'clang_version=$(clang --version | sed -n 1p)',
        'lld_version=$(lld-link --version | sed -n 1p)',
        'clang_sha256=$(sha256sum "$clang_real" | cut -d" " -f1)',
        'lld_sha256=$(sha256sum "$lld_real" | cut -d" " -f1)',
        '{',
        '  echo "clang.path=$clang_real"',
        '  echo "clang.version=$clang_version"',
        '  echo "clang.sha256=$clang_sha256"',
        '  echo "lld-link.path=$lld_real"',
        '  echo "lld-link.version=$lld_version"',
        '  echo "lld-link.sha256=$lld_sha256"',
        '} > toolchain.env',
    ]
    inner_sh = work_dir / "compile_inner.sh"
    inner_sh.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    stale = work_dir / "toolchain.env"
    if stale.exists():
        stale.unlink()
    if llvm_prefix:
        subprocess.run(['wsl', '--exec', 'bash', win_to_wsl(inner_sh)], check=True)
    else:
        outer_sh = work_dir / "compile_outer.sh"
        outer_sh.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f"r={shlex.quote(rootfs)}\n"
            'mkdir -p "$r/tmp/chrix-aot-build"\n'
            f'mount --bind {shlex.quote(wsl_work)} "$r/tmp/chrix-aot-build"\n'
            'exec chroot "$r" /usr/bin/env PATH=/usr/lib/llvm-22/bin:/usr/bin:/bin bash /tmp/chrix-aot-build/compile_inner.sh\n',
            encoding="utf-8", newline="\n",
        )
        subprocess.run(["wsl", "--", "sudo", "-n", "unshare", "--mount", "--propagation", "private", "bash", win_to_wsl(outer_sh)], check=True)
    built = work_dir / "chrix-aot.dll"
    if built.resolve() != out_dll.resolve():
        out_dll.parent.mkdir(parents=True, exist_ok=True)
        out_dll.write_bytes(built.read_bytes())
    return _load_wsl_toolchain_identity(
        work_dir, 'wsl-llvm-prefix' if llvm_prefix else 'wsl-rootfs', opt_level, cold_opt_level,
    )


def _is_always_hot_sym(name: str) -> bool:
    if name.startswith("_Z"):
        return False
    low = name.lower()
    return any(pat in low for pat in ALWAYS_HOT_SYMBOL_PATTERNS)


def _is_hot_libc_sym(name: str) -> bool:
    low = name.lower()
    return any(pat in low for pat in HOT_LIBC_SYMBOL_PATTERNS)


def checked_proof(path: Optional[Path], release: bool):
    """Load proof metadata when supplied, while keeping Z3 auxiliary.

    An explicit manifest is strict because it is part of the caller's
    reproducibility request. A release build without one remains valid and
    emits an unproven rule identity. Differential tests and oracle vectors are
    the enablement gate for that build.
    """
    default = ROOT / '.work/formal/proof-result.json'
    explicit = path is not None
    candidate = path or default
    if not candidate.is_file():
        if explicit:
            raise FileNotFoundError(f'missing proof manifest {candidate}')
        return None
    if __package__:
        from .formal.run import verify
    else:
        from formal.run import verify
    try:
        return verify(candidate)
    except Exception:
        if explicit:
            raise
        print(f'[aot] auxiliary proof unavailable: {candidate}', file=sys.stderr)
        return None


def proof_fields(proof):
    if not proof:
        return None
    rule_ids = proof.get('ruleIds')
    if not isinstance(rule_ids, list):
        rule_ids = [proof.get('ruleId')] if proof.get('ruleId') else []
    solver = proof.get('solver')
    solver_version = solver.get('version') if isinstance(solver, dict) else proof.get('solverVersion')
    return {
        'ruleId': proof.get('ruleId', 'chrix.dynjit.v2'),
        'ruleIds': [str(x) for x in rule_ids],
        'scope': proof.get('scope', 'dynjit-rule-set'),
        'manifestSha256': proof['manifestSha256'],
        'rulesSha256': proof.get('rulesSha256'),
        'solverVersion': solver_version,
        'runtimeVerified': bool(proof.get('runtimeVerified', False)),
    }


def build_identity(modules, dynjit_only, proof, features=0):
    rules_sha = hashlib.sha256(RULES_JSON.read_bytes()).hexdigest()
    identity = (json.dumps(modules, sort_keys=True) + ('|dynjit-v3' if dynjit_only else '') +
                hashlib.sha256(RUNTIME_H.read_bytes() + DYNJIT_H.read_bytes() + JITCACHE_H.read_bytes() + EXEC_HINTS_H.read_bytes()).hexdigest() +
                f'|rules-v2:{features}|rules-manifest:{rules_sha}')
    if proof:
        fields = proof_fields(proof)
        identity += '|proof-v2:' + fields['manifestSha256']
    return hashlib.sha256(identity.encode('utf-8')).hexdigest()[:16]


def select_toolchain_mode(args, env: Optional[Mapping[str, str]] = None) -> str:
    """Select the compiler backend for this invocation.

    Offline ELF AOT (``--elf``), explicit ``--rootfs`` / ``--llvm-prefix`` (CLI or env)
    and the formal ``--proof-manifest`` replay keep the WSL LLVM-22 path. The default
    DynJIT-only build uses the native Windows clang + lld-link toolchain; explicit
    ``--clang`` / ``--lld-link`` / ``--windows-toolchain`` paths force that native path.
    """
    env = os.environ if env is None else env
    if (getattr(args, "rootfs", "") or getattr(args, "llvm_prefix", None)
            or env.get("CHRIX_AOT_ROOTFS", "").strip()
            or env.get("CHRIX_AOT_LLVM_PREFIX", "").strip()):
        return "wsl"
    if not getattr(args, "dynjit_only", False):
        return "wsl"
    if (getattr(args, "clang", "") or getattr(args, "lld_link", "")
            or getattr(args, "windows_toolchain", "")):
        return "windows-native"
    if getattr(args, "proof_manifest", None):
        return "wsl"
    return "windows-native"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--elf", action="append", default=[], help="Input x86-64 ELF binary (repeatable; optional with --dynjit-only)")
    ap.add_argument("--dynjit-only", action="store_true", help="Build compact pure-DynJIT v3 runtime DLL with zero offline ELF pages")
    ap.add_argument('--architectural-steps', action='store_true', help='Use the shared REP interpreter for instruction metering')
    ap.add_argument("--hotpages", type=Path, help="Optional hot-page log with SHA-256 hex strings to filter large ELFs")
    ap.add_argument("--max-hot-pages", type=int, default=2500, help="Max hot pages to include from hotpages filter")
    ap.add_argument("--hot-tier-pages", type=int, default=600, help="Top N hottest pages placed in -O2 .text$h hot tier")
    ap.add_argument("--always-full", action="append", default=["libc.so.6", "ld-linux-x86-64.so.2", "libatomic.so.1.2.0"],
                    help="ELF basenames to always compile completely even when --hotpages is set")
    ap.add_argument("--hot-module", action="append", default=["dash", "grep", "mawk"],
                    help="Small ELF basenames whose functions default to the -O2 .text$h hot tier")
    ap.add_argument("--shards", type=int, default=20, help="Number of parallel C compilation shards")
    ap.add_argument("--jobs", type=int, default=12, help="Parallel Clang jobs")
    ap.add_argument("--opt", default="-O2", help="Clang optimization level for hot tier (-O2, -O3)")
    ap.add_argument("--cold-opt", default="-Os -fno-unroll-loops", help="Clang optimization flags for cold tier")
    ap.add_argument("--work", type=Path, required=True, help="Build scratch directory")
    ap.add_argument("--out", type=Path, required=True, help="Output chrix-aot.dll path")
    toolchain = ap.add_mutually_exclusive_group()
    toolchain.add_argument('--rootfs', default='', help='WSL LLVM-22 rootfs path for offline ELF AOT (CHRIX_AOT_ROOTFS or auto-detected)')
    toolchain.add_argument('--llvm-prefix', help='Unpacked Ubuntu LLVM 22 prefix in WSL for offline ELF AOT (CHRIX_AOT_LLVM_PREFIX), no chroot')
    ap.add_argument('--clang', default='', help='Full path to Windows clang.exe for the native DynJIT build (CHRIX_AOT_CLANG or PATH)')
    ap.add_argument('--lld-link', dest='lld_link', default='', help='Full path to Windows lld-link.exe for the native DynJIT build (CHRIX_AOT_LLD_LINK or PATH)')
    ap.add_argument('--windows-toolchain', dest='windows_toolchain', default='', help='Windows LLVM 22 toolchain directory (bin dir or prefix containing clang.exe/lld-link.exe) for the native DynJIT build (CHRIX_AOT_WINDOWS_TOOLCHAIN)')
    ap.add_argument('--no-proof', action='store_true', help='Skip Z3 proof discovery and verification (package builds)')
    ap.add_argument('--proof-manifest', type=Path, help='Replay formal/run.py result before code generation')
    ap.add_argument('--incdec-jcc', action='store_true', help='Opt in to x64.incdec-reg.jcc.dead.v1 (disabled by default, qualify with differential tests)')
    ap.add_argument('--alu-jcc', action='store_true', help='Opt in to x64.alu-reg.jcc.v1 (disabled by default, qualify with differential tests)')
    ap.add_argument('--single-page', action='store_true', help='Opt in to x64.memory.single-page.v1 (disabled by default, qualify with differential tests)')
    ap.add_argument('--rule-stats', action='store_true', help='Instrument executed rule hits and rejection reasons for differential tests')
    ap.add_argument('--release', action='store_true', help='Build the release-shaped DLL. Proof metadata is optional unless --proof-manifest is supplied')
    args = ap.parse_args()
    if not args.dynjit_only and not args.elf:
        ap.error("at least one --elf is required unless --dynjit-only is specified")
    if args.no_proof and args.proof_manifest is not None:
        ap.error("--no-proof cannot be combined with --proof-manifest")
    if args.dynjit_only:
        args.elf = []
    mode = select_toolchain_mode(args)
    if mode == "wsl" and (args.clang or args.lld_link or args.windows_toolchain) and (args.rootfs or args.llvm_prefix or not args.dynjit_only):
        ap.error("--clang/--lld-link/--windows-toolchain select the native Windows toolchain and cannot be combined with --rootfs, --llvm-prefix or --elf")
    proof = None
    if not args.no_proof and (mode != "windows-native" or args.proof_manifest is not None):
        try:
            # --release selects the release layout and compiler flags. Z3 metadata is
            # auxiliary, so only an explicitly supplied manifest is strict. The native
            # Windows package build never discovers or replays a proof manifest.
            proof = checked_proof(args.proof_manifest, False)
        except Exception as exc:
            print(f'[aot] proof check failed: {exc}', file=sys.stderr)
            return 1
    print('[aot] arithmetic proof:', proof['manifestSha256'] if proof else 'no auxiliary proof metadata')
    toolchain = None
    llvm_prefix = ''
    rootfs = ''
    if mode == "windows-native":
        try:
            toolchain = resolve_windows_toolchain(args.clang, args.lld_link, args.windows_toolchain)
        except RuntimeError as exc:
            print(f"[aot] {exc}", file=sys.stderr)
            return 1
        print(
            f"[aot] toolchain windows-native: clang {toolchain.clang_version!r} sha256={toolchain.clang_sha256[:16]}...; "
            f"lld-link {toolchain.lld_version!r} sha256={toolchain.lld_sha256[:16]}...",
            flush=True,
        )
    else:
        llvm_prefix = '' if args.rootfs else (args.llvm_prefix or os.environ.get('CHRIX_AOT_LLVM_PREFIX', ''))
        if llvm_prefix and not llvm_prefix.startswith('/'):
            ap.error('--llvm-prefix must be an absolute WSL path')
        try:
            rootfs = '' if llvm_prefix else resolve_wsl_rootfs(args.rootfs)
        except RuntimeError as exc:
            print(f"[aot] {exc}", file=sys.stderr)
            return 1

    t0 = time.monotonic()
    hot_set: Optional[Set[str]] = None
    hot_tier_set: Set[str] = set()
    hot_weights: Dict[str, int] = {}
    if args.hotpages:
        hot_list: List[str] = []
        txt = args.hotpages.read_text(encoding="utf-8", errors="replace")
        for line in txt.splitlines():
            if line.startswith("[x64-hotpage] "):
                parts = line.split()
                if len(parts) >= 2 and len(parts[1]) == 64:
                    sha_hex = parts[1].lower()
                    w_val = int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else max(1, 100000 - len(hot_list))
                    hot_weights[sha_hex] = max(hot_weights.get(sha_hex, 0), w_val)
                    hot_list.append(sha_hex)
        hot_set = set(hot_list[: args.max_hot_pages])
        hot_tier_set = set(hot_list[: args.hot_tier_pages])
        print(f"[aot] loaded {len(hot_set)} hot-page SHA-256 filters ({len(hot_tier_set)} in -O2 .text$h tier) from {args.hotpages}", flush=True)

    args.work.mkdir(parents=True, exist_ok=True)
    for header in (RUNTIME_H, DYNJIT_H, JITCACHE_H, EXEC_HINTS_H):
        source = header.read_bytes()
        if proof and hashlib.sha256(source).hexdigest() != proof['sourceSha256'].get('tools/aot/' + header.name):
            raise RuntimeError(f'{header.name} changed after proof replay')
        (args.work / header.name).write_bytes(source)

    all_pages: List[Tuple[bytes, int, int]] = []
    page_entries: List[List[Tuple[int, int, int, int, str]]] = []
    seen_sha: Set[bytes] = set()
    hot_func_codes: List[Tuple[int, str, str, Set[str]]] = []   # (weight, fname, C code, extern_calls)
    cold_func_codes: List[Tuple[int, str, str, Set[str]]] = []  # (weight, fname, C code, extern_calls)
    mod_summaries = []
    hot_mods = set(args.hot_module)

    fn_counter = 0
    for mod_id, elf_str in enumerate(args.elf):
        elf_path = Path(elf_str).resolve()
        min_va, segs, pages, funcs, ro_segs, exec_ranges = parse_elf(elf_path)
        full_mode = (hot_set is None) or (elf_path.name in args.always_full)

        selected_pages: List[int] = []
        page_sha: Dict[int, bytes] = {}
        for p_va in sorted(pages.keys()):
            dig = hashlib.sha256(pages[p_va]).digest()
            page_sha[p_va] = dig
            if full_mode or dig.hex() in hot_set:
                selected_pages.append(p_va)

        orig_sel = set(selected_pages)
        sel_set = set(selected_pages)
        cand_funcs: List[ElfFunc] = []
        sym_extra_names: Set[str] = set()
        for f in funcs:
            p_lo = f.start & ~4095
            p_hi = (f.end - 1) & ~4095
            hot_hit = full_mode or any(p in orig_sel for p in range(p_lo, p_hi + 1, 4096))
            if not hot_hit and _is_always_hot_sym(f.name):
                hot_hit = True
                sym_extra_names.add(f.name)
            if hot_hit:
                cand_funcs.append(f)

        # Split oversized candidate functions (> 2048 bytes) strictly at instruction boundaries,
        # then retain only chunks overlapping hot pages (or always-hot XFP4 crypto/zlib symbols)
        # so giant functions never drag dozens of cold neighbor pages into the DLL.
        split_cands = split_oversized_funcs(cand_funcs, pages, 2048)
        selected_funcs: List[ElfFunc] = []
        sym_extra = len(sym_extra_names)
        for f in split_cands:
            p_lo = f.start & ~4095
            p_hi = (f.end - 1) & ~4095
            base_name = f.name.rsplit("_p", 1)[0] if ("_p" in f.name and f.name.rsplit("_p", 1)[1].isdigit()) else f.name
            if full_mode or base_name in sym_extra_names or any(p in orig_sel for p in range(p_lo, p_hi + 1, 4096)):
                selected_funcs.append(f)
                for p in range(p_lo, p_hi + 1, 4096):
                    if p in pages:
                        sel_set.add(p)

        mod_page_to_gidx: Dict[int, int] = {}
        for p_va in sorted(sel_set):
            dig = page_sha[p_va]
            if dig in seen_sha:
                continue
            seen_sha.add(dig)
            gidx = len(all_pages)
            mod_page_to_gidx[p_va] = gidx
            all_pages.append((dig, mod_id, p_va))
            page_entries.append([])

        # Pass 1: Pre-lift all functions in this module & collect cross-function targets
        ext_targets: Set[int] = set()
        pre_funcs: List[Tuple[PreLiftedFunc, bool, int]] = []
        is_hot_mod = (elf_path.name in hot_mods) or (hot_set is None)
        is_libc = (elf_path.name == "libc.so.6")
        for f in selected_funcs:
            lf = prelift_function(fn_counter, mod_id, f.start, f.end, pages, mod_page_to_gidx, ext_targets, ro_segs, exec_ranges,
                                  architectural_steps=args.architectural_steps)
            if lf is None:
                continue
            fn_counter += 1
            p_lo = f.start & ~4095
            p_hi = (f.end - 1) & ~4095
            max_w = 0
            in_hot_tier = is_hot_mod
            base_name = f.name.rsplit("_p", 1)[0] if ("_p" in f.name and f.name.rsplit("_p", 1)[1].isdigit()) else f.name
            if base_name in sym_extra_names or _is_always_hot_sym(base_name) or (is_libc and _is_hot_libc_sym(base_name)):
                in_hot_tier = True
                max_w = max(max_w, 50_000_000)
            for p in range(p_lo, p_hi + 1, 4096):
                dig = page_sha.get(p)
                if dig is not None:
                    hx = dig.hex()
                    w_p = hot_weights.get(hx, 0)
                    if w_p > max_w:
                        max_w = w_p
                    if hx in hot_tier_set:
                        in_hot_tier = True
            pre_funcs.append((lf, in_hot_tier, max_w))

        # Register external jump/call targets & build module-wide direct-call target table (O(N) set intersect!)
        mod_targets: Dict[int, Tuple[str, int, int, int]] = {}
        for lf, _, _ in pre_funcs:
            for o in (ext_targets & lf.insns.keys()):
                lf.labels.add(o)
                lf.entry_offs.add(o)
            valid = sorted(o for o in lf.entry_offs if o in lf.insns and lf.insns[o].op != "FALLBACK")
            if not valid:
                continue
            lf.valid_entries = valid
            lf.entry_id_map = {off: eid for eid, off in enumerate(valid)}
            for off, eid in lf.entry_id_map.items():
                mod_targets.setdefault(off, (lf.fname, eid, lf.span_lo, lf.span_hi))

        # Pass 2: Emit C17 functions with direct intra-module calls & .text$h / .text$z hot/cold affinity
        lifted_count = 0
        hot_count_m = 0
        entry_count = 0
        direct_edges = 0
        for lf, is_hot, weight in pre_funcs:
            if not lf.valid_entries:
                continue
            sec_attr = '__attribute__((section(".text$h")))' if is_hot else '__attribute__((section(".text$z")))'
            code, entries, ext_calls = emit_lifted_function(lf, mod_targets, sec_attr)
            if is_hot:
                hot_func_codes.append((weight, lf.fname, code, ext_calls))
                hot_count_m += 1
            else:
                cold_func_codes.append((weight, lf.fname, code, ext_calls))
            direct_edges += len(ext_calls)
            lifted_count += 1
            for off, eid, slo, shi in entries:
                p_va = off & ~4095
                gidx = mod_page_to_gidx.get(p_va)
                if gidx is not None:
                    page_entries[gidx].append((off, eid, slo, shi, lf.fname))
                    entry_count += 1

        mod_summaries.append({
            "module": elf_path.name,
            "sha256": hashlib.sha256(elf_path.read_bytes()).hexdigest(),
            "pagesCompiled": len(mod_page_to_gidx),
            "totalExecPages": len(pages),
            "functionsCompiled": lifted_count,
            "hotFunctions": hot_count_m,
            "entryPoints": entry_count,
            "directCallEdges": direct_edges,
            "symbolExtraFuncs": sym_extra,
        })
        print(f"[aot] {elf_path.name}: {len(mod_page_to_gidx)}/{len(pages)} pages, {lifted_count} funcs ({hot_count_m} hot/-O2, {lifted_count - hot_count_m} cold/-Os), {entry_count} entries, {direct_edges} direct edges", flush=True)

    # Deduplicate entries per page & sort by func_off
    flat_entries: List[Tuple[int, int, int, int, str]] = []
    page_entry_spans: List[Tuple[int, int]] = []
    for gidx in range(len(all_pages)):
        by_off: Dict[int, Tuple[int, int, int, int, str]] = {}
        for item in page_entries[gidx]:
            by_off.setdefault(item[0], item)
        sorted_items = [by_off[k] for k in sorted(by_off.keys())]
        start_i = len(flat_entries)
        flat_entries.extend(sorted_items)
        page_entry_spans.append((start_i, len(sorted_items)))

    # Sort hot functions by descending step weight and pack contiguously into .text$h shards!
    hot_func_codes.sort(key=lambda x: -x[0])
    cold_func_codes.sort(key=lambda x: -x[0])
    all_decls: List[str] = []
    for _, fname, _, _ in hot_func_codes:
        all_decls.append(f"int {fname}(AotState *st, AotCtx *ctx, uint64_t base_va, uint32_t entry_id);")
    for _, fname, _, _ in cold_func_codes:
        all_decls.append(f"int {fname}(AotState *st, AotCtx *ctx, uint64_t base_va, uint32_t entry_id);")

    def write_tier_shards(prefix: str, items: List[Tuple[int, str, str, Set[str]]], n_sh: int) -> List[Path]:
        if not items:
            return []
        n_sh = max(1, min(n_sh, len(items)))
        buckets_sh: List[List[Tuple[int, str, str, Set[str]]]] = [[] for _ in range(n_sh)]
        bucket_sz = [0] * n_sh
        for it in items:
            bi = min(range(n_sh), key=lambda k: bucket_sz[k])
            buckets_sh[bi].append(it)
            bucket_sz[bi] += len(it[2])
        out_files: List[Path] = []
        for si, sl in enumerate(buckets_sh):
            if not sl:
                continue
            cf = args.work / f"{prefix}_{si:02d}.c"
            needed_ext: Set[str] = set()
            for _, _, _, exts in sl:
                needed_ext.update(exts)
            parts = ['#include "aot_runtime.h"\n']
            if needed_ext:
                parts.append("\n".join(
                    f"extern int {fn}(AotState *st, AotCtx *ctx, uint64_t base_va, uint32_t entry_id);"
                    for fn in sorted(needed_ext)
                ))
            for _, _, code, _ in sl:
                parts.append(code)
            cf.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
            out_files.append(cf)
        return out_files

    hot_shards = max(1, args.shards // 3) if cold_func_codes else args.shards
    cold_shards = max(1, args.shards - hot_shards) if hot_func_codes else args.shards
    hot_c_files = write_tier_shards("aot_hot", hot_func_codes, hot_shards)
    cold_c_files = write_tier_shards("aot_cold", cold_func_codes, cold_shards)

    # Open-addressed power-of-2 hash table for page SHA-256 lookup
    n_pages = len(all_pages)
    ht_size = 1
    while ht_size < max(16, n_pages * 2):
        ht_size <<= 1
    ht_mask = ht_size - 1
    buckets = [0] * ht_size
    for gidx, (dig, _, _) in enumerate(all_pages):
        h = struct.unpack_from("<I", dig, 0)[0]
        slot = h & ht_mask
        while buckets[slot] != 0:
            slot = (slot + 1) & ht_mask
        buckets[slot] = gidx + 1

    tbl = args.work / "aot_tables.c"
    features = (int(args.incdec_jcc) | (int(args.rule_stats) << 1) |
                (int(args.alu_jcc) << 2) | (int(args.single_page) << 3) | (int(args.architectural_steps) << 4))
    build_id = build_identity(mod_summaries, args.dynjit_only, proof, features)
    tlines: List[str] = ['#define CHRIX_AOT_DEFINE_RUNTIME',
                         f'#define CHRIX_ARCHITECTURAL_STEPS {int(args.architectural_steps)}',
                         f'#define CHRIX_INCDEC_JCC {int(args.incdec_jcc)}',
                         f'#define CHRIX_RULE_STATS {int(args.rule_stats)}',
                         f'#define CHRIX_ALU_JCC {int(args.alu_jcc)}',
                         f'#define CHRIX_SINGLE_PAGE {int(args.single_page)}',
                         f'#define CHRIX_RULE_BUILD_ID 0x{build_id}ULL']
    if proof:
        fields = proof_fields(proof)
        digest = bytes.fromhex(fields['manifestSha256'])
        major, minor, patch = map(int, fields['solverVersion'].split('.'))
        tlines.append(f'#define CHRIX_RULE_SOLVER {(major << 16) | (minor << 8) | patch}u')
        tlines.append('#define CHRIX_RULE_SHA256 {' + ','.join(map(str, digest)) + '}')
    tlines.extend(['#include "aot_runtime.h"', ''])
    if args.architectural_steps:
        tlines.append('__declspec(dllexport) unsigned chrix_aot_architectural_steps_v1(void) { return 1u; }')
    tlines.extend(all_decls)
    tlines.append("")
    tlines.append("const AotEntryDesc g_aot_entries[] = {")
    for off, eid, slo, shi, fname in flat_entries:
        tlines.append(f"    {{{off}u, {slo}u, {shi}u, {eid}u, {fname}}},")
    if not flat_entries:
        tlines.append("    {0u, 0u, 0u, 0u, NULL},")
    tlines.append("};")
    tlines.append(f"const uint32_t g_aot_entry_count = {len(flat_entries)}u;")
    tlines.append("")
    tlines.append("const AotPageDesc g_aot_pages[] = {")
    for gidx, (dig, mod_id, p_va) in enumerate(all_pages):
        es, ec = page_entry_spans[gidx]
        bhex = ",".join(f"0x{b:02x}" for b in dig)
        tlines.append(f"    {{{{{bhex}}}, {mod_id}u, {p_va}u, {es}u, {ec}u}},")
    if not all_pages:
        tlines.append("    {{0}, 0u, 0u, 0u, 0u},")
    tlines.append("};")
    tlines.append(f"const uint32_t g_aot_page_count = {n_pages}u;")
    tlines.append("const uint32_t g_aot_page_hash_buckets[] = {")
    for i in range(0, len(buckets), 16):
        tlines.append("    " + ",".join(f"{v}u" for v in buckets[i : i + 16]) + ",")
    tlines.append("};")
    tlines.append(f"const uint32_t g_aot_page_hash_mask = {ht_mask}u;")
    tlines.append(f"const uint32_t g_aot_module_count = {len(args.elf)}u;")
    if proof:
        # The existing broker hashes DLL bytes. Keep the proof identity even
        # under /OPT:REF without adding an exported entry point or runtime call.
        tlines.append('#pragma comment(linker, "/include:g_aot_proof_sha256")')
        tlines.append(f'const char g_aot_proof_sha256[] = "{proof["manifestSha256"]}";')
    tlines.append(f'const char g_aot_build_id[] = "{build_id}";')
    tbl.write_text("\n".join(tlines) + "\n", encoding="utf-8")
    hot_c_files.append(tbl)

    total_funcs = len(hot_func_codes) + len(cold_func_codes)
    t_gen = time.monotonic() - t0
    print(f"[aot] lifted {total_funcs} functions ({len(hot_func_codes)} hot/-O2 .text$h, {len(cold_func_codes)} cold/-Os .text$z) across {n_pages} pages ({len(flat_entries)} entries) in {t_gen:.2f}s; compiling {len(hot_c_files)}+{len(cold_c_files)} shards...", flush=True)
    try:
        if mode == "windows-native":
            compile_dll_windows(args.work, hot_c_files, cold_c_files, args.out, args.jobs, args.opt, args.cold_opt, toolchain)
            toolchain_meta = windows_toolchain_metadata(toolchain, args.opt, args.cold_opt)
        else:
            toolchain_meta = compile_dll_wsl(args.work, hot_c_files, cold_c_files, args.out, args.jobs, rootfs, args.opt, args.cold_opt, llvm_prefix)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        print(f"[aot] {exc}", file=sys.stderr)
        return 1
    t_total = time.monotonic() - t0
    dll_bytes = args.out.read_bytes()
    if proof and proof['manifestSha256'].encode('ascii') not in dll_bytes:
        raise RuntimeError('missing arithmetic proof identity in linked DLL')
    if not isinstance(toolchain_meta, dict) or not toolchain_meta.get('identitySha256'):
        raise RuntimeError('compiler did not report a build toolchain identity')
    dll_sha = hashlib.sha256(dll_bytes).hexdigest()
    fields = proof_fields(proof)
    manifest = {
        'arithmeticProof': fields,
        'rulesSha256': hashlib.sha256(RULES_JSON.read_bytes()).hexdigest(),
        "abiVersion": runtime_abi_version(),
        "compilerVersion": AOT_COMPILER_VERSION,
        'toolchain': toolchain_meta,
        'ruleAbi': 1,
        'incdecJcc': args.incdec_jcc,
        'aluJcc': args.alu_jcc,
        'singlePage': args.single_page,
        'ruleStats': args.rule_stats,
        "mode": "dynjit-only" if args.dynjit_only else "hybrid-aot-dynjit",
        "architecturalSteps": args.architectural_steps,
        "buildId": build_id,
        "dll": args.out.name,
        "dllSha256": dll_sha,
        "dllBytes": args.out.stat().st_size,
        "pages": n_pages,
        "functions": total_funcs,
        "hotFunctions": len(hot_func_codes),
        "coldFunctions": len(cold_func_codes),
        "hotTierPages": args.hot_tier_pages,
        "entries": len(flat_entries),
        "compileSec": round(t_total, 2),
        "modules": mod_summaries,
    }
    args.out.with_suffix(".json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[aot] BUILT {args.out} ({manifest['dllBytes'] / 1048576:.2f} MiB, sha256={dll_sha[:16]}...) in {t_total:.2f}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
