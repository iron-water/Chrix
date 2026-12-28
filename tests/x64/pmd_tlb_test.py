#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the real Win64 soft MMU with and without 2 MiB data runs.

python -B tests/x64/pmd_tlb_test.py   # native CHRIX_AOT_WINDOWS_TOOLCHAIN or PATH
Append --llvm-prefix /path/to/prefix to cross-compile with unpacked WSL LLVM 22.
"""
import argparse
import ctypes
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/aot'))
import chrix_aot as aot


def probe(prefix, toolchain, enabled):
    with tempfile.TemporaryDirectory(prefix='pmd-') as tmp:
        work = Path(tmp)
        src = Path(__file__).with_name('pmd_tlb.c')
        for path in (src, aot.RUNTIME_H, aot.DYNJIT_H, aot.JITCACHE_H, aot.EXEC_HINTS_H):
            shutil.copyfile(path, work / path.name)
        dll = work / 'chrix-aot.dll'
        # Skip whole-DynJIT optimization in this functional check.
        flags = '-std=c17 -O0' + ('' if enabled else ' -DCHRIX_PMD_TLB=0')
        args = (work, [work / src.name], [], dll, 1)
        if prefix:
            aot.compile_dll_wsl(*args, rootfs='', llvm_prefix=prefix, opt_level=flags)
        else:
            aot.compile_dll_windows(*args, toolchain=toolchain, opt_level=flags)
        lib = ctypes.CDLL(str(dll))
        try:
            walks = ctypes.c_uint64()
            lib.pmd_test.argtypes = (ctypes.POINTER(ctypes.c_uint64),)
            line = lib.pmd_test(ctypes.byref(walks))
            if line:
                check = src.read_text(encoding='utf-8').splitlines()[line - 1].strip()
                raise AssertionError(f'CHRIX_PMD_TLB={enabled} failed at {src.name}:{line} {check}')
            expected = 1 if enabled else 512
            if walks.value != expected:
                raise AssertionError(f'expected {expected} ordinary walks, got {walks.value}')
            print(f'PASS CHRIX_PMD_TLB={enabled} cold_pages=512 walks={walks.value} '
                  f'run_hits={512 - walks.value}')
        finally:
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--llvm-prefix')
    prefix = parser.parse_args().llvm_prefix
    tools = None if prefix else aot.resolve_windows_toolchain()
    for mode in (1, 0):
        probe(prefix, tools, mode)
