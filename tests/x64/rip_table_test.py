#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Windows x64 private DynJIT links, with a fresh --dynjit-only --rule-stats DLL.

python -B tests/x64/rip_table_test.py path/to/chrix-aot.dll
Add --off for a DLL built with --opt="-O2 -DCHRIX_RIP_TABLE=0".
Run each DLL in its own process so vCPU 0 starts with an empty cache.
"""
import argparse
import ctypes as C
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aot' / 'incdec'))
from dynjit import BUDGET, Machine, PAGE, PTR, SYSCALL, U32, require


class MemoryInfo(C.Structure):
    _fields_ = [('base', PTR), ('allocation', PTR), ('initial', U32),
                ('partition', C.c_uint16), ('size', C.c_size_t), ('state', U32),
                ('protection', U32), ('kind', U32)]


def check(path, enabled):
    vm = Machine(path)
    win = C.WinDLL('kernel32', use_last_error=True)
    win.VirtualQuery.argtypes = [PTR, C.POINTER(MemoryInfo), C.c_size_t]
    win.VirtualQuery.restype = C.c_size_t
    flush_type = C.WINFUNCTYPE(C.c_int, PTR, PTR, C.c_size_t)
    flush = flush_type(('FlushInstructionCache', win))
    sealed = []

    @flush_type
    def record_flush(process, addr, length):
        sealed.append((addr, length))
        return flush(process, addr, length)

    enable = vm.bind('enable_dynjit_ex', C.c_int, PTR, PTR, PTR, U32, PTR)
    require(enable(win.VirtualAlloc, win.VirtualProtect, win.VirtualFree, 480, record_flush),
            'could not observe DynJIT sealing')

    def protection(addr):
        info = MemoryInfo()
        require(win.VirtualQuery(addr, C.byref(info), C.sizeof(info)) == C.sizeof(info),
                'VirtualQuery failed', address=hex(addr))
        return info.protection

    def jump(source, expected, vid=0):
        st = vm.run(vm.state(source, vid=vid))
        require((st.exit_code, st.rip, st.r[0], st.steps_done) == (SYSCALL, 0x9007, expected, 3),
                'bad cross-page jump', source=hex(source), vid=vid, exit=st.exit_code,
                rip=hex(st.rip), actual=st.r[0], expected=expected, steps=st.steps_done)

    def budget(vid, pc=0x8000):
        st = vm.run(vm.state(pc, limit=1, vid=vid))
        require((st.exit_code, st.rip, st.steps_done) == (BUDGET, 0x9000, 1),
                'budget must stop before the linked block', vid=vid)

    def target(value):
        return b'\xb8' + struct.pack('<I', value) + b'\x0f\x05'  # mov eax, value / syscall

    def branch(pc):
        return b'\xe9' + struct.pack('<i', 0x9000 - pc - 5)

    vm.map(12, 12, 0xdf)  # writable executable guest source uses exec_gen
    for src in (0x8000, 0xc000):
        vm.put(src, branch(src))
    vm.put(0x9000, target(11))
    vm.put(0xa000, target(22))
    budget(0)  # only the first source trace has been translated
    base, source = sealed[0][0], sealed[-1][0]
    require(base != source and protection(source) == 0x20, 'expected a separate RX code page')
    code = C.string_at(source, PAGE)
    table = base + (496 << 20)
    jumps = [i for i in range(PAGE - 5) if code[i:i+2] == b'\xff\x25' and
             source + i + 6 + struct.unpack_from('<i', code, i+2)[0] == table + 8]
    if enabled:
        require(len(jumps) == 1, 'expected one six-byte RIP jump to slot 0 target')
        require(protection(table) == 0x04, 'table must be RW and non-executable')
        require(protection(table + 65536) != 0x04, 'table was eagerly committed')
        require(C.string_at(table, 32) == bytes(32), 'budget exit populated an unresolved slot')
        prefix = code[:jumps[0]+6]
    else:
        require(not jumps and b'\xff\x60\x08' in code, 'expected legacy jmp [rax+8]')

    for src in (0x8000, 0xc000):
        for _ in range(3):
            jump(src, 11)
    if enabled:
        before = C.string_at(table, 64)
        for off in (0, 32):
            gen, dest, page, frame, _ = struct.unpack_from('<QQQII', before, off)
            require(gen and dest and protection(dest) == 0x20 and (page, frame) == (0x9000, 9),
                    'slot did not resolve to RX code', offset=off)

    # An external write invalidates the physical target without changing the VA.
    vm.put(0x9000, target(33), invalidate=True)
    for src in (0x8000, 0xc000):
        jump(src, 33)
        jump(src, 33)
    if enabled:
        after = C.string_at(table, 64)
        for off in (28, 60):
            require(before[off:off+4] != after[off:off+4], 'stale target frame generation')
        require(C.string_at(source, len(prefix)) == prefix, 'relinking changed source code')

    # Publish the source page, then cross the first 64 KiB of 32-byte slots.
    # Eight-byte spacing keeps every guest branch within one page.
    sites = range(0xd000, 0x11008, 8)
    vm.put(sites[0], b''.join(branch(pc) + b'\x90' * 3 for pc in sites))
    for pc in sites:
        budget(0, pc)
    jump(sites[-1], 33)
    require(sealed[-1][0] > source, 'source page never left the private tail')
    if enabled:
        require(protection(table + 65536) == 0x04, 'table growth did not commit RW data')
    vm.map(9, 10, 0x5b)
    budget(1)
    require(vm.totals(1)['compiles'] == 0, 'sibling did not reuse the published source')
    jump(0x8000, 22, 1)
    jump(0x8000, 22, 1)
    if enabled:
        require(C.string_at(table, 64) == after, 'sibling overwrote the owner links')
        require(protection(source) == 0x20 and protection(table) == 0x04, 'W^X changed')
    jump(0x8000, 22)  # owner must also revalidate its stale mapping
    jump(0xc000, 22)
    print(f'PASS CHRIX_RIP_TABLE={int(enabled)} budget, W^X, SMC, late SMP, remap')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--off', action='store_true')
    args = parser.parse_args()
    check(args.dll, not args.off)
