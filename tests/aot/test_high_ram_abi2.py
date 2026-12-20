# SPDX-License-Identifier: GPL-2.0-or-later
"""8 GiB high-address regression for the 64-bit AOT ABI2 DynJIT (CHRIX_TEST_DYNJIT).

ABI2 ends AotState with uint64 ``ram_first`` / ``ram_end`` / ``ram_zero``
(``dynjit.State`` is that 832-byte record; the legacy uint32 lanes at 744/748/752
carry the low halves and are ignored by ABI2).  The regression drives the DLL
named by CHRIX_TEST_DYNJIT over an 8 GiB VirtualAlloc(MEM_RESERVE) arena whose
pages are committed on demand, with Sv48 guest page tables whose frames sit
above 4 GiB:

* read / write / execute / SMC / permission faults on frames whose low 32 bits
  collide (0x5000 vs 0x1_0000_5000 ...): a truncated frame would alias them;
* the 4 GiB and 8 GiB boundaries: 0x1_0000_0000 executes, 0x1_FFFF_F000 is the
  last valid frame and 0x2_0000_0000 == ram_end is out of bounds;
* chrix_aot_translate_v2, the 64-bit chrix_aot_mark_code_frame /
  chrix_aot_invalidate_frame and the chrix_aot_execution_stats page index.

One DLL keeps one frame registry for the lifetime of a process, and
tests/aot/test_native_core.py binds its own registry in the discovering process,
so the DLL-backed cases only ever run in a child process (``--worker``); the case
unittest discovers runs that child and checks its summary line.

Run:  $env:CHRIX_TEST_DYNJIT = 'C:\\path\\to\\chrix-aot.dll'
      python -B tests/aot/test_high_ram_abi2.py            # discovered wrapper
      python -B tests/aot/test_high_ram_abi2.py --worker   # DLL-backed cases
"""
import ctypes as C
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'incdec'))
import dynjit  # noqa: E402

State, Machine = dynjit.State, dynjit.Machine
U8, U32, U64, PTR, PAGE = dynjit.U8, dynjit.U32, dynjit.U64, dynjit.PTR, dynjit.PAGE
FAULT, SMC, SYSCALL, MARKCODE = dynjit.FAULT, dynjit.SMC, dynjit.SYSCALL, dynjit.MARKCODE

RAM_SIZE = 8 << 30                  # VirtualAlloc(MEM_RESERVE) arena
PAGES = RAM_SIZE // PAGE            # 2,097,152 == AOT_MAX_PAGES == registry pages
RAM_FIRST, RAM_ZERO = PAGE, 0       # frame 0 is the read-only zero page
MEM_COMMIT, MEM_RESERVE, MEM_RELEASE = 0x1000, 0x2000, 0x8000
PAGE_NOACCESS, PAGE_READWRITE = 0x01, 0x04

# Leaf PTE flags the checked Sv48 walk needs (aot_walk_inline_ex): read 0x52,
# write 0xd4, execute 0x58, and never U=1,W=0 (0x6).
RIGHTS_RX, RIGHTS_RW, RIGHTS_R = 0x5b, 0xd7, 0x53

# Physical frames; every LOW_* frame shares its low 32 bits with a HIGH_* one.
LOW_RX, HIGH_RX = 0x0000_5000, 0x1_0000_5000
LOW_CODE, HIGH_CODE = 0x0000_6000, 0x1_0000_6000
LOW_DATA, HIGH_DATA = 0x0000_7000, 0x1_0000_7000
LOW_EXEC, HIGH_EXEC = 0x0000_8000, 0x1_0000_8000
HIGH_RO = 0x1_0000_9000
LOW_STAT, HIGH_STAT = 0x0000_B000, 0x1_0000_B000
COPY, SMC_PAGE = 0x1_0000_D000, 0x1_0000_E000
AT4G, LAST8G, PAST8G = 0x1_0000_0000, 0x1_FFFF_F000, 0x2_0000_0000  # PAST8G == ram_end

# Guest virtual addresses; all page aligned and below 1 GiB (one PD, one PT).
VA_LOW_RX, VA_HIGH_RX = 0x04000, 0x05000
VA_LOW_CODE, VA_HIGH_CODE = 0x06000, 0x07000
VA_LOW_EXEC, VA_HIGH_EXEC = 0x08000, 0x09000
VA_HIGH_DATA, VA_LOW_DATA = 0x0A000, 0x0B000
VA_HIGH_RO, VA_COPY, VA_SMC = 0x0C000, 0x0D000, 0x0E000
VA_AT4G, VA_LAST8G, VA_PAST8G = 0x0F000, 0x10000, 0x11000
VA_HIGH_STAT, VA_LOW_STAT, VA_ZERO, VA_LAST8G_RW = 0x12000, 0x13000, 0x14000, 0x15000

MAPPINGS = (
    (VA_LOW_RX, LOW_RX, RIGHTS_RX),
    (VA_HIGH_RX, HIGH_RX, RIGHTS_RX),
    (VA_LOW_CODE, LOW_CODE, RIGHTS_RW),
    (VA_HIGH_CODE, HIGH_CODE, RIGHTS_RW),
    (VA_LOW_EXEC, LOW_EXEC, RIGHTS_RX),
    (VA_HIGH_EXEC, HIGH_EXEC, RIGHTS_RX),
    (VA_HIGH_DATA, HIGH_DATA, RIGHTS_RW),
    (VA_LOW_DATA, LOW_DATA, RIGHTS_RW),
    (VA_HIGH_RO, HIGH_RO, RIGHTS_R),
    (VA_COPY, COPY, RIGHTS_RX),
    (VA_SMC, SMC_PAGE, RIGHTS_RX),
    (VA_AT4G, AT4G, RIGHTS_RX),
    (VA_LAST8G, LAST8G, RIGHTS_RX),
    (VA_LAST8G_RW, LAST8G, RIGHTS_RW),
    (VA_PAST8G, PAST8G, RIGHTS_RW),
    (VA_HIGH_STAT, HIGH_STAT, RIGHTS_RW),
    (VA_LOW_STAT, LOW_STAT, RIGHTS_RW),
    (VA_ZERO, 0, RIGHTS_RX),
)


def mov_eax(value):
    return b'\xb8' + struct.pack('<I', value) + b'\x0f\x05'    # mov eax, value; syscall


COPY_PROG = b'\x48\x8b\x06\x48\x89\x07\x0f\x05'                 # mov rax,[rsi]; mov [rdi],rax; syscall
SMC_PROG = b'\xc6\x07\x41\xb8\x3c\x00\x00\x00\x0f\x05'          # mov byte [rdi],65; mov eax,60; syscall

PROGRAMS = {
    LOW_EXEC: mov_eax(99),
    HIGH_EXEC: mov_eax(42),
    COPY: COPY_PROG,
    SMC_PAGE: SMC_PROG,
    AT4G: mov_eax(4),
    LAST8G: mov_eax(0x1234),
}
SEEDS = {LOW_RX: 0x11, HIGH_RX: 0x12, LOW_DATA: 0x13, HIGH_DATA: 0x14, HIGH_RO: 0x15}


def pattern(seed):
    return bytes(((index * 73 + seed * 29 + 17) & 0xFF) for index in range(PAGE))


class HighRamMachine(Machine):
    """``dynjit.Machine`` over an 8 GiB VirtualAlloc(MEM_RESERVE) arena.

    ``ram`` is a zero-copy U8 window over the reservation, so ``len(ram)`` is the
    address-space size; pages are committed on demand and the last frame stays
    PAGE_NOACCESS as a guard just outside [ram_first, ram_end).
    """

    def __init__(self, path, size=RAM_SIZE):
        super().__init__(path)
        if self.abi != 2:
            raise RuntimeError(f'{self.path.name}: ABI {self.abi}; this regression needs the '
                               '64-bit ABI2 AotState (ram_first/ram_end/ram_zero)')
        if C.sizeof(PTR) != 8:
            raise RuntimeError('the 8 GiB ABI2 regression needs 64-bit Python')
        self.size = size
        k32 = C.WinDLL('kernel32', use_last_error=True)
        self._alloc = k32.VirtualAlloc
        self._alloc.restype = PTR
        self._alloc.argtypes = [PTR, C.c_size_t, U32, U32]
        self._free = k32.VirtualFree
        self._free.restype = C.c_int
        self._free.argtypes = [PTR, C.c_size_t, U32]
        base = self._alloc(None, size + PAGE, MEM_RESERVE, PAGE_NOACCESS)
        if not base:
            raise OSError(C.get_last_error(), f'VirtualAlloc(MEM_RESERVE, 0x{size:x}) failed')
        self.reservation = int(base)
        self.ram = (U8 * (size + PAGE)).from_address(self.reservation)
        self.origin = self.reservation
        self.committed = set()
        self.frames = {}
        self.serial = 1
        self.base.ram_origin = self.reservation
        self.base.ram_first = RAM_FIRST
        self.base.ram_end = size
        self.base.legacy_first = RAM_FIRST
        self.base.legacy_end = size & 0xFFFFFFFF
        # Machine.map writes leaf PTEs below this PML4 -> PDPT -> PD -> PT skeleton
        # (frames 0x1000/0x2000/0x3000 point at 0x2000/0x3000/0x4000; guest VA < 2 MiB).
        for n in (1, 2, 3):
            self.write(n * PAGE, struct.pack('<Q', ((n + 1) << 10) | 1))
        self.commit(4 * PAGE)               # the 512-entry PT Machine.map fills

    def commit(self, frame, protect=PAGE_READWRITE):
        if frame < 0 or frame % PAGE or frame > self.size:
            raise ValueError(f'frame 0x{frame:x} is outside the 8 GiB reservation')
        if frame not in self.committed:
            if not self._alloc(self.reservation + frame, PAGE, MEM_COMMIT, protect):
                raise OSError(C.get_last_error(), f'VirtualAlloc(MEM_COMMIT, 0x{frame:x}) failed')
            self.committed.add(frame)

    def write(self, pa, data):
        data = bytes(data)
        for frame in range(pa & ~(PAGE - 1), (pa + len(data) + PAGE - 1) & ~(PAGE - 1), PAGE):
            self.commit(frame)
        if data:
            C.memmove(self.reservation + pa, data, len(data))

    def read(self, pa, n):
        for frame in range(pa & ~(PAGE - 1), (pa + n + PAGE - 1) & ~(PAGE - 1), PAGE):
            if frame not in self.committed:
                raise AssertionError(f'read of uncommitted frame 0x{frame:x}')
        return C.string_at(self.reservation + pa, n)

    def close(self):
        if self.reservation:
            self._free(self.reservation, 0, MEM_RELEASE)
            self.reservation = 0
            self.committed.clear()


_WORKER = '--worker' in sys.argv

if _WORKER:
    @unittest.skipUnless(os.name == 'nt' and os.environ.get('CHRIX_TEST_DYNJIT'),
                         'requires CHRIX_TEST_DYNJIT=<64-bit ABI2 DynJIT DLL> on x64 Windows')
    class HighRamAbi2(unittest.TestCase):
        """DLL-backed ABI2 cases over the 8 GiB arena (child process only)."""

        @classmethod
        def setUpClass(cls):
            cls.vm = HighRamMachine(os.environ['CHRIX_TEST_DYNJIT'])
            cls.addClassCleanup(cls.vm.close)
            # The DLL holds these arrays for the life of this process: one registry per DLL,
            # and 8 GiB is exactly AOT_MAX_PAGES pages.
            cls.bits = (U64 * (PAGES // 64))()
            cls.gen = (U32 * PAGES)()
            cls.epochs = (U32 * 2)()
            cls.attach = cls.vm.bind('bind_frame_registry_v1', C.c_int, PTR, PTR, PTR, U32)
            if cls.attach(cls.bits, cls.gen, cls.epochs, PAGES) != 1:
                raise RuntimeError(f'chrix_aot_bind_frame_registry_v1 rejected {PAGES} pages (8 GiB)')
            cls.walk = cls.vm.bind('translate_v2', C.c_int, C.POINTER(State), U64, U32, PTR, PTR)
            cls.stats = cls.vm.bind('execution_stats', C.c_int, U32, PTR, U32, PTR, U32)
            cls.page_count = cls.vm.bind('page_count', U32)
            for va, frame, rights in MAPPINGS:
                cls.vm.map(va >> 12, frame >> 12, rights)
            # Guard frames outside [ram_first, ram_end): a truncated frame must not reach them.
            cls.vm.write(0, b'\xee' * PAGE)
            cls.vm.write(RAM_SIZE, b'\xee' * PAGE)
            for frame, seed in SEEDS.items():
                cls.vm.write(frame, pattern(seed))
            for frame, code in PROGRAMS.items():
                cls.vm.write(frame, code + bytes(PAGE - len(code)))

        def run_slice(self, st):
            """One slice through chrix_aot_run; Machine.run checks exit/budget bookkeeping."""
            self.vm.run(st)
            return st.exit_code

        def translate(self, st, va, access):
            frame, writable = U64(0xDEAD_BEEF), U8(0xAA)
            rc = self.walk(C.byref(st), va, access, C.byref(frame), C.byref(writable))
            return rc, frame.value, writable.value

        def bit(self, page):
            return page < PAGES and bool(self.bits[page >> 6] & (1 << (page & 63)))

        def smc_epoch_bump(self):
            """g_global_smc_epoch (epochs[0]) is broadcast for AOT pages only.

            aot_clear_code_frame_on_write() bumps it under ``g_aot_page_count != 0``; a
            dynjit-only DLL tracks SMC through ``st.smc_count`` instead.
            """
            return 0 if self.page_count() == 0 else 1

        def test_state_layout_is_the_832_byte_abi2_record(self):
            self.assertEqual(C.sizeof(State), 832)
            self.assertEqual((State.ram_first.offset, State.ram_end.offset, State.ram_zero.offset),
                             (808, 816, 824))
            self.assertEqual((State.legacy_first.offset, State.legacy_end.offset,
                              State.legacy_zero.offset), (744, 748, 752))
            st = self.vm.state(VA_HIGH_EXEC)
            self.assertEqual((st.ram_first, st.ram_end, st.ram_zero), (RAM_FIRST, RAM_SIZE, RAM_ZERO))
            self.assertEqual((st.legacy_first, st.legacy_end, st.legacy_zero),
                             (RAM_FIRST, RAM_SIZE & 0xFFFFFFFF, RAM_ZERO))
            self.assertEqual(st.ram_origin, self.vm.origin)

        def test_translate_v2_high_aliases_and_bounds(self):
            st = self.vm.state(VA_HIGH_EXEC, vid=1)
            st.fault_va, st.fault_access = 0xCAFE, 1
            # Frames whose low 32 bits collide resolve to their own 64-bit frame.
            self.assertEqual(self.translate(st, VA_LOW_RX, 0), (1, LOW_RX, 0))
            self.assertEqual(self.translate(st, VA_HIGH_RX, 0), (1, HIGH_RX, 0))
            self.assertEqual(self.translate(st, VA_HIGH_RX, 1), (0, 0, 0))
            self.assertEqual(self.translate(st, VA_HIGH_RX, 2), (1, HIGH_RX, 0))
            self.assertEqual(self.translate(st, VA_HIGH_RX, 3), (1, HIGH_RX, 0))
            self.assertEqual(self.translate(st, VA_LOW_RX, 2), (1, LOW_RX, 0))
            self.assertEqual(self.translate(st, VA_HIGH_DATA, 1), (1, HIGH_DATA, 1))
            self.assertEqual(self.translate(st, VA_HIGH_DATA, 2), (0, 0, 0))
            self.assertEqual(self.translate(st, VA_HIGH_RO, 0), (1, HIGH_RO, 0))
            self.assertEqual(self.translate(st, VA_HIGH_RO, 1), (0, 0, 0))
            self.assertEqual(self.translate(st, VA_HIGH_RO, 2), (0, 0, 0))
            # 4 GiB / 8 GiB boundaries: 0x1_FFFF_F000 is the last frame, ram_end is not.
            self.assertEqual(self.translate(st, VA_AT4G, 0), (1, AT4G, 0))
            self.assertEqual(self.translate(st, VA_AT4G, 2), (1, AT4G, 0))
            self.assertEqual(self.translate(st, VA_LAST8G, 0), (1, LAST8G, 0))
            self.assertEqual(self.translate(st, VA_LAST8G, 1), (0, 0, 0))
            self.assertEqual(self.translate(st, VA_LAST8G, 2), (1, LAST8G, 0))
            # One frame at two VAs keeps both aliases' rights apart.
            self.assertEqual(self.translate(st, VA_LAST8G_RW, 1), (1, LAST8G, 1))
            self.assertEqual(self.translate(st, VA_LAST8G_RW, 2), (0, 0, 0))
            self.assertEqual(self.translate(st, VA_LAST8G, 1), (0, 0, 0))
            self.assertEqual(self.translate(st, VA_ZERO, 0), (1, 0, 0))
            self.assertEqual(self.translate(st, VA_ZERO, 1), (0, 0, 0))
            for access in (0, 1, 2, 3):
                self.assertEqual(self.translate(st, VA_PAST8G, access), (0, 0, 0), f'access {access}')
            self.assertEqual(self.translate(st, VA_HIGH_RX, 4), (0, 0, 0))
            self.assertEqual(self.translate(st, (1 << 48) | VA_LOW_RX, 0), (0, 0, 0))
            self.assertEqual((st.fault_va, st.fault_access), (0xCAFE, 1))
            # ABI2 ignores the legacy uint32 lanes: their low halves are not valid bounds.
            st = self.vm.state(VA_HIGH_EXEC, vid=1)
            st.legacy_first, st.legacy_end, st.legacy_zero = 0xFFFFFFFF, 0, 0xDEAD_BEEF
            self.assertEqual(self.translate(st, VA_HIGH_RX, 0), (1, HIGH_RX, 0))

        def test_execute_high_frame_and_low_alias_cache_key(self):
            self.vm.invalidate(HIGH_EXEC)
            self.vm.invalidate(LOW_EXEC)
            st = self.vm.state(VA_HIGH_EXEC, vid=2)
            self.assertEqual(self.run_slice(st), SYSCALL)
            self.assertEqual((st.r[0], st.rip), (42, VA_HIGH_EXEC + 7))
            self.assertGreater(st.aot_entries, 0)
            self.assertEqual(st.aot_fallbacks, 0)
            self.assertTrue(self.bit(HIGH_EXEC >> 12))
            self.assertFalse(self.bit(LOW_EXEC >> 12))
            # The low alias shares only the low 32 bits: it must run its own instructions.
            st = self.vm.state(VA_LOW_EXEC, vid=2)
            self.assertEqual(self.run_slice(st), SYSCALL)
            self.assertEqual((st.r[0], st.rip), (99, VA_LOW_EXEC + 7))
            self.assertTrue(self.bit(LOW_EXEC >> 12))

        def test_execute_4gib_and_8gib_boundary_frames(self):
            for va, frame, value in ((VA_AT4G, AT4G, 4), (VA_LAST8G, LAST8G, 0x1234)):
                st = self.vm.state(va, vid=3)
                self.assertEqual(self.run_slice(st), SYSCALL, f'execute at VA 0x{va:x}')
                self.assertEqual((st.r[0], st.rip), (value, va + 7))
                self.assertGreater(st.aot_entries, 0)
                self.assertEqual(st.aot_fallbacks, 0)
                self.assertTrue(self.bit(frame >> 12), f'frame 0x{frame:x} must be marked as code')

        def test_read_write_high_aliases(self):
            low_rx, high_rx = pattern(0x11), pattern(0x12)
            st = self.vm.state(VA_COPY, vid=4)
            st.r[6], st.r[7] = VA_HIGH_RX, VA_HIGH_DATA
            self.assertEqual(self.run_slice(st), SYSCALL)
            self.assertEqual(st.rip, VA_COPY + len(COPY_PROG))
            self.assertEqual(self.vm.read(HIGH_DATA, 8), high_rx[:8])
            self.assertEqual(self.vm.read(LOW_DATA, 8), pattern(0x13)[:8])
            self.assertEqual(self.vm.read(LOW_RX, 8), low_rx[:8])
            # The low alias of the same low 32 bits reads its own frame.
            st = self.vm.state(VA_COPY, vid=4)
            st.r[6], st.r[7] = VA_LOW_RX, VA_HIGH_DATA
            self.assertEqual(self.run_slice(st), SYSCALL)
            self.assertEqual(self.vm.read(HIGH_DATA, 8), low_rx[:8])
            # The zero page reads as zero although physical frame 0 holds 0xee.
            st = self.vm.state(VA_COPY, vid=4)
            st.r[6], st.r[7] = VA_ZERO, VA_HIGH_DATA
            self.assertEqual(self.run_slice(st), SYSCALL)
            self.assertEqual(st.r[0], 0)
            self.assertEqual(self.vm.read(HIGH_DATA, 8), bytes(8))

        def test_smc_high_code_frame_leaves_low_alias_alone(self):
            self.vm.write(HIGH_CODE, b'\xcc' * PAGE)
            self.vm.write(LOW_CODE, b'\xcc' * PAGE)
            high_pg, low_pg = HIGH_CODE >> 12, LOW_CODE >> 12
            self.vm.invalidate(HIGH_CODE)
            self.vm.invalidate(LOW_CODE)
            self.assertFalse(self.bit(high_pg))
            self.assertFalse(self.bit(low_pg))
            marks = self.epochs[1]
            self.vm.mark(0, HIGH_CODE)
            self.assertTrue(self.bit(high_pg))
            self.assertFalse(self.bit(low_pg))
            self.assertEqual(self.epochs[1], marks + 1)
            self.vm.mark(1, HIGH_CODE)              # already a code frame: no new epoch
            self.assertEqual(self.epochs[1], marks + 1)
            gen_high, gen_low, smc_epoch = self.gen[high_pg], self.gen[low_pg], self.epochs[0]
            st = self.vm.state(VA_SMC, vid=5)
            st.r[7] = VA_HIGH_CODE
            self.assertEqual(self.run_slice(st), SMC)
            self.assertEqual((st.rip, st.fault_va, st.smc_count), (VA_SMC + 3, HIGH_CODE, 1))
            self.assertEqual(self.vm.read(HIGH_CODE, 1), b'\x41')
            self.assertEqual(self.vm.read(LOW_CODE, 1), b'\xcc')
            self.assertEqual((self.gen[high_pg], self.gen[low_pg], self.epochs[0]),
                             (gen_high + 1, gen_low, smc_epoch + self.smc_epoch_bump()))
            self.assertFalse(self.bit(high_pg))
            self.assertTrue(self.bit(SMC_PAGE >> 12))
            # The same store to the low alias is an ordinary write: no SMC, no generation bump.
            gen_high, gen_low, smc_epoch = self.gen[high_pg], self.gen[low_pg], self.epochs[0]
            st = self.vm.state(VA_SMC, vid=5)
            st.r[7] = VA_LOW_CODE
            self.assertEqual(self.run_slice(st), SYSCALL)
            self.assertEqual((st.rip, st.smc_count), (VA_SMC + len(SMC_PROG), 0))
            self.assertEqual(self.vm.read(LOW_CODE, 1), b'\x41')
            self.assertEqual((self.gen[high_pg], self.gen[low_pg], self.epochs[0]),
                             (gen_high, gen_low, smc_epoch))
            # 64-bit mark/invalidate move the high page's own generation only.
            self.vm.mark(0, HIGH_CODE)
            gen_high, gen_low = self.gen[high_pg], self.gen[low_pg]
            smc_epoch, marks = self.epochs[0], self.epochs[1]
            self.vm.invalidate(HIGH_CODE)
            self.assertEqual((self.gen[high_pg], self.gen[low_pg], self.epochs[0], self.epochs[1]),
                             (gen_high + 1, gen_low, smc_epoch + self.smc_epoch_bump(), marks))
            self.vm.invalidate(HIGH_CODE)           # already clear: no-op
            self.assertEqual((self.gen[high_pg], self.gen[low_pg], self.epochs[0], self.epochs[1]),
                             (gen_high + 1, gen_low, smc_epoch + self.smc_epoch_bump(), marks))
            self.vm.mark(0, HIGH_CODE + 1)          # unaligned / out-of-registry frames are ignored
            self.vm.invalidate(HIGH_CODE + 1)
            self.vm.mark(0, PAST8G)
            self.vm.invalidate(PAST8G)
            self.assertEqual((self.gen[high_pg], self.gen[low_pg], self.epochs[0], self.epochs[1]),
                             (gen_high + 1, gen_low, smc_epoch + self.smc_epoch_bump(), marks))
            self.assertFalse(self.bit(PAST8G >> 12))

        def test_smc_page_counter_uses_the_64_bit_page_index(self):
            self.vm.write(HIGH_STAT, b'\xcc' * PAGE)
            self.vm.write(LOW_STAT, b'\xcc' * PAGE)
            self.vm.invalidate(HIGH_STAT)
            self.vm.invalidate(LOW_STAT)
            self.vm.mark(0, HIGH_STAT)
            self.assertEqual(self.stats(8, None, 0, None, 0), 1)   # arm tracking on vCPU 8
            st = self.vm.state(VA_SMC, vid=8)
            st.r[7] = VA_HIGH_STAT
            self.assertEqual(self.run_slice(st), SMC)
            counters, pages = (U64 * 9)(), (U64 * PAGES)()
            self.assertEqual(self.stats(8, counters, 9, pages, PAGES), 1)
            self.assertGreater(counters[0], 0)
            self.assertEqual((counters[SMC], counters[MARKCODE]), (1, 0))
            self.assertEqual((pages[HIGH_STAT >> 12], pages[LOW_STAT >> 12]), (1, 0))
            self.assertEqual(sum(pages), 1)
            self.assertEqual(self.vm.read(HIGH_STAT, 1), b'\x41')
            self.assertEqual(self.vm.read(LOW_STAT, 1), b'\xcc')

        def test_out_of_bounds_and_permission_faults(self):
            # A load or store past ram_end faults and never reaches the guard frame.
            st = self.vm.state(VA_COPY, vid=7)
            st.r[6], st.r[7] = VA_PAST8G, VA_HIGH_DATA
            self.assertEqual(self.run_slice(st), FAULT)
            self.assertEqual((st.rip, st.fault_va, st.fault_access), (VA_COPY, VA_PAST8G, 0))
            st = self.vm.state(VA_COPY, vid=7)
            st.r[6], st.r[7] = VA_HIGH_RX, VA_PAST8G
            self.assertEqual(self.run_slice(st), FAULT)
            self.assertEqual((st.rip, st.fault_va, st.fault_access), (VA_COPY + 3, VA_PAST8G, 1))
            self.assertEqual(self.vm.read(RAM_SIZE, 1), b'\xee')
            # A store to a read-only high alias faults and the frames keep their bytes.
            st = self.vm.state(VA_COPY, vid=7)
            st.r[6], st.r[7] = VA_HIGH_RX, VA_HIGH_RX
            self.assertEqual(self.run_slice(st), FAULT)
            self.assertEqual((st.rip, st.fault_va, st.fault_access), (VA_COPY + 3, VA_HIGH_RX, 1))
            st = self.vm.state(VA_COPY, vid=7)
            st.r[6], st.r[7] = VA_LOW_RX, VA_HIGH_RO
            self.assertEqual(self.run_slice(st), FAULT)
            self.assertEqual((st.rip, st.fault_va, st.fault_access), (VA_COPY + 3, VA_HIGH_RO, 1))
            self.assertEqual(self.vm.read(HIGH_RX, 8), pattern(0x12)[:8])
            self.assertEqual(self.vm.read(HIGH_RO, 8), pattern(0x15)[:8])
            # Non-executable high frames fault on instruction fetch (access 2).
            for va in (VA_HIGH_DATA, VA_HIGH_RO):
                st = self.vm.state(va, vid=7)
                self.assertEqual(self.run_slice(st), FAULT, f'exec at VA 0x{va:x}')
                self.assertEqual((st.rip, st.fault_va, st.fault_access), (va, va, 2))


@unittest.skipUnless(os.name == 'nt' and os.environ.get('CHRIX_TEST_DYNJIT'),
                     'requires CHRIX_TEST_DYNJIT=<64-bit ABI2 DynJIT DLL> on x64 Windows')
class HighRamAbi2IsolatedRun(unittest.TestCase):
    """Run the 8 GiB cases in a child process: one DLL keeps one frame registry."""

    def test_high_ram_abi2_in_child_process(self):
        child = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), '--worker'],
                               capture_output=True, encoding='utf-8', errors='replace')
        output = (child.stdout or '') + (child.stderr or '')
        self.assertEqual(child.returncode, 0, output)
        self.assertRegex(output, r'HIGH_RAM_ABI2 ran=[1-9]\d* skipped=0 ok=True')


if __name__ == '__main__':
    if _WORKER:
        sys.argv.remove('--worker')
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(HighRamAbi2)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        # A skipped or empty run must not look like success to the parent process.
        ok = result.wasSuccessful() and result.testsRun > 0 and not result.skipped
        print(f'HIGH_RAM_ABI2 ran={result.testsRun} skipped={len(result.skipped)} ok={ok}')
        sys.exit(0 if ok else 1)
    unittest.main(verbosity=2)
