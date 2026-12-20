# SPDX-License-Identifier: GPL-2.0-or-later
"""Cross-DLL tests. Set CHRIX_TEST_DYNJIT to a freshly built DynJIT DLL with its sidecar."""
import ctypes as C
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'incdec'))
from dynjit import Machine, State, PAGE, SYSCALL, FAULT, SMC, U32, U64, PTR


@unittest.skipUnless(os.name == 'nt' and os.environ.get('CHRIX_TEST_DYNJIT'),
                     'requires CHRIX_TEST_DYNJIT on x64 Windows')
class NativeCore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vm = Machine(Path(os.environ['CHRIX_TEST_DYNJIT']).resolve())
        # The DLL holds these references for the life of this process.
        cls.pages = len(cls.vm.ram) // PAGE
        cls.bits = (U64 * 1)()
        cls.gen = (U32 * cls.pages)()
        cls.epochs = (U32 * 2)()
        cls.attach = cls.vm.bind('bind_frame_registry_v1', C.c_int, PTR, PTR, PTR, U32)
        cls.walk = cls.vm.bind('translate_v1', C.c_int, C.POINTER(State), U64, U32, PTR, PTR)
        cls.stats = cls.vm.bind('execution_stats', C.c_int, U32, PTR, U32, PTR, U32)
        if cls.attach(cls.bits, cls.gen, cls.epochs, cls.pages) != 1:
            raise RuntimeError('cannot attach registry')

    def test_module_ownership_and_bounds(self):
        self.assertEqual(self.attach(self.bits, self.gen, self.epochs, self.pages), 1)
        self.assertEqual(self.attach((U64 * 1)(), self.gen, self.epochs, self.pages), 0)
        self.assertEqual(self.attach(None, self.gen, self.epochs, self.pages), 0)
        self.assertEqual(self.attach(self.bits, self.gen, self.epochs, 0), 0)
        before = tuple(self.epochs)
        self.vm.mark(0, len(self.vm.ram))
        self.vm.invalidate(len(self.vm.ram))
        self.assertEqual(tuple(self.epochs), before)
        st = self.vm.state(0x4000)
        st.ram_end += PAGE
        self.assertEqual(self.walk(C.byref(st), st.rip, 2, C.byref(U32()), C.byref(C.c_ubyte())), 0)

    def test_shared_translation_and_mmu_epoch(self):
        st = self.vm.state(0x4000, vid=2)
        st.fault_va, st.fault_access = 0xcafe, 1
        def access(va, mode):
            frame, writable = U32(37), C.c_ubyte(9)
            rc = self.walk(C.byref(st), va, mode, C.byref(frame), C.byref(writable))
            self.assertEqual((st.fault_va, st.fault_access), (0xcafe, 1))
            return rc, frame.value, writable.value
        self.assertEqual(access(0x4000, 3), (0, 0, 0))
        self.assertEqual(access(0x4000, 2), (1, 0x5000, 0))
        self.assertEqual(access(0x4000, 3), (1, 0x5000, 0))
        self.assertEqual(access(0x4000, 1), (0, 0, 0))
        self.assertEqual(access(0x7000, 1), (1, 0x6000, 1))
        self.assertEqual(access(0x7000, 2), (0, 0, 0))
        self.assertEqual(access((1 << 48) | 0x4000, 2), (0, 0, 0))
        self.vm.map(4, 7, 0x5b)
        try:
            st.serial += 1 << 32
            self.assertEqual(access(0x4000, 3), (0, 0, 0))
            self.assertEqual(access(0x4000, 2), (1, 0x7000, 0))
        finally:
            self.vm.map(4, 5, 0x5b)
            self.vm.serial += 1

    def test_reservation_range_and_global_invalidation(self):
        vm = self.vm
        st = vm.state(0x4000, vid=4)
        epoch = (U64 * 2)((1 << 32) + 1, 1)
        log = (U64 * 19)(0x31424c5458524843, st.serial, 0)
        bind_mm = vm.bind('bind_mm_gen', None, U32, PTR)
        bind_log = vm.bind('bind_tlb_log', None, U32, PTR)
        bind_mm(4, epoch)
        bind_log(4, log)
        frame, write = U32(), C.c_ubyte()
        def fetch():
            self.assertEqual(self.walk(C.byref(st), 0x4000, 2, C.byref(frame), C.byref(write)), 1)
            return frame.value
        try:
            self.assertEqual(fetch(), 0x5000)
            walks = st.tlb_walks
            st.serial += 1 << 32  # clear_reservation, no page-table changes
            self.assertEqual(fetch(), 0x5000)
            self.assertEqual(st.tlb_walks, walks)
            log[1], log[2], log[3], log[11] = st.serial, 1, 0x4000, 0x5000
            vm.map(4, 7, 0x5b)
            st.serial += 1
            epoch[0] += 1
            self.assertEqual(fetch(), 0x7000)
            vm.map(4, 5, 0x5b)
            epoch[1] += 1  # all CPUs, even if local serial did not change
            self.assertEqual(fetch(), 0x5000)
            vm.map(4, 7, 0x5b)
            log[1], log[2] = st.serial, 0
            epoch[0] += 1 << 32  # same pgd address recycled for another mm
            st.serial += 1 << 32
            self.assertEqual(fetch(), 0x7000)
        finally:
            bind_mm(4, None)
            bind_log(4, None)
            vm.map(4, 5, 0x5b)
            vm.serial += 1

    def test_code_write_and_dma_generation(self):
        vm = self.vm
        self.assertEqual(self.stats(1, None, 0, None, 0), 1)
        vm.put(0x8000, bytes.fromhex('c6 07 41 90 90'))  # mov byte ptr [rdi], 65
        vm.mark(0, 0x6000)
        epoch = self.epochs[1]
        vm.mark(1, 0x6000)
        self.assertEqual(self.epochs[1], epoch)
        self.assertTrue(self.bits[0] & (1 << 6))
        st = vm.state(0x8000, limit=2, vid=1)
        st.r[7] = 0x7000
        before = self.gen[6], self.epochs[0]
        self.assertEqual(vm.call(C.byref(st)), SMC)
        self.assertEqual((st.rip, vm.ram[0x6000]), (0x8003, 65))
        self.assertEqual((self.gen[6], self.epochs[0]), (before[0]+1, before[1]+1))
        self.assertFalse(self.bits[0] & (1 << 6))
        self.assertTrue(self.bits[0] & (1 << 8))
        vm.mark(1, 0x6000)
        vm.invalidate(0x6000)
        vm.invalidate(0x6000)
        self.assertEqual((self.gen[6], self.epochs[0]), (before[0]+2, before[1]+2))
        stats, pages = (U64 * 9)(), (U64 * self.pages)()
        self.assertEqual(self.stats(1, stats, 9, pages, self.pages), 1)
        self.assertGreater(stats[0], 0)
        self.assertEqual((stats[SMC], stats[8], pages[6], sum(pages)), (1, 0, 1, 1))

    def test_go_indexbody_unaligned_and_split(self):
        vm = self.vm
        # Stop at an explicit syscall. Budget polling is per block and syscall overwrites RCX.
        vm.put(0x9000, bytes.fromhex('66 0f 3a 61 0f 0c 48 89 cb 0f 05'))
        for offset in (1, 3, 15, 4081):
            va = 0xa000 + offset
            vm.put(va, b'abcXYZ0123456789')
            st = vm.state(0x9000, rax=3, limit=16, vid=3)
            st.r[7], st.r[2] = va, 16
            st.xmm[2] = int.from_bytes(b'XYZ', 'little')
            self.assertEqual(vm.call(C.byref(st)), SYSCALL)
            self.assertEqual((st.r[3], st.rip, st.steps_done), (3, 0x900b, 3))
        st = vm.state(0x9000, rax=3, limit=16, vid=3)
        st.r[7], st.r[2] = len(vm.ram)-8, 16
        old_rcx = st.r[1]
        self.assertEqual(vm.call(C.byref(st)), FAULT)
        self.assertEqual((st.rip, st.steps_done, st.r[1], st.fault_va), (0x9000, 0, old_rcx, len(vm.ram)))


if __name__ == '__main__':
    unittest.main()
