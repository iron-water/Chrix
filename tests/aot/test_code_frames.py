from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
ENGINE = (ROOT / 'native/x64/Engine.Aot.cs').read_text(encoding='utf-8')
MEMORY = (ROOT / 'native/g2/managed/Memory.cs').read_text(encoding='utf-8')


class CodeFrameOwnershipTests(unittest.TestCase):
    def test_cpu_has_no_second_aot_frame_bitmap(self):
        self.assertNotIn('aotCodeFrames', ENGINE)
        self.assertIn('internal bool IsKnownAotFrame(ulong frame) => M.IsCodeFrame(frame);', ENGINE)

    def test_aot_mark_uses_mmu_registry(self):
        self.assertIn('if (M.MarkCodeFrameFromAot(frame)) cacheEpoch += 0x100000000UL;', ENGINE)
        self.assertIn('internal bool MarkCodeFrameFromAot(ulong frame)', MEMORY)
        self.assertIn('internal bool IsCodeFrame(ulong frame)', MEMORY)

    def test_invalidation_callback_does_not_clear_a_second_bitmap(self):
        self.assertIn('M.OnInvalidateCodeFrame = lib.Invalidate;', ENGINE)
        self.assertNotIn('ClearKnownAotFrame', ENGINE)
        self.assertIn('if (!lib.SharesFrames) M.NotifySmcFromAot', ENGINE)

    def test_shared_registry_bounds_are_checked(self):
        start = MEMORY.index('bool TryFrameIndex(ulong address,out int pg)')
        bound = MEMORY[start:MEMORY.index('internal uint FrameGen(', start)]
        self.assertIn('ulong pfn=address>>12;', bound)
        self.assertLess(bound.index('if(pfn>=(ulong)frameGen.Length){pg=0;return false;}'),
                        bound.index('pg=(int)pfn;return true;'))
        self.assertIn('TryFrameIndex(frame,out int pg) && (Volatile.Read(ref isCodeFrame[pg>>6])', MEMORY)
        mark = MEMORY[MEMORY.index('internal bool MarkCodeFrameFromAot(ulong frame)'):]
        self.assertLess(mark.index('if(!TryFrameIndex(frame,out int pg))return false;'),
                        mark.index('Interlocked.Or(ref isCodeFrame[pg>>6]'))
        self.assertIn('ram.End >> 12', ENGINE)


if __name__ == '__main__':
    unittest.main()
