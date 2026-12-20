# SPDX-License-Identifier: GPL-2.0-or-later
"""W1.1 AotState single backing store (native/x64/Engine.Aot.cs + Engine.cs).

Checks:
1. Static invariants of the managed side: xmm/ymmh are MemoryMarshal views over the
   pinned ulong[AotStateWords] backing array (AotState.xmm@168 -> r[21..52],
   AotState.ymmh@424 -> r[53..84], sizeof(AotState)==832, vcpu_id@772); there is no
   pull step and no synced/pending bridge flag left (AOT exit marks the shared views
   loaded+dirty in place); the AOT paths use no bare 21/53 word literals; EnableAot
   fails closed on a layout mismatch; no `unsafe` keyword in code.
2. Compiles the real engine sources (AllowUnsafeBlocks=false) together with
   tests/aot/aot_layout/AotLayoutProbe.cs and runs the alias/lazy-load matrix.

Run: python -B tests/aot/test_aot_layout.py
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / 'native/x64/Engine.cs'
SIMD = ROOT / 'native/x64/Engine.Simd.cs'
V3 = ROOT / 'native/x64/Engine.V3.cs'
AOT = ROOT / 'native/x64/Engine.Aot.cs'
PROBE_DIR = ROOT / 'tests/aot/aot_layout'
PROBE_CSPROJ = PROBE_DIR / 'AotLayoutProbe.csproj'


def strip_comments(source: str) -> str:
    lines = []
    for line in source.splitlines():
        cut = line.find('//')
        lines.append(line if cut < 0 else line[:cut])
    return '\n'.join(lines)


class AotLayoutSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.aot = strip_comments(AOT.read_text(encoding='utf-8'))
        cls.eng = strip_comments(ENGINE.read_text(encoding='utf-8'))
        cls.simd = strip_comments(SIMD.read_text(encoding='utf-8'))
        cls.v3 = strip_comments(V3.read_text(encoding='utf-8'))

    def test_views_are_memory_marshal_over_backing(self):
        self.assertIn('MemoryMarshal.Cast<ulong, Vector128<byte>>(r.AsSpan(AotXmmWord, AotVecWords))', self.aot)
        self.assertIn('MemoryMarshal.Cast<ulong, Vector128<byte>>(r.AsSpan(AotYmmhWord, AotVecWords))', self.aot)

    def test_constants_mirror_c_header(self):
        self.assertIn('AotStateBytes = 832', self.aot)
        self.assertIn('AotXmmByte = 168', self.aot)
        self.assertIn('AotYmmhByte = 424', self.aot)
        self.assertIn('AotVcpuIdByte = 772', self.aot)
        self.assertIn('AotXmmWord = AotXmmByte / 8', self.aot)
        self.assertIn('AotYmmhWord = AotYmmhByte / 8', self.aot)
        self.assertIn('AotVecLanes = 16, AotVecWords = AotVecLanes * 2', self.aot)

    def test_backing_array_length_uses_layout_constant(self):
        self.assertIn('readonly ulong[] r=GC.AllocateArray<ulong>(AotStateWords,pinned:true);', self.eng)
        # The Store flush drains the shared views through the standard helpers.
        self.assertIn('if(ymmDirty)FlushYmmToNative(nb);', self.eng)
        self.assertIn('FlushXmmToNative(nb);', self.eng)

    def test_no_bare_vector_word_literals_on_aot_path(self):
        self.assertNotIn('r.AsSpan(21, 32)', self.aot)
        self.assertNotIn('r.AsSpan(53, 32)', self.aot)
        self.assertNotIn('s.AsSpan(21, 32)', self.aot)
        self.assertNotIn('s.AsSpan(53, 32)', self.aot)

    def test_shared_views_without_pull_step(self):
        # The interpreter register names are spans over the same AotState words.
        self.assertIn('Span<Vector128<byte>> xmm => AotXmmView();', self.aot)
        self.assertIn('Span<Vector128<byte>> ymmHi => AotYmmHiView();', self.aot)
        self.assertNotIn('AotXmmView().CopyTo(xmm', self.aot)
        self.assertNotIn('AotYmmHiView().CopyTo(ymmHi', self.aot)

    def test_pull_step_and_bridge_flags_removed_everywhere(self):
        # W1.1: no pull methods and no synced/pending bridge flags anywhere in the engine.
        for source in (self.aot, self.eng, self.simd, self.v3):
            self.assertNotIn('PullAotXmm', source)
            self.assertNotIn('PullAotYmm', source)
            self.assertNotIn('aotXmmSynced', source)
            self.assertNotIn('aotYmmSynced', source)
            self.assertNotIn('aotXmmPending', source)
            self.assertNotIn('aotYmmPending', source)

    def test_aot_exit_marks_shared_views_loaded_dirty(self):
        # AOT exit turns the DLL's xmm_dirty bits into the local loaded+dirty view state
        # on both the interrupt handoff and the regular exit.
        self.assertIn('if ((vecDirtyBits & 1u) != 0) { xmmLoaded = true; xmmDirty = true; }', self.aot)
        self.assertIn('if ((vecDirtyBits & 2u) != 0) { ymmLoaded = true; ymmDirty = true; }', self.aot)
        self.assertIn('if ((vdbI & 1u) != 0) { xmmLoaded = true; xmmDirty = true; }', self.aot)
        self.assertIn('if ((vdbI & 2u) != 0) { ymmLoaded = true; ymmDirty = true; }', self.aot)

    def test_layout_assertions_and_fail_closed(self):
        self.assertIn('Unsafe.AreSame(ref Unsafe.As<Vector128<byte>, ulong>(ref xv[i]), ref r[AotXmmWord + i * 2])', self.aot)
        self.assertIn('Unsafe.AreSame(ref Unsafe.As<Vector128<byte>, ulong>(ref yv[i]), ref r[AotYmmhWord + i * 2])', self.aot)
        self.assertIn('if (AotLayoutMismatch() is string layoutErr)', self.aot)
        self.assertIn('[aot-layout] rejected', self.aot)
        self.assertIn('return false;', self.aot)

    def test_no_unsafe_code(self):
        self.assertNotRegex(self.aot, r'\bunsafe\b')
        self.assertNotRegex(self.eng, r'\bunsafe\b')
        csproj = (PROBE_DIR / 'AotLayoutProbe.csproj').read_text(encoding='utf-8')
        self.assertIn('<AllowUnsafeBlocks>false</AllowUnsafeBlocks>', csproj)


class AotLayoutProbeTests(unittest.TestCase):
    def test_probe_matrix(self):
        base = ROOT / '.work'
        with tempfile.TemporaryDirectory(dir=base if base.is_dir() else None, prefix='aot-layout-') as tmp:
            work = Path(tmp)
            feed = work / 'feed'
            feed.mkdir()
            out = work / 'bin'
            build = subprocess.run(
                ['dotnet', 'build', str(PROBE_CSPROJ), '-c', 'Release', '--nologo',
                 '--artifacts-path', str(work / 'artifacts'), '--source', str(feed), '-o', str(out)],
                cwd=ROOT, capture_output=True, text=True, timeout=600)
            self.assertEqual(build.returncode, 0, build.stdout[-4000:] + build.stderr[-4000:])
            dll = out / 'AotLayoutProbe.dll'
            self.assertTrue(dll.is_file(), build.stdout[-2000:])
            proc = subprocess.run(['dotnet', str(dll)], cwd=ROOT, capture_output=True, text=True, timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stdout[-8000:] + proc.stderr[-4000:])
            self.assertIn('SUMMARY total=', proc.stdout)
            self.assertIn('failed=0', proc.stdout)
            self.assertNotIn('FAIL ', proc.stdout)


if __name__ == '__main__':
    unittest.main()
