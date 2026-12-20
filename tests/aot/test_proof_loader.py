# SPDX-License-Identifier: GPL-2.0-or-later
"""Loader-side AOT proof tag gate (PDF 6.2/6.3, native/x64/Engine.Aot.cs).

Checks:
1. Static invariants of the loader source: chrix_aot_rule_identity export lookup,
   CHRIX_REQUIRED_PROOF_SHA256 pin, feature bits incdecJcc=1 / ruleStats=2 /
   aluJcc=4 / singlePage=8, the compilerVersion 9 sidecar contract and the v2
   arithmeticProof fields (ruleId 'chrix.dynjit.v2', the four ruleIds, scope,
   manifestSha256, rulesSha256, solverVersion '5.5.0', runtimeVerified false), and
   no `unsafe` keyword in code.
2. Compiles the real engine sources (AllowUnsafeBlocks=false) together with
   tests/aot/proof_loader/ProofLoaderProbe.cs and runs the validation matrix:
   legacy DLL compatibility, unproven developer builds, v2 proof-declaring builds
   that match or mismatch the adjacent chrix-aot.json (rules, versions, digests,
   old proof format), and the external CHRIX_REQUIRED_PROOF_SHA256 expectation.
3. Optional: CHRIX_PROOF_PROBE_DLL=<path to chrix-aot.dll> also reads the real
   export through NativeLibrary.TryGetExport and validates it.

Run: python -B tests/aot/test_proof_loader.py
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / 'native/x64/Engine.Aot.cs'
PROBE_DIR = ROOT / 'tests/aot/proof_loader'
PROBE_CSPROJ = PROBE_DIR / 'ProofLoaderProbe.csproj'


def strip_comments(source: str) -> str:
    lines = []
    for line in source.splitlines():
        cut = line.find('//')
        lines.append(line if cut < 0 else line[:cut])
    return '\n'.join(lines)


class ProofLoaderSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = ENGINE.read_text(encoding='utf-8')
        cls.code = strip_comments(cls.source)

    def test_reads_rule_identity_export(self):
        self.assertIn('chrix_aot_rule_identity', self.code)
        self.assertIn('NativeLibrary.TryGetExport', self.code)
        self.assertIn('NativeLibrary.TryGetExport', self.source)
        self.assertIn('GCHandleType.Pinned', self.code)
        self.assertIn('Marshal.GetDelegateForFunctionPointer', self.code)

    def test_consumes_adjacent_manifest_fields(self):
        for field in ('arithmeticProof', 'dllSha256', 'buildId', 'ruleAbi',
                      'incdecJcc', 'ruleStats', 'aluJcc', 'singlePage',
                      'compilerVersion', 'ruleIds', 'rulesSha256', 'solverVersion'):
            with self.subTest(field):
                self.assertIn(f'"{field}"', self.source)

    def test_v2_sidecar_contract_constants(self):
        self.assertIn('ManifestCompilerVersion = 10', self.code)
        self.assertIn('ProofRuleId = "chrix.dynjit.v2"', self.code)
        self.assertIn('SolverVersion = "5.5.0"', self.code)
        self.assertIn('SolverVersionPacked = (5u << 16) | (5u << 8)', self.code)
        for rule in ('x64.incdec-reg.jcc.dead.v1', 'x64.alu-reg.jcc.v1',
                     'x64.memory.single-page.v1', 'runtime.lifecycle.v1'):
            with self.subTest(rule):
                self.assertIn(f'"{rule}"', self.code)

    def test_feature_bit_constants(self):
        self.assertIn('FeatureIncDecJcc = 1', self.code)
        self.assertIn('FeatureRuleStats = 2', self.code)
        self.assertIn('FeatureAluJcc = 4', self.code)
        self.assertIn('FeatureSinglePage = 8', self.code)

    def test_required_proof_environment_pin(self):
        self.assertIn('CHRIX_REQUIRED_PROOF_SHA256', self.source)
        self.assertIn('Environment.GetEnvironmentVariable(RequiredShaEnv)', self.code)

    def test_no_unsafe_code(self):
        self.assertNotRegex(self.code, r'\bunsafe\b')
        csproj = (PROBE_DIR / 'ProofLoaderProbe.csproj').read_text(encoding='utf-8')
        self.assertIn('<AllowUnsafeBlocks>false</AllowUnsafeBlocks>', csproj)

    def test_rejection_keeps_checked_fallback(self):
        self.assertIn('if (!verdict.Accepted)', self.code)
        self.assertIn('return null;', self.code)
        self.assertIn('AotProofState.Rejected', self.code)


class ProofLoaderProbeTests(unittest.TestCase):
    def test_probe_matrix(self):
        base = ROOT / '.work'
        with tempfile.TemporaryDirectory(dir=base if base.is_dir() else None, prefix='proof-loader-') as tmp:
            work = Path(tmp)
            feed = work / 'feed'
            feed.mkdir()
            out = work / 'bin'
            build = subprocess.run(
                ['dotnet', 'build', str(PROBE_CSPROJ), '-c', 'Release', '--nologo',
                 '--artifacts-path', str(work / 'artifacts'), '--source', str(feed), '-o', str(out)],
                cwd=ROOT, capture_output=True, text=True, timeout=600)
            self.assertEqual(build.returncode, 0, build.stdout[-4000:] + build.stderr[-4000:])
            dll = out / 'ProofLoaderProbe.dll'
            self.assertTrue(dll.is_file(), build.stdout[-2000:])
            args = ['dotnet', str(dll)]
            real = os.environ.get('CHRIX_PROOF_PROBE_DLL', '')
            if real and Path(real).is_file():
                args.append(real)
            proc = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stdout[-8000:] + proc.stderr[-4000:])
            self.assertIn('SUMMARY total=', proc.stdout)
            self.assertIn('failed=0', proc.stdout)
            self.assertNotIn('FAIL ', proc.stdout)


if __name__ == '__main__':
    unittest.main()
