#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W3 default DynJIT build without WSL: native Windows clang + lld-link.

Hermetic checks (no clang, no WSL, no Z3, no full compile):

1. Backend selection: default --dynjit-only builds select the native Windows
   toolchain; offline ELF AOT (--elf), explicit --rootfs/--llvm-prefix (CLI or
   env) and the formal --proof-manifest replay keep the WSL path.
2. Flag contract: native and WSL builds share the freestanding flags
   (--target=x86_64-pc-windows-msvc, -ffreestanding, -fno-builtin,
   -mno-stack-arg-probe, -fno-exceptions, -fno-asynchronous-unwind-tables),
   link with /DLL /NOENTRY /CETCOMPAT /OPT:REF and add no DLL imports.
3. Toolchain discovery: explicit full path (--clang/--lld-link or
   CHRIX_AOT_CLANG/CHRIX_AOT_LLD_LINK), a toolchain directory
   (--windows-toolchain or CHRIX_AOT_WINDOWS_TOOLCHAIN: bin dir or prefix)
   or PATH, with accurate errors for missing tools, relative paths, probe
   failures and wrong LLVM majors.
4. compile_dll_windows drives clang per shard and lld-link once, writes the
   DLL, rejects DLL imports via the PE import directory and propagates
   compiler errors.
5. AOT sidecar metadata: abiVersion 2 (matches aot_runtime.h AOT_ABI_VERSION),
   compilerVersion 10 and a verifiable build toolchain identity (compiler and
   linker paths, versions, SHA-256 digests, flags, identitySha256).
6. The default package build (chrix_aot.py --dynjit-only --release and
   chrix-build.ps1) never invokes WSL, Z3 proof replay or profile builds, and
   no source hardcodes the developer LLVM working directory.

Run: python -B tests/aot/test_windows_compiler.py
"""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools.aot import chrix_aot as aot

EXPECTED_COMPILE_FLAGS = (
    "--target=x86_64-pc-windows-msvc -msse4.2 -maes -mpclmul -mavx2 -mfma -mbmi -mbmi2 -mf16c "
    "-ffreestanding -fno-builtin -mno-stack-arg-probe -fno-exceptions "
    "-fno-asynchronous-unwind-tables -Wno-unused-label"
)
CLANG_VERSION = "clang version 22.1.2 (https://github.com/llvm/llvm-project 22.1.2)"
LLD_VERSION = "LLD 22.1.2 (compatible with GNU linkers)"


def minimal_pe(imports: int = 0) -> bytes:
    """Build a minimal PE32+ image with an optional non-empty import directory."""
    e_lfanew = 0x40
    opt_size = 240
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    pe = bytearray()
    pe += b"PE\0\0"
    pe += struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, opt_size, 0x2022)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 108, 16)
    if imports:
        struct.pack_into("<II", opt, 112 + 8, 0x2000, 20 * imports)
    pe += opt
    sect = bytearray(40)
    sect[0:6] = b".rdata"
    struct.pack_into("<IIII", sect, 8, 0x1000, 0x2000, 0x1000, 0x200)
    struct.pack_into("<I", sect, 36, 0x40000040)
    pe += sect
    raw = bytearray(dos) + bytes(pe)
    raw += bytes(0x200 - len(raw))
    rdata = bytearray(0x1000)
    for i in range(imports):
        struct.pack_into("<IIIII", rdata, i * 20, 0x2080, 0, 0, 0x2060, 0x2080)
    raw += rdata
    return bytes(raw)


def ns(**overrides):
    base = dict(
        dynjit_only=True, rootfs="", llvm_prefix=None, clang="", lld_link="",
        windows_toolchain="", proof_manifest=None, no_proof=False,
    )
    base.update(overrides)
    return types.SimpleNamespace(**base)


def completed(cmd, rc=0, out="", err=""):
    return subprocess.CompletedProcess(cmd, rc, out, err)


def recompute_identity(meta: dict) -> str:
    body = {k: v for k, v in meta.items() if k != "identitySha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def fake_toolchain(tmp: Path) -> tuple[aot.WindowsToolchain, Path, Path]:
    clang = tmp / "clang.exe"
    lld = tmp / "lld-link.exe"
    clang.write_bytes(b"clang-binary")
    lld.write_bytes(b"lld-binary")
    tc = aot.WindowsToolchain(
        clang=clang, lld_link=lld,
        clang_version=CLANG_VERSION, clang_sha256=hashlib.sha256(b"clang-binary").hexdigest(),
        lld_version=LLD_VERSION, lld_sha256=hashlib.sha256(b"lld-binary").hexdigest(),
    )
    return tc, clang, lld


class BackendSelectionTests(unittest.TestCase):
    def test_default_dynjit_selects_windows_native(self):
        self.assertEqual(aot.select_toolchain_mode(ns(), {}), "windows-native")

    def test_offline_elf_aot_keeps_wsl(self):
        self.assertEqual(aot.select_toolchain_mode(ns(dynjit_only=False), {}), "wsl")

    def test_explicit_rootfs_and_llvm_prefix_keep_wsl(self):
        self.assertEqual(aot.select_toolchain_mode(ns(rootfs="/rootfs"), {}), "wsl")
        self.assertEqual(aot.select_toolchain_mode(ns(llvm_prefix="/opt/llvm"), {}), "wsl")
        self.assertEqual(aot.select_toolchain_mode(ns(), {"CHRIX_AOT_ROOTFS": "/rootfs"}), "wsl")
        self.assertEqual(aot.select_toolchain_mode(ns(), {"CHRIX_AOT_LLVM_PREFIX": "/opt/llvm"}), "wsl")

    def test_formal_proof_replay_keeps_wsl_unless_native_paths_are_explicit(self):
        self.assertEqual(aot.select_toolchain_mode(ns(proof_manifest=Path("proof.json")), {}), "wsl")
        self.assertEqual(
            aot.select_toolchain_mode(
                ns(proof_manifest=Path("proof.json"), clang=r"C:\llvm\bin\clang.exe"), {}),
            "windows-native",
        )
        self.assertEqual(
            aot.select_toolchain_mode(
                ns(proof_manifest=Path("proof.json"), windows_toolchain=r"C:\llvm\bin"), {}),
            "windows-native",
        )

    def test_explicit_windows_toolchain_selects_windows_native(self):
        self.assertEqual(
            aot.select_toolchain_mode(ns(windows_toolchain=r"C:\llvm\bin"), {}), "windows-native")
        self.assertEqual(
            aot.select_toolchain_mode(ns(lld_link=r"C:\llvm\bin\lld-link.exe"), {}), "windows-native")

    def test_no_proof_with_proof_manifest_is_rejected(self):
        argv = ["chrix_aot.py", "--dynjit-only", "--no-proof", "--proof-manifest", "proof.json",
                "--work", "w", "--out", "o.dll"]
        with patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                aot.main()
        self.assertEqual(cm.exception.code, 2)

    def test_native_paths_cannot_be_combined_with_offline_elf(self):
        for extra in (["--clang", r"C:\llvm\bin\clang.exe"], ["--windows-toolchain", r"C:\llvm\bin"]):
            with self.subTest(extra=extra):
                argv = ["chrix_aot.py", "--elf", "a.elf", *extra,
                        "--work", "w", "--out", "o.dll"]
                with patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as cm:
                        aot.main()
                self.assertEqual(cm.exception.code, 2)


class FlagContractTests(unittest.TestCase):
    def test_freestanding_flags_match_existing_script(self):
        self.assertEqual(aot.AOT_COMPILE_FLAGS, EXPECTED_COMPILE_FLAGS)
        self.assertTrue(aot.AOT_COMPILE_FLAGS.startswith(f"--target={aot.AOT_TARGET_TRIPLE} "))
        for token in ("-ffreestanding", "-fno-builtin", "-mno-stack-arg-probe",
                      "-fno-exceptions", "-fno-asynchronous-unwind-tables",
                      "-mavx2", "-mfma", "-mbmi", "-mbmi2", "-mf16c", "-maes", "-mpclmul"):
            with self.subTest(token):
                self.assertIn(token, aot.AOT_COMPILE_FLAGS.split())

    def test_link_flags_add_no_dll_imports(self):
        self.assertEqual(aot.AOT_LINK_FLAGS, ("/DLL", "/NOENTRY", "/CETCOMPAT", "/OPT:REF"))
        for flag in aot.AOT_LINK_FLAGS:
            self.assertFalse(flag.lower().endswith(".lib"))
            self.assertFalse(flag.lower().startswith("/defaultlib"))
            self.assertFalse(flag.lower().startswith("/implib"))

    def test_wsl_script_uses_shared_flags_and_reports_toolchain_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            out = work / "out" / "chrix-aot.dll"
            hot = [work / "aot_hot_00.c", work / "aot_tables.c"]
            cold = [work / "aot_cold_00.c"]
            for f in hot + cold:
                f.write_text("int x;\n", encoding="utf-8")
            seen = {}

            def fake_run(cmd, **kwargs):
                seen.setdefault("cmds", []).append(list(cmd))
                seen["inner"] = (work / "compile_inner.sh").read_text(encoding="utf-8")
                if (work / "compile_outer.sh").exists():
                    seen["outer"] = (work / "compile_outer.sh").read_text(encoding="utf-8")
                (work / "toolchain.env").write_text(
                    "clang.path=/usr/lib/llvm-22/bin/clang-22\n"
                    f"clang.version={CLANG_VERSION}\n"
                    f"clang.sha256={'a' * 64}\n"
                    "lld-link.path=/usr/lib/llvm-22/bin/lld-link\n"
                    f"lld-link.version={LLD_VERSION}\n"
                    f"lld-link.sha256={'b' * 64}\n",
                    encoding="utf-8",
                )
                (work / "chrix-aot.dll").write_bytes(b"MZ-wsl-built")
                return completed(cmd)

            with patch.object(aot.subprocess, "run", side_effect=fake_run):
                meta = aot.compile_dll_wsl(
                    work, hot, cold, out, 4, "", "-O2", "-Os -fno-unroll-loops", "/opt/llvm-prefix")
            inner = seen["inner"]
            self.assertIn(aot.AOT_COMPILE_FLAGS, inner)
            self.assertIn("-O2", inner)
            self.assertIn("-Os -fno-unroll-loops", inner)
            self.assertIn("lld-link /DLL /NOENTRY /CETCOMPAT /OPT:REF /OUT:chrix-aot.dll", inner)
            self.assertIn('clang --version | grep -E "clang version 22[.]"', inner)
            self.assertIn('lld-link --version | grep -E "LLD 22[.]"', inner)
            self.assertIn("sha256sum", inner)
            self.assertIn("toolchain.env", inner)
            self.assertNotIn(".lib", inner.lower())
            self.assertNotIn("/defaultlib", inner.lower())
            self.assertTrue(out.is_file())
            self.assertEqual(seen["cmds"][0][:3], ["wsl", "--exec", "bash"])
            self.assertEqual(meta["mode"], "wsl-llvm-prefix")
            self.assertEqual(meta["compiler"]["path"], "/usr/lib/llvm-22/bin/clang-22")
            self.assertEqual(meta["compiler"]["sha256"], "a" * 64)
            self.assertEqual(meta["linker"]["sha256"], "b" * 64)
            self.assertEqual(meta["flags"]["common"], aot.AOT_COMPILE_FLAGS)
            self.assertEqual(meta["identitySha256"], recompute_identity(meta))

    def test_wsl_rootfs_keeps_chroot_path_and_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            out = work / "chrix-aot.dll"
            hot = [work / "aot_hot_00.c"]
            hot[0].write_text("int x;\n", encoding="utf-8")
            seen = {}

            def fake_run(cmd, **kwargs):
                seen["cmd"] = list(cmd)
                seen["outer"] = (work / "compile_outer.sh").read_text(encoding="utf-8")
                (work / "toolchain.env").write_text(
                    "clang.path=/usr/lib/llvm-22/bin/clang-22\n"
                    "clang.version=clang version 22.1.2\n"
                    f"clang.sha256={'c' * 64}\n"
                    "lld-link.path=/usr/lib/llvm-22/bin/lld-link\n"
                    "lld-link.version=LLD 22.1.2\n"
                    f"lld-link.sha256={'d' * 64}\n",
                    encoding="utf-8",
                )
                (work / "chrix-aot.dll").write_bytes(b"MZ-rootfs-built")
                return completed(cmd)

            with patch.object(aot.subprocess, "run", side_effect=fake_run):
                meta = aot.compile_dll_wsl(work, hot, [], out, 2, "/srv/chrix-rootfs", "-O2", "-Os", "")
            self.assertIn("chroot", seen["outer"])
            self.assertIn("mount --bind", seen["outer"])
            self.assertIn("/srv/chrix-rootfs", seen["outer"])
            self.assertEqual(seen["cmd"][:3], ["wsl", "--", "sudo"])
            self.assertEqual(meta["mode"], "wsl-rootfs")
            self.assertEqual(meta["identitySha256"], recompute_identity(meta))

    def test_wsl_missing_or_malformed_identity_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            out = work / "chrix-aot.dll"
            c = work / "aot_hot_00.c"
            c.write_text("int x;\n", encoding="utf-8")

            def no_identity(cmd, **kwargs):
                (work / "chrix-aot.dll").write_bytes(b"MZ")
                return completed(cmd)

            with patch.object(aot.subprocess, "run", side_effect=no_identity):
                with self.assertRaisesRegex(RuntimeError, "toolchain identity"):
                    aot.compile_dll_wsl(work, [c], [], out, 1, "", "-O2", "-Os", "/p")

            def bad_identity(cmd, **kwargs):
                (work / "toolchain.env").write_text(
                    "clang.path=/c\nclang.version=clang version 22.1.2\nclang.sha256=xyz\n"
                    "lld-link.path=/l\nlld-link.version=LLD 22.1.2\n" + f"lld-link.sha256={'e' * 64}\n",
                    encoding="utf-8",
                )
                (work / "chrix-aot.dll").write_bytes(b"MZ")
                return completed(cmd)

            with patch.object(aot.subprocess, "run", side_effect=bad_identity):
                with self.assertRaisesRegex(RuntimeError, "malformed"):
                    aot.compile_dll_wsl(work, [c], [], out, 1, "", "-O2", "-Os", "/p")


class WindowsToolchainTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.tc, self.clang, self.lld = fake_toolchain(self.tmp)

    def tearDown(self):
        self._tmp.cleanup()

    @staticmethod
    def runner(clang_out=CLANG_VERSION, lld_out=LLD_VERSION, rc=0, err=""):
        def run(cmd, **kwargs):
            name = Path(cmd[0]).name.lower()
            if "clang" in name:
                return completed(cmd, rc, clang_out, err)
            if "lld" in name:
                return completed(cmd, rc, lld_out, err)
            raise AssertionError(cmd)
        return run

    def test_explicit_full_paths_resolve_and_hash_binaries(self):
        tc = aot.resolve_windows_toolchain(
            str(self.clang), str(self.lld), env={}, which=lambda name: None, runner=self.runner())
        self.assertEqual(tc.clang, self.clang.resolve())
        self.assertEqual(tc.lld_link, self.lld.resolve())
        self.assertEqual(tc.clang_version, CLANG_VERSION)
        self.assertEqual(tc.lld_version, LLD_VERSION)
        self.assertEqual(tc.clang_sha256, hashlib.sha256(b"clang-binary").hexdigest())
        self.assertEqual(tc.lld_sha256, hashlib.sha256(b"lld-binary").hexdigest())
        self.assertEqual(tc.mode, "windows-native")

    def test_env_paths_and_path_lookup_resolve(self):
        env = {"CHRIX_AOT_CLANG": str(self.clang), "CHRIX_AOT_LLD_LINK": str(self.lld)}
        tc = aot.resolve_windows_toolchain(env=env, which=lambda name: None, runner=self.runner())
        self.assertEqual(tc.clang, self.clang.resolve())

        found = {"clang": str(self.clang), "lld-link": str(self.lld)}
        tc2 = aot.resolve_windows_toolchain(env={}, which=lambda name: found[name], runner=self.runner())
        self.assertEqual(tc2.clang, self.clang.resolve())
        self.assertEqual(tc2.lld_link, self.lld.resolve())

    def test_missing_tools_report_accurate_errors(self):
        with self.assertRaises(RuntimeError) as cm:
            aot.resolve_windows_toolchain(env={}, which=lambda name: None, runner=self.runner())
        msg = str(cm.exception)
        self.assertIn("clang not found", msg)
        self.assertIn("CHRIX_AOT_CLANG", msg)
        self.assertIn("--windows-toolchain", msg)
        self.assertIn("PATH", msg)
        self.assertIn("does not need WSL", msg)

        only_clang = {"clang": str(self.clang)}
        with self.assertRaises(RuntimeError) as cm:
            aot.resolve_windows_toolchain(env={}, which=lambda name: only_clang.get(name), runner=self.runner())
        msg = str(cm.exception)
        self.assertIn("lld-link not found", msg)
        self.assertIn("CHRIX_AOT_LLD_LINK", msg)

    def test_windows_toolchain_directory_resolves_bin_dir_and_prefix(self):
        tc = aot.resolve_windows_toolchain(
            windows_toolchain=str(self.tmp), env={}, which=lambda name: None, runner=self.runner())
        self.assertEqual(tc.clang, self.clang.resolve())
        self.assertEqual(tc.lld_link, self.lld.resolve())
        self.assertEqual(tc.clang_sha256, hashlib.sha256(b"clang-binary").hexdigest())
        self.assertEqual(tc.lld_sha256, hashlib.sha256(b"lld-binary").hexdigest())
        self.assertEqual(tc.mode, "windows-native")

        prefix = self.tmp / "llvm-prefix"
        bindir = prefix / "bin"
        bindir.mkdir(parents=True)
        (bindir / "clang.exe").write_bytes(b"prefix-clang")
        (bindir / "lld-link.exe").write_bytes(b"prefix-lld")
        tc2 = aot.resolve_windows_toolchain(
            windows_toolchain=str(prefix), env={}, which=lambda name: None, runner=self.runner())
        self.assertEqual(tc2.clang, (bindir / "clang.exe").resolve())
        self.assertEqual(tc2.lld_link, (bindir / "lld-link.exe").resolve())
        self.assertEqual(tc2.clang_sha256, hashlib.sha256(b"prefix-clang").hexdigest())

        tc3 = aot.resolve_windows_toolchain(
            env={aot.WINDOWS_TOOLCHAIN_ENV: str(self.tmp)}, which=lambda name: None, runner=self.runner())
        self.assertEqual(tc3.clang, self.clang.resolve())

    def test_explicit_tool_paths_override_windows_toolchain(self):
        other = self.tmp / "other-clang.exe"
        other.write_bytes(b"other-clang")
        tc = aot.resolve_windows_toolchain(
            str(other), "", str(self.tmp), env={}, which=lambda name: None, runner=self.runner())
        self.assertEqual(tc.clang, other.resolve())
        self.assertEqual(tc.clang_sha256, hashlib.sha256(b"other-clang").hexdigest())
        self.assertEqual(tc.lld_link, self.lld.resolve())

    def test_invalid_windows_toolchain_directory_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "windows toolchain directory not found"):
            aot.resolve_windows_toolchain(
                windows_toolchain=str(self.tmp / "missing"), env={}, which=lambda name: None, runner=self.runner())
        empty = self.tmp / "empty"
        empty.mkdir()
        with self.assertRaisesRegex(RuntimeError, "missing clang.exe/lld-link.exe"):
            aot.resolve_windows_toolchain(
                windows_toolchain=str(empty), env={}, which=lambda name: None, runner=self.runner())

    def test_relative_or_missing_explicit_path_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "absolute full path"):
            aot.resolve_windows_toolchain("clang.exe", str(self.lld), env={}, which=lambda n: None, runner=self.runner())
        missing = self.tmp / "missing-clang.exe"
        with self.assertRaisesRegex(RuntimeError, "not found at"):
            aot.resolve_windows_toolchain(str(missing), str(self.lld), env={}, which=lambda n: None, runner=self.runner())

    def test_wrong_llvm_major_and_probe_failure_are_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "LLVM 22 is required"):
            aot.resolve_windows_toolchain(
                str(self.clang), str(self.lld), env={}, which=lambda n: None,
                runner=self.runner(clang_out="clang version 21.1.0"))
        with self.assertRaisesRegex(RuntimeError, "LLVM 22 is required"):
            aot.resolve_windows_toolchain(
                str(self.clang), str(self.lld), env={}, which=lambda n: None,
                runner=self.runner(lld_out="LLD 21.1.0 (compatible with GNU linkers)"))
        with self.assertRaisesRegex(RuntimeError, "boom"):
            aot.resolve_windows_toolchain(
                str(self.clang), str(self.lld), env={}, which=lambda n: None,
                runner=self.runner(rc=1, err="boom"))


class WindowsCompileTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.work = Path(self._tmp.name)
        self.tc, _, _ = fake_toolchain(self.work)
        self.hot = [self.work / "aot_hot_00.c", self.work / "aot_tables.c"]
        self.cold = [self.work / "aot_cold_00.c"]
        for f in self.hot + self.cold:
            f.write_text("int x;\n", encoding="utf-8")
        self.out = self.work / "out" / "chrix-aot.dll"

    def tearDown(self):
        self._tmp.cleanup()

    def test_clang_and_lld_link_commands_and_no_imports(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if "-c" in cmd:
                obj = Path(cmd[cmd.index("-o") + 1])
                obj.write_bytes(b"OBJ:" + Path(cmd[cmd.index("-c") + 1]).name.encode())
                return completed(cmd)
            out_arg = next(a for a in cmd if a.startswith("/OUT:"))
            Path(out_arg[5:]).write_bytes(minimal_pe())
            return completed(cmd)

        aot.compile_dll_windows(
            self.work, self.hot, self.cold, self.out, 2, "-O2", "-Os -fno-unroll-loops", self.tc, runner=fake_run)
        self.assertTrue(self.out.is_file())
        self.assertEqual(aot.pe_import_count(self.out), 0)
        aot.verify_no_dll_imports(self.out)

        clang_calls = [c for c in calls if "-c" in c]
        link_calls = [c for c in calls if c[0] == str(self.tc.lld_link)]
        self.assertEqual(len(clang_calls), 3)
        self.assertEqual(len(link_calls), 1)
        for cmd in clang_calls:
            self.assertEqual(cmd[0], str(self.tc.clang))
            for token in ("-ffreestanding", "-fno-builtin", "-mno-stack-arg-probe",
                          "-fno-exceptions", "-fno-asynchronous-unwind-tables", "-mavx2", "-mbmi2", "-mf16c"):
                self.assertIn(token, cmd)
            self.assertIn("--target=x86_64-pc-windows-msvc", cmd)
        by_name = {Path(c[c.index("-c") + 1]).name: c for c in clang_calls}
        self.assertIn("-O2", by_name["aot_hot_00.c"])
        self.assertIn("-O2", by_name["aot_tables.c"])
        self.assertIn("-Os", by_name["aot_cold_00.c"])
        self.assertIn("-fno-unroll-loops", by_name["aot_cold_00.c"])

        link = link_calls[0]
        for flag in ("/DLL", "/NOENTRY", "/CETCOMPAT", "/OPT:REF"):
            self.assertIn(flag, link)
        self.assertIn(f"/OUT:{self.out}", link)
        objs = [a for a in link if a.endswith(".obj")]
        self.assertEqual(len(objs), 3)
        for arg in link:
            self.assertFalse(arg.lower().endswith(".lib"))
            self.assertFalse(arg.lower().startswith("/defaultlib"))
            self.assertFalse(arg.lower().startswith("/implib"))

    def test_import_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pe = Path(tmp) / "with-import.dll"
            pe.write_bytes(minimal_pe(imports=1))
            self.assertEqual(aot.pe_import_count(pe), 1)
            with self.assertRaisesRegex(RuntimeError, "import"):
                aot.verify_no_dll_imports(pe)

    def test_clang_failure_is_propagated(self):
        def failing(cmd, **kwargs):
            if "-c" in cmd:
                return completed(cmd, 1, "", "clang: error: bad token")
            return completed(cmd)

        with self.assertRaises(RuntimeError) as cm:
            aot.compile_dll_windows(
                self.work, self.hot, self.cold, self.out, 1, "-O2", "-Os", self.tc, runner=failing)
        msg = str(cm.exception)
        self.assertIn("Windows clang compilation failed", msg)
        self.assertIn("aot_hot_00.c", msg)
        self.assertIn("bad token", msg)

    def test_linked_imports_fail_closed(self):
        def importing(cmd, **kwargs):
            if "-c" in cmd:
                Path(cmd[cmd.index("-o") + 1]).write_bytes(b"OBJ")
                return completed(cmd)
            Path(next(a for a in cmd if a.startswith("/OUT:"))[5:]).write_bytes(minimal_pe(imports=1))
            return completed(cmd)

        with self.assertRaisesRegex(RuntimeError, "import"):
            aot.compile_dll_windows(
                self.work, self.hot, self.cold, self.out, 1, "-O2", "-Os", self.tc, runner=importing)


class MetadataTests(unittest.TestCase):
    def test_runtime_abi_and_compiler_version_are_synced(self):
        self.assertEqual(aot.runtime_abi_version(), 2)
        header = (ROOT / "tools/aot/aot_runtime.h").read_text(encoding="utf-8")
        self.assertRegex(header, r"#define\s+AOT_ABI_VERSION\s+2u\b")
        self.assertEqual(aot.AOT_COMPILER_VERSION, 10)
        self.assertEqual(aot.AOT_TARGET_TRIPLE, "x86_64-pc-windows-msvc")

    def test_toolchain_identity_is_verifiable(self):
        meta = aot.make_toolchain_metadata(
            "windows-native", r"C:\llvm\bin\clang.exe", CLANG_VERSION, "a" * 64,
            r"C:\llvm\bin\lld-link.exe", LLD_VERSION, "b" * 64, "-O2", "-Os -fno-unroll-loops")
        self.assertEqual(meta["identitySha256"], recompute_identity(meta))
        self.assertEqual(meta["compiler"]["sha256"], "a" * 64)
        self.assertEqual(meta["linker"]["sha256"], "b" * 64)
        self.assertEqual(meta["flags"]["common"], aot.AOT_COMPILE_FLAGS)
        self.assertEqual(meta["flags"]["link"], list(aot.AOT_LINK_FLAGS))
        changed = dict(meta, compiler=dict(meta["compiler"], sha256="c" * 64))
        self.assertNotEqual(recompute_identity(changed), meta["identitySha256"])

    def test_default_package_build_emits_abi2_compiler10_toolchain_without_wsl_or_z3(self):
        for argv_extra in (["--no-proof"], []):
            with self.subTest(argv_extra=argv_extra), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp) / "work"
                out = Path(tmp) / "out" / "chrix-aot.dll"
                tc, clang, lld = fake_toolchain(Path(tmp))
                compiled = {}

                def fake_compile(work_dir, hot, cold, out_dll, jobs, opt, cold_opt, toolchain):
                    compiled["toolchain"] = toolchain
                    compiled["hot"] = list(hot)
                    compiled["cold"] = list(cold)
                    out_dll.parent.mkdir(parents=True, exist_ok=True)
                    out_dll.write_bytes(minimal_pe())

                argv = ["chrix_aot.py", "--dynjit-only", "--release", *argv_extra,
                        "--work", str(work), "--out", str(out)]
                with patch.object(sys, "argv", argv), \
                        patch.object(aot, "resolve_windows_toolchain", return_value=tc) as resolver, \
                        patch.object(aot, "compile_dll_windows", side_effect=fake_compile), \
                        patch.object(aot, "resolve_wsl_rootfs", side_effect=AssertionError("WSL must not be used")), \
                        patch.object(aot, "checked_proof", side_effect=AssertionError("Z3 proof must not run")), \
                        contextlib.redirect_stdout(io.StringIO()):
                    rc = aot.main()
                self.assertEqual(rc, 0)
                resolver.assert_called_once_with("", "", "")
                self.assertIs(compiled["toolchain"], tc)
                manifest = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["abiVersion"], 2)
                self.assertEqual(manifest["compilerVersion"], 10)
                self.assertEqual(manifest["mode"], "dynjit-only")
                self.assertIsNone(manifest["arithmeticProof"])
                self.assertRegex(manifest["buildId"], r"^[0-9a-f]{16}$")
                self.assertEqual(manifest["dllSha256"], hashlib.sha256(out.read_bytes()).hexdigest())
                meta = manifest["toolchain"]
                self.assertEqual(meta["mode"], "windows-native")
                self.assertEqual(meta["target"], "x86_64-pc-windows-msvc")
                self.assertEqual(meta["compiler"]["path"], str(clang))
                self.assertEqual(meta["compiler"]["version"], CLANG_VERSION)
                self.assertEqual(meta["compiler"]["sha256"], tc.clang_sha256)
                self.assertEqual(meta["linker"]["path"], str(lld))
                self.assertEqual(meta["linker"]["sha256"], tc.lld_sha256)
                self.assertEqual(meta["flags"]["common"], aot.AOT_COMPILE_FLAGS)
                self.assertEqual(meta["flags"]["link"], list(aot.AOT_LINK_FLAGS))
                self.assertEqual(meta["identitySha256"], recompute_identity(meta))

    def test_windows_toolchain_cli_argument_is_passed_to_resolver(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            out = Path(tmp) / "out" / "chrix-aot.dll"
            tc, _, _ = fake_toolchain(Path(tmp))

            def fake_compile(work_dir, hot, cold, out_dll, jobs, opt, cold_opt, toolchain):
                out_dll.parent.mkdir(parents=True, exist_ok=True)
                out_dll.write_bytes(minimal_pe())

            argv = ["chrix_aot.py", "--dynjit-only", "--release", "--no-proof",
                    "--windows-toolchain", str(Path(tmp)),
                    "--work", str(work), "--out", str(out)]
            with patch.object(sys, "argv", argv), \
                    patch.object(aot, "resolve_windows_toolchain", return_value=tc) as resolver, \
                    patch.object(aot, "compile_dll_windows", side_effect=fake_compile), \
                    patch.object(aot, "resolve_wsl_rootfs", side_effect=AssertionError("WSL must not be used")), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(aot.main(), 0)
            resolver.assert_called_once_with("", "", str(Path(tmp)))
            manifest = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["toolchain"]["compiler"]["path"], str(tc.clang))
            self.assertEqual(manifest["toolchain"]["identitySha256"], recompute_identity(manifest["toolchain"]))

    def test_missing_native_toolchain_fails_with_accurate_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            out = Path(tmp) / "chrix-aot.dll"
            argv = ["chrix_aot.py", "--dynjit-only", "--release", "--no-proof",
                    "--work", str(work), "--out", str(out)]
            err = io.StringIO()
            with patch.object(sys, "argv", argv), \
                    patch.object(aot, "resolve_windows_toolchain",
                                 side_effect=RuntimeError("clang not found: pass --clang <full path> or set CHRIX_AOT_CLANG")), \
                    patch.object(aot, "checked_proof", side_effect=AssertionError("Z3 proof must not run")), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = aot.main()
            self.assertEqual(rc, 1)
            self.assertIn("CHRIX_AOT_CLANG", err.getvalue())
            self.assertFalse(out.exists())

    def test_ps1_package_build_uses_native_toolchain_and_no_z3_or_profile(self):
        text = (ROOT / "tools/chrix-build.ps1").read_text(encoding="utf-8")
        self.assertIn("[string]$Clang", text)
        self.assertIn("[string]$LldLink", text)
        self.assertIn("[string]$WindowsToolchain", text)
        self.assertIn("CHRIX_AOT_CLANG", text)
        self.assertIn("CHRIX_AOT_LLD_LINK", text)
        self.assertIn("CHRIX_AOT_WINDOWS_TOOLCHAIN", text)
        self.assertIn("'--clang'", text)
        self.assertIn("'--lld-link'", text)
        self.assertIn("'--windows-toolchain'", text)
        self.assertIn("'--no-proof'", text)
        self.assertIn("'--dynjit-only'", text)
        self.assertIn("'--release'", text)
        self.assertIn("built for ABI 2", text)
        self.assertIn("not WSL", text)
        self.assertIn("$useWsl=$hasElf -or [bool]$proof -or [bool]$prefix -or [bool]$rootfs", text)
        self.assertNotIn("z3.exe", text.lower())
        self.assertNotIn("formal/run.py", text)
        self.assertNotIn("solver", text.lower())
        self.assertNotIn("CHRIX_AOT_PROFILE", text)
        self.assertNotIn("--hotpages", text)
        self.assertNotIn("win-llvm", text)

    def test_no_developer_toolchain_working_directory_is_hardcoded(self):
        for rel in ("tools/aot/chrix_aot.py", "tools/chrix-build.ps1"):
            with self.subTest(rel=rel):
                text = (ROOT / rel).read_text(encoding="utf-8")
                self.assertNotIn("win-llvm", text)
                self.assertNotIn("core-m1", text)


if __name__ == "__main__":
    unittest.main()
