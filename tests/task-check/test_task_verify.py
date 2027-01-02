# SPDX-License-Identifier: GPL-2.0-or-later
"""Lightweight unit tests for tools/task_verify.py (stdlib only, no builds).

Run:
    python -B -m unittest discover -s tests/task-check -p "test_*.py" -v

These tests only use temporary fake repositories and stub scripts; they never
build a project, start a machine or touch the host toolchain.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TOOL = ROOT / "tools" / "task_verify.py"

EXPECTED_SUITES = [
    "build", "oracle", "sdk", "mcp", "journal", "task-inputs", "effects",
    "projection", "product-test", "starry", "guest-task",
    "whp-smoke", "whp-guest", "whp-snapshot", "whp-devices", "upload", "task-team", "whp-package",
]
WHP_SUITES = {"whp-smoke", "whp-guest", "whp-snapshot", "whp-devices", "whp-package"}


def load_tool():
    spec = importlib.util.spec_from_file_location("chrix_task_verify", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tv = load_tool()


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def run_tool(root: Path, *args: str, env=None, timeout: float = 120):
    cmd = [sys.executable, "-B", str(TOOL), "--root", str(root), *args]
    return subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, env=env,
    )


def make_oracle_repo(root: Path, verify_body: str | None = None, contract_body: str | None = None) -> Path:
    write(root, "tests/task-v1/oracle/verify.py",
          verify_body if verify_body is not None else 'print("PASS task-v1 contract: 1 methods, 0 errors")\n')
    write(root, "tests/task-v1/oracle/contract.json", "{}\n")
    write(root, "tests/task-v1/oracle/vectors.json", "{}\n")
    write(root, "tests/task-v1/oracle/mock_service.py", "\n")
    write(root, "tests/task-v1/fixture/runner.py", "\n")
    write(root, "tests/task-v1/fixture/service.py", "\n")
    write(root, "tests/task-v1/fixture/script_reuse.json", "{}\n")
    write(root, "tests/task-v1/test_contract.py", contract_body if contract_body is not None else (
        "import unittest\n"
        "class T(unittest.TestCase):\n"
        "    def test_ok(self):\n"
        "        self.assertTrue(True)\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n"
    ))
    return root


class RegistryTests(unittest.TestCase):
    def test_suite_names_order_and_whp_flags(self):
        names = [suite.name for suite in tv.SUITES]
        self.assertEqual(names, EXPECTED_SUITES)
        for suite in tv.SUITES:
            self.assertEqual(suite.whp, suite.name in WHP_SUITES, suite.name)
            self.assertTrue(callable(suite.run), suite.name)
            self.assertTrue(suite.title, suite.name)

    def test_requires_paths_are_relative_and_sane(self):
        for suite in tv.SUITES:
            self.assertTrue(suite.requires, suite.name)
            for rel in suite.requires:
                self.assertNotIn("\\", rel)
                self.assertFalse(rel.startswith("/"), rel)
                self.assertNotIn("..", rel.split("/"), rel)
                self.assertNotIn("docs", rel.split("/"), rel)

    def test_expected_build_outputs_match_project_assembly_names(self):
        self.assertEqual(tv.PRODUCT_DLL, "product/bin/Release/net11.0/chrix.dll")
        self.assertEqual(tv.WORKER_DLL, "native/whp/worker/bin/Release/net11.0/chrix-tasks.dll")


class CliTests(unittest.TestCase):
    def test_list_prints_all_suites(self):
        result = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--list"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in EXPECTED_SUITES:
            self.assertIn(name, result.stdout)
        self.assertIn("[whp]", result.stdout)

    def test_unknown_only_is_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_tool(Path(tmp), "--only", "no-such-suite")
            self.assertEqual(result.returncode, 2)
            self.assertIn("unknown suite", result.stderr)

    def test_missing_root_is_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            result = subprocess.run(
                [sys.executable, "-B", str(TOOL), "--root", str(missing), "--list"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
            )
            # --list does not need the root; verify a run without --list rejects it.
            self.assertEqual(result.returncode, 0)
            result = run_tool(missing, "--only", "oracle")
            self.assertEqual(result.returncode, 2)


class OracleSuiteTests(unittest.TestCase):
    def test_oracle_pass_writes_log_and_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_oracle_repo(Path(tmp) / "repo")
            root.mkdir(exist_ok=True)
            result = run_tool(root, "--only", "oracle")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("PASS oracle", result.stdout)
            self.assertIn("OK", result.stdout)
            log = root / ".work/task-verify/logs/oracle.log"
            self.assertTrue(log.is_file(), result.stdout)
            self.assertIn("PASS task-v1 contract", log.read_text(encoding="utf-8"))

    def test_oracle_verify_failure_is_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_oracle_repo(Path(tmp) / "repo",
                                    verify_body='import sys\nprint("FAIL task-v1 contract: boom")\nsys.exit(1)\n')
            result = run_tool(root, "--only", "oracle")
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("FAIL oracle", result.stdout)
            self.assertIn("FAILED suites: oracle", result.stdout)

    def test_oracle_contract_test_failure_is_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_oracle_repo(Path(tmp) / "repo",
                                    contract_body="import sys\nsys.exit(1)\n")
            result = run_tool(root, "--only", "oracle")
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("FAIL oracle", result.stdout)

    def test_only_runs_selected_suites_in_canonical_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_oracle_repo(Path(tmp) / "repo")
            result = run_tool(root, "--only", "product-test,oracle")
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("[1/2] oracle", result.stdout)
            self.assertIn("[2/2] product-test", result.stdout)
            self.assertIn("SKIP product-test", result.stdout)
            self.assertNotIn("[1/2] sdk", result.stdout)


class SkipPromotionTests(unittest.TestCase):
    def test_missing_files_skip_by_default_and_require_whp_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            result = run_tool(root, "--only", "whp-smoke")
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("SKIP whp-smoke", result.stdout)
            self.assertIn("missing required file", result.stdout)
            result = run_tool(root, "--only", "whp-smoke", "--require-whp")
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("FAIL whp-smoke", result.stdout)
            self.assertIn("require-whp", result.stdout)

    def test_require_starry_promotes_missing_starry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            result = run_tool(root, "--only", "starry")
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("SKIP starry", result.stdout)
            result = run_tool(root, "--only", "starry", "--require-starry")
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("FAIL starry", result.stdout)
            self.assertIn("require-starry", result.stdout)

    def test_build_skips_when_dotnet_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            write(root, "native/whp/worker/Chrix.Tasks.csproj", "<Project/>\n")
            write(root, "product/Chrix.csproj", "<Project/>\n")
            empty_bin = Path(tmp) / "empty-bin"
            empty_bin.mkdir()
            env = dict(os.environ)
            env["PATH"] = str(empty_bin)
            result = run_tool(root, "--only", "build", env=env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("SKIP build", result.stdout)
            self.assertIn("dotnet", result.stdout)

    def test_whp_suite_with_stub_files_skips_without_pwsh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            write(root, "tests/whp/probe/run.ps1", "exit 0\n")
            write(root, "tests/whp/probe/check.py", "print('PASS all checks')\n")
            write(root, "native/whp/probe/build.ps1", "exit 0\n")
            empty_bin = Path(tmp) / "empty-bin"
            empty_bin.mkdir()
            env = dict(os.environ)
            env["PATH"] = str(empty_bin)
            result = run_tool(root, "--only", "whp-smoke", env=env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("SKIP whp-smoke", result.stdout)
            self.assertTrue("pwsh" in result.stdout or "Windows" in result.stdout, result.stdout)


class HelperTests(unittest.TestCase):
    def test_last_line_and_clip(self):
        self.assertEqual(tv.last_line("a\n\n b \n"), "b")
        self.assertEqual(tv.last_line(""), "")
        self.assertEqual(tv.clip("short", 10), "short")
        clipped = tv.clip("a" * 50, 10)
        self.assertEqual(len(clipped), 10)
        self.assertTrue(clipped.endswith("..."))

    def test_unittest_detail(self):
        self.assertEqual(tv.unittest_detail("Ran 32 tests in 20.1s\n\nOK\n"), "Ran 32 tests OK")
        self.assertEqual(tv.unittest_detail("Ran 8 tests in 80.5s\n\nOK (skipped=2)\n"), "Ran 8 tests OK (skipped=2)")
        self.assertEqual(tv.unittest_detail("Ran 2 tests in 0.1s\n\nFAILED (failures=1)\n"),
                         "Ran 2 tests FAILED (failures=1)")
        self.assertEqual(tv.unittest_detail("Ran 1 test in 0.0s\n\nOK\n"), "Ran 1 tests OK")

    def test_last_match_uses_the_last_occurrence(self):
        text = "SUMMARY passed=1 failed=0 skipped=0\nSUMMARY passed=15 failed=0 skipped=1 root=x\n"
        match = tv.last_match(text, r"^SUMMARY passed=(\d+) failed=(\d+) skipped=(\d+)\b")
        self.assertIsNotNone(match)
        self.assertEqual(match.groups(), ("15", "0", "1"))

    def test_suite_run_captures_output_and_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = tv.Context(root=root, work_dir=root / ".work/task-verify")
            run = tv.SuiteRun(ctx, "demo")
            result = run.cmd(
                [sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"],
                timeout=30,
            )
            self.assertEqual(result.returncode, 3)
            self.assertIn("out", result.text)
            self.assertIn("err", result.text)
            self.assertFalse(result.timed_out)
            result = run.cmd([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.5)
            self.assertTrue(result.timed_out)
            self.assertEqual(result.returncode, 124)
            self.assertIn("timeout", run.output())

    def test_resolve_input_origins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            ctx = tv.Context(root=root, work_dir=root / ".work/task-verify")
            self.assertEqual(
                tv.resolve_input(ctx, None, "CHRIX_X_KERNEL", ".work/k/bzImage", "kernel"),
                (None, None, None),
            )
            asset = root / ".work/k/bzImage"
            asset.parent.mkdir(parents=True)
            asset.write_bytes(b"x")
            path, origin, error = tv.resolve_input(ctx, None, "CHRIX_X_KERNEL", ".work/k/bzImage", "kernel")
            self.assertEqual((path, origin, error), (asset, "default", None))
            env_ctx = tv.Context(root=root, work_dir=root / ".work/task-verify",
                                 environ={**os.environ, "CHRIX_X_KERNEL": str(asset)})
            path, origin, error = tv.resolve_input(env_ctx, None, "CHRIX_X_KERNEL", ".work/k/bzImage", "kernel")
            self.assertEqual((path, origin, error), (asset, "env", None))
            path, origin, error = tv.resolve_input(ctx, str(root / "nope"), "CHRIX_X_KERNEL",
                                                   ".work/k/bzImage", "kernel")
            self.assertIsNone(path)
            self.assertEqual(origin, "cli")
            self.assertIn("not found", error)

    def test_resolve_starry_explicit_env_and_adjacent(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            root.mkdir()
            ctx = tv.Context(root=root, work_dir=root / ".work/task-verify")
            self.assertEqual(tv.resolve_starry(ctx), (None, None))
            project = base / "Starry" / "src" / "Starry.Store" / "Starry.Store.csproj"
            project.parent.mkdir(parents=True)
            project.write_text("<Project/>", encoding="utf-8")
            resolved, origin = tv.resolve_starry(ctx)
            self.assertEqual(Path(resolved).resolve(), project.resolve())
            self.assertEqual(origin, "../Starry")
            explicit = tv.Context(root=root, work_dir=root / ".work/task-verify",
                                  starry_src=str(base / "Starry" / "src"))
            resolved, origin = tv.resolve_starry(explicit)
            self.assertEqual(Path(resolved).resolve(), project.resolve())
            self.assertEqual(origin, "--starry-src")
            env_ctx = tv.Context(root=root, work_dir=root / ".work/task-verify",
                                 environ={**os.environ, "STARRY_SRC": str(base / "Starry")})
            resolved, origin = tv.resolve_starry(env_ctx)
            self.assertEqual(Path(resolved).resolve(), project.resolve())
            self.assertEqual(origin, "STARRY_SRC")
            missing = tv.Context(root=root, work_dir=root / ".work/task-verify",
                                 starry_src=str(base / "missing"))
            resolved, note = tv.resolve_starry(missing)
            self.assertIsNone(resolved)
            self.assertIn("not found", note)

    def test_resolve_srbk_prefers_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            root.mkdir()
            ctx = tv.Context(root=root, work_dir=root / ".work/task-verify")
            self.assertIsNone(tv.resolve_srbk(ctx))
            srbk = base / "Shirobako" / "src" / "Shirobako.Cli" / "bin" / "Release" / "net11.0" / "srbk.dll"
            srbk.parent.mkdir(parents=True)
            srbk.write_bytes(b"dll")
            self.assertEqual(tv.resolve_srbk(ctx), srbk)
            explicit = tv.Context(root=root, work_dir=root / ".work/task-verify",
                                  shirobako_srbk=str(srbk))
            self.assertEqual(tv.resolve_srbk(explicit), srbk)


if __name__ == "__main__":
    unittest.main(verbosity=2)
