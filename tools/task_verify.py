#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Chrix task-v1 offline one-click verification entry.

Run from the repository root (Python 3.10+, standard library only):

    python -B tools/task_verify.py
    python -B tools/task_verify.py --only oracle,product-test
    python -B tools/task_verify.py --require-whp
    python -B tools/task_verify.py --list

Suites (run order):
  build        independent worker (native/whp/worker) + product Release builds
  oracle       tests/task-v1/oracle/verify.py + test_contract.py
  sdk          tests/task-sdk/interop.py (Python / Node / .NET task SDK parity)
  mcp          tests/task-mcp unittest (stdio MCP layer, harness + stub endpoint)
  journal      tests/task-journal (TaskJournal storage/locking/recovery)
  task-inputs  tests/task-inputs (input manifests, patches, environment recipes)
  effects      tests/task-effects (effect ledger, approvals, freeze, concurrency)
  projection   tests/task-projection (CAS manifest/objects, FUSE wire, read set)
  product-test tests/task-v1/product_test.py (real CLI `task rpc` end-to-end)
  starry       tests/starry-tasks against a real Starry checkout (optional)
  guest-task   tests/guest-task/run.py (guest/task init contract; WSL, QEMU optional)
  whp-smoke    tests/whp/probe/run.ps1 (WHP three-context probe matrix)
  whp-guest    tests/whp/workloads/check_guest.py --backend whp (six fresh guests)
  whp-snapshot tests/whp/snapshot/run.ps1 (snapshot/E4 logic + WHP tests)
  whp-devices  tests/whp/devices/build.ps1 -Run (virtio-mmio transport/ring/devices)
  upload       local delivery ledger + independent approver
  task-team    independent verification of parallel trials
  whp-package  --package DIR for real CLI, cross-language handover and approval tests

Status and exit code:
  PASS  every command succeeded (detail reports counts and optional skips)
  SKIP  a required dependency is missing (toolchain, platform or local asset);
        the reason is printed explicitly. --require-whp turns any SKIP in the
        whp-* suites into FAIL and passes -RequireWhp to the probe;
        --require-starry turns a missing Starry integration or skipped Starry
        tests into FAIL.
  FAIL  a command failed, timed out, or a test reported failures.
  The process exits 0 only when no suite is FAIL, 1 when any suite is FAIL,
  and 2 for CLI/selection errors.

Offline and side-effect policy: nothing is downloaded or installed, no host
policy, service, registry or boot configuration is changed, and no file under
docs/ is read. Builds and logs stay in the repository (bin/, obj/,
.work/task-verify/) or in the tests' own temporary directories.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"
ROOT = Path(__file__).resolve().parents[1]
DOTNET_MIN_MAJOR = 11
DEFAULT_WSL_DISTRO = "Ubuntu-26.04"
PRODUCT_DLL = "product/bin/Release/net11.0/chrix.dll"
WORKER_DLL = "native/whp/worker/bin/Release/net11.0/chrix-tasks.dll"
WHP_GUEST_CMDLINE = "console=ttyS0 earlycon=uart,io,0x3f8 nokaslr panic=1 rdinit=/init"
VCVARS_FALLBACKS = (
    r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
)


def resolve_tools():
    tools = {name: shutil.which(name) for name in ("dotnet", "node", "pwsh", "wsl", "gcc")}
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    tools["vswhere"] = str(vswhere) if vswhere.is_file() else None
    return tools


@dataclass
class Context:
    root: Path
    work_dir: Path
    require_whp: bool = False
    require_starry: bool = False
    verbose: bool = False
    guest_kernel: str | None = None
    whp_kernel: str | None = None
    whp_template: str | None = None
    starry_src: str | None = None
    shirobako_srbk: str | None = None
    package: str | None = None
    environ: dict = field(default_factory=lambda: dict(os.environ))
    tools: dict = field(default_factory=dict)
    env: dict = field(default_factory=dict)
    _dotnet_checked: bool = field(default=False, repr=False)
    _dotnet_problem: str | None = field(default=None, repr=False)

    def __post_init__(self):
        self.root = Path(self.root).resolve()
        self.work_dir = Path(self.work_dir)
        if not self.work_dir.is_absolute():
            self.work_dir = self.root / self.work_dir
        if not self.tools:
            self.tools = resolve_tools()
        self.env = dict(self.environ)
        if self.package:
            package = (self.root / self.package).resolve()
            self.whp_kernel = self.whp_kernel or str(package / 'linux/bzImage')
            self.whp_template = self.whp_template or str(package / 'linux/orders.cpio')
            self.env.pop('CHRIX_TASK_ASSETS', None)
        self.env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
        self.env["DOTNET_NOLOGO"] = "1"
        self.env["DOTNET_SKIP_FIRST_TIME_EXPERIENCE"] = "1"
        self.env["MSBUILDDISABLENODEREUSE"] = "1"
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"
        if not shutil.which("python", path=self.env.get("PATH", "")):
            # run.ps1 / tests spawn a bare `python`; keep that working when the
            # interpreter was started by absolute path from a stripped PATH.
            py_dir = str(Path(sys.executable).parent)
            self.env["PATH"] = py_dir + os.pathsep + self.env.get("PATH", "")


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str
    text: str
    seconds: float
    timed_out: bool = False


@dataclass
class Outcome:
    status: str
    detail: str
    run: "SuiteRun | None" = None


def _decode(data):
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data)


class SuiteRun:
    """Accumulates one suite's commands and captured output for logs/failures."""

    def __init__(self, ctx: Context, name: str):
        self.ctx = ctx
        self.name = name
        self.parts: list[str] = []

    def note(self, line: str):
        self.parts.append(str(line))

    def output(self) -> str:
        return "\n".join(part for part in self.parts if part != "")

    def cmd(self, argv, *, timeout: float, cwd=None) -> CmdResult:
        argv = [str(a) for a in argv]
        shown = subprocess.list2cmdline(argv) if os.name == "nt" else " ".join(argv)
        self.parts.append("$ " + shown)
        started = time.monotonic()
        timed_out = False
        stdout = stderr = ""
        try:
            proc = subprocess.run(
                argv,
                cwd=str(cwd or self.ctx.root),
                env=self.ctx.env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
            )
            returncode = proc.returncode
            stdout = _decode(proc.stdout)
            stderr = _decode(proc.stderr)
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            returncode = 124
            stdout = _decode(exc.stdout)
            stderr = _decode(exc.stderr) + f"\n[timeout after {timeout}s]\n"
        except OSError as exc:
            returncode = 127
            stderr = f"[oserror] {exc}\n"
        seconds = time.monotonic() - started
        text = stdout
        if stderr:
            if text and not text.endswith("\n"):
                text += "\n"
            text += stderr
        if text:
            self.parts.append(text.rstrip("\n"))
        self.parts.append(f"[exit {returncode} in {seconds:.1f}s]")
        return CmdResult(returncode, stdout, stderr, text, seconds, timed_out)


def last_line(text: str) -> str:
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line:
            return line
    return ""


def clip(text, limit: int = 240) -> str:
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."


def last_match(text: str, pattern: str):
    found = None
    for match in re.finditer(pattern, text, re.M):
        found = match
    return found


def matching_lines(text: str, prefix: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip().startswith(prefix)]


def unittest_detail(text: str) -> str:
    ran = last_match(text, r"^Ran (\d+) tests? in ")
    status = ""
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if stripped == "OK" or stripped.startswith("OK (") or stripped.startswith("FAILED"):
            status = stripped
            break
    parts = []
    if ran:
        parts.append(f"Ran {ran.group(1)} tests")
    if status:
        parts.append(status)
    return " ".join(parts) if parts else clip(last_line(text))


def tail_block(text: str, lines: int = 40, width: int = 300) -> str:
    rows = text.rstrip("\n").splitlines()[-lines:]
    return "\n".join("  | " + (row if len(row) <= width else row[: width - 1] + "...") for row in rows)


def write_log(ctx: Context, name: str, text: str):
    try:
        logs = ctx.work_dir / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        path = logs / f"{name}.log"
        path.write_text(text + "\n", encoding="utf-8")
        return path
    except OSError:
        return None


def dotnet_problem(ctx: Context) -> str | None:
    if ctx._dotnet_checked:
        return ctx._dotnet_problem
    ctx._dotnet_checked = True
    problem = None
    exe = ctx.tools.get("dotnet")
    if not exe:
        problem = "dotnet not found on PATH"
    else:
        try:
            proc = subprocess.run(
                [exe, "--version"],
                cwd=str(ctx.root),
                env=ctx.env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            problem = f"dotnet --version failed: {exc}"
        else:
            version = next((line.strip() for line in proc.stdout.splitlines() if line.strip()), "")
            if proc.returncode != 0:
                detail = version or clip(proc.stderr.strip(), 120) or f"exit {proc.returncode}"
                problem = f"dotnet SDK {DOTNET_MIN_MAJOR} not resolved ({detail})"
            else:
                match = re.match(r"(\d+)\.", version)
                if not match or int(match.group(1)) < DOTNET_MIN_MAJOR:
                    problem = f"dotnet SDK {DOTNET_MIN_MAJOR} required (found {version or 'unknown'})"
    ctx._dotnet_problem = problem
    return problem


def msvc_problem(ctx: Context) -> str | None:
    if os.name != "nt":
        return "Windows x64 required"
    vswhere = ctx.tools.get("vswhere")
    if vswhere:
        try:
            proc = subprocess.run(
                [
                    vswhere, "-latest", "-products", "*",
                    "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                    "-property", "installationPath",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return None
        except (OSError, subprocess.SubprocessError):
            pass
    for candidate in VCVARS_FALLBACKS:
        if Path(candidate).is_file():
            return None
    return "MSVC x64 C++ build tools (vcvars64.bat) not found"


def whp_preflight(ctx: Context) -> str | None:
    if os.name != "nt":
        return "Windows x64 required"
    machine = platform.machine().lower()
    if machine not in ("amd64", "x86_64"):
        return f"x64 host required (found {machine or 'unknown'})"
    if not ctx.tools.get("pwsh"):
        return "pwsh (PowerShell 7) not found on PATH"
    return msvc_problem(ctx)


def resolve_input(ctx: Context, explicit, env_name: str, default_rel: str, label: str):
    """Resolve an optional local asset. Returns (path | None, origin | None, error | None)."""
    for origin, raw in (("cli", explicit), ("env", ctx.environ.get(env_name))):
        if raw:
            path = Path(raw)
            if not path.is_absolute():
                path = ctx.root / path
            if not path.is_file():
                return None, origin, f"{label} not found ({origin}): {path}"
            return path, origin, None
    path = ctx.root / default_rel
    if path.is_file():
        return path, "default", None
    return None, None, None


def _starry_project(path: Path):
    if path.is_file() and path.suffix.lower() == ".csproj":
        return path
    for rel in ("Starry.Store/Starry.Store.csproj", "src/Starry.Store/Starry.Store.csproj"):
        candidate = path / rel
        if candidate.is_file():
            return candidate
    return None


def resolve_starry(ctx: Context):
    """Return (Starry.Store.csproj | None, origin-or-error)."""
    candidates = []
    if ctx.starry_src:
        candidates.append(("--starry-src", Path(ctx.starry_src)))
    for name in ("STARRY_STORE_PROJECT", "STARRY_SRC"):
        value = ctx.environ.get(name)
        if value:
            candidates.append((name, Path(value)))
    candidates += [
        ("third_party/Starry", ctx.root / "third_party/Starry/src"),
        ("../FUFU/third_party/Starry", ctx.root.parent / "FUFU/third_party/Starry/src"),
        ("../Starry", ctx.root.parent / "Starry/src"),
    ]
    explicit_names = {"--starry-src", "STARRY_STORE_PROJECT", "STARRY_SRC"}
    for origin, raw in candidates:
        path = raw if raw.is_absolute() else (ctx.root / raw)
        if not path.exists():
            if origin in explicit_names:
                return None, f"Starry source not found ({origin}): {path}"
            continue
        project = _starry_project(path)
        if project:
            return project, origin
        if origin in explicit_names:
            return None, f"Starry.Store.csproj not found under {origin}: {path}"
    return None, None


def resolve_srbk(ctx: Context):
    for raw in (ctx.shirobako_srbk, ctx.environ.get("SHIROBAKO_SRBK_DLL"), ctx.environ.get("SHIROBAKO_CLI")):
        if raw:
            path = Path(raw)
            if not path.is_absolute():
                path = ctx.root / path
            if path.is_file():
                return path
    default = ctx.root.parent / "Shirobako/src/Shirobako.Cli/bin/Release/net11.0/srbk.dll"
    return default if default.is_file() else None


# ---------------------------------------------------------------------------
# Suites


def _build_product(ctx: Context, run: SuiteRun, timeout: float = 1200):
    return run.cmd(
        [ctx.tools["dotnet"], "build", "product/Chrix.csproj", "-c", "Release",
         "--nologo", "-v", "q", "--disable-build-servers"],
        timeout=timeout,
    )


def suite_build(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "build")
    problem = dotnet_problem(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    result = run.cmd(
        [ctx.tools["dotnet"], "build", "native/whp/worker/Chrix.Tasks.csproj", "-c", "Release",
         "--nologo", "-v", "q", "--disable-build-servers"],
        timeout=1200,
    )
    if result.returncode != 0:
        return Outcome(FAIL, f"worker build failed: {clip(last_line(result.text))}", run)
    result = _build_product(ctx, run)
    if result.returncode != 0:
        return Outcome(FAIL, f"product build failed: {clip(last_line(result.text))}", run)
    missing = [rel for rel in (WORKER_DLL, PRODUCT_DLL) if not (ctx.root / rel).is_file()]
    if missing:
        return Outcome(FAIL, f"build output missing: {', '.join(missing)}", run)
    return Outcome(PASS, f"worker {WORKER_DLL} + product {PRODUCT_DLL} built", run)


def suite_oracle(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "oracle")
    result = run.cmd([sys.executable, "-B", "tests/task-v1/oracle/verify.py"], timeout=180)
    if result.returncode != 0:
        return Outcome(FAIL, f"verify.py: {clip(last_line(result.text))}", run)
    verify_line = next(
        (line.strip() for line in reversed(result.text.splitlines()) if line.strip().startswith("PASS task-v1 contract")),
        clip(last_line(result.text)),
    )
    second = run.cmd([sys.executable, "-B", "-u", "tests/task-v1/test_contract.py"], timeout=600)
    detail = clip(verify_line, 160) + "; " + unittest_detail(second.text)
    if second.returncode != 0:
        return Outcome(FAIL, detail, run)
    return Outcome(PASS, detail, run)


def suite_sdk(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "sdk")
    result = run.cmd([sys.executable, "-B", "-u", "tests/task-sdk/interop.py"], timeout=900)
    skips = matching_lines(result.text, "SKIP ")
    detail = clip(last_line(result.text))
    if skips:
        detail += "; " + "; ".join(clip(line, 90) for line in skips[:2])
    if result.returncode != 0:
        return Outcome(FAIL, detail, run)
    return Outcome(PASS, detail, run)


def suite_mcp(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "mcp")
    problem = dotnet_problem(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    result = run.cmd(
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests/task-mcp", "-p", "test_*.py"],
        timeout=900,
    )
    detail = unittest_detail(result.text)
    if result.returncode != 0:
        return Outcome(FAIL, detail, run)
    return Outcome(PASS, detail, run)


def _run_dotnet_tests(ctx: Context, name: str, project: str, dll: str, pattern: str,
                      failed_group: int, describe) -> Outcome:
    run = SuiteRun(ctx, name)
    problem = dotnet_problem(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    result = run.cmd(
        [ctx.tools["dotnet"], "build", project, "-c", "Release", "--nologo", "-v", "q",
         "--disable-build-servers"],
        timeout=1200,
    )
    if result.returncode != 0:
        return Outcome(FAIL, f"build failed: {clip(last_line(result.text))}", run)
    if not (ctx.root / dll).is_file():
        return Outcome(FAIL, f"test assembly missing after build: {dll}", run)
    result = run.cmd([ctx.tools["dotnet"], dll], timeout=900)
    counts = last_match(result.text, pattern)
    detail = describe(counts) if counts else clip(last_line(result.text))
    if result.returncode != 0 or (counts and int(counts.group(failed_group)) > 0):
        return Outcome(FAIL, detail, run)
    return Outcome(PASS, detail, run)


def suite_journal(ctx: Context) -> Outcome:
    return _run_dotnet_tests(
        ctx, "journal", "tests/task-journal/TaskJournal.Tests.csproj",
        "tests/task-journal/bin/Release/net11.0/TaskJournal.Tests.dll",
        r"^passed=(\d+) failed=(\d+) skipped=(\d+)$", 2,
        lambda m: f"passed={m.group(1)} failed={m.group(2)} skipped={m.group(3)}",
    )


def suite_task_inputs(ctx: Context) -> Outcome:
    return _run_dotnet_tests(
        ctx, "task-inputs", "tests/task-inputs/Chrix.TaskInputs.Tests.csproj",
        "tests/task-inputs/bin/Release/net11.0/Chrix.TaskInputs.Tests.dll",
        r"^SUMMARY passed=(\d+) failed=(\d+)$", 2,
        lambda m: f"passed={m.group(1)} failed={m.group(2)}",
    )


def suite_effects(ctx: Context) -> Outcome:
    return _run_dotnet_tests(
        ctx, "effects", "tests/task-effects/TaskEffects.Tests.csproj",
        "tests/task-effects/bin/Release/net11.0/TaskEffects.Tests.dll",
        r"^task-effects: (\d+) passed, (\d+) failed$", 2,
        lambda m: f"passed={m.group(1)} failed={m.group(2)}",
    )


def suite_projection(ctx: Context) -> Outcome:
    return _run_dotnet_tests(
        ctx, "projection", "tests/task-projection/TaskProjection.Tests.csproj",
        "tests/task-projection/bin/Release/net11.0/Chrix.TaskProjection.Tests.dll",
        r"^--- (\d+) passed, (\d+) failed$", 2,
        lambda m: f"passed={m.group(1)} failed={m.group(2)}",
    )


def suite_product_test(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "product-test")
    problem = dotnet_problem(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    result = _build_product(ctx, run)
    if result.returncode != 0:
        return Outcome(FAIL, f"product build failed: {clip(last_line(result.text))}", run)
    if not (ctx.root / PRODUCT_DLL).is_file():
        return Outcome(FAIL, f"product build output missing: {PRODUCT_DLL}", run)
    result = run.cmd([sys.executable, "-B", "-u", "tests/task-v1/product_test.py"], timeout=1800)
    detail = unittest_detail(result.text)
    if result.returncode != 0:
        return Outcome(FAIL, detail, run)
    return Outcome(PASS, detail, run)


def suite_starry(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "starry")
    problem = dotnet_problem(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    project, note = resolve_starry(ctx)
    if project is None:
        if note:
            return Outcome(FAIL, note, run)
        return Outcome(SKIP, "Starry source checkout not found (set STARRY_SRC or --starry-src)", run)
    run.note(f"starry: {project}")
    result = run.cmd(
        [ctx.tools["dotnet"], "build", "tests/starry-tasks/StarryTasks.Tests.csproj", "-c", "Release",
         "--nologo", "-v", "q", "--disable-build-servers", f"-p:StarryStoreProject={project}"],
        timeout=1200,
    )
    if result.returncode != 0:
        return Outcome(FAIL, f"StarryTasks build failed: {clip(last_line(result.text))}", run)
    dll = "tests/starry-tasks/bin/Release/net11.0/StarryTasks.Tests.dll"
    if not (ctx.root / dll).is_file():
        return Outcome(FAIL, f"test assembly missing after build: {dll}", run)
    argv = [ctx.tools["dotnet"], dll, "--root", str(ctx.work_dir / "starry-tasks")]
    srbk = resolve_srbk(ctx)
    if srbk:
        argv += ["--srbk", str(srbk)]
    else:
        run.note("srbk: not found (live Shirobako test will skip)")
    result = run.cmd(argv, timeout=900)
    counts = last_match(result.text, r"^SUMMARY passed=(\d+) failed=(\d+) skipped=(\d+)\b")
    if result.returncode != 0 or not counts or int(counts.group(2)) > 0:
        detail = f"passed={counts.group(1)} failed={counts.group(2)} skipped={counts.group(3)}" if counts else clip(last_line(result.text))
        return Outcome(FAIL, detail, run)
    passed, failed, skipped = int(counts.group(1)), int(counts.group(2)), int(counts.group(3))
    detail = f"passed={passed} failed={failed} skipped={skipped}"
    skip_lines = matching_lines(result.text, "SKIP ")
    if skip_lines:
        detail += "; " + clip(skip_lines[0], 140)
    if skipped and ctx.require_starry:
        return Outcome(FAIL, "require-starry: " + detail, run)
    if passed == 0 and skipped > 0:
        return Outcome(SKIP, detail, run)
    return Outcome(PASS, detail, run)


def suite_guest_task(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "guest-task")
    if os.name == "nt":
        wsl = ctx.tools.get("wsl")
        if not wsl:
            return Outcome(SKIP, "wsl not found on PATH", run)
        distro = ctx.environ.get("CHRIX_WSL_DISTRO", DEFAULT_WSL_DISTRO)
        try:
            probe = subprocess.run(
                [wsl, "-d", distro, "--exec", "/bin/true"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
            )
            usable = probe.returncode == 0
        except (OSError, subprocess.SubprocessError):
            usable = False
        if not usable:
            return Outcome(SKIP, f"WSL distro {distro!r} is not usable (set CHRIX_WSL_DISTRO)", run)
    elif not ctx.tools.get("gcc"):
        return Outcome(SKIP, "gcc not found on PATH (guest/task build.sh needs a C compiler)", run)
    kernel, _, error = resolve_input(ctx, ctx.guest_kernel, "CHRIX_GUEST_TASK_KERNEL",
                                     ".work/whp-assets/bzImage", "guest kernel")
    if error:
        return Outcome(FAIL, error, run)
    argv = [sys.executable, "-B", "tests/guest-task/run.py"]
    if kernel:
        argv += ["--kernel", str(kernel)]
    run.note("kernel: " + (str(kernel) if kernel else "not provided (QEMU boot tests skip)"))
    result = run.cmd(argv, timeout=1800)
    counts = last_match(result.text, r"^summary: passed=(\d+) failed=(\d+) skipped=(\d+)\b")
    detail = f"passed={counts.group(1)} failed={counts.group(2)} skipped={counts.group(3)}" if counts else clip(last_line(result.text))
    skips = matching_lines(result.text, "SKIP ")
    if skips:
        detail += "; " + clip(skips[0], 140)
    if result.returncode != 0 or (counts and int(counts.group(2)) > 0):
        return Outcome(FAIL, detail, run)
    if counts and int(counts.group(1)) == 0 and int(counts.group(3)) > 0:
        return Outcome(SKIP, detail, run)
    return Outcome(PASS, detail, run)


def suite_whp_smoke(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "whp-smoke")
    problem = whp_preflight(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    argv = [ctx.tools["pwsh"], "-NoProfile", "-File", "tests/whp/probe/run.ps1"]
    if ctx.require_whp:
        argv.append("-RequireWhp")
    result = run.cmd(argv, timeout=900)
    if result.returncode != 0:
        return Outcome(FAIL, clip(last_line(result.text)), run)
    detail = clip(last_line(result.text))
    context_lines = matching_lines(result.text, "PASS context: standard")
    if context_lines:
        detail = clip(context_lines[0], 160) + "; " + detail
    return Outcome(PASS, detail, run)


def suite_whp_snapshot(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "whp-snapshot")
    problem = whp_preflight(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    result = run.cmd([ctx.tools["pwsh"], "-NoProfile", "-File", "tests/whp/snapshot/run.ps1"], timeout=1200)
    if result.returncode != 0:
        return Outcome(FAIL, clip(last_line(result.text)), run)
    report = ctx.root / ".work/whp-snapshot/tests/report.json"
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
        summary = data.get("summary") or {}
        total, passed, failed, skipped = (int(summary.get(key, 0)) for key in ("total", "passed", "failed", "skipped"))
    except (OSError, ValueError, TypeError) as exc:
        return Outcome(FAIL, f"snapshot report unreadable: {exc}", run)
    detail = f"total={total} passed={passed} failed={failed} skipped={skipped}"
    if failed > 0:
        return Outcome(FAIL, detail, run)
    if ctx.require_whp and skipped > 0:
        return Outcome(FAIL, f"require-whp: {skipped} snapshot test(s) skipped; " + detail, run)
    if skipped > 0:
        return Outcome(SKIP, f"WHP unavailable for {skipped} snapshot test(s); " + detail, run)
    if passed == 0:
        return Outcome(SKIP, "no snapshot tests ran; " + detail, run)
    return Outcome(PASS, detail, run)


def suite_whp_devices(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "whp-devices")
    problem = whp_preflight(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    result = run.cmd([ctx.tools["pwsh"], "-NoProfile", "-File", "tests/whp/devices/build.ps1", "-Run"], timeout=900)
    detail = clip(last_line(result.text))
    if result.returncode != 0:
        return Outcome(FAIL, detail, run)
    return Outcome(PASS, detail, run)


def suite_whp_guest(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, "whp-guest")
    problem = whp_preflight(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    kernel, _, error = resolve_input(ctx, ctx.whp_kernel, "CHRIX_WHP_KERNEL",
                                     ".work/whp-assets/bzImage", "WHP guest kernel")
    if error:
        return Outcome(FAIL, error, run)
    template, _, error = resolve_input(ctx, ctx.whp_template, "CHRIX_WHP_TEMPLATE",
                                       ".work/whp-assets/orders.cpio", "WHP guest template")
    if error:
        return Outcome(FAIL, error, run)
    missing = []
    if kernel is None:
        missing.append("kernel (.work/whp-assets/bzImage or --whp-kernel/CHRIX_WHP_KERNEL)")
    if template is None:
        missing.append("template (.work/whp-assets/orders.cpio or --whp-template/CHRIX_WHP_TEMPLATE)")
    if missing:
        return Outcome(SKIP, "WHP guest assets missing: " + ", ".join(missing), run)
    run.note(f"kernel: {kernel}; template: {template}")
    result = run.cmd([ctx.tools["pwsh"], "-NoProfile", "-File", "native/whp/linux/build.ps1"], timeout=900)
    if result.returncode != 0:
        return Outcome(FAIL, f"whp-linux build failed: {clip(last_line(result.text))}", run)
    worker = ctx.root / ".work/whp-linux/whp-linux.exe"
    if not worker.is_file():
        return Outcome(FAIL, "whp-linux.exe missing after build", run)
    result = run.cmd(
        [sys.executable, "-B", "tests/whp/workloads/check_guest.py", "--backend", "whp",
         "--worker", str(worker), "--kernel", str(kernel), "--template", str(template),
         "--cpus", "2", "--cmdline", WHP_GUEST_CMDLINE,
         *(["--vsock", "--require-vmgenid"] if ctx.package else [])],
        timeout=1200,
    )
    detail = clip(last_line(result.text))
    if result.returncode != 0:
        return Outcome(FAIL, detail, run)
    return Outcome(PASS, detail, run)


def suite_upload(ctx: Context) -> Outcome:
    return _run_dotnet_tests(ctx, 'upload', 'tests/task-upload/TaskUpload.Tests.csproj',
        'tests/task-upload/bin/Release/net11.0/TaskUpload.Tests.dll', r'^task-upload: (\d+) passed, (\d+) failed$', 2,
        lambda m: m.group(0))


def suite_team(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, 'task-team')
    problem = dotnet_problem(ctx)
    if problem:
        return Outcome(SKIP, problem, run)
    project, problem = resolve_starry(ctx)
    if not project:
        return Outcome(FAIL if ctx.require_starry else SKIP, problem or 'Starry checkout missing', run)
    result = run.cmd([ctx.tools['dotnet'], 'run', '--project', 'tests/task-team/TaskTeam.Tests.csproj',
                      '-c', 'Release', f'-p:StarryStoreProject={project}'], timeout=1200)
    return Outcome(PASS if result.returncode == 0 else FAIL, clip(last_line(result.text)), run)


def suite_whp_package(ctx: Context) -> Outcome:
    run = SuiteRun(ctx, 'whp-package')
    if not ctx.package:
        return Outcome(SKIP, 'provide --package <task package> for real CLI, SDK and guest command tests', run)
    base = (ctx.root / ctx.package).resolve()
    cli = base / 'chrix-tasks.exe'
    if not cli.is_file():
        return Outcome(FAIL, 'task executable missing from package', run)
    import hashlib
    import json
    manifest = json.loads((base / 'files.json').read_text(encoding='utf8'))
    actual = {p.relative_to(base).as_posix() for p in base.rglob('*') if p.is_file() and p != base / 'files.json'}
    if set(manifest) != actual:
        return Outcome(FAIL, 'package inventory changed', run)
    for name in actual:
        with (base / name).open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != manifest[name]:
                return Outcome(FAIL, 'package digest mismatch ' + name, run)
    if (base / 'task-v1.json').read_bytes() != (ctx.root / 'api/task-v1/contract.json').read_bytes():
        return Outcome(FAIL, 'package task contract differs from source', run)
    for script, args in [('tests/task-v1/command_test.py', ['--cli', cli]),
                         ('tests/task-v1/product_test.py', ['--cli', cli, '--linux']),
                         ('tests/task-sdk/live/run.py', ['--cli', cli, '--linux']),
                         ('tests/task-upload/test_cli_upload.py', [])]:
        old = ctx.env.get('CHRIX_TEST_ENTRY')
        ctx.env['CHRIX_TEST_ENTRY'] = str(cli)
        try:
            result = run.cmd([sys.executable, '-B', '-u', script, *args], timeout=1800)
        finally:
            if old is None:
                ctx.env.pop('CHRIX_TEST_ENTRY', None)
            else:
                ctx.env['CHRIX_TEST_ENTRY'] = old
        if result.returncode != 0:
            return Outcome(FAIL, script + ' ' + clip(last_line(result.text)), run)
    return Outcome(PASS, 'package hashes, guest commands, order trials, live SDK handover, upload CLI', run)


@dataclass
class Suite:
    name: str
    title: str
    whp: bool
    requires: tuple[str, ...]
    run: object


SUITES = [
    Suite("build", "independent worker + product Release builds", False,
          ("native/whp/worker/Chrix.Tasks.csproj", "product/Chrix.csproj"), suite_build),
    Suite("oracle", "task-v1 contract/vector validator + independent oracle tests", False,
          ("tests/task-v1/oracle/verify.py", "tests/task-v1/oracle/contract.json",
           "tests/task-v1/oracle/vectors.json", "tests/task-v1/oracle/mock_service.py",
           "tests/task-v1/test_contract.py", "tests/task-v1/fixture/runner.py",
           "tests/task-v1/fixture/service.py", "tests/task-v1/fixture/script_reuse.json"), suite_oracle),
    Suite("sdk", "Python/Node/.NET task SDK parity", False,
          ("tests/task-sdk/interop.py", "tests/task-sdk/vectors.json", "tests/task-sdk/python_tasks.py",
           "tests/task-sdk/node_tasks.mjs", "tests/task-sdk/dotnet/Chrix.TaskSdk.Tests.csproj",
           "sdk/python/chrix_tasks.py", "sdk/js/chrix-tasks.mjs", "sdk/dotnet/TaskClient.cs"), suite_sdk),
    Suite("mcp", "task MCP stdio layer (harness + stub endpoint)", False,
          ("tests/task-mcp/test_task_mcp.py", "tests/task-mcp/harness/TaskMcp.Harness.csproj",
           "product/Tasks/TaskMcp.cs"), suite_mcp),
    Suite("journal", "TaskJournal persistence/locking/recovery tests", False,
          ("tests/task-journal/TaskJournal.Tests.csproj", "product/Daemon/TaskJournal.cs"), suite_journal),
    Suite("task-inputs", "task input manifests, patches, environment recipes", False,
          ("tests/task-inputs/Chrix.TaskInputs.Tests.csproj", "product/Tasks/Inputs/TaskInputs.cs"), suite_task_inputs),
    Suite("effects", "task effect ledger, approvals, freeze, concurrency", False,
          ("tests/task-effects/TaskEffects.Tests.csproj", "product/Tasks/Effects/TaskEffectLedger.cs"), suite_effects),
    Suite("projection", "CAS manifest/objects, FUSE wire, read set, projection", False,
          ("tests/task-projection/TaskProjection.Tests.csproj", "product/Tasks/Projection/ReadOnlyFuseProjection.cs"),
          suite_projection),
    Suite("product-test", "real CLI `task rpc` end-to-end (product_test.py)", False,
          ("tests/task-v1/product_test.py", "api/task-v1/contract.json", "product/Chrix.csproj"), suite_product_test),
    Suite("starry", "optional real Starry integration (tests/starry-tasks)", False,
          ("tests/starry-tasks/StarryTasks.Tests.csproj", "integrations/StarryTasks/StarryTasks.csproj"), suite_starry),
    Suite("guest-task", "guest/task init contract (WSL; optional QEMU kernel)", False,
          ("tests/guest-task/run.py", "guest/task/task-init.c", "guest/task/task-probe.c",
           "guest/task/pack.py", "guest/task/build.sh"), suite_guest_task),
    Suite("whp-smoke", "WHP three-context probe matrix (P0-06)", True,
          ("tests/whp/probe/run.ps1", "tests/whp/probe/check.py", "native/whp/probe/build.ps1"),
          suite_whp_smoke),
    Suite("whp-guest", "WHP native guest six-cell order workload", True,
          ("tests/whp/workloads/check_guest.py", "tests/whp/workloads/pack_orders.py",
           "guest/task/pack.py", "guest/workloads/order_query.py", "native/whp/linux/build.ps1",
           "native/whp/linux/src/main.cpp"), suite_whp_guest),
    Suite("whp-snapshot", "snapshot/E4 logic + WHP tests", True,
          ("tests/whp/snapshot/run.ps1", "tests/whp/snapshot/build.ps1",
           "native/whp/snapshot/build.ps1"), suite_whp_snapshot),
    Suite("whp-devices", "virtio-mmio transport/ring/device tests", True,
          ("tests/whp/devices/build.ps1", "native/whp/devices/devices.h"), suite_whp_devices),
    Suite('upload', 'approval and loopback delivery', False, ('tests/task-upload/TaskUpload.Tests.csproj',), suite_upload),
    Suite('task-team', 'A/B/C and independent D verification', False, ('tests/task-team/TaskTeam.Tests.csproj',), suite_team),
    Suite('whp-package', 'packaged Linux command, CLI and live SDK', True, ('tests/task-v1/command_test.py',), suite_whp_package),
]


def run_suite(ctx: Context, suite: Suite) -> Outcome:
    missing = [rel for rel in suite.requires if not (ctx.root / rel).exists()]
    if missing:
        shown = ", ".join(missing[:3]) + ("..." if len(missing) > 3 else "")
        outcome = Outcome(SKIP, f"missing required file(s): {shown}")
    else:
        try:
            outcome = suite.run(ctx)
        except Exception as exc:  # noqa: BLE001 - a runner error fails the suite, never passes silently
            outcome = Outcome(FAIL, f"runner error: {type(exc).__name__}: {exc}")
    if outcome.status == SKIP and suite.whp and ctx.require_whp:
        outcome = Outcome(FAIL, "require-whp: " + outcome.detail, outcome.run)
    if outcome.status == SKIP and suite.name == "starry" and ctx.require_starry:
        outcome = Outcome(FAIL, "require-starry: " + outcome.detail, outcome.run)
    return outcome


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="task_verify.py",
        description="Offline one-click verification for the Chrix task-v1 delivery "
                    "(Python standard library only; no downloads, no host changes).",
        epilog="Exit codes: 0 = no FAIL (PASS/SKIP only), 1 = at least one FAIL, 2 = CLI/selection error.",
    )
    parser.add_argument("--list", action="store_true", help="list suites in run order and exit")
    parser.add_argument("--only", action="append", metavar="NAME[,NAME]", help="run only the named suite(s); repeatable")
    parser.add_argument('--package', help='directory from tools/build-task-package.ps1 (including guest drivers)')
    parser.add_argument("--require-whp", action="store_true",
                        help="missing WHP/host dependencies fail the whp-* suites instead of skipping; probe gets -RequireWhp")
    parser.add_argument("--require-starry", action="store_true",
                        help="missing Starry integration or skipped Starry tests fail")
    parser.add_argument("--root", type=Path, default=None, help="repository root to verify (default: parent of tools/)")
    parser.add_argument("--work-dir", type=Path, default=None,
                        help="log directory (default: <root>/.work/task-verify)")
    parser.add_argument("--guest-kernel", metavar="PATH",
                        help="Linux bzImage for tests/guest-task QEMU boots (env CHRIX_GUEST_TASK_KERNEL)")
    parser.add_argument("--whp-kernel", metavar="PATH",
                        help="Linux bzImage for the WHP guest workload (env CHRIX_WHP_KERNEL)")
    parser.add_argument("--whp-template", metavar="PATH",
                        help="orders initramfs template for the WHP guest workload (env CHRIX_WHP_TEMPLATE)")
    parser.add_argument("--starry-src", metavar="PATH",
                        help="Starry source root or Starry.Store.csproj (env STARRY_SRC / STARRY_STORE_PROJECT)")
    parser.add_argument("--shirobako-srbk", metavar="PATH",
                        help="Shirobako CLI srbk.dll for the live Starry/Shirobako test (env SHIROBAKO_SRBK_DLL)")
    parser.add_argument("--verbose", action="store_true", help="also print captured output of passing suites")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    names = [suite.name for suite in SUITES]
    if args.list:
        print("suites (run order):")
        for suite in SUITES:
            tag = " [whp]" if suite.whp else ""
            print(f"  {suite.name:<12} {suite.title}{tag}")
        return 0
    selected = []
    for item in args.only or []:
        for part in item.split(","):
            name = part.strip()
            if not name:
                continue
            if name not in names:
                parser.error(f"unknown suite {name!r}; choose from: {', '.join(names)}")
            if name not in selected:
                selected.append(name)
    root = args.root.resolve() if args.root else ROOT
    if not root.is_dir():
        parser.error(f"root directory not found: {root}")
    work_dir = args.work_dir if args.work_dir else root / ".work/task-verify"
    ctx = Context(
        root=root,
        work_dir=work_dir,
        require_whp=args.require_whp,
        require_starry=args.require_starry,
        package=args.package,
        verbose=args.verbose,
        guest_kernel=args.guest_kernel,
        whp_kernel=args.whp_kernel,
        whp_template=args.whp_template,
        starry_src=args.starry_src,
        shirobako_srbk=args.shirobako_srbk,
    )
    chosen = [suite for suite in SUITES if not selected or suite.name in selected]
    print(f"task-v1 verify: root={ctx.root} suites={len(chosen)} python={platform.python_version()}")
    if ctx.require_whp:
        print("mode: --require-whp (missing WHP/host dependencies fail the whp-* suites)")
    results = []
    started = time.monotonic()
    for index, suite in enumerate(chosen, 1):
        print(f"== [{index}/{len(chosen)}] {suite.name}: {suite.title}", flush=True)
        outcome = run_suite(ctx, suite)
        results.append((suite, outcome))
        log_path = None
        if outcome.run is not None and outcome.run.parts:
            text = outcome.run.output()
            log_path = write_log(ctx, suite.name, text)
            if outcome.status != FAIL and ctx.verbose:
                print(text, flush=True)
        print(f"{outcome.status:<4} {suite.name:<12} {clip(outcome.detail)}", flush=True)
        if outcome.status == FAIL and outcome.run is not None and outcome.run.parts:
            print(tail_block(outcome.run.output()), flush=True)
        if log_path and outcome.status == FAIL:
            print(f"     log: {log_path}", flush=True)
    elapsed = time.monotonic() - started
    failed = [suite.name for suite, outcome in results if outcome.status == FAIL]
    skipped = [suite.name for suite, outcome in results if outcome.status == SKIP]
    passed = [suite.name for suite, outcome in results if outcome.status == PASS]
    print("\n== summary ==")
    for suite, outcome in results:
        print(f"{outcome.status:<4} {suite.name:<12} {clip(outcome.detail, 160)}")
    print(f"{len(results)} suites: {len(passed)} passed, {len(skipped)} skipped, {len(failed)} failed ({elapsed:.1f}s)")
    if failed:
        print("FAILED suites: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
