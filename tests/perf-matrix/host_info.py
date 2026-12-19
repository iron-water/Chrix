# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage 0 host/runtime environment snapshot for the perf-matrix baseline.

Pure standard library.  Every probe is best effort: a missing tool, file or
Windows API never raises; the value becomes ``None`` and the section records a
``missingReason`` (git uses top-level ``gitMissingReason``).  Commands are local
and short-lived (bounded timeout), only a trimmed first line is kept, and no
environment block or secret value is serialized.  Nothing here builds, boots or
benchmarks a workload.

Path rules follow the repository scripts rather than guessing:
  * ``tools/chrix-kernel.sh`` writes the amd64 kernel to ``x64/chrix-kernel.dll``
    (arm64 goes to ``worker/``).
  * ``product/Capsule.cs`` / ``product/KernelManager.cs`` prefer
    ``x64/chrix-kernel.dll`` and fall back to ``worker/chrix-kernel.dll``.
  * ``tests/perf-matrix/run.py`` reads ``x64/chrix-aot.dll`` and
    ``worker/chrix-aot.dll`` from the runtime root.
  * The initrd is resolved as ``manifest.json`` sibling ``manifest["Initrd"]``
    (``tests/perf-matrix/run.py`` / ``tests/linux-apps/compare.py``).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

SCHEMA = 1
COMMAND_TIMEOUT_SECONDS = 5.0
MAX_TEXT = 200

_GUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
_KERNEL_CANDIDATES = (
    Path("x64") / "chrix-kernel.dll",
    Path("worker") / "chrix-kernel.dll",
    Path("chrix-kernel.dll"),
)
_AOT_DLLS = (
    ("aotDll", Path("x64") / "chrix-aot.dll"),
    ("workerAotDll", Path("worker") / "chrix-aot.dll"),
)


def _clean(text: str | None, limit: int = MAX_TEXT) -> str | None:
    if text is None:
        return None
    value = str(text).strip()
    if not value:
        return None
    return value[:limit]


def _first_line(text: str, limit: int = MAX_TEXT) -> str | None:
    for line in text.splitlines():
        value = line.strip()
        if value:
            return value[:limit]
    return None


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _absolute(path: Path) -> Path:
    try:
        return Path(path).resolve()
    except OSError:
        return Path(path)


def _sha256_file(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _run_command(
    argv: list[str],
    cwd: Path | str | None = None,
    timeout: float = COMMAND_TIMEOUT_SECONDS,
) -> tuple[int | None, str, str, str | None]:
    """Run one local probe; return (returncode, stdout, stderr, error_reason)."""
    try:
        completed = subprocess.run(
            [str(part) for part in argv],
            cwd=str(cwd) if cwd is not None else None,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        return None, "", "", f"timeout after {timeout}s"
    except FileNotFoundError:
        return None, "", "", "executable not found"
    except OSError as exc:
        return None, "", "", f"{type(exc).__name__} (errno={exc.errno})"
    return completed.returncode, completed.stdout, completed.stderr, None


def _which(name: str) -> str | None:
    try:
        return shutil.which(name)
    except OSError:
        return None


def _resolve_dotnet(root: Path) -> str | None:
    local = root / ".dotnet" / ("dotnet.exe" if os.name == "nt" else "dotnet")
    if _is_file(local):
        return str(local)
    return _which("dotnet")


def _collect_git(root: Path) -> dict:
    info: dict = {
        "commit": None,
        "gitDirty": None,
        "gitDirtyCount": None,
        "gitMissingReason": None,
    }
    reasons: list[str] = []

    rc, stdout, _stderr, error = _run_command(
        ["git", "-C", str(root), "rev-parse", "HEAD"]
    )
    if error:
        reasons.append(f"git rev-parse: {error}")
    elif rc != 0:
        reasons.append(f"git rev-parse exit {rc}")
    else:
        commit = _clean(stdout, 80)
        if commit:
            info["commit"] = commit
        else:
            reasons.append("git rev-parse returned empty output")

    rc, stdout, _stderr, error = _run_command(
        ["git", "-C", str(root), "status", "--porcelain"]
    )
    if error:
        reasons.append(f"git status: {error}")
    elif rc != 0:
        reasons.append(f"git status exit {rc}")
    else:
        lines = [line for line in stdout.splitlines() if line.strip()]
        info["gitDirty"] = bool(lines)
        info["gitDirtyCount"] = len(lines)

    info["gitMissingReason"] = "; ".join(reasons) or None
    return info


def _collect_windows_build() -> dict:
    info: dict = {"version": None, "build": None, "release": None, "missingReason": None}
    if os.name != "nt":
        info["missingReason"] = "not running on Windows"
        return info
    try:
        version = sys.getwindowsversion()
        info["version"] = _clean(platform.version(), 80)
        info["build"] = int(version.build)
        info["release"] = _clean(platform.release(), 80)
    except (AttributeError, OSError, ValueError) as exc:
        info["missingReason"] = f"windows version unavailable: {type(exc).__name__}"
    return info


def _collect_cpu() -> dict:
    info: dict = {
        "model": None,
        "logicalCount": None,
        "processAffinityMask": None,
        "processAffinityCount": None,
        "systemAffinityMask": None,
        "systemAffinityCount": None,
        "missingReason": None,
    }
    reasons: list[str] = []

    try:
        info["logicalCount"] = os.cpu_count()
    except OSError as exc:
        reasons.append(f"logical CPU count: {type(exc).__name__}")
    if info["logicalCount"] is None:
        reasons.append("logical CPU count unavailable")

    if os.name != "nt":
        reasons.append("Windows CPU/affinity probes unavailable on this platform")
    else:
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                model = winreg.QueryValueEx(key, "ProcessorNameString")[0]
            info["model"] = _clean(model, MAX_TEXT)
        except (OSError, ImportError) as exc:
            reasons.append(f"cpu model registry: {type(exc).__name__}")

        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.GetProcessAffinityMask.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(ctypes.c_size_t),
                ctypes.POINTER(ctypes.c_size_t),
            ]
            kernel32.GetProcessAffinityMask.restype = wintypes.BOOL
            process_mask = ctypes.c_size_t()
            system_mask = ctypes.c_size_t()
            ok = kernel32.GetProcessAffinityMask(
                kernel32.GetCurrentProcess(),
                ctypes.byref(process_mask),
                ctypes.byref(system_mask),
            )
            if ok:
                info["processAffinityMask"] = f"0x{process_mask.value:x}"
                info["processAffinityCount"] = process_mask.value.bit_count()
                info["systemAffinityMask"] = f"0x{system_mask.value:x}"
                info["systemAffinityCount"] = system_mask.value.bit_count()
            else:
                reasons.append(
                    f"GetProcessAffinityMask failed (winerror={ctypes.get_last_error()})"
                )
        except (AttributeError, ImportError, OSError) as exc:
            reasons.append(f"process affinity: {type(exc).__name__}")

    info["missingReason"] = "; ".join(reasons) or None
    return info


def _power_plan_from_registry() -> tuple[str | None, str | None, str | None]:
    if os.name != "nt":
        return None, None, "not running on Windows"
    try:
        import winreg

        key_path = r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            guid = str(winreg.QueryValueEx(key, "ActivePowerScheme")[0]).strip()
        if not _GUID_RE.fullmatch(guid):
            return None, None, "registry ActivePowerScheme invalid"
        name = None
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, key_path + "\\" + guid
            ) as key:
                raw = str(winreg.QueryValueEx(key, "FriendlyName")[0]).strip()
            if raw.startswith("@") and "," in raw:
                raw = raw.rsplit(",", 1)[-1].strip()
            name = _clean(raw, MAX_TEXT)
        except OSError:
            name = None
        return guid.lower(), name, None
    except (ImportError, OSError) as exc:
        return None, None, f"power registry: {type(exc).__name__}"


def _collect_power_plan() -> dict:
    info: dict = {"guid": None, "name": None, "source": None, "missingReason": None}
    reasons: list[str] = []

    powercfg = _which("powercfg") or _which("powercfg.exe")
    if powercfg:
        rc, stdout, _stderr, error = _run_command([powercfg, "/getactivescheme"])
        if error:
            reasons.append(f"powercfg: {error}")
        elif rc != 0:
            reasons.append(f"powercfg exit {rc}")
        else:
            match = _GUID_RE.search(stdout)
            if match:
                info["guid"] = match.group(0).lower()
                tail = stdout[match.end() :]
                name_match = re.search(r"\(([^()]*)\)", tail)
                if name_match:
                    raw_name = name_match.group(1)
                else:
                    raw_name = tail.splitlines()[0] if tail.strip() else ""
                info["name"] = _clean(raw_name, MAX_TEXT)
                info["source"] = "powercfg"
                return info
            reasons.append("powercfg output missing scheme GUID")
    else:
        reasons.append("powercfg not found")

    guid, name, registry_error = _power_plan_from_registry()
    if guid:
        info.update(guid=guid, name=name, source="registry", missingReason=None)
        return info
    if registry_error:
        reasons.append(registry_error)
    info["missingReason"] = "; ".join(reasons) or "active power plan unavailable"
    return info


def _collect_tool_version(
    name: str,
    path: str | Path | None,
    *,
    args: tuple[str, ...] = ("--version",),
    cwd: Path | None = None,
    missing_reason: str | None = None,
) -> dict:
    info: dict = {
        "path": str(path) if path else None,
        "version": None,
        "missingReason": None,
    }
    if not path:
        info["missingReason"] = missing_reason or f"{name} not found"
        return info

    rc, stdout, _stderr, error = _run_command([str(path), *args], cwd=cwd)
    if error:
        info["missingReason"] = f"{name} {args[0]}: {error}"
    elif rc != 0:
        info["missingReason"] = f"{name} {args[0]} exit {rc}"
    else:
        version = _first_line(stdout)
        if version:
            info["version"] = version
        else:
            info["missingReason"] = f"{name} {args[0]} returned empty output"
    return info


def _file_entry(path: Path) -> dict:
    entry: dict = {
        "path": str(path),
        "exists": False,
        "sha256": None,
        "missingReason": None,
    }
    if not _is_file(path):
        entry["missingReason"] = "file not found"
        return entry
    entry["exists"] = True
    try:
        entry["sha256"] = _sha256_file(path)
    except OSError as exc:
        entry["missingReason"] = f"hash failed: {type(exc).__name__}"
    return entry


def _collect_assets(assets: Path) -> tuple[dict, dict]:
    manifest: dict = {
        "path": str(assets),
        "exists": False,
        "sha256": None,
        "missingReason": None,
    }
    initrd: dict = {
        "path": None,
        "exists": False,
        "sha256": None,
        "declaredSha256": None,
        "matchesManifest": None,
        "missingReason": None,
    }
    if not _is_file(assets):
        manifest["missingReason"] = "manifest not found"
        initrd["missingReason"] = "manifest not found"
        return manifest, initrd

    manifest["exists"] = True
    manifest_reasons: list[str] = []
    try:
        manifest["sha256"] = _sha256_file(assets)
    except OSError as exc:
        manifest_reasons.append(f"hash failed: {type(exc).__name__}")

    document = None
    try:
        document = json.loads(assets.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        manifest_reasons.append(f"unreadable: {type(exc).__name__}")

    if not isinstance(document, dict):
        if document is not None:
            manifest_reasons.append("not a JSON object")
        manifest["missingReason"] = "; ".join(manifest_reasons) or None
        initrd["missingReason"] = "manifest invalid or unavailable"
        return manifest, initrd
    manifest["missingReason"] = "; ".join(manifest_reasons) or None

    declared = document.get("InitrdSha")
    if isinstance(declared, str) and _SHA256_RE.fullmatch(declared):
        initrd["declaredSha256"] = declared.lower()

    initrd_name = document.get("Initrd")
    if not isinstance(initrd_name, str) or not initrd_name:
        initrd["missingReason"] = "manifest missing Initrd"
        return manifest, initrd

    initrd_path = assets.parent / initrd_name
    initrd["path"] = str(initrd_path)
    if not _is_file(initrd_path):
        initrd["missingReason"] = "file not found"
        return manifest, initrd

    initrd["exists"] = True
    try:
        initrd["sha256"] = _sha256_file(initrd_path)
    except OSError as exc:
        initrd["missingReason"] = f"hash failed: {type(exc).__name__}"
        return manifest, initrd

    if initrd["declaredSha256"] is not None:
        initrd["matchesManifest"] = initrd["sha256"] == initrd["declaredSha256"]
    return manifest, initrd


def _collect_kernel(runtime: Path) -> dict:
    candidates: list[dict] = []
    chosen: Path | None = None
    for relative in _KERNEL_CANDIDATES:
        path = runtime / relative
        exists = _is_file(path)
        candidates.append({"path": str(path), "exists": exists})
        if exists and chosen is None:
            chosen = path

    info: dict = {
        "path": None,
        "exists": False,
        "sha256": None,
        "candidates": candidates,
        "missingReason": None,
    }
    if chosen is None:
        info["missingReason"] = (
            "kernel file not found in runtime candidates "
            "(x64/chrix-kernel.dll, worker/chrix-kernel.dll, chrix-kernel.dll)"
        )
        return info
    info["path"] = str(chosen)
    info["exists"] = True
    try:
        info["sha256"] = _sha256_file(chosen)
    except OSError as exc:
        info["missingReason"] = f"hash failed: {type(exc).__name__}"
    return info


def collect_environment(root: Path, runtime: Path, assets: Path) -> dict:
    """Collect the stage 0 host/asset/runtime fingerprint as a JSON-safe dict."""
    root = _absolute(root)
    runtime = _absolute(runtime)
    assets = _absolute(assets)

    git = _collect_git(root)
    manifest, initrd = _collect_assets(assets)
    kernel = _collect_kernel(runtime)
    aot_dlls = {
        key: _file_entry(runtime / relative) for key, relative in _AOT_DLLS
    }

    dotnet = _collect_tool_version(
        "dotnet",
        _resolve_dotnet(root),
        cwd=root if _is_dir(root) else None,
        missing_reason="dotnet not found in root/.dotnet or PATH",
    )

    return {
        "schema": SCHEMA,
        "collectedAt": datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "commit": git["commit"],
        "gitDirty": git["gitDirty"],
        "gitDirtyCount": git["gitDirtyCount"],
        "gitMissingReason": git["gitMissingReason"],
        "windowsBuild": _collect_windows_build(),
        "cpu": _collect_cpu(),
        "powerPlan": _collect_power_plan(),
        "clang": _collect_tool_version(
            "clang",
            _which("clang"),
            missing_reason="clang not found in PATH",
        ),
        "dotnet": dotnet,
        "assetsManifest": manifest,
        "kernel": kernel,
        "initrd": initrd,
        "aotDll": aot_dlls["aotDll"],
        "workerAotDll": aot_dlls["workerAotDll"],
    }
