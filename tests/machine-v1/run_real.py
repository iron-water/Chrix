#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Safe real-daemon (G2) driver for the Machine API v1 contract suite.

What it does
------------
1. Validates the two absolute inputs: ``--cli`` (the chrix apphost executable,
   e.g. ``chrix.exe`` next to the freshly built ``chrix.dll``) and ``--bundle``
   (the read-only trusted reference package, e.g.
   ``.work/core-m1/final-package``).
2. Derives a trusted manifest copy under ``.work/product-v1/g2-fixture/`` (or
   ``--fixture-dir``): every asset reference (Initrd/Root/Blank, plus any
   OverlayDebs that can be located next to the bundle) becomes an absolute
   path into the read-only bundle, every SHA-256 field is preserved verbatim
   (the real root digest is never rewritten), and ``CatalogId`` is set to
   ``--catalog-id`` (default ``alpine-test``) as an input alias only.  The
   alias names the trusted run package for ``machine.create``; it does not
   claim the guest root is Alpine.
3. Starts exactly one isolated daemon:
   ``<cli> daemon --pipe <bare-name> --idle-seconds <N>`` with a fresh temp
   ``CHRIX_HOME``/``TEMP``/``CHRIX_MOUNT_ROOT``/``CHRIX_STAGE_ROOT``/
   ``CHRIX_SHARED_CACHE``, ``CHRIX_ASSETS`` pointing at the fixture manifest
   and ``CHRIX_RUNTIME`` at ``<bundle>/worker``.  The daemon (and anything it
   spawns) is placed in a kill-on-close Job Object.
   Preflight (never copies or overwrites): the apphost directory must already
   have the bundle's ``chrix-job.dll``, ``chrix-owner.exe`` and ``x64/``
   subdirectory deployed; a missing file is a hard preflight error with the
   exact copy hints, a file that differs from the bundle is only a warning.
4. Waits for the pipe, proves the endpoint with one ``initialize {major:1}``
   probe, then runs ``contract_test.py --pipe <name> --json``
   (``--filter`` / ``--stream-ttl-ms`` are forwarded when given, and
   ``--cleanup-between-tests`` is enabled for the fully temporary home) while a
   single idle hold connection keeps ``--idle-seconds`` from expiring between
   tests.  Per-test cleanup stops/deletes only the machines and snapshots each
   test created, so brokers do not pile up on the host.
   ``--snapshot-timeout SECONDS`` is an explicit opt-in forwarded to
   contract_test.py for the snapshot operations that write/move large disk
   images (snapshot.checkpoint/fork/restore/drop); omitted keeps the 10s client
   read timeout.  When the suite emits a summary, the report records the
   timeout in force and the snapshot test timings actually measured
   (``snapshotMeasurements``).
   The child process also receives the isolated real fixture handoff
   (``CHRIX_CONTRACT_*``): the private CLI/bundle copy and the isolated
   CHRIX_HOME under the temp root (``tests/machine-v1/local_fixture/`` is
   resolved next to contract_test.py).  That lets the real share/port contract
   create a trusted online machine via the private local CLI, explicitly start
   it for ``port.publish``, and pre-approve a host directory under the same temp
   root with the real ``chrix.dll`` ``LiveGrants.ApproveShare`` (the public
   ``share.add`` RPC still performs the production ``BindShare``).  Nothing
   outside the temp root is referenced; without the handoff those real tests
   skip instead of guessing.
5. Always cleans up only what it started: closes the hold connection, waits
   for the daemon to exit on its idle timeout, otherwise terminates its job,
   then removes the isolated temp root (unless ``--keep``).

Safety rails
------------
* Both inputs must be absolute; the bundle is only ever read.
* The real user CHRIX_HOME (``%LOCALAPPDATA%/Chrix``), the default
  ``chrix-<SID>`` pipe and any pre-existing listener are never used or touched.
* The baseline (``api/``, the bundle) and the acceptance scripts
  (``contract_test.py`` and friends) are never modified.
* Child cleanup is scoped to the daemon process tree this driver spawned.

Usage
-----
    python -B -u tests/machine-v1/run_real.py \\
        --cli C:\\path\\to\\chrix.exe \\
        --bundle C:\\Projects\\Chrix\\.work\\core-m1\\final-package

    # validate inputs + write the fixture only (never starts a daemon)
    python -B -u tests/machine-v1/run_real.py --cli ... --bundle ... --prepare-only

    # forward a filter and emit machine-readable evidence
    python -B -u tests/machine-v1/run_real.py --cli ... --bundle ... \\
        --filter stream_large --json

Exit codes: 0 = all executed contract tests passed; 1 = run or contract
failure; 2 = usage/input validation error.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True  # never drop __pycache__ next to the acceptance scripts

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONTRACT_TEST = HERE / "contract_test.py"
OPENRPC = ROOT / "api" / "machine-v1" / "openrpc.json"
DEFAULT_FIXTURE_DIR = ROOT / ".work" / "product-v1" / "g2-fixture"
BUNDLE_MANIFEST_REL = Path("assets") / "amd64" / "manifest.json"
LOCAL_FIXTURE_SHARE_GRANT = HERE / "local_fixture" / "share_grant" / "ShareGrant.csproj"

HEX64 = re.compile(r"^[0-9a-f]{64}$")
CATALOG_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
CHUNK = 1 << 20


class DriverError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(CHUNK)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_within(child: Path, parent: Path) -> bool:
    c = os.path.normcase(os.path.normpath(os.path.abspath(str(child))))
    p = os.path.normcase(os.path.normpath(os.path.abspath(str(parent))))
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:  # different drives
        return False


def same_path(a: Path, b: Path) -> bool:
    return os.path.normcase(os.path.normpath(os.path.abspath(str(a)))) == os.path.normcase(
        os.path.normpath(os.path.abspath(str(b)))
    )


def reject_reparse_point(path: Path) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise DriverError(f"cannot stat {path}: {exc}") from None
    if getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        raise DriverError(f"refusing a reparse point (link/junction) as a trusted asset: {path}")


def read_tail(path: Path, lines: int = 24) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    text = data.decode("utf-8", "replace")
    rows = text.splitlines()
    return "\n".join(rows[-lines:]) if rows else ""


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.{secrets.token_hex(3)}.tmp")
    try:
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


# --------------------------------------------------------------------------
# input validation
# --------------------------------------------------------------------------

def validate_cli(cli: Path) -> None:
    if not cli.is_file():
        raise DriverError(f"--cli not found: {cli}")
    if cli.suffix.lower() != ".exe":
        raise DriverError("--cli must be the Windows apphost executable (chrix.exe), got: " + str(cli))
    for sibling in ("chrix.dll", "chrix.runtimeconfig.json"):
        if not (cli.parent / sibling).is_file():
            raise DriverError(f"--cli apphost directory is missing {sibling}: {cli.parent}")


def validate_bundle(bundle: Path) -> None:
    if not bundle.is_dir():
        raise DriverError(f"--bundle not found or not a directory: {bundle}")
    manifest = bundle / BUNDLE_MANIFEST_REL
    if not manifest.is_file():
        raise DriverError(f"bundle is missing {BUNDLE_MANIFEST_REL.as_posix()}: {bundle}")
    if not (bundle / "worker").is_dir():
        raise DriverError(f"bundle is missing worker/: {bundle}")
    if not (bundle / "x64").is_dir():
        raise DriverError(f"bundle is missing x64/: {bundle}")
    for rel in ("worker/Chrix.Worker.exe", "x64/chrix-kernel.dll"):
        if not (bundle / rel).is_file():
            raise DriverError(f"bundle is missing {rel}: {bundle}")


def preflight_apphost(cli: Path, bundle: Path, warnings: list[str]) -> dict:
    """Deployed native-owner files must sit next to the apphost (never copied here).

    A real run needs the bundle's ``chrix-job.dll``, ``chrix-owner.exe`` and
    ``x64/`` subdirectory deployed in the apphost directory; without them the
    broker falls back to the managed owner and ``machine.start`` fails with
    'Guest did not become ready.'.  Missing entries are a hard preflight error
    with explicit copy hints; entries that differ from the bundle are only a
    warning (the driver never copies or overwrites deployed files).
    """
    deployed_dir = cli.parent
    x64_bundle = bundle / "x64"
    x64_expected = sorted(p.name for p in x64_bundle.iterdir() if p.is_file())
    missing: list[str] = []
    for name in ("chrix-job.dll", "chrix-owner.exe"):
        if not (deployed_dir / name).is_file():
            missing.append(name)
    if not (deployed_dir / "x64").is_dir():
        missing.append("x64/")
    else:
        missing.extend(f"x64/{name}" for name in x64_expected if not (deployed_dir / "x64" / name).is_file())
    if missing:
        raise DriverError(
            "apphost preflight: " + str(deployed_dir) + " is missing " + ", ".join(missing)
            + " — deploy (copy) them from the bundle: "
            + str(bundle / "chrix-job.dll") + ", " + str(bundle / "chrix-owner.exe") + ", "
            + str(x64_bundle) + "\\ before running; the driver never copies or overwrites deployed files"
        )
    stale: list[str] = []
    for rel in ["chrix-job.dll", "chrix-owner.exe"] + [f"x64/{name}" for name in x64_expected]:
        deployed = deployed_dir / rel
        bundled = bundle / rel
        if not bundled.is_file():
            continue
        if deployed.stat().st_size != bundled.stat().st_size or sha256_file(deployed) != sha256_file(bundled):
            stale.append(rel)
    if stale:
        warnings.append(
            "apphost deployment differs from the bundle copy (stale? not overwritten): " + ", ".join(stale)
        )
    return {
        "deployedDir": str(deployed_dir),
        "checked": ["chrix-job.dll", "chrix-owner.exe"] + [f"x64/{name}" for name in x64_expected],
        "staleFromBundle": stale,
    }


def validate_catalog_id(value: str) -> str:
    if not isinstance(value, str) or not CATALOG_ID_RE.match(value):
        raise DriverError(
            "--catalog-id must be a short image alias (1-64 chars: letters, digits, '.', '_', '-', "
            "starting with a letter or digit)"
        )
    return value


def assert_isolated_root(path: Path) -> None:
    """The isolated root must never live inside the real user Chrix data root."""
    local = os.environ.get("LOCALAPPDATA")
    if local:
        real_data = Path(local) / "Chrix"
        if is_within(path, real_data):
            raise DriverError(f"refusing to place the isolated root inside real Chrix data: {real_data}")
    caller_home = os.environ.get("CHRIX_HOME")
    if caller_home and os.path.isabs(caller_home):
        if is_within(path, Path(caller_home)) or same_path(path, Path(caller_home)):
            raise DriverError(f"refusing to reuse the caller's CHRIX_HOME: {caller_home}")


# --------------------------------------------------------------------------
# fixture: trusted manifest copy
# --------------------------------------------------------------------------

def _resolve_asset(assets_dir: Path, name: str, field: str) -> Path:
    if not isinstance(name, str) or not name.strip():
        raise DriverError(f"bundle manifest {field} must be a non-empty string")
    if os.path.isabs(name):
        path = Path(os.path.normpath(name))
    else:
        path = Path(os.path.normpath(os.path.join(str(assets_dir), name)))
        if not is_within(path, assets_dir) or same_path(path, assets_dir):
            raise DriverError(f"bundle manifest {field} escapes assets/amd64: {name!r}")
    if not path.is_file():
        raise DriverError(f"bundle asset {field} not found: {path}")
    reject_reparse_point(path)
    return path


def _locate_overlay(name: str, assets_dir: Path, bundle: Path) -> Path | None:
    if not isinstance(name, str) or not name.strip():
        raise DriverError("bundle manifest OverlayDebs keys must be non-empty strings")
    if os.path.isabs(name):
        path = Path(os.path.normpath(name))
        return path if path.is_file() else None
    for base, candidate in (
        (assets_dir, assets_dir / name),
        (bundle / "git-debs", bundle / "git-debs" / name),
        (bundle.parent / "git-debs", bundle.parent / "git-debs" / name),
    ):
        path = Path(os.path.normpath(str(candidate)))
        if not is_within(path, base):
            continue
        if path.is_file():
            reject_reparse_point(path)
            return path
    return None


def prepare_fixture(bundle: Path, fixture_dir: Path, catalog_id: str, verify_hash: bool) -> dict:
    """Write the trusted manifest copy with absolute asset paths + CatalogId alias."""
    assets_dir = bundle / "assets" / "amd64"
    source_manifest = assets_dir / "manifest.json"
    source_bytes = source_manifest.read_bytes()
    source_sha = sha256_bytes(source_bytes)
    try:
        source = json.loads(source_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DriverError(f"bundle manifest is not valid UTF-8 JSON: {exc}") from None
    if not isinstance(source, dict):
        raise DriverError("bundle manifest must be a JSON object")
    if source.get("Version") != 1:
        raise DriverError(f"unsupported bundle manifest Version: {source.get('Version')!r}")
    if source.get("Architecture") != "amd64":
        raise DriverError(f"bundle manifest Architecture must be amd64, got {source.get('Architecture')!r}")

    assets: dict = {}
    resolved: dict[str, str] = {}
    for field, sha_field in (("Initrd", "InitrdSha"), ("Root", "RootSha"), ("Blank", "BlankSha")):
        digest = source.get(sha_field)
        if not isinstance(digest, str) or not HEX64.match(digest):
            raise DriverError(f"bundle manifest {sha_field} must be 64 lowercase hex characters")
        path = _resolve_asset(assets_dir, source.get(field), field)
        verified = False
        if verify_hash:
            actual = sha256_file(path)
            if actual != digest:
                raise DriverError(
                    f"bundle asset {field} sha256 mismatch: manifest {digest}, file {actual} ({path})"
                )
            verified = True
        resolved[field] = str(path)
        assets[field] = {
            "sourceName": source.get(field),
            "path": str(path),
            "sha256": digest,
            "size": path.stat().st_size,
            "hashVerified": verified,
        }

    overlay_source = source.get("OverlayDebs") or {}
    if not isinstance(overlay_source, dict):
        raise DriverError("bundle manifest OverlayDebs must be an object when present")
    overlay_out: dict[str, str] = {}
    overlay_info: list[dict] = []
    for name, digest in overlay_source.items():
        if not isinstance(digest, str) or not HEX64.match(digest):
            raise DriverError(f"bundle manifest OverlayDebs[{name!r}] must be 64 lowercase hex characters")
        located = _locate_overlay(name, assets_dir, bundle)
        if located is None:
            overlay_out[name] = digest
            overlay_info.append({"name": name, "path": None, "present": False, "hashVerified": False})
            continue
        verified = False
        if verify_hash:
            actual = sha256_file(located)
            if actual != digest:
                raise DriverError(
                    f"bundle overlay deb sha256 mismatch for {name}: manifest {digest}, file {actual} ({located})"
                )
            verified = True
        overlay_out[str(located)] = digest
        overlay_info.append(
            {"name": name, "path": str(located), "present": True, "size": located.stat().st_size,
             "hashVerified": verified}
        )

    manifest: dict = {}
    for key, value in source.items():
        if key in ("Initrd", "Root", "Blank"):
            manifest[key] = resolved[key]
        elif key == "OverlayDebs":
            if overlay_out:
                manifest[key] = overlay_out
        elif key == "CatalogId":
            continue  # re-added below with the explicit alias value
        else:
            manifest[key] = value
    manifest["CatalogId"] = catalog_id

    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fixture_manifest = fixture_dir / "amd64" / "manifest.json"
    write_atomic(fixture_manifest, manifest_bytes)

    # Prove the read-only baseline manifest was not touched by this preparation.
    after_sha = sha256_file(source_manifest)
    if after_sha != source_sha:
        raise DriverError("bundle manifest changed while preparing the fixture")

    info = {
        "dir": str(fixture_dir),
        "manifest": str(fixture_manifest),
        "manifestSha256": sha256_bytes(manifest_bytes),
        "sourceManifest": str(source_manifest),
        "sourceManifestSha256": source_sha,
        "sourceManifestUnchanged": True,
        "catalogId": catalog_id,
        "catalogIdAliasOnly": True,
        "rootSha": source["RootSha"],
        "root": str(resolved["Root"]),
        "assets": assets,
        "overlayDebs": overlay_info,
        "assetsVerified": verify_hash,
        "assetPathsAbsolute": True,
        "acceptance": {
            "contractTest": str(CONTRACT_TEST),
            "contractTestSha256": sha256_file(CONTRACT_TEST),
            "openrpc": str(OPENRPC),
            "openrpcSha256": sha256_file(OPENRPC),
        },
    }
    fixture_meta = {
        "Version": 1,
        "kind": "g2-real-fixture",
        "generatedUtc": utc_now(),
        "note": (
            "CatalogId is only an input alias for the trusted run package (the machine.create image "
            "selector). It does not claim the guest root is Alpine; Root/RootSha keep the real bundle "
            "digest. Asset paths are absolute references into the read-only bundle; hashes are verbatim."
        ),
        **info,
    }
    write_atomic(fixture_dir / "fixture.json", (json.dumps(fixture_meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    return info


# --------------------------------------------------------------------------
# kill-on-close job object: cleanup only covers the tree this driver started
# --------------------------------------------------------------------------

JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
PROCESS_TERMINATE = 0x0001
PROCESS_SET_QUOTA = 0x0100
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _BasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _load_kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.AssignProcessToJobObject.restype = wintypes.BOOL
    k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.TerminateJobObject.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


class KillOnCloseJob:
    """Job object with KILL_ON_JOB_CLOSE so cleanup reaches only our daemon tree."""

    def __init__(self, k32) -> None:
        self._k32 = k32
        self.handle = None
        handle = k32.CreateJobObjectW(None, None)
        if not handle:
            return
        info = _ExtendedLimitInformation()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(
            handle, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS, ctypes.byref(info), ctypes.sizeof(info)
        ):
            k32.CloseHandle(handle)
            return
        self.handle = handle

    def assign(self, pid: int) -> bool:
        if not self.handle:
            return False
        access = PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION
        proc = self._k32.OpenProcess(access, False, pid)
        if not proc:
            return False
        try:
            return bool(self._k32.AssignProcessToJobObject(self.handle, proc))
        finally:
            self._k32.CloseHandle(proc)

    def terminate(self) -> bool:
        if not self.handle:
            return False
        return bool(self._k32.TerminateJobObject(self.handle, 1))

    def close(self) -> None:
        if self.handle:
            self._k32.CloseHandle(self.handle)
            self.handle = None


def token_is_elevated() -> bool:
    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.IsUserAnAdmin.restype = wintypes.BOOL
        return bool(shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001 - best effort pre-check only
        return False


# --------------------------------------------------------------------------
# daemon environment / endpoint probe / contract suite
# --------------------------------------------------------------------------

PASSTHROUGH_ENV = (
    "SystemRoot", "SystemDrive", "windir", "ComSpec", "OS", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramData",
    "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERNAME", "USERDOMAIN",
    "DOTNET_ROOT", "DOTNET_ROOT_X64",
)


def build_daemon_env(home: Path, pipe: str, fixture_manifest: Path, bundle: Path,
                     temp_root: Path, tmpdir: Path, mnt: Path, stage: Path, cache: Path,
                     run_token: str) -> dict:
    env = {key: os.environ[key] for key in PASSTHROUGH_ENV if os.environ.get(key)}
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    env["PATH"] = os.path.join(system_root, "System32")
    env["TEMP"] = str(tmpdir)
    env["TMP"] = str(tmpdir)
    env["CHRIX_HOME"] = str(home)
    env["CHRIX_PIPE"] = pipe
    env["CHRIX_ASSETS"] = str(fixture_manifest)
    env["CHRIX_RUNTIME"] = str(bundle / "worker")
    env["CHRIX_MOUNT_ROOT"] = str(mnt)
    env["CHRIX_STAGE_ROOT"] = str(stage)
    env["CHRIX_SHARED_CACHE"] = str(cache)
    env["CHRIX_CACHE_PIPE"] = f"chrix-g2-cache-{run_token}"  # no host admin-cache service
    env["CHRIX_NO_WARM_POOL"] = "1"
    return env


def build_contract_env(cli: Path, bundle: Path, pipe: str, fixture_manifest: Path, home: Path,
                       temp_root: Path, tmpdir: Path, mnt: Path, stage: Path, cache: Path,
                       run_token: str) -> dict:
    """Environment handed to contract_test.py for the isolated real share/port fixture.

    Every path is inside the isolated temp root created by this driver.  The contract
    child may only use the private CLI to create a trusted online machine, explicitly
    start it for port publication, and pre-approve a host directory under temp_root
    through tests/machine-v1/local_fixture/share_grant (real chrix.dll
    LiveGrants.ApproveShare).  The user's CHRIX_HOME and default pipe are never passed.
    """
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env.update({
        "CHRIX_CONTRACT_CLI": str(cli),
        "CHRIX_CONTRACT_BUNDLE": str(bundle),
        "CHRIX_CONTRACT_HOME": str(home),
        "CHRIX_CONTRACT_TEMP_ROOT": str(temp_root),
        "CHRIX_CONTRACT_ASSETS": str(fixture_manifest),
        "CHRIX_CONTRACT_RUNTIME": str(bundle / "worker"),
        "CHRIX_CONTRACT_PIPE": pipe,
        "CHRIX_CONTRACT_CACHE_PIPE": f"chrix-g2-cache-{run_token}",
        "CHRIX_CONTRACT_TMP": str(tmpdir),
        "CHRIX_CONTRACT_MOUNT_ROOT": str(mnt),
        "CHRIX_CONTRACT_STAGE_ROOT": str(stage),
        "CHRIX_CONTRACT_SHARED_CACHE": str(cache),
    })
    return env


def choose_pipe(pipewin) -> str:
    for _ in range(8):
        name = f"chrix-g2-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            existing = pipewin.connect_pipe(name, 0.05)
        except (pipewin.PipeTimeout, pipewin.PipeError):
            return name
        existing.close()  # someone else's listener on a random name: pick another
    raise DriverError("could not find a free isolated pipe name")


def probe_endpoint(pipewin, pipe_name: str, timeout: float = 10.0) -> dict:
    handle = pipewin.connect_pipe(pipe_name, timeout)
    try:
        request = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"major": 1}}
        pipewin.send_frame(handle, json.dumps(request, separators=(",", ":")).encode("utf-8"), timeout=timeout)
        payload = pipewin.recv_frame(handle, timeout)
        if payload is None:
            raise DriverError("daemon closed the pipe before answering initialize")
        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DriverError(f"daemon initialize reply is not JSON: {exc}: {payload[:200]!r}") from None
        result = message.get("result") if isinstance(message, dict) else None
        if not isinstance(result, dict) or result.get("major") != 1 or not isinstance(result.get("capabilities"), list):
            raise DriverError(f"unexpected initialize reply from daemon: {message!r}")
        return result
    finally:
        handle.close()


def run_contract(pipe_name: str, filter_text: str | None, stream_ttl_ms: int | None,
                 timeout: float, cleanup_between_tests: bool = False,
                 snapshot_timeout: float | None = None, env: dict | None = None) -> dict:
    cmd = [sys.executable, "-B", "-u", str(CONTRACT_TEST), "--pipe", pipe_name, "--json"]
    if cleanup_between_tests:
        cmd += ["--cleanup-between-tests"]
    if snapshot_timeout is not None:
        cmd += ["--snapshot-timeout", f"{snapshot_timeout:g}"]
    if filter_text:
        cmd += ["--filter", filter_text]
    if stream_ttl_ms:
        cmd += ["--stream-ttl-ms", str(stream_ttl_ms)]
    env = dict(os.environ) if env is None else env
    started = time.monotonic()
    timed_out = False
    try:
        completed = subprocess.run(
            cmd, cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=(timeout if timeout and timeout > 0 else None),
        )
        returncode, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode, stdout, stderr = None, exc.stdout or b"", exc.stderr or b""
    elapsed = time.monotonic() - started
    stdout_text = stdout.decode("utf-8", "replace")
    stderr_text = stderr.decode("utf-8", "replace")
    summary = None
    try:
        parsed = json.loads(stdout_text)
        if isinstance(parsed, dict):
            summary = parsed
    except json.JSONDecodeError:
        summary = None
    return {
        "command": cmd,
        "cleanupBetweenTests": cleanup_between_tests,
        "snapshotTimeout": snapshot_timeout,
        "returncode": returncode,
        "timedOut": timed_out,
        "seconds": round(elapsed, 3),
        "summary": summary,
        "stdoutTail": stdout_text[-4000:] if summary is None else "",
        "stderrTail": stderr_text[-4000:],
    }


# --------------------------------------------------------------------------
# reporting
# --------------------------------------------------------------------------

def emit(report: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
        return
    fixture = report.get("fixture") or {}
    if fixture:
        print(f"[fixture] {fixture.get('manifest')} (CatalogId={fixture.get('catalogId')} alias; "
              f"RootSha={fixture.get('rootSha')}; source manifest {fixture.get('sourceManifestSha256', '')[:16]}...)",
              flush=True)
    daemon = report.get("daemon") or {}
    if daemon:
        print(f"[daemon]  pid={daemon.get('pid')} pipe={report.get('pipe')} "
              f"home={report.get('isolatedHome')} idle={report.get('idleSeconds')}s", flush=True)
    if daemon.get("protocolMajor"):
        caps = daemon.get("capabilities") or []
        print(f"[ready]   initialize major={daemon.get('protocolMajor')} capabilities={len(caps)} "
              f"({daemon.get('readySeconds')}s): {','.join(caps)}", flush=True)
    contract = report.get("contract") or {}
    summary = contract.get("summary")
    if summary is not None:
        print(f"[suite]   {summary.get('passed')} passed, {summary.get('failed')} failed, "
              f"{summary.get('skipped')} skipped in {contract.get('seconds')}s "
              f"(exit {contract.get('returncode')}, mode {summary.get('mode')})", flush=True)
        for row in summary.get("results", []):
            if row.get("status") == "fail":
                detail = (row.get("detail") or "").splitlines()
                print(f"  [FAIL] {row.get('group')}/{row.get('name')}: {detail[0] if detail else ''}", flush=True)
            elif row.get("status") == "skip":
                print(f"  [SKIP] {row.get('group')}/{row.get('name')}: {row.get('detail')}", flush=True)
            for err in (row.get("cleanup") or {}).get("errors", []):
                print(f"  [CLEANUP-FAIL] {row.get('group')}/{row.get('name')}: {err}", flush=True)
        cleanup_rows = [row.get("cleanup") for row in summary.get("results", []) if row.get("cleanup")]
        if cleanup_rows:
            stopped = sum(len(c.get("stopped", [])) for c in cleanup_rows)
            dropped = sum(len(c.get("dropped", [])) for c in cleanup_rows)
            deleted = sum(len(c.get("deleted", [])) for c in cleanup_rows)
            errors = sum(len(c.get("errors", [])) for c in cleanup_rows)
            print(f"[tidy]    per-test cleanup: {stopped} stopped, {dropped} snapshots dropped, "
                  f"{deleted} deleted, {errors} error(s)", flush=True)
    elif contract:
        print(f"[suite]   no JSON summary (exit {contract.get('returncode')}, timedOut={contract.get('timedOut')})",
              flush=True)
    measurements = report.get("snapshotMeasurements")
    if measurements and measurements.get("tests"):
        tmo = measurements.get("timeoutSeconds")
        label = f"{tmo:g}s" if tmo is not None else f"default {measurements.get('defaultTimeoutSeconds', 10.0):g}s"
        rows = ", ".join(f"{name}={seconds}s" for name, seconds in measurements["tests"].items())
        print(f"[snapshot] timeout={label}; measured: {rows}", flush=True)
    cleanup = report.get("cleanup") or {}
    if cleanup:
        print(f"[cleanup] daemonExit={cleanup.get('daemonExit')} rc={cleanup.get('daemonExitCode')} "
              f"wait={cleanup.get('waitSeconds')}s tempRemoved={cleanup.get('tempRemoved')}"
              + (f" leftover={cleanup.get('leftover')}" if cleanup.get("leftover") else ""), flush=True)
    for warning in report.get("warnings") or []:
        print(f"[warn]    {warning}", flush=True)
    if report.get("ok") and report.get("prepareOnly"):
        print(f"[ok]      inputs validated and fixture prepared in {report.get('elapsedSeconds')}s (no daemon started)",
              flush=True)
    elif report.get("ok"):
        print(f"[ok]      real contract suite passed in {report.get('elapsedSeconds')}s", flush=True)
    else:
        print(f"[fail]    {report.get('error') or 'run failed'}", flush=True)
        tail = report.get("daemonStderrTail")
        if tail:
            print("daemon stderr tail:\n  " + tail.replace("\n", "\n  "), flush=True)


# --------------------------------------------------------------------------
# main flow
# --------------------------------------------------------------------------

def execute(args, pipewin, k32) -> int:
    started = time.monotonic()
    report: dict = {"ok": False, "kind": "g2-real-run", "startedUtc": utc_now()}
    warnings: list[str] = []
    report["warnings"] = warnings
    snapshot_measurements: dict | None = None

    cli = Path(args.cli)
    bundle = Path(args.bundle)
    if not os.path.isabs(args.cli):
        raise DriverError("--cli must be an absolute path to the chrix apphost")
    if not os.path.isabs(args.bundle):
        raise DriverError("--bundle must be an absolute path to the read-only trusted package")
    cli = Path(os.path.normpath(args.cli))
    bundle = Path(os.path.normpath(args.bundle))
    validate_cli(cli)
    validate_bundle(bundle)
    preflight = preflight_apphost(cli, bundle, warnings)
    report["preflight"] = preflight

    if not (1 <= args.idle_seconds <= 86400):
        raise DriverError("--idle-seconds must be 1..86400")
    if args.stream_ttl_ms is not None and args.stream_ttl_ms <= 0:
        raise DriverError("--stream-ttl-ms must be positive")
    if args.snapshot_timeout is not None and not (args.snapshot_timeout > 0):
        raise DriverError("--snapshot-timeout must be a positive number of seconds")
    if args.timeout < 0:
        raise DriverError("--timeout must be >= 0")
    if args.startup_timeout <= 0:
        raise DriverError("--startup-timeout must be > 0")
    if not CONTRACT_TEST.is_file():
        raise DriverError(f"acceptance script not found: {CONTRACT_TEST}")
    if not LOCAL_FIXTURE_SHARE_GRANT.is_file():
        raise DriverError(f"local fixture helper not found: {LOCAL_FIXTURE_SHARE_GRANT}")
    if not OPENRPC.is_file():
        raise DriverError(f"contract file not found: {OPENRPC}")

    catalog_id = validate_catalog_id(args.catalog_id)
    fixture_dir = Path(args.fixture_dir) if args.fixture_dir else DEFAULT_FIXTURE_DIR
    if args.fixture_dir and not os.path.isabs(args.fixture_dir):
        raise DriverError("--fixture-dir must be an absolute path when given")
    fixture_dir = Path(os.path.normpath(str(fixture_dir)))
    if is_within(fixture_dir, bundle) or same_path(fixture_dir, bundle):
        raise DriverError("refusing to write the fixture inside the read-only bundle")

    fixture = prepare_fixture(bundle, fixture_dir, catalog_id, verify_hash=not args.no_hash)
    report["cli"] = str(cli)
    report["bundle"] = str(bundle)
    report["fixture"] = fixture
    if is_within(cli, bundle):
        warnings.append("--cli lives inside --bundle; make sure it is the freshly built apphost, not the frozen reference")
    missing_overlay = [item["name"] for item in fixture["overlayDebs"] if not item["present"]]
    if missing_overlay:
        warnings.append("overlay debs not found next to the bundle (kept as manifest names): "
                        + ", ".join(missing_overlay))

    if args.prepare_only:
        report["prepareOnly"] = True
        report["ok"] = True
        report["elapsedSeconds"] = round(time.monotonic() - started, 3)
        emit(report, args.json)
        return 0

    if token_is_elevated():
        raise DriverError("chrixd requires a non-elevated user session; run this driver from a normal user shell")

    base_tmp = Path(args.temp_root) if args.temp_root else Path(tempfile.gettempdir())
    if args.temp_root and not os.path.isabs(args.temp_root):
        raise DriverError("--temp-root must be an absolute path when given")
    base_tmp = Path(os.path.normpath(str(base_tmp)))
    if not base_tmp.is_dir():
        raise DriverError(f"temp root does not exist: {base_tmp}")

    run_token = secrets.token_hex(4)
    temp_root = base_tmp / f"chrix-g2-{os.getpid()}-{run_token}"
    assert_isolated_root(temp_root)
    os.mkdir(temp_root)
    home = temp_root / "home"
    tmpdir = temp_root / "tmp"
    mnt = temp_root / "mnt"
    stage = temp_root / "stage"
    cache = temp_root / "shared-cache"
    logs = temp_root / "logs"
    for directory in (home, tmpdir, mnt, stage, cache, logs):
        directory.mkdir()

    pipe = choose_pipe(pipewin)
    fixture_manifest = Path(fixture["manifest"])
    env = build_daemon_env(home, pipe, fixture_manifest, bundle, temp_root, tmpdir, mnt, stage, cache, run_token)
    contract_env = build_contract_env(cli, bundle, pipe, fixture_manifest, home, temp_root, tmpdir, mnt, stage, cache, run_token)

    report["pipe"] = pipe
    report["isolatedHome"] = str(home)
    report["idleSeconds"] = args.idle_seconds
    report["realFixture"] = {
        "kind": "machine-v1-local-fixture",
        "cli": str(cli),
        "bundle": str(bundle),
        "home": str(home),
        "tempRoot": str(temp_root),
        "shareGrantProject": str(LOCAL_FIXTURE_SHARE_GRANT),
    }

    log_out_path = logs / "daemon.stdout.log"
    log_err_path = logs / "daemon.stderr.log"
    log_out = open(log_out_path, "wb")
    log_err = open(log_err_path, "wb")
    job = KillOnCloseJob(k32)
    cmd = [str(cli), "daemon", "--pipe", pipe, "--idle-seconds", str(args.idle_seconds)]
    proc = None
    hold = None
    early_rc = None
    contract_result: dict | None = None
    error: str | None = None
    daemon_info: dict = {"command": cmd}
    cleanup: dict = {}
    exit_kind = None
    exit_code = None
    wait_seconds = 0.0

    try:
        proc = subprocess.Popen(
            cmd, cwd=str(temp_root), env=env, stdin=subprocess.DEVNULL,
            stdout=log_out, stderr=log_err, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        daemon_info["pid"] = proc.pid
        job_assigned = job.assign(proc.pid)
        daemon_info["jobAssigned"] = job_assigned
        if not job_assigned:
            warnings.append("could not place the daemon in a job object; cleanup falls back to the single child PID")

        ready_started = time.monotonic()
        deadline = ready_started + args.startup_timeout
        while True:
            rc = proc.poll()
            if rc is not None:
                raise DriverError(f"daemon exited before listening (rc={rc}): {read_tail(log_err_path) or read_tail(log_out_path)}")
            if time.monotonic() >= deadline:
                raise DriverError(f"daemon did not listen within {args.startup_timeout}s: {read_tail(log_err_path)}")
            try:
                hold = pipewin.connect_pipe(pipe, 0.25)
                break
            except (pipewin.PipeTimeout, pipewin.PipeError):
                time.sleep(0.05)
        daemon_info["readySeconds"] = round(time.monotonic() - ready_started, 3)

        probe = probe_endpoint(pipewin, pipe)
        daemon_info["protocolMajor"] = probe.get("major")
        daemon_info["capabilities"] = list(probe.get("capabilities") or [])

        # The isolated CHRIX_HOME is always a fresh temp directory (assert_isolated_root),
        # so per-test cleanup may stop/delete the test's own machines on this test daemon.
        cleanup_between_tests = not args.no_cleanup_between_tests
        snapshot_timeout = args.snapshot_timeout  # explicit only; None keeps the 10s client default
        contract_result = run_contract(pipe, args.filter, args.stream_ttl_ms, args.timeout,
                                       cleanup_between_tests=cleanup_between_tests,
                                       snapshot_timeout=snapshot_timeout,
                                       env=contract_env)
        early_rc = proc.poll()

        summary = contract_result.get("summary")
        if summary is not None:
            # Explicit measurement record: the timeout in force and how long the
            # snapshot image tests actually took in this run.
            snapshot_measurements = {
                "timeoutSeconds": snapshot_timeout,
                "defaultTimeoutSeconds": 10.0,
                "tests": {
                    row["name"]: row.get("seconds")
                    for row in summary.get("results", [])
                    if row.get("group") == "snapshot" or str(row.get("name", "")).startswith("snapshot")
                },
            }
        if contract_result["timedOut"]:
            error = f"contract_test.py timed out after {args.timeout}s"
        elif summary is None:
            error = f"contract_test.py exited {contract_result['returncode']} without a JSON summary"
        elif summary.get("mode") != "real":
            error = f"contract_test.py reported mode {summary.get('mode')!r}, expected 'real'"
        elif summary.get("failed", 0) != 0:
            error = f"{summary['failed']} contract test(s) failed"
        elif summary.get("cleanupFailures", 0):
            error = f"{summary['cleanupFailures']} per-test cleanup error(s)"
        elif contract_result["returncode"] != 0:
            error = f"contract_test.py exited {contract_result['returncode']}"
        elif bool(summary.get("cleanupBetweenTests")) != cleanup_between_tests:
            error = "contract_test.py did not honor --cleanup-between-tests"
        elif summary.get("snapshotTimeout") != snapshot_timeout:
            error = "contract_test.py did not honor --snapshot-timeout"
        elif not summary.get("results"):
            error = "no contract tests matched" + (f" --filter {args.filter!r}" if args.filter else "")
        elif summary.get("passed", 0) == 0:
            error = f"no contract tests passed ({summary.get('skipped', 0)} skipped)"
        elif any(row.get("target") != f"real:{pipe}" for row in summary.get("results", [])):
            error = "contract_test.py reported results for an unexpected target"
        elif summary.get("openrpcSha256") != fixture["acceptance"]["openrpcSha256"]:
            error = "contract_test.py used a different openrpc.json revision than this driver"
        if early_rc not in (None, 0) and error is None:
            error = f"daemon exited with code {early_rc} during the contract suite"
    except DriverError as exc:
        error = str(exc)
    except Exception as exc:  # noqa: BLE001 - still report and clean up on unexpected errors
        error = f"{type(exc).__name__}: {exc}"
    finally:
        # 1. close the hold connection so the daemon can idle out
        if hold is not None:
            try:
                hold.close()
            except Exception:  # noqa: BLE001
                pass
            hold = None
        # 2. wait for the idle exit, then fall back to the job (our own tree only)
        wait_started = time.monotonic()
        if proc is not None:
            pre_rc = early_rc if early_rc is not None else proc.poll()
            if pre_rc is not None:
                exit_kind, exit_code = "exited", pre_rc
            else:
                grace = args.idle_seconds + 10.0
                while time.monotonic() - wait_started < grace:
                    rc = proc.poll()
                    if rc is not None:
                        exit_kind, exit_code = "idle", rc
                        break
                    time.sleep(0.1)
                if exit_kind is None:
                    if daemon_info.get("jobAssigned"):
                        job.terminate()
                    else:
                        proc.terminate()
                    try:
                        exit_code = proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        exit_code = proc.wait(timeout=5)
                    exit_kind = "terminated"
        wait_seconds = round(time.monotonic() - wait_started, 3)
        # 3. capture log tails before removing the temp root
        stderr_tail = read_tail(log_err_path, 24)
        for handle in (log_out, log_err):
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass
        # 4. closing the job kills any descendant still alive (only ours)
        job.close()
        if exit_kind == "terminated":
            time.sleep(0.2)  # let killed descendants release their handles
        # 5. remove the isolated temp root unless asked to keep it
        temp_removed = False
        leftover = None
        if args.keep:
            leftover = str(temp_root)
        else:
            for _ in range(12):
                try:
                    shutil.rmtree(temp_root)
                    temp_removed = True
                    break
                except FileNotFoundError:
                    temp_removed = True
                    break
                except OSError:
                    time.sleep(0.25)
            if not temp_removed:
                leftover = str(temp_root)
        cleanup = {
            "daemonExit": exit_kind,
            "daemonExitCode": exit_code,
            "waitSeconds": wait_seconds,
            "tempRemoved": temp_removed,
            "tempKept": bool(args.keep),
            "leftover": leftover,
        }

    if exit_kind == "terminated":
        warnings.append("daemon did not exit on --idle-seconds within grace; its job was terminated")
    if exit_kind == "exited" and exit_code not in (0, None) and error is None:
        error = f"daemon exited with code {exit_code} during the contract suite"

    report["daemon"] = daemon_info
    if contract_result is not None:
        contract_result.pop("command", None)
        report["contract"] = contract_result
    if snapshot_measurements is not None:
        report["snapshotMeasurements"] = snapshot_measurements
    report["cleanup"] = cleanup
    report["ok"] = error is None
    report["error"] = error
    report["elapsedSeconds"] = round(time.monotonic() - started, 3)
    if not report["ok"] and stderr_tail:
        report["daemonStderrTail"] = stderr_tail

    emit(report, args.json)
    if args.keep and cleanup.get("leftover"):
        if not args.json:
            print(f"[keep]    isolated temp root kept at {cleanup['leftover']}", flush=True)
    return 0 if report["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--cli", required=True, help="absolute path to the chrix apphost executable (chrix.exe)")
    parser.add_argument("--bundle", required=True, help="absolute path to the read-only trusted bundle (final-package)")
    parser.add_argument("--filter", default=None, help="forwarded to contract_test.py --filter")
    parser.add_argument("--json", action="store_true", help="emit the driver report as JSON")
    parser.add_argument("--idle-seconds", type=int, default=3, help="daemon --idle-seconds (default 3)")
    parser.add_argument("--startup-timeout", type=float, default=30.0, help="seconds to wait for the daemon pipe")
    parser.add_argument("--timeout", type=float, default=1800.0, help="contract suite timeout in seconds (0 = none)")
    parser.add_argument("--stream-ttl-ms", type=int, default=None, help="forwarded to contract_test.py --stream-ttl-ms")
    parser.add_argument("--snapshot-timeout", type=float, default=None,
                        help="explicit seconds forwarded to contract_test.py --snapshot-timeout for snapshot."
                             "checkpoint/fork/restore/drop (default: keep the 10s client read timeout)")
    parser.add_argument("--catalog-id", default="alpine-test",
                        help="CatalogId alias written into the fixture manifest copy (default alpine-test)")
    parser.add_argument("--fixture-dir", default=None,
                        help="fixture directory (default <repo>/.work/product-v1/g2-fixture)")
    parser.add_argument("--temp-root", default=None, help="base directory for the isolated temp root")
    parser.add_argument("--no-cleanup-between-tests", action="store_true",
                        help="disable contract_test.py --cleanup-between-tests (debugging only; leaves test machines behind)")
    parser.add_argument("--no-hash", action="store_true", help="skip sha256 verification of bundle assets")
    parser.add_argument("--prepare-only", action="store_true", help="validate inputs and write the fixture only")
    parser.add_argument("--keep", action="store_true", help="keep the isolated temp root (daemon logs) after the run")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                try:
                    stream.reconfigure(encoding="utf-8", errors="backslashreplace")
                except Exception:  # noqa: BLE001
                    pass
        sys.path.insert(0, str(HERE))
        try:
            import pipewin  # noqa: PLC0415
        except ImportError as exc:
            raise DriverError(f"cannot import tests/machine-v1/pipewin.py (Windows + stdlib only): {exc}") from None
        k32 = _load_kernel32()
        return execute(args, pipewin, k32)
    except DriverError as exc:
        if args.json:
            print(json.dumps({"ok": False, "kind": "g2-real-run", "error": str(exc)}, ensure_ascii=False, indent=2))
        print(f"run_real: {exc}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("run_real: interrupted", file=sys.stderr, flush=True)
        return 130
    except Exception as exc:  # noqa: BLE001 - last-resort clean error instead of a traceback
        if args.json:
            print(json.dumps({"ok": False, "kind": "g2-real-run", "error": f"{type(exc).__name__}: {exc}"},
                             ensure_ascii=False, indent=2))
        print(f"run_real: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
