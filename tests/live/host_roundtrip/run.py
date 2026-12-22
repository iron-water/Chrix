#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Live host-roundtrip test: real chrixd + real chrix.dll grants + RW 9P + published ports.

Only the single temporary root created by this script is written to (private CHRIX_HOME,
CHRIX_PIPE, a host directory the script creates, daemon logs and the helper build). The
test never connects anywhere except 127.0.0.1 ports that the daemon published for its own
machines and that a listener inside the guest opened. Every machine, checkpoint, broker,
daemon and temporary directory this script creates is removed before it exits.

What is exercised (see README.md for the full list):

  * real chrixd (`chrix daemon --pipe NAME --idle-seconds N`) with an isolated CHRIX_HOME
  * `chrix create NAME trusted --arch A --ram R` through the trusted test CLI: trusted
    profile without `--offline` and without any host-directory option gives the machine a
    network device and no custom grant
  * machine.configure {live: true}
  * the real chrix.dll internal LiveGrants.ApproveShare + BindShare, invoked by reflection
    from tests/live/host_roundtrip/grant_share (test trust boundary, not a product entry):
    grants the test's own temp directory as /mnt/host rw to the test's own machine with
    the product's real ACL/owner/identity checks and DPAPI-sealed registry
  * machine.start, guest verification that /mnt/host is a 9p rw mount and that a
    port.publish host listener reaches a guest listener
  * snapshot.checkpoint (live) capturing the rw share and the published port
  * snapshot.fork: live child with a fresh rw share grant and its own new port
  * snapshot.restore onPortConflict=allocate while the parent holds the port: the child
    keeps the guest port on an independent new host port
  * replacing the host share root at the same path: live checkpoint, fork and restore are
    refused (-32005) and leave no child or checkpoint; restoring the original directory
    makes fork work again
  * cleanup: machines stopped and deleted, checkpoint dropped, daemon exited, temp root
    removed, daemon lease lock released
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HELPER_PROJECT = Path(__file__).resolve().parent / "grant_share" / "GrantShare.csproj"
SDK = ROOT / "sdk" / "python"
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

import chrix  # noqa: E402
from chrix import ConflictError, MachineClient, NotFoundError  # noqa: E402

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
PARENT, CHILD, RESTORED, CHILD2 = "hostrt-parent", "hostrt-child", "hostrt-restored", "hostrt-child2"
BAD_FORK, BAD_RESTORE = "hostrt-badfork", "hostrt-badrestore"
TAG = "hostrt-snap"
GUEST_MOUNT = "/mnt/host"
GUEST_PORT = 19091
REQUIRED_CAPS = ("snapshots", "liveFork", "portForward")
PASSTHROUGH_ENV = (
    "SystemRoot", "SystemDrive", "windir", "ComSpec", "OS", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramData",
    "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERNAME", "USERDOMAIN",
    "DOTNET_ROOT", "DOTNET_ROOT_X64",
)
GUEST_PROBE = "/tmp/chrix-hostrt-probe"


class Failure(RuntimeError):
    """A test assertion or precondition failed."""


def need(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def text(data: bytes | None) -> str:
    return (data or b"").decode("utf-8", "replace")


def tail(path: Path, lines: int = 20) -> str:
    try:
        return "\n".join(path.read_bytes().decode("utf-8", "replace").splitlines()[-lines:])
    except OSError:
        return ""


def is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def home_key(home: Path) -> str:
    """DaemonServer.HomeKey: absolute, trailing separators removed, uppercase UTF-8, sha256[:16]."""
    canonical = os.path.abspath(str(home)).rstrip("\\/").upper()
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def token_is_elevated() -> bool:
    if os.name != "nt":
        return False
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    class TokenElevation(ctypes.Structure):
        _fields_ = [("TokenIsElevated", wintypes.DWORD)]

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise Failure(f"OpenProcessToken failed: {ctypes.WinError(ctypes.get_last_error())}")
    try:
        info = TokenElevation()
        size = wintypes.DWORD()
        if not advapi32.GetTokenInformation(token, 20, ctypes.byref(info), ctypes.sizeof(info), ctypes.byref(size)):
            raise Failure(f"GetTokenInformation failed: {ctypes.WinError(ctypes.get_last_error())}")
        return bool(info.TokenIsElevated)
    finally:
        kernel32.CloseHandle(token)


class KillOnCloseJob:
    """Owns the daemon process tree; closing the job handle terminates anything left."""

    def __init__(self) -> None:
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.handle = None
        if os.name != "nt":
            return
        from ctypes import wintypes

        class BasicLimits(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        self.kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        self.kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        self.kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        self.kernel32.SetInformationJobObject.restype = wintypes.BOOL
        self.kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        self.kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        self.kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.kernel32.OpenProcess.restype = wintypes.HANDLE
        self.kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        self.kernel32.TerminateJobObject.restype = wintypes.BOOL
        self.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel32.CloseHandle.restype = wintypes.BOOL
        self.handle = self.kernel32.CreateJobObjectW(None, None)
        if not self.handle:
            return
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.kernel32.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            self.close()
            self.handle = None

    def assign(self, pid: int) -> bool:
        if not self.handle:
            return False
        handle = self.kernel32.OpenProcess(0x0100 | 0x0001, False, pid)  # SET_QUOTA | TERMINATE
        if not handle:
            return False
        try:
            return bool(self.kernel32.AssignProcessToJobObject(self.handle, handle))
        finally:
            self.kernel32.CloseHandle(handle)

    def terminate(self) -> None:
        if self.handle:
            self.kernel32.TerminateJobObject(self.handle, 1)

    def close(self) -> None:
        if self.handle:
            self.kernel32.CloseHandle(self.handle)
            self.handle = None


class HostRoundtrip:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.cli = Path(os.path.normpath(os.path.abspath(args.cli)))
        self.bundle = Path(os.path.normpath(os.path.abspath(args.bundle)))
        self.arch = args.arch
        self.ram = args.ram
        self.started = time.monotonic()
        self.report: dict = {"ok": False, "kind": "live-host-roundtrip", "arch": self.arch, "ramMiB": self.ram}
        self.tmp: Path | None = None
        self.home: Path | None = None
        self.share: Path | None = None
        self.helper: Path | None = None
        self.pipe = ""
        self.daemon = None
        self.job: KillOnCloseJob | None = None
        self.client: MachineClient | None = None
        self.log_out = None
        self.log_err = None
        self.created: list[str] = []
        self.token = ""
        self.parent_id = ""
        self.parent_boot = ""
        self.bg_pid = ""
        self.parent_grant = ""
        self.parent_port = 0
        self.parent_port_id = ""
        self.child_id = ""
        self.child_grant = ""
        self.child_port = 0
        self.restored_id = ""
        self.restored_grant = ""
        self.restored_port = 0

    # ---- reporting ------------------------------------------------------------------------
    def pass_(self, message: str) -> None:
        print(f"PASS {message}", flush=True)

    # ---- static input validation ----------------------------------------------------------
    def validate(self) -> None:
        if os.name != "nt":
            raise Failure("this test requires Windows")
        need(self.cli.is_file(), f"--cli not found: {self.cli}")
        need(self.bundle.is_dir(), f"--bundle not found: {self.bundle}")
        for name in ("chrix.dll", "chrix.exe"):
            need((self.bundle / name).is_file(), f"bundle is missing {name}: {self.bundle}")
        need((self.bundle / "worker").is_dir(), f"bundle is missing worker/: {self.bundle}")
        assets = self.bundle / "assets"
        manifest_path = (assets / "amd64" if self.arch == "amd64" else assets) / "manifest.json"
        need(manifest_path.is_file(), f"bundle is missing the {self.arch} manifest")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Failure(f"bundle manifest is not valid JSON: {exc}") from None
        need(manifest.get("Version") == 1 and manifest.get("Architecture") == self.arch,
             f"bundle manifest is not Version 1 {self.arch}: {manifest.get('Version')!r} {manifest.get('Architecture')!r}")
        assets_dir = manifest_path.parent
        for field in ("Initrd", "Root", "Blank"):
            value = manifest.get(field)
            need(isinstance(value, str) and value.strip() != "", f"bundle manifest {field} must be a non-empty string")
            asset = Path(value) if os.path.isabs(value) else (assets_dir / value)
            need(asset.is_file(), f"bundle asset {field} not found: {asset}")
            need(is_within(asset, self.bundle), f"bundle asset {field} escapes the bundle: {asset}")
        need(self.ram >= 48, "--ram must be at least 48 MiB")
        need(shutil.which("dotnet") is not None, "dotnet (11) must be on PATH to build the reflection helper")
        self.manifest_path = manifest_path
        self.report["cli"] = str(self.cli)
        self.report["bundle"] = str(self.bundle)

    # ---- temp root + helper build ---------------------------------------------------------
    def prepare_temp(self) -> None:
        base = Path(tempfile.gettempdir()).resolve()
        local = os.environ.get("LOCALAPPDATA")
        # Service hosts can inherit %SystemRoot%\Temp. The live grant code
        # intentionally refuses shares under Windows, even for a private subdir.
        windows = Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve()
        if is_within(base, windows):
            need(local and Path(local).is_absolute(), "set TEMP outside the Windows directory")
            base = Path(local).resolve()
            need(base.is_dir() and not is_within(base, windows), "no user temp location outside Windows")
        if local:
            real_data = Path(local) / "Chrix"
            need(not is_within(base, real_data), f"refusing a temp root inside real Chrix data: {real_data}")
        caller_home = os.environ.get("CHRIX_HOME")
        if caller_home and os.path.isabs(caller_home):
            need(not is_within(base, Path(caller_home)) and not is_within(Path(caller_home), base),
                 f"refusing to reuse the caller's CHRIX_HOME: {caller_home}")
        root = base / f"chrix-hostrt-{os.getpid()}-{secrets.token_hex(4)}"
        os.mkdir(root)
        self.tmp = root
        self.home = root / "home"
        self.share = root / "share"
        for directory in (self.home, self.share, root / "tmp", root / "mnt", root / "stage", root / "cache", root / "logs"):
            directory.mkdir()
        self.report["tempRoot"] = str(root)

    def prepare_helper(self) -> Path:
        assert self.tmp is not None
        assert self.home is not None and self.share is not None
        build = self.tmp / "helper"
        feed = self.tmp / "empty-feed"
        feed.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
               "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1", "TEMP": str(self.tmp / "tmp"), "TMP": str(self.tmp / "tmp")}
        result = subprocess.run(
            ["dotnet", "build", str(HELPER_PROJECT), "-c", "Release", "--artifacts-path", str(build),
             "--source", str(feed), "-p:NuGetAudit=false", "--disable-build-servers",
             "-p:UseSharedCompilation=false", "--nologo"],
            cwd=str(self.tmp), env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=300,
            creationflags=CREATE_NO_WINDOW)
        need(result.returncode == 0,
             f"helper build failed rc={result.returncode}:\n{text(result.stdout)[-1500:]}\n{text(result.stderr)[-1500:]}")
        matches = sorted(build.rglob("GrantShare.dll"))
        need(bool(matches), "helper build produced no GrantShare.dll")
        dll = next((p for p in matches if "bin" in p.parts), matches[0])
        need(not is_within(self.share, dll.parent), "helper output must not live inside the granted host directory")
        need(not is_within(self.share, self.home), "granted host directory must be outside CHRIX_HOME")
        return dll

    def run_helper(self, action: str, machine: str) -> dict:
        assert self.helper is not None and self.home is not None and self.share is not None
        assert self.tmp is not None
        argv = ["dotnet", str(self.helper), "--chrix", str(self.bundle / "chrix.dll"), "--home", str(self.home),
                "--machine", machine, "--action", action]
        if action == "grant":
            argv += ["--host", str(self.share), "--guest", GUEST_MOUNT, "--mode", "rw"]
        env = {**os.environ, "CHRIX_HOME": str(self.home), "DOTNET_CLI_TELEMETRY_OPTOUT": "1"}
        result = subprocess.run(argv, cwd=str(self.tmp), env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=120, creationflags=CREATE_NO_WINDOW)
        need(result.returncode == 0,
             f"GrantShare {action} failed rc={result.returncode}: {text(result.stderr)[-800:]} {text(result.stdout)[-400:]}")
        try:
            return json.loads(text(result.stdout))
        except json.JSONDecodeError as exc:
            raise Failure(f"GrantShare {action} output is not JSON: {exc}: {text(result.stdout)[:400]!r}") from None

    # ---- daemon ---------------------------------------------------------------------------
    def daemon_env(self) -> dict:
        assert self.tmp is not None and self.home is not None
        env = {key: os.environ[key] for key in PASSTHROUGH_ENV if os.environ.get(key)}
        env["PATH"] = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        env["TEMP"] = str(self.tmp / "tmp")
        env["TMP"] = str(self.tmp / "tmp")
        env["CHRIX_HOME"] = str(self.home)
        env["CHRIX_PIPE"] = self.pipe
        env["CHRIX_ASSETS"] = str(self.manifest_path)
        env["CHRIX_RUNTIME"] = str(self.bundle / "worker")
        env["CHRIX_MOUNT_ROOT"] = str(self.tmp / "mnt")
        env["CHRIX_STAGE_ROOT"] = str(self.tmp / "stage")
        env["CHRIX_SHARED_CACHE"] = str(self.tmp / "cache")
        env["CHRIX_CACHE_PIPE"] = f"chrix-hostrt-cache-{os.getpid()}"
        env["CHRIX_NO_WARM_POOL"] = "1"
        return env

    def start_daemon(self) -> None:
        assert self.tmp is not None
        self.pipe = f"chrix-hostrt-{os.getpid()}-{secrets.token_hex(4)}"
        need(chrix.resolve_pipe_name(self.pipe) == self.pipe, "explicit private pipe name must be used verbatim")
        env = self.daemon_env()
        logs = self.tmp / "logs"
        self.log_out = open(logs / "daemon.stdout.log", "wb")
        self.log_err = open(logs / "daemon.stderr.log", "wb")
        self.job = KillOnCloseJob()
        cmd = [str(self.cli), "daemon", "--pipe", self.pipe, "--idle-seconds", str(self.args.idle_seconds)]
        self.daemon = subprocess.Popen(cmd, cwd=str(self.tmp), env=env, stdin=subprocess.DEVNULL,
                                       stdout=self.log_out, stderr=self.log_err, creationflags=CREATE_NO_WINDOW)
        self.job.assign(self.daemon.pid)
        deadline = time.monotonic() + self.args.startup_timeout
        last: Exception | None = None
        while time.monotonic() < deadline:
            rc = self.daemon.poll()
            if rc is not None:
                raise Failure(f"daemon exited before listening (rc={rc}): {tail(logs / 'daemon.stderr.log')}")
            try:
                self.client = MachineClient.connect(self.pipe, timeout=self.args.op_timeout, connect_timeout=1.0)
                break
            except Exception as exc:  # noqa: BLE001 - retry until the pipe accepts
                last = exc
                time.sleep(0.2)
        if self.client is None:
            raise Failure(f"daemon did not accept on {self.pipe}: {last}")
        caps = set(self.client.capabilities)
        required = list(REQUIRED_CAPS) + (["arch.arm64"] if self.arch == "arm64" else [])
        missing = [cap for cap in required if cap not in caps]
        need(not missing, f"daemon does not declare required capabilities {missing}: {sorted(caps)}")
        self.report["daemon"] = {"pipe": self.pipe, "pid": self.daemon.pid, "capabilities": sorted(caps)}
        self.pass_(f"real chrixd listening on private pipe {self.pipe} ({len(caps)} capabilities)")

    def call(self, method: str, params: dict | None = None, timeout: float | None = None):
        assert self.client is not None
        return self.client.call(method, params, timeout=timeout if timeout is not None else self.args.op_timeout)

    def cli_run(self, *argv: str, timeout: float = 180.0):
        assert self.tmp is not None
        return subprocess.run([str(self.cli), *argv], cwd=str(self.tmp), env=self.daemon_env(),
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                              creationflags=CREATE_NO_WINDOW)

    # ---- guest helpers --------------------------------------------------------------------
    def exec_guest(self, name: str, script: str, timeout_ms: int = 120000, wait: float = 150.0):
        assert self.client is not None
        return self.client.exec_run(name, ["/bin/sh", "-c", script], capture_stdout=True, capture_stderr=True,
                                    timeout_ms=timeout_ms, timeout=wait)

    def guest_out(self, name: str, script: str, timeout_ms: int = 120000) -> str:
        rc, out, err = self.exec_guest(name, script, timeout_ms)
        need(rc == 0, f"guest command failed rc={rc} in {name}: {text(err)[-400:]!r}")
        return text(out)

    def install_probe(self) -> None:
        folder = self.args.probes
        info = json.loads((folder / "probes.json").read_text(encoding="utf-8"))
        source = Path(__file__).with_name("guest_probe.c").read_bytes()
        need(info["sourceSha256"] == hashlib.sha256(source).hexdigest(), "rebuild stale guest probes")
        entry, = [item for item in info["probes"] if item["arch"] == self.arch]
        binary = (folder / f"probe-{self.arch}").read_bytes()
        need(hashlib.sha256(binary).hexdigest() == entry["sha256"] and binary[:6] == b"\x7fELF\x02\x01"
             and int.from_bytes(binary[18:20], "little") == (183 if self.arch == "arm64" else 62),
             "probe digest or target mismatch")
        (self.share / "hostrt-probe").write_bytes(binary)
        # Copy over the actual 9P device. Never run a Linux probe on the host.
        self.guest_out(PARENT, f"cat {GUEST_MOUNT}/hostrt-probe > {GUEST_PROBE} && chmod 700 {GUEST_PROBE}")
        self.report["probeSha256"] = entry["sha256"]

    def start_listener(self, name: str, guest_port: int) -> None:
        rc, out, err = self.exec_guest(name, f"{GUEST_PROBE} listen {guest_port}")
        need(rc == 0 and out.strip() == b"started",
             f"could not start guest listener {guest_port}: rc={rc} {text(err)[-400:]!r}")

    def probe_port(self, port: int, timeout: float = 25.0) -> bytes:
        deadline = time.monotonic() + timeout
        last: object = None
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
                    conn.settimeout(5)
                    conn.sendall(b"PING")
                    data = b""
                    while len(data) < 9:
                        chunk = conn.recv(16)
                        if not chunk:
                            break
                        data += chunk
                    if data == b"PONG:PING":
                        return data
                    last = data
            except OSError as exc:
                last = exc
            time.sleep(0.4)
        raise Failure(f"127.0.0.1:{port} did not answer PONG:PING within {timeout}s: {last!r}")

    def wait_running(self, name: str, timeout: float = 90.0) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            machine = self.call("machine.get", {"name": name}, timeout=60)
            if machine["state"] == "running":
                return machine
            need(machine["state"] == "starting", f"{name}: unexpected state {machine['state']!r}: {machine}")
            need(time.monotonic() < deadline, f"{name}: did not reach running within {timeout}s: {machine}")
            time.sleep(0.3)

    def assert_parent_alive(self, tag: str) -> None:
        boot = self.guest_out(PARENT, "cat /proc/sys/kernel/random/boot_id").strip()
        need(boot == self.parent_boot, f"{tag}: parent boot_id changed ({self.parent_boot!r} -> {boot!r})")
        pid = self.guest_out(PARENT, "cat /dev/shm/hostrt-bg.pid").strip()
        need(pid == self.bg_pid, f"{tag}: parent background pid changed ({self.bg_pid!r} -> {pid!r})")
        rc, out, _ = self.exec_guest(PARENT, f"test -d /proc/{self.bg_pid} && printf alive")
        need(rc == 0 and out == b"alive", f"{tag}: parent background process is gone")
        self.probe_port(self.parent_port, timeout=10)
        state = self.call("machine.get", {"name": PARENT})
        need(state["state"] == "running" and state["instanceId"] == self.parent_id,
             f"{tag}: parent state changed: {state}")

    # ---- steps ----------------------------------------------------------------------------
    def step_create(self) -> None:
        assert self.home is not None
        result = self.cli_run("create", PARENT, "trusted", "--arch", self.arch, "--ram", str(self.ram))
        need(result.returncode == 0,
             f"chrix create failed rc={result.returncode}: {text(result.stderr)[-800:]} {text(result.stdout)[-400:]}")
        meta_path = self.home / PARENT / "environment.json"
        need(meta_path.is_file(), f"create produced no environment.json: {meta_path}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        need(meta["Name"] == PARENT and meta["Profile"] == "trusted" and meta["Architecture"] == self.arch,
             f"unexpected created metadata: {meta}")
        need(meta["Network"] is True and meta["Share"] is None and meta["ShareWrite"] is False
             and meta["Forwards"] == [] and meta["Live"] is False,
             f"trusted create must be online with no custom grant: {meta}")
        machine = self.call("machine.get", {"name": PARENT})
        need(machine["state"] == "stopped" and machine["live"] is False and machine["arch"] == self.arch
             and machine["ramMiB"] == self.ram, f"unexpected machine.get after create: {machine}")
        self.created.append(PARENT)
        self.pass_("chrix create trusted (no --offline, no host option): network enabled, no custom grant")

    def step_configure_live(self) -> None:
        machine = self.call("machine.configure", {"name": PARENT, "live": True, "expectedId": self.call("machine.get", {"name": PARENT})["instanceId"]})
        need(machine["live"] is True and machine["state"] == "stopped", f"machine.configure live failed: {machine}")
        meta = json.loads((self.home / PARENT / "environment.json").read_text(encoding="utf-8"))
        need(meta["Live"] is True and meta["Network"] is True and meta["Forwards"] == [],
             f"live configuration must keep the network device and no legacy forwards: {meta}")
        self.pass_("machine.configure live=true accepted for the trusted online machine")

    def step_grant(self) -> None:
        granted = self.run_helper("grant", PARENT)
        need(granted["action"] == "grant" and granted["machine"] == PARENT, f"unexpected grant result: {granted}")
        need(granted["approved"] == granted["binding"]["grantRef"], "ApproveShare and BindShare disagree on the grant reference")
        binding = granted["binding"]
        need(binding["mode"] == "rw" and binding["guestPath"] == GUEST_MOUNT and binding["slot"] == 4
             and binding["mountTag"] == "host", f"unexpected binding: {binding}")
        need(Path(binding["hostPath"]) == self.share, f"binding host path is not the test's own directory: {binding['hostPath']}")
        need(len(granted["shares"]) == 1 and granted["shares"][0]["grantRef"] == binding["grantRef"],
             f"grant is not active after BindShare: {granted['shares']}")
        need(granted["permissions"] == [], f"grant added unexpected permissions: {granted['permissions']}")
        need([s["grantRef"] for s in granted["launchShares"]] == [binding["grantRef"]],
             f"OpenForLaunch does not expose the bound share: {granted['launchShares']}")
        need((self.home / ".live-grants" / "registry.bin").is_file(), "DPAPI-sealed grant registry was not written")
        self.parent_grant = binding["grantRef"]
        self.report["grants"] = {"parent": self.parent_grant, "rootIdentity": binding["rootIdentity"]}
        self.pass_("LiveGrants.ApproveShare+BindShare (reflection on real chrix.dll): /mnt/host rw for the test's own directory")

    def step_start_and_probe(self) -> None:
        started = self.call("machine.start", {"name": PARENT}, timeout=self.args.boot_timeout)
        need(started["name"] == PARENT and started["state"] == "running" and started["live"] is True,
             f"machine.start did not start the live parent: {started}")
        self.parent_id = started["instanceId"]

        mounts = self.guest_out(PARENT, "cat /proc/mounts")
        line = next((row for row in mounts.splitlines()
                     if len(row.split()) >= 4 and row.split()[1] == GUEST_MOUNT), None)
        need(line is not None, f"guest has no {GUEST_MOUNT} mount:\n{mounts}")
        fields = line.split()
        options = fields[3].split(",")
        need(fields[2] == "9p" and "rw" in options and "ro" not in options,
             f"{GUEST_MOUNT} is not a 9p rw mount: {line!r}")

        self.token = secrets.token_hex(6)
        rc, _, err = self.exec_guest(
            PARENT, f"printf '%s' 'guest-9p-{self.token}' > {GUEST_MOUNT}/guest-write.txt && sync")
        need(rc == 0, f"guest write to {GUEST_MOUNT} failed rc={rc}: {text(err)[-300:]!r}")
        need((self.share / "guest-write.txt").read_bytes() == f"guest-9p-{self.token}".encode(),
             "guest 9P write did not land in the host directory")
        (self.share / "host-write.txt").write_bytes(f"host-9p-{self.token}".encode())
        got = self.guest_out(PARENT, f"cat {GUEST_MOUNT}/host-write.txt")
        need(got == f"host-9p-{self.token}", f"guest did not read the host-side file: {got!r}")

        self.install_probe()
        rc, witness, err = self.exec_guest(PARENT, f"{GUEST_PROBE} witness")
        need(rc == 0, f"guest process witness failed rc={rc}: {text(err)[-300:]!r}")
        self.parent_boot = self.guest_out(PARENT, "cat /proc/sys/kernel/random/boot_id").strip()
        self.bg_pid = self.guest_out(PARENT, "cat /dev/shm/hostrt-bg.pid").strip()
        need(bool(self.parent_boot) and self.bg_pid.isdigit() and witness.strip() == f"witness {self.bg_pid}".encode(), f"missing live witnesses: boot={self.parent_boot!r} pid={self.bg_pid!r}")
        self.pass_(f"live parent running: {GUEST_MOUNT} is 9p rw, guest<->host writes round trip")

        self.start_listener(PARENT, GUEST_PORT)
        published = self.call("port.publish", {"name": PARENT, "protocol": "tcp", "hostIp": "127.0.0.1",
                                               "hostPort": 0, "guestPort": GUEST_PORT})
        need(published["protocol"] == "tcp" and published["hostIp"] == "127.0.0.1"
             and published["guestPort"] == GUEST_PORT and 1024 <= published["hostPort"] <= 65535,
             f"unexpected port.publish result: {published}")
        self.parent_port = published["hostPort"]
        self.parent_port_id = published["portId"]
        # Report actual guest readiness before testing the published Windows
        # endpoint. A listening socket on INADDR_ANY alone also works offline.
        link = self.guest_out(PARENT, "cat /sys/class/net/eth0/operstate /proc/net/route /proc/net/tcp")
        net = link.splitlines()
        need(any(row.split()[:2] == ['eth0', '00000000'] for row in net),
             f"guest eth0 default route missing before port test: {link[:900]}")
        need(any(len(cols := row.split()) > 3 and cols[1] == f'00000000:{GUEST_PORT:04X}' and cols[3] == '0A'
                 for row in net), f"guest probe not listening on {GUEST_PORT}: {link[-900:]}")
        self.report['guestNetwork'] = {'link': net[0].strip(), 'defaultRoute': True, 'listening': GUEST_PORT}
        self.probe_port(self.parent_port, timeout=90.0 if self.arch == "arm64" else 25.0)
        listed = self.call("port.list", {"name": PARENT})["ports"]
        need([(p["portId"], p["hostPort"], p["guestPort"]) for p in listed]
             == [(self.parent_port_id, self.parent_port, GUEST_PORT)], f"port.list mismatch: {listed}")
        self.report["parent"] = {"instanceId": self.parent_id, "port": self.parent_port, "portId": self.parent_port_id}
        self.pass_(f"port.publish: host 127.0.0.1:{self.parent_port} -> guest {GUEST_PORT} answers PONG:PING")

    def step_checkpoint(self) -> None:
        snapshot = self.call("snapshot.checkpoint", {"name": PARENT, "tag": TAG, "kind": "live"})
        need(snapshot["name"] == PARENT and snapshot["tag"] == TAG and snapshot["arch"] == self.arch
             and snapshot["kind"] == "live" and str(snapshot["createdAt"]).endswith("Z"),
             f"unexpected snapshot.checkpoint result: {snapshot}")
        meta_path = self.home / PARENT / "hot" / TAG / "machine.json"
        need(meta_path.is_file(), f"live checkpoint metadata missing: {meta_path}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        need(meta["name"] == PARENT and meta["tag"] == TAG and meta["arch"] == self.arch and meta["ramMiB"] == self.ram,
             f"checkpoint metadata does not bind the source shape: {meta['name']} {meta['tag']} {meta['arch']} {meta['ramMiB']}")
        shares = meta["shares"]
        need(len(shares) == 1, f"checkpoint should capture exactly one share: {shares}")
        share = shares[0]
        need(share["mode"] == "rw" and share["guestPath"] == GUEST_MOUNT and share["slot"] == 4
             and share["mountTag"] == "host" and share["grantRef"] == self.parent_grant,
             f"checkpoint share is not the rw /mnt/host binding: {share}")
        ports = meta["ports"]
        need(ports == [{"protocol": "tcp", "hostAddress": "127.0.0.1", "hostPort": self.parent_port,
                        "guestPort": GUEST_PORT}], f"checkpoint ports mismatch: {ports}")
        need(meta["grants"] == [], f"checkpoint captured unexpected permissions: {meta['grants']}")
        self.assert_parent_alive("after live checkpoint")
        self.report["checkpoint"] = {"tag": TAG, "share": {"mode": share["mode"], "guestPath": share["guestPath"]},
                                     "ports": ports}
        self.pass_(f"live checkpoint captured rw 9P {GUEST_MOUNT} and port {self.parent_port}->{GUEST_PORT}; parent unaffected")

    def step_fork(self) -> None:
        self.created.append(CHILD)
        forked = self.call("snapshot.fork", {"name": PARENT, "target": CHILD})
        need(forked["name"] == CHILD and forked["live"] is True and forked["arch"] == self.arch
             and forked["state"] in ("running", "starting"), f"unexpected snapshot.fork result: {forked}")
        need(forked["instanceId"] != self.parent_id, "fork reused the parent instanceId")
        self.child_id = forked["instanceId"]
        need(self.wait_running(CHILD)["instanceId"] == self.child_id, "fork child instanceId changed")

        child_boot = self.guest_out(CHILD, "cat /proc/sys/kernel/random/boot_id").strip()
        need(bool(child_boot) and child_boot != self.parent_boot,
             f"forked child boot_id did not change: {child_boot!r}")
        need(self.guest_out(CHILD, "cat /dev/shm/hostrt-bg.pid").strip() == self.bg_pid,
             "forked child lost the parent's tmpfs pid marker")
        need(self.guest_out(CHILD, "cat /dev/shm/hostrt-marker") == "hostrt-marker",
             "forked child lost the parent's tmpfs marker")
        rc, out, _ = self.exec_guest(CHILD, f"test -d /proc/{self.bg_pid} && printf alive")
        need(rc == 0 and out == b"alive", "forked child lost the parent's running process")

        tags = sorted(s["tag"] for s in self.call("snapshot.list", {"name": PARENT})["snapshots"])
        need(tags == [TAG], f"anonymous fork left a visible checkpoint: {tags}")

        parent_shares = self.run_helper("list", PARENT)["shares"]
        child_shares = self.run_helper("list", CHILD)["shares"]
        need(len(parent_shares) == 1 and len(child_shares) == 1, f"share lists: parent={parent_shares} child={child_shares}")
        child_share = child_shares[0]
        need(child_share["grantRef"] not in (self.parent_grant,),
             "forked child reused the parent's share grant reference")
        need(child_share["mode"] == "rw" and child_share["guestPath"] == GUEST_MOUNT
             and child_share["slot"] == 4 and child_share["mountTag"] == "host"
             and child_share["rootIdentity"] == parent_shares[0]["rootIdentity"],
             f"forked child share binding differs from the captured root: {child_share}")
        self.child_grant = child_share["grantRef"]

        rc, _, err = self.exec_guest(CHILD, f"printf '%s' 'child-9p-{self.token}' > {GUEST_MOUNT}/child-write.txt && sync")
        need(rc == 0, f"forked child cannot write {GUEST_MOUNT}: {text(err)[-300:]!r}")
        need((self.share / "child-write.txt").read_bytes() == f"child-9p-{self.token}".encode(),
             "forked child 9P write did not land in the host directory")
        got = self.guest_out(CHILD, f"cat {GUEST_MOUNT}/host-write.txt")
        need(got == f"host-9p-{self.token}", f"forked child did not read the host-side file: {got!r}")

        need(self.call("port.list", {"name": CHILD})["ports"] == [], "forked child inherited host listeners")
        published = self.call("port.publish", {"name": CHILD, "protocol": "tcp", "hostIp": "127.0.0.1",
                                               "hostPort": 0, "guestPort": GUEST_PORT})
        need(published["guestPort"] == GUEST_PORT and published["hostPort"] != self.parent_port,
             f"forked child port is not independent: {published} (parent {self.parent_port})")
        self.child_port = published["hostPort"]
        self.probe_port(self.child_port)
        self.assert_parent_alive("after fork")
        self.report["fork"] = {"instanceId": self.child_id, "grantRef": self.child_grant, "port": self.child_port}
        self.pass_(f"snapshot.fork: live child, fresh rw 9P grant, new independent port 127.0.0.1:{self.child_port}")

    def step_restore_allocate(self) -> None:
        self.created.append(RESTORED)
        restored = self.call("snapshot.restore", {"name": PARENT, "tag": TAG, "target": RESTORED,
                                                  "onPortConflict": "allocate"})
        need(restored["name"] == RESTORED and restored["live"] is True and restored["arch"] == self.arch
             and restored["state"] in ("running", "starting"), f"unexpected snapshot.restore result: {restored}")
        need(restored["instanceId"] not in (self.parent_id, self.child_id), "restore reused an existing instanceId")
        self.restored_id = restored["instanceId"]
        need(self.wait_running(RESTORED)["instanceId"] == self.restored_id, "restored child instanceId changed")

        ports = self.call("port.list", {"name": RESTORED})["ports"]
        need(len(ports) == 1, f"restored child should carry the checkpoint's single port: {ports}")
        port = ports[0]
        need(port["guestPort"] == GUEST_PORT and port["protocol"] == "tcp" and port["hostIp"] == "127.0.0.1",
             f"unexpected restored port binding: {port}")
        need(port["hostPort"] != self.parent_port,
             f"restored child reused the parent's busy host port {self.parent_port}")
        self.restored_port = port["hostPort"]
        self.probe_port(self.restored_port)
        self.probe_port(self.parent_port, timeout=10)

        shares = self.run_helper("list", RESTORED)["shares"]
        need(len(shares) == 1 and shares[0]["mode"] == "rw" and shares[0]["guestPath"] == GUEST_MOUNT
             and shares[0]["grantRef"] not in (self.parent_grant, self.child_grant)
             and shares[0]["rootIdentity"] == self.report["grants"]["rootIdentity"],
             f"restored child share binding is not a fresh rw grant: {shares}")
        self.restored_grant = shares[0]["grantRef"]
        rc, _, err = self.exec_guest(RESTORED, f"printf '%s' 'restored-9p-{self.token}' > {GUEST_MOUNT}/restored-write.txt && sync")
        need(rc == 0, f"restored child cannot write {GUEST_MOUNT}: {text(err)[-300:]!r}")
        need((self.share / "restored-write.txt").read_bytes() == f"restored-9p-{self.token}".encode(),
             "restored child 9P write did not land in the host directory")

        restored_boot = self.guest_out(RESTORED, "cat /proc/sys/kernel/random/boot_id").strip()
        need(bool(restored_boot) and restored_boot != self.parent_boot,
             f"restored child boot_id did not change: {restored_boot!r}")
        rc, out, _ = self.exec_guest(RESTORED, f"test -d /proc/{self.bg_pid} && printf alive")
        need(rc == 0 and out == b"alive", "restored child lost the checkpoint's running process")
        self.assert_parent_alive("after restore")
        self.report["restore"] = {"instanceId": self.restored_id, "grantRef": self.restored_grant, "port": self.restored_port}
        self.pass_(f"snapshot.restore onPortConflict=allocate: guest port {GUEST_PORT} moved to new host port 127.0.0.1:{self.restored_port}")

    def expect_conflict(self, action, what: str) -> None:
        try:
            result = action()
        except ConflictError as exc:
            need(exc.code == -32005, f"{what}: unexpected conflict code {exc.code}")
            self.report.setdefault("refusals", []).append({"what": what, "code": exc.code, "message": exc.message})
            return
        raise Failure(f"{what}: expected ConflictError (-32005), got {result!r}")

    def expect_absent(self, name: str) -> None:
        assert self.home is not None
        try:
            found = self.call("machine.get", {"name": name})
        except NotFoundError:
            need(not (self.home / name).exists(), f"{name}: NotFound but {self.home / name} exists")
            return
        raise Failure(f"{name}: expected absent after refusal, got {found!r}")

    def step_host_replacement(self) -> None:
        assert self.tmp is not None and self.home is not None
        saved = self.tmp / "share-orig"
        self.share.rename(saved)
        self.share.mkdir()  # a fresh directory at the same path: same name, different file identity
        try:
            self.expect_conflict(
                lambda: self.call("snapshot.checkpoint", {"name": PARENT, "tag": "hostrt-snap2", "kind": "live"}),
                "live checkpoint after host replacement")
            need(not (self.home / PARENT / "hot" / "hostrt-snap2").exists(), "refused checkpoint left a directory")
            self.created.append(BAD_FORK)
            self.expect_conflict(lambda: self.call("snapshot.fork", {"name": PARENT, "target": BAD_FORK}),
                                 "fork after host replacement")
            self.expect_absent(BAD_FORK)
            self.created.append(BAD_RESTORE)
            self.expect_conflict(
                lambda: self.call("snapshot.restore", {"name": PARENT, "tag": TAG, "target": BAD_RESTORE,
                                                       "onPortConflict": "allocate"}),
                "restore after host replacement")
            self.expect_absent(BAD_RESTORE)
            tags = sorted(s["tag"] for s in self.call("snapshot.list", {"name": PARENT})["snapshots"])
            need(tags == [TAG], f"refused fork left a visible checkpoint: {tags}")

            # NinePShare.VerifyRootAnchor enforces both file identity and the pinned
            # volume-relative name. A renamed root must reject *new* lookups with ESTALE;
            # neither the renamed directory nor its replacement may receive this write.
            rc, _, err = self.exec_guest(PARENT, f"{GUEST_PROBE} stale {GUEST_MOUNT}/after-replace.txt")
            need(rc == 0, f"parent must reject renamed share with ESTALE, rc={rc}: {text(err)[-300:]!r}")
            for root in (saved, self.share):
                need(not (root / "after-replace.txt").exists(), "parent wrote through a stale share")
            self.probe_port(self.parent_port, timeout=10)
            self.pass_("host share root replaced: live checkpoint, fork and restore refused (-32005), no child or checkpoint left")
        finally:
            if self.share.exists():
                shutil.rmtree(self.share)  # only the empty replacement directory this test created
            saved.rename(self.share)

        self.created.append(CHILD2)
        again = self.call("snapshot.fork", {"name": PARENT, "target": CHILD2})
        need(again["name"] == CHILD2 and again["live"] is True and again["state"] in ("running", "starting"),
             f"fork after restoring the original host directory failed: {again}")
        self.wait_running(CHILD2)
        rc, _, err = self.exec_guest(CHILD2, f"printf '%s' 'child2-9p-{self.token}' > {GUEST_MOUNT}/child2-write.txt && sync")
        need(rc == 0, f"fork after restoring the original host directory has no working 9P share: {text(err)[-300:]!r}")
        need((self.share / "child2-write.txt").read_bytes() == f"child2-9p-{self.token}".encode(),
             "post-restore fork 9P write did not land in the original host directory")
        self.pass_("original host directory restored: fork succeeds again with a working rw 9P share")

    # ---- cleanup --------------------------------------------------------------------------
    def cleanup(self) -> dict:
        info: dict = {"stopped": [], "deleted": [], "dropped": [], "errors": []}
        if self.client is not None:
            for name in [CHILD2, RESTORED, CHILD, BAD_RESTORE, BAD_FORK, PARENT]:
                try:
                    state = self.client.call("machine.get", {"name": name}, timeout=60)["state"]
                    if state != "stopped":
                        self.client.call("machine.stop", {"name": name}, timeout=self.args.stop_timeout)
                    info["stopped"].append(name)
                except NotFoundError:
                    pass
                except Exception as exc:  # noqa: BLE001 - collect every cleanup problem
                    info["errors"].append(f"stop {name}: {type(exc).__name__}: {exc}")
            for name in [CHILD2, RESTORED, CHILD]:
                if name not in self.created:
                    continue
                try:
                    self.client.call("machine.delete", {"name": name}, timeout=180)
                    info["deleted"].append(name)
                except NotFoundError:
                    pass
                except Exception as exc:  # noqa: BLE001
                    info["errors"].append(f"delete {name}: {type(exc).__name__}: {exc}")
            try:
                self.client.call("snapshot.drop", {"name": PARENT, "tag": TAG}, timeout=180)
                info["dropped"].append(TAG)
            except NotFoundError:
                pass
            except Exception as exc:  # noqa: BLE001
                info["errors"].append(f"drop {TAG}: {type(exc).__name__}: {exc}")
            try:
                self.client.call("machine.delete", {"name": PARENT}, timeout=180)
                info["deleted"].append(PARENT)
            except NotFoundError:
                pass
            except Exception as exc:  # noqa: BLE001
                info["errors"].append(f"delete {PARENT}: {type(exc).__name__}: {exc}")
            try:
                remaining = [m["name"] for m in self.client.call("machine.list", timeout=60)["machines"]]
                if remaining:
                    info["errors"].append(f"machines left behind: {remaining}")
                snapshots = [s["tag"] for s in self.client.call("snapshot.list", {"name": PARENT}, timeout=60)["snapshots"]] \
                    if (self.home / PARENT).exists() else []
                if snapshots:
                    info["errors"].append(f"checkpoints left behind: {snapshots}")
            except Exception as exc:  # noqa: BLE001
                info["errors"].append(f"verify cleanup: {type(exc).__name__}: {exc}")
            if self.share is not None:
                info["hostShareIntact"] = self.share.is_dir()
            try:
                self.client.close()
            except Exception as exc:  # noqa: BLE001
                info["errors"].append(f"close client: {type(exc).__name__}: {exc}")
            self.client = None
        # daemon: let --idle-seconds retire it, then fall back to the owned job
        exit_kind, exit_code, wait_started = None, None, time.monotonic()
        if self.daemon is not None:
            grace = self.args.idle_seconds + 12.0
            while time.monotonic() - wait_started < grace:
                exit_code = self.daemon.poll()
                if exit_code is not None:
                    exit_kind = "idle"
                    break
                time.sleep(0.1)
            if exit_kind is None:
                if self.job is not None:
                    self.job.terminate()
                else:
                    self.daemon.terminate()
                try:
                    exit_code = self.daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.daemon.kill()
                    exit_code = self.daemon.wait(timeout=10)
                exit_kind = "terminated"
            info.update(daemonExit=exit_kind, daemonExitCode=exit_code, daemonWaitSeconds=round(time.monotonic() - wait_started, 2))
        for handle in (self.log_out, self.log_err):
            try:
                if handle is not None:
                    handle.close()
            except OSError:
                pass
        if self.job is not None:
            self.job.close()
            time.sleep(0.2)
        if self.home is not None:
            lock = Path(os.environ.get("LOCALAPPDATA", "")) / "Chrix" / "leases" / (home_key(self.home) + ".lock")
            for _ in range(20):
                if not lock.exists():
                    break
                time.sleep(0.15)
            info["daemonLeaseReleased"] = not lock.exists()
            if lock.exists():
                info["errors"].append(f"daemon lease lock still present: {lock}")
        removed = False
        if self.tmp is not None and self.tmp.exists():
            if self.args.keep:
                info["leftover"] = str(self.tmp)
            else:
                # The compiler may release a shadow-copied file just after it exits.
                # A missing nested entry alone is insufficient proof of root removal.
                reason = ""
                for _ in range(16):
                    try:
                        shutil.rmtree(self.tmp)
                    except OSError as exc:
                        reason = f"{type(exc).__name__} {getattr(exc, 'winerror', exc.errno)}"
                    if not self.tmp.exists():
                        removed = True
                        break
                    time.sleep(0.25)
                if not removed:
                    info["leftover"] = str(self.tmp)
                    info["errors"].append(f"temp root not removed ({reason}): {self.tmp}")
        info["tempRemoved"] = removed
        return info

    # ---- entry ----------------------------------------------------------------------------
    def run(self) -> int:
        error: str | None = None
        cleanup: dict = {}
        try:
            self.validate()
            self.prepare_temp()
            self.helper = self.prepare_helper()
            if self.args.prepare_only:
                self.report.update(ok=True, prepareOnly=True, helper=str(self.helper))
                return 0
            need(not token_is_elevated(), "chrixd requires a non-elevated user session")
            self.start_daemon()
            self.step_create()
            self.step_configure_live()
            self.step_grant()
            self.step_start_and_probe()
            self.step_checkpoint()
            self.step_fork()
            self.step_restore_allocate()
            self.step_host_replacement()
            self.report["ok"] = True
            return 0
        except Failure as exc:
            error = str(exc)
            return 1
        except Exception as exc:  # noqa: BLE001 - still report and clean up
            import traceback
            phase = ' -> '.join(f'{frame.name}:{frame.lineno}' for frame in traceback.extract_tb(exc.__traceback__) if frame.filename == __file__)
            error = f"{type(exc).__name__} at {phase}: {exc}"
            if self.tmp is not None:
                log = tail(self.tmp / 'logs' / 'daemon.stderr.log', 10)
                error += ''.join('\n' + line for line in log.splitlines() if line.startswith(('[execution] ', '[snapshot] ', '[live] phase=', '[start] ')))
            return 1
        finally:
            cleanup = self.cleanup()
            if self.args.prepare_only and self.report.get("ok"):
                self.report.pop("helper", None)
            self.report["cleanup"] = cleanup
            self.report["error"] = error
            self.report["elapsedSeconds"] = round(time.monotonic() - self.started, 2)
            if cleanup.get("errors"):
                self.report["ok"] = False
                if error is None:
                    self.report["error"] = "cleanup: " + "; ".join(cleanup["errors"])
            self.emit()

    def emit(self) -> None:
        if self.args.json:
            print(json.dumps(self.report, indent=2, ensure_ascii=False), flush=True)
            return
        if self.report.get("ok") and self.report.get("prepareOnly"):
            print(f"[ok] inputs validated, helper built and temp root removed in {self.report['elapsedSeconds']}s", flush=True)
            return
        cleanup = self.report.get("cleanup") or {}
        print(f"[cleanup] machines stopped={len(cleanup.get('stopped', []))} deleted={len(cleanup.get('deleted', []))} "
              f"dropped={cleanup.get('dropped')} daemonExit={cleanup.get('daemonExit')} "
              f"tempRemoved={cleanup.get('tempRemoved')} leaseReleased={cleanup.get('daemonLeaseReleased')}", flush=True)
        if cleanup.get("errors"):
            print("[cleanup-errors] " + "; ".join(cleanup["errors"]), flush=True)
        if cleanup.get("leftover"):
            print(f"[keep] temp root kept at {cleanup['leftover']}", flush=True)
        if self.report.get("ok"):
            print(f"[ok] live host roundtrip passed in {self.report['elapsedSeconds']}s", flush=True)
        else:
            print(f"[fail] {self.report.get('error')}", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cli", required=True, help="absolute path to chrix.exe")
    parser.add_argument("--bundle", required=True, help="absolute path to the read-only trusted bundle")
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    parser.add_argument("--probes", type=Path, default=ROOT / ".work/product-v1/g3/probes",
                        help="verified dual-ISA output from tests/live/host_roundtrip/build_probe.py")
    parser.add_argument("--ram", type=int, default=512, metavar="MIB")
    parser.add_argument("--idle-seconds", type=int, default=15, help="daemon idle timeout (1..86400)")
    parser.add_argument("--startup-timeout", type=float, default=60.0, help="seconds to wait for the daemon pipe")
    parser.add_argument("--boot-timeout", type=float, default=360.0, help="seconds to wait for machine.start")
    parser.add_argument("--stop-timeout", type=float, default=300.0, help="seconds to wait for machine.stop")
    parser.add_argument("--op-timeout", type=float, default=600.0, help="seconds per snapshot/port/exec RPC")
    parser.add_argument("--prepare-only", action="store_true", help="validate inputs and build the helper, then exit")
    parser.add_argument("--keep", action="store_true", help="keep the isolated temp root for debugging")
    parser.add_argument("--json", action="store_true", help="emit the JSON report")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not 1 <= args.idle_seconds <= 86400:
        print("--idle-seconds must be 1..86400", file=sys.stderr)
        return 2
    if not os.path.isabs(args.cli) or not os.path.isabs(args.bundle):
        print("--cli and --bundle must be absolute paths", file=sys.stderr)
        return 2
    if not args.prepare_only and not (args.probes / "probes.json").is_file():
        print("Build the guest probe with tests/live/host_roundtrip/build_probe.py first", file=sys.stderr)
        return 2
    test = HostRoundtrip(args)
    code = test.run()
    return code if code else int(not test.report.get('ok', False))


if __name__ == "__main__":
    sys.exit(main())
