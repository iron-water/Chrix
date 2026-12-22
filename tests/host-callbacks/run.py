#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Real hostCommands callback test for the local Chrix daemon.

Exercises the real chrix.dll host-authorization path end to end:

  1. create a machine in a private temporary root;
  2. use the reflection helper to call LiveGrants.ApproveCallbacks(machine,
     ["ping=callback"], <this Python process PID>), bind it with
     permissions.configure, and machine.start;
  3. invoke the guest `/usr/local/bin/chrix-host ping ...` helper over vsock
     4041, poll and reply through the Machine API hostCommands.* methods, and
     verify exact stdin/stdout/stderr bytes and the exit code;
  4. verify an unapproved host process (different PID), a second control
     connection from the same approved PID, wrong grantRef and unbound
     callIds cannot poll or reply beyond their claim (one-shot receipt);
  5. verify machine.stop releases a claimed callback and stale replies, and
     that a fresh callback still works after restart.

All files written by this test live in its own temporary root
(.work/product-v1/host-callbacks/run-*) and are removed unless --keep.
The bundle is only read; pass a private copy, never the production reference
in place. `--prepare-only` builds the helper and probes the DLL signature
without starting a daemon.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
SDK = ROOT / "sdk" / "python"
HELPER_PROJECT = HERE / "approve_callbacks" / "ApproveCallbacks.csproj"
UNAPPROVED_CLIENT = HERE / "unapproved_client.py"
WORK_BASE = ROOT / ".work" / "product-v1" / "host-callbacks"

sys.path.insert(0, str(SDK))
import chrix  # noqa: E402
from chrix import ChrixError, MachineClient, NotFoundError  # noqa: E402

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

DAEMON_PASSTHROUGH = (
    "SystemRoot", "SystemDrive", "windir", "ComSpec", "OS", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramData",
    "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERNAME", "USERDOMAIN",
    "DOTNET_ROOT", "DOTNET_ROOT_X64",
)

HOST_COMMANDS = ["ping=callback"]
GUEST_HELPER = "/usr/local/bin/chrix-host"


class Failure(RuntimeError):
    pass


def need(condition, message: str) -> None:
    if not condition:
        raise Failure(message)


def text(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data


def tail(path: Path, limit: int = 4000) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return text(data[-limit:])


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


class HostCallbacksTest:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.cli = Path(os.path.normpath(os.path.abspath(args.cli)))
        self.bundle = Path(os.path.normpath(os.path.abspath(args.bundle)))
        self.run_id = time.strftime("%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        self.work: Path = WORK_BASE / f"run-{self.run_id}"
        self.helper: Path | None = None
        self.manifest_path: Path | None = None
        self.pipe = ""
        self.daemon: subprocess.Popen | None = None
        self.job: KillOnCloseJob | None = None
        self.client: MachineClient | None = None
        self.extra_clients: list[MachineClient] = []
        self.machine = "cb-" + secrets.token_hex(4)
        self.iid = ""
        self.grant = ""
        self.log_out = None
        self.log_err = None
        self.steps: list[dict] = []
        self.report: dict = {
            "kind": "host-callbacks-real",
            "startedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "cli": str(self.cli),
            "bundle": str(self.bundle),
            "work": str(self.work),
            "pid": os.getpid(),
            "machine": self.machine,
            "steps": self.steps,
        }

    # ---- reporting / assertions -----------------------------------------------------------
    def step(self, name: str, detail: str = "", ok: bool = True) -> None:
        entry = {"name": name, "ok": ok}
        if detail:
            entry["detail"] = detail
        self.steps.append(entry)
        if not getattr(self.args, "json", False):
            print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""), flush=True)

    def pass_(self, name: str, detail: str = "") -> None:
        self.step(name, detail, True)

    def expect_rpc_error(self, label: str, fn, codes: set[int]):
        try:
            value = fn()
        except ChrixError as exc:
            code = getattr(exc, "code", None)
            if code not in codes:
                raise Failure(
                    f"{label}: expected RPC error code in {sorted(codes)}, got {type(exc).__name__} ({code}): {exc}"
                ) from None
            return exc
        raise Failure(f"{label}: expected RPC error in {sorted(codes)}, got result {value!r}")

    # ---- preparation ---------------------------------------------------------------------
    def validate_inputs(self) -> None:
        need(self.cli.is_file(), f"--cli not found: {self.cli}")
        need(self.bundle.is_dir(), f"--bundle not found: {self.bundle}")
        for name in ("chrix.exe", "chrix.dll"):
            need((self.bundle / name).is_file(), f"bundle is missing {name}: {self.bundle}")
        need((self.bundle / "worker").is_dir(), f"bundle is missing worker/: {self.bundle}")
        self.source_manifest = self.bundle / "assets" / "amd64" / "manifest.json"
        need(self.source_manifest.is_file(), f"bundle is missing amd64 manifest: {self.source_manifest}")
        if self.args.work_dir:
            self.work = Path(os.path.normpath(os.path.abspath(self.args.work_dir)))
        if self.work.exists():
            shutil.rmtree(self.work)
        for sub in ("home", "tmp", "mnt", "stage", "cache", "logs", "helper", "assets/amd64"):
            (self.work / sub).mkdir(parents=True, exist_ok=True)

    def prepare_helper(self) -> Path:
        build = self.work / "helper-build"
        env = {
            **os.environ,
            "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
            "DOTNET_NOLOGO": "1",
            "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
        }
        result = subprocess.run(
            ["dotnet", "build", str(HELPER_PROJECT), "-c", "Release", "--artifacts-path", str(build),
             "-p:NuGetAudit=false"],
            cwd=str(self.work), env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=300,
            creationflags=CREATE_NO_WINDOW,
        )
        need(
            result.returncode == 0,
            f"helper build failed rc={result.returncode}:\n{tail_text(result.stdout)}\n{tail_text(result.stderr)}",
        )
        matches = sorted(build.rglob("ApproveCallbacks.dll"))
        need(bool(matches), "helper build produced no ApproveCallbacks.dll")
        self.helper = matches[0]
        return self.helper

    def prepare_fixture(self) -> Path:
        raw = json.loads(self.source_manifest.read_text(encoding="utf-8"))
        need(raw.get("Architecture") == "amd64", f"host-callbacks test requires an amd64 manifest: {raw.get('Architecture')!r}")
        manifest_dir = self.source_manifest.parent
        for key in ("Initrd", "Root", "Blank"):
            value = raw.get(key)
            need(isinstance(value, str) and value, f"manifest missing {key}")
            path = Path(value)
            if not path.is_absolute():
                path = manifest_dir / path
            path = Path(os.path.normpath(str(path)))
            need(path.is_file(), f"manifest asset {key} not found: {path}")
            raw[key] = str(path)
        raw.setdefault("CatalogId", "hostcb-test")
        out = self.work / "assets" / "amd64" / "manifest.json"
        out.write_text(json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")
        self.manifest_path = out
        self.fixture_manifest = raw
        return out

    def check_initrd_helper(self) -> bool:
        assert hasattr(self, "fixture_manifest")
        data = Path(self.fixture_manifest["Initrd"]).read_bytes()
        index = 0
        names: list[str] = []
        while index + 110 <= len(data) and data[index:index + 6] == b"070701":
            header = data[index:index + 110]
            name_size = int(header[94:102], 16)
            file_size = int(header[54:62], 16)
            name = data[index + 110:index + 110 + name_size - 1].decode("utf-8", "replace")
            names.append(name)
            index += 110 + name_size
            index = (index + 3) & ~3
            index += file_size
            index = (index + 3) & ~3
            if name == "TRAILER!!!":
                break
        present = "chrix-host" in names
        self.report["guestHelper"] = {
            "initrd": self.fixture_manifest["Initrd"],
            "chrixHostInInitrd": present,
            "entries": names,
        }
        return present

    def probe_dll(self) -> dict:
        assert self.helper is not None
        result = subprocess.run(
            ["dotnet", str(self.helper), "--action", "probe", "--chrix", str(self.bundle / "chrix.dll")],
            cwd=str(self.work), stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
            creationflags=CREATE_NO_WINDOW,
        )
        stdout = text(result.stdout).strip()
        try:
            data = json.loads(stdout.splitlines()[-1]) if stdout else {}
        except json.JSONDecodeError:
            data = {}
        return {
            "exit": result.returncode,
            "probe": data,
            "stderr": tail_text(result.stderr).strip()[-800:],
        }

    # ---- helper invocation ---------------------------------------------------------------
    def run_helper_approve(self, commands: list[str], pid: int) -> tuple[int, str, str]:
        assert self.helper is not None
        env = {**os.environ, "CHRIX_HOME": str(self.work / "home"), "DOTNET_CLI_TELEMETRY_OPTOUT": "1"}
        args = [
            "dotnet", str(self.helper), "--action", "approve",
            "--chrix", str(self.bundle / "chrix.dll"),
            "--home", str(self.work / "home"),
            "--machine", self.machine,
            "--pid", str(pid),
            "--commands", ",".join(commands),
        ]
        result = subprocess.run(
            args, cwd=str(self.work), env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=120,
            creationflags=CREATE_NO_WINDOW,
        )
        return result.returncode, text(result.stdout).strip(), text(result.stderr).strip()

    def approve_callbacks(self, pid: int) -> str:
        code, stdout, stderr = self.run_helper_approve(HOST_COMMANDS, pid)
        need(
            code == 0,
            f"ApproveCallbacks helper failed rc={code}: {stderr[-1200:]} {stdout[-600:]}",
        )
        try:
            data = json.loads(stdout.splitlines()[-1])
        except (json.JSONDecodeError, IndexError) as exc:
            raise Failure(f"ApproveCallbacks helper output is not JSON: {exc}: {stdout[:500]!r}") from None
        ref = data.get("permissionRef") or {}
        need(ref.get("kind") == "hostCommands", f"unexpected permissionRef kind: {ref!r}")
        grant = ref.get("grantRef")
        need(
            isinstance(grant, str) and len(grant) == 32 and all(c in "0123456789abcdef" for c in grant)
            and grant != "0" * 32,
            f"unexpected grantRef: {grant!r}",
        )
        self.report["approve"] = data
        return grant

    # ---- daemon lifecycle ----------------------------------------------------------------
    def daemon_env(self) -> dict:
        assert self.manifest_path is not None
        env = {key: os.environ[key] for key in DAEMON_PASSTHROUGH if os.environ.get(key)}
        env["PATH"] = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        env["TEMP"] = str(self.work / "tmp")
        env["TMP"] = str(self.work / "tmp")
        env["CHRIX_HOME"] = str(self.work / "home")
        env["CHRIX_PIPE"] = self.pipe
        env["CHRIX_ASSETS"] = str(self.manifest_path)
        env["CHRIX_RUNTIME"] = str(self.bundle / "worker")
        env["CHRIX_MOUNT_ROOT"] = str(self.work / "mnt")
        env["CHRIX_STAGE_ROOT"] = str(self.work / "stage")
        env["CHRIX_SHARED_CACHE"] = str(self.work / "cache")
        env["CHRIX_CACHE_PIPE"] = f"chrix-hostcb-cache-{os.getpid()}-{secrets.token_hex(3)}"
        env["CHRIX_NO_WARM_POOL"] = "1"
        return env

    def start_daemon(self) -> None:
        self.pipe = f"chrix-hostcb-{os.getpid()}-{secrets.token_hex(4)}"
        logs = self.work / "logs"
        self.log_out = open(logs / "daemon.stdout.log", "wb")
        self.log_err = open(logs / "daemon.stderr.log", "wb")
        self.job = KillOnCloseJob()
        self.daemon = subprocess.Popen(
            [str(self.cli), "daemon", "--pipe", self.pipe, "--idle-seconds", str(self.args.idle_seconds)],
            cwd=str(self.work), env=self.daemon_env(), stdin=subprocess.DEVNULL,
            stdout=self.log_out, stderr=self.log_err, creationflags=CREATE_NO_WINDOW,
        )
        self.job.assign(self.daemon.pid)
        deadline = time.monotonic() + self.args.startup_timeout
        last: Exception | None = None
        while time.monotonic() < deadline:
            rc = self.daemon.poll()
            if rc is not None:
                raise Failure(f"daemon exited before listening rc={rc}: {tail(logs / 'daemon.stderr.log')}")
            try:
                self.client = MachineClient.connect(self.pipe, timeout=self.args.op_timeout, connect_timeout=1.0)
                break
            except Exception as exc:  # noqa: BLE001 - retry until pipe accepts
                last = exc
                time.sleep(0.2)
        need(self.client is not None, f"daemon did not accept on {self.pipe}: {last}")
        caps = set(self.client.capabilities)
        missing = [cap for cap in ("hostPermissions", "hostCommands") if cap not in caps]
        need(not missing, f"daemon does not declare required capabilities {missing}: {sorted(caps)}")
        self.report["daemon"] = {"pipe": self.pipe, "pid": self.daemon.pid, "capabilities": sorted(caps)}
        self.pass_(f"daemon listening on {self.pipe}", f"{len(caps)} capabilities")

    # ---- guest helpers -------------------------------------------------------------------
    def start_guest_callback(self, argv: list[str], stdin: bytes) -> dict:
        assert self.client is not None
        box: dict = {}

        def invoke() -> None:
            try:
                box["result"] = self.client.exec_run(
                    self.machine,
                    [GUEST_HELPER, "ping", *argv],
                    cwd="/tmp",
                    timeout_ms=60000,
                    stdin=stdin,
                    capture_stdout=True,
                    capture_stderr=True,
                    expected_id=self.iid,
                    timeout=self.args.op_timeout,
                )
            except BaseException as exc:  # noqa: BLE001
                box["error"] = exc

        thread = threading.Thread(target=invoke, name="guest-callback", daemon=True)
        thread.start()
        return {"thread": thread, "box": box, "argv": argv, "stdin": stdin}

    def finish_worker(self, worker: dict, timeout: float = 20.0) -> None:
        worker["thread"].join(timeout)
        need(not worker["thread"].is_alive(), "guest callback helper did not finish")

    def poll_until_callback(self, worker: dict, timeout: float) -> tuple[dict, bytes]:
        assert self.client is not None
        deadline = time.monotonic() + timeout
        attempts = 0
        while time.monotonic() < deadline:
            attempts += 1
            result, data = self.client.host_commands_poll(
                self.machine,
                self.grant,
                timeout_ms=3000,
                expected_id=self.iid,
                timeout=self.args.op_timeout,
            )
            need(isinstance(result, dict), f"hostCommands.poll result is not an object: {result!r}")
            pending = result.get("pending")
            need(isinstance(pending, bool), f"hostCommands.poll pending must be bool: {result!r}")
            if pending:
                return result, data
            if not worker["thread"].is_alive():
                self.finish_worker(worker, 5.0)
                box = worker["box"]
                if "error" in box:
                    raise Failure(f"guest callback ended before poll observed it: {box['error']!r}")
                raise Failure(f"guest callback completed without a polled callback: {box.get('result')!r}")
        self.finish_worker(worker, 5.0)
        raise Failure(f"no callback observed after {attempts} polls: worker={worker['box']!r}")

    def exec_guest(self, path: str, args: list[str], stdin: bytes) -> tuple[int, bytes, bytes]:
        assert self.client is not None
        return self.client.exec_run(
            self.machine,
            [path, *args],
            cwd="/tmp",
            timeout_ms=30000,
            stdin=stdin,
            capture_stdout=True,
            capture_stderr=True,
            expected_id=self.iid,
            timeout=self.args.op_timeout,
        )

    # ---- unapproved / cross-connection probes -------------------------------------------
    def run_unapproved(self, mode: str, *, call_id: str = "", exit_code: int = 0,
                       stdout: bytes = b"", stderr: bytes = b"", timeout_ms: int = 200) -> dict:
        cmd = [
            sys.executable, "-B", "-u", str(UNAPPROVED_CLIENT),
            "--pipe", self.pipe, "--machine", self.machine, "--grant", self.grant,
            "--mode", mode, "--expected-id", self.iid, "--timeout-ms", str(timeout_ms),
        ]
        if mode == "reply":
            cmd += [
                "--call-id", call_id, "--exit", str(exit_code),
                "--stdout-hex", stdout.hex(), "--stderr-hex", stderr.hex(),
            ]
        result = subprocess.run(
            cmd, cwd=str(ROOT), env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=45, creationflags=CREATE_NO_WINDOW,
        )
        need(result.returncode == 0, f"unapproved child {mode} exited rc={result.returncode}: {tail_text(result.stderr)[-800:]}")
        lines = [line for line in text(result.stdout).splitlines() if line.strip()]
        need(bool(lines), f"unapproved child {mode} produced no output")
        try:
            data = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            raise Failure(f"unapproved child {mode} output is not JSON: {exc}: {lines[-1]!r}") from None
        self.report.setdefault("unapproved", []).append({"mode": mode, **data})
        return data

    def second_connection(self) -> MachineClient:
        assert self.client is not None
        client = MachineClient.connect(self.pipe, timeout=self.args.op_timeout, connect_timeout=5.0)
        self.extra_clients.append(client)
        return client

    # ---- callback cases ------------------------------------------------------------------
    def check_unauthorized_poll(self) -> None:
        child = self.run_unapproved("poll", timeout_ms=200)
        need(child.get("ok") is False, f"unapproved process poll unexpectedly succeeded: {child!r}")
        need(child.get("code") == -32004, f"unapproved process poll must be -32004: {child!r}")
        self.expect_rpc_error(
            "poll with unbound grantRef",
            lambda: self.client.host_commands_poll(
                self.machine, "0" * 31 + "1", timeout_ms=200, expected_id=self.iid, timeout=self.args.op_timeout
            ),
            {-32004},
        )
        self.pass_("unapproved process poll rejected", f"code={child.get('code')}")

    def run_callback_case(self, label: str, argv: list[str], stdin: bytes,
                          stdout: bytes, stderr: bytes, exit_code: int,
                          *, unauthorized: bool = False) -> None:
        assert self.client is not None
        worker = self.start_guest_callback(argv, stdin)
        if unauthorized:
            self.check_unauthorized_poll()
        result, data = self.poll_until_callback(worker, self.args.callback_timeout)
        call_id = result.get("callId")
        need(isinstance(call_id, str) and 1 <= len(call_id) <= 128, f"{label}: invalid callId {call_id!r}")
        need(result.get("command") == "ping", f"{label}: command must be ping: {result!r}")
        need(result.get("argv") == argv, f"{label}: argv mismatch: {result!r} != {argv!r}")
        need(result.get("cwd") == "/tmp", f"{label}: cwd must /tmp: {result!r}")
        need(result.get("stdinBytes") == len(stdin), f"{label}: stdinBytes mismatch: {result!r}")
        need(data == stdin, f"{label}: stdin bytes mismatch: got {data[:80]!r} len={len(data)} want {stdin[:80]!r} len={len(stdin)}")
        self.pass_(f"{label}: callback polled", f"callId={call_id} argv={argv} stdin={len(stdin)}")

        if unauthorized:
            sibling = self.second_connection()
            self.expect_rpc_error(
                "same-PID second connection reply",
                lambda: sibling.host_commands_reply(
                    self.machine, call_id, 0, stdout=b"", stderr=b"", expected_id=self.iid, timeout=30.0
                ),
                {-32004},
            )
            self.pass_("same-PID second connection cannot reply")
            child = self.run_unapproved("reply", call_id=call_id, exit_code=0, stdout=b"x", timeout_ms=200)
            need(child.get("ok") is False, f"unapproved process reply unexpectedly succeeded: {child!r}")
            need(child.get("code") == -32004, f"unapproved process reply must be -32004: {child!r}")
            self.pass_("unapproved process reply rejected", f"code={child.get('code')}")
            sibling.close()
            if sibling in self.extra_clients:
                self.extra_clients.remove(sibling)

        accepted = self.client.host_commands_reply(
            self.machine, call_id, exit_code,
            stdout=stdout, stderr=stderr, expected_id=self.iid, timeout=self.args.op_timeout,
        )
        need(accepted == {"accepted": True}, f"{label}: reply result must be accepted: {accepted!r}")
        self.finish_worker(worker)
        box = worker["box"]
        if "error" in box:
            raise Failure(f"{label}: guest helper failed after reply: {box['error']!r}")
        code, out, err = box["result"]
        need(code == exit_code, f"{label}: guest exit {code} != {exit_code}")
        need(out == stdout, f"{label}: guest stdout mismatch: got {out[:80]!r} len={len(out)} want {stdout[:80]!r} len={len(stdout)}")
        need(err == stderr, f"{label}: guest stderr mismatch: got {err[:80]!r} len={len(err)} want {stderr[:80]!r} len={len(stderr)}")
        self.pass_(f"{label}: guest received exact bytes", f"exit={code} stdout={len(out)} stderr={len(err)}")

        self.expect_rpc_error(
            f"{label}: second reply",
            lambda: self.client.host_commands_reply(
                self.machine, call_id, exit_code, stdout=b"again", stderr=b"", expected_id=self.iid, timeout=30.0
            ),
            {-32004},
        )
        self.pass_(f"{label}: one-shot reply enforced")
        quiet, quiet_data = self.client.host_commands_poll(
            self.machine, self.grant, timeout_ms=200, expected_id=self.iid, timeout=self.args.op_timeout
        )
        need(quiet == {"pending": False}, f"{label}: callback must not reappear: {quiet!r}")
        need(quiet_data == b"", f"{label}: quiet poll must return no bytes: {quiet_data!r}")
        self.pass_(f"{label}: callback consumed once")

    # ---- shutdown release ----------------------------------------------------------------
    def shutdown_release_case(self) -> None:
        assert self.client is not None
        stdin = b"held-stdin\x00\xff"
        worker = self.start_guest_callback(["hold"], stdin)
        result, data = self.poll_until_callback(worker, self.args.callback_timeout)
        call_id = result.get("callId")
        need(isinstance(call_id, str) and call_id, f"shutdown: invalid callId {call_id!r}")
        need(result.get("argv") == ["hold"] and data == stdin, f"shutdown: claim mismatch {result!r} {data!r}")
        self.pass_("shutdown: claimed callback ready", f"callId={call_id}")

        stopped = self.client.machine_stop(self.machine, expected_id=self.iid, timeout=self.args.stop_timeout)
        need(stopped.get("state") == "stopped", f"shutdown: machine did not stop: {stopped!r}")
        self.pass_("shutdown: machine stopped with claimed callback")

        self.expect_rpc_error(
            "reply after machine.stop",
            lambda: self.client.host_commands_reply(
                self.machine, call_id, 0, stdout=b"late", stderr=b"", expected_id=self.iid, timeout=30.0
            ),
            {-32004},
        )
        self.pass_("shutdown: claimed callback reply released")
        self.expect_rpc_error(
            "poll after machine.stop",
            lambda: self.client.host_commands_poll(
                self.machine, self.grant, timeout_ms=200, expected_id=self.iid, timeout=30.0
            ),
            {-32004},
        )
        self.pass_("shutdown: poll on stopped machine rejected")

        worker["thread"].join(self.args.stop_timeout)
        need(not worker["thread"].is_alive(), "shutdown: guest callback helper did not exit after stop")
        self.report["shutdownWorker"] = {
            "error": repr(worker["box"].get("error")) if "error" in worker["box"] else None,
            "result": worker["box"].get("result"),
        }

        restarted = self.client.machine_start(self.machine, expected_id=self.iid, timeout=self.args.boot_timeout)
        need(restarted.get("state") == "running" and restarted.get("instanceId") == self.iid, f"restart failed: {restarted!r}")
        self.pass_("restart: machine running")

        quiet, quiet_data = self.client.host_commands_poll(
            self.machine, self.grant, timeout_ms=200, expected_id=self.iid, timeout=self.args.op_timeout
        )
        need(quiet == {"pending": False} and quiet_data == b"", f"restart: stale callback visible: {quiet!r} {quiet_data!r}")
        self.expect_rpc_error(
            "stale callId reply after restart",
            lambda: self.client.host_commands_reply(
                self.machine, call_id, 0, stdout=b"stale", stderr=b"", expected_id=self.iid, timeout=30.0
            ),
            {-32004},
        )
        self.pass_("restart: stale claim released")

        self.run_callback_case("after-restart", ["after", "restart"], b"after-restart", b"ok2", b"", 0)

    # ---- main scenario -------------------------------------------------------------------
    def scenario(self) -> None:
        assert self.client is not None
        caps = self.client.capabilities
        self.report["capabilities"] = sorted(caps)

        # machine must exist before grants are bound; create first.
        created = self.client.machine_create(self.machine, ram_mib=self.args.ram)
        self.iid = created["instanceId"]
        need(created.get("state") == "stopped" and isinstance(self.iid, str) and self.iid, f"machine.create failed: {created!r}")
        self.pass_("machine created", f"name={self.machine} id={self.iid}")

        before = self.client.host_commands_list(self.machine, expected_id=self.iid, timeout=self.args.op_timeout)
        need(before == {"commands": []}, f"expected no callbacks before configure: {before!r}")

        bad_code, bad_out, bad_err = self.run_helper_approve(["ping=builtin:echo"], os.getpid())
        need(bad_code != 0, f"ApproveCallbacks must reject non-callback specs: rc={bad_code} out={bad_out!r}")
        self.pass_("ApproveCallbacks rejects non-callback spec", bad_err.splitlines()[-1][:160] if bad_err else "")
        dead_code, dead_out, dead_err = self.run_helper_approve(HOST_COMMANDS, 999_999)
        need(dead_code != 0, f"ApproveCallbacks must reject a dead handler PID: rc={dead_code} out={dead_out!r}")
        self.pass_("ApproveCallbacks rejects dead handler PID", dead_err.splitlines()[-1][:160] if dead_err else "")

        self.grant = self.approve_callbacks(os.getpid())
        self.pass_("ApproveCallbacks issued grant", f"grantRef={self.grant} pid={os.getpid()} commands={HOST_COMMANDS}")

        self.expect_rpc_error(
            "permissions.configure with unissued grantRef",
            lambda: self.client.permissions_configure(
                self.machine, [{"kind": "hostCommands", "grantRef": "0" * 31 + "1"}],
                expected_id=self.iid, timeout=self.args.op_timeout,
            ),
            {-32005},
        )
        still_empty = self.client.host_commands_list(self.machine, expected_id=self.iid, timeout=self.args.op_timeout)
        need(still_empty == {"commands": []}, f"rejected configure must not authorize callbacks: {still_empty!r}")
        self.pass_("permissions.configure rejects unissued grantRef")

        configured = self.client.permissions_configure(
            self.machine, [{"kind": "hostCommands", "grantRef": self.grant}],
            expected_id=self.iid, timeout=self.args.op_timeout,
        )
        need(
            configured == {"grants": [{"kind": "hostCommands", "grantRef": self.grant}]},
            f"permissions.configure result mismatch: {configured!r}",
        )
        self.pass_("permissions.configure bound callback grant")

        listed = self.client.host_commands_list(self.machine, expected_id=self.iid, timeout=self.args.op_timeout)
        need(listed == {"commands": ["ping"]}, f"hostCommands.list mismatch: {listed!r}")
        self.pass_("hostCommands.list shows approved alias", "ping")

        started = self.client.machine_start(self.machine, expected_id=self.iid, timeout=self.args.boot_timeout)
        need(started.get("state") == "running" and started.get("instanceId") == self.iid, f"machine.start failed: {started!r}")
        self.pass_("machine started")

        denied_code, denied_out, denied_err = self.exec_guest(GUEST_HELPER, ["other"], b"")
        need(denied_code == 126, f"unapproved guest alias must exit 126, got {denied_code} stderr={denied_err[:200]!r}")
        need(b"not allowlisted" in denied_err or b"denied" in denied_err, f"unapproved guest alias stderr: {denied_err[:200]!r}")
        self.pass_("guest alias outside grant denied", f"exit={denied_code}")

        payload_in = bytes(range(256)) * 4 + b"\x00tail\xff"
        payload_out = bytes((i * 37) & 0xFF for i in range(512)) + b"OUT\x00\xff"
        payload_err = b"ERR\x00\xfe" + bytes(range(64))
        args = ["alpha", "two words", 'q"uote']
        self.run_callback_case(
            "callbacks", args, payload_in, payload_out, payload_err, 7, unauthorized=True
        )
        self.run_callback_case("empty-streams", ["empty"], b"", b"", b"", 0)

        self.shutdown_release_case()

    # ---- cleanup -------------------------------------------------------------------------
    def cleanup(self) -> bool:
        cleanup_ok = True
        try:
            if self.client is not None:
                if self.machine and self.iid:
                    try:
                        rec = self.client.machine_get(self.machine, expected_id=self.iid, timeout=20.0)
                        if rec.get("state") == "running":
                            self.client.machine_stop(self.machine, expected_id=self.iid, timeout=self.args.stop_timeout)
                    except ChrixError:
                        pass
                    try:
                        self.client.machine_delete(self.machine, expected_id=self.iid, timeout=30.0)
                    except ChrixError:
                        pass
                    try:
                        machines = self.client.machine_list(timeout=20.0)["machines"]
                        need(not any(m.get("name") == self.machine for m in machines), "machine still listed after cleanup")
                    except ChrixError as exc:
                        self.report["cleanupWarning"] = f"machine list failed: {exc!r}"
                try:
                    self.client.close()
                except Exception:
                    pass
            for extra in list(self.extra_clients):
                try:
                    extra.close()
                except Exception:
                    pass
            self.extra_clients.clear()
            if self.daemon is not None:
                timeout = self.args.idle_seconds + 25.0
                try:
                    rc = self.daemon.wait(timeout=timeout)
                    self.report["daemonExit"] = rc
                    if rc != 0:
                        cleanup_ok = False
                        self.step("cleanup.daemon", f"unexpected idle exit rc={rc}", False)
                except subprocess.TimeoutExpired:
                    if self.job is not None:
                        self.job.terminate()
                    try:
                        self.daemon.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        self.daemon.kill()
                        self.daemon.wait(timeout=10)
                    self.report["daemonExit"] = "terminated"
                    cleanup_ok = False
                    self.step("cleanup.daemon", "daemon did not idle-exit; terminated", False)
            if self.log_out is not None:
                self.log_out.close()
            if self.log_err is not None:
                self.log_err.close()
            if self.job is not None:
                self.job.close()
        except Exception as exc:  # noqa: BLE001
            cleanup_ok = False
            self.report["cleanupError"] = f"{type(exc).__name__}: {exc}"
        if self.work.exists() and not self.args.keep:
            for _ in range(20):
                try:
                    shutil.rmtree(self.work)
                    break
                except OSError:
                    time.sleep(0.25)
            if self.work.exists():
                cleanup_ok = False
                self.report["cleanupError"] = self.report.get("cleanupError", "") + f" work dir still exists: {self.work}"
        if cleanup_ok:
            self.pass_("cleanup", "daemon idle-exited and temporary root removed" if not self.args.keep else "kept for debugging")
        return cleanup_ok

    def run(self) -> int:
        self.validate_inputs()
        self.prepare_helper()
        self.pass_("helper built", str(self.helper))
        self.prepare_fixture()
        helper_present = self.check_initrd_helper()
        self.pass_(
            "fixture manifest and initrd",
            f"chrix-host={'present' if helper_present else 'absent'} in initrd",
        )
        probe = self.probe_dll()
        self.report["helperProbe"] = probe
        need(
            probe["exit"] == 0 and probe["probe"].get("ok") is True,
            f"reflection probe failed: {probe!r}",
        )
        callbacks_present = bool(probe["probe"].get("hostCallbacksType"))
        self.pass_(
            "DLL probe",
            f"ApproveCallbacks signature present; HostCallbacks={'present' if callbacks_present else 'absent'}",
        )
        if self.args.prepare_only:
            self.report["status"] = "prepared"
            if not callbacks_present:
                self.report["warning"] = "chrix.dll does not yet contain HostCallbacks; real run will require a rebuilt bundle"
            if not helper_present:
                self.report.setdefault("warning", "")
                self.report["warning"] = "initrd has no chrix-host helper; real run will require a guest with /chrix-host"
            return 0
        need(
            callbacks_present,
            f"chrix.dll does not contain HostCallbacks (bundle not rebuilt yet?): {probe['probe']!r}",
        )
        need(helper_present, "bundle initrd has no /chrix-host guest helper")

        self.start_daemon()
        self.scenario()
        return 0

    def finish(self, code: int) -> int:
        cleanup_ok = self.cleanup()
        self.report["steps"] = self.steps
        self.report["cleanupOk"] = cleanup_ok
        self.report["finishedUtc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        exit_code = 0 if code == 0 and cleanup_ok and all(s["ok"] for s in self.steps) else 1
        self.report["exit"] = exit_code
        if not cleanup_ok and self.daemon is not None:
            self.report["daemonStderrTail"] = tail(self.work / "logs" / "daemon.stderr.log") if self.work.exists() else ""
        return exit_code


def tail_text(data: bytes | str | None) -> str:
    return text(data)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cli", required=True, help="absolute path to chrix.exe from a private bundle copy")
    parser.add_argument("--bundle", required=True, help="absolute path to the private bundle copy (read-only)")
    parser.add_argument("--prepare-only", action="store_true",
                        help="build helper, validate fixture and probe chrix.dll; never starts a daemon")
    parser.add_argument("--keep", action="store_true", help="keep the temporary root for debugging")
    parser.add_argument("--json", action="store_true", help="emit the JSON report")
    parser.add_argument("--work-dir", default=None, help="optional explicit temporary root")
    parser.add_argument("--ram", type=int, default=512, help="guest RAM in MiB (default 512)")
    parser.add_argument("--idle-seconds", type=int, default=8, help="daemon idle timeout in seconds")
    parser.add_argument("--startup-timeout", type=float, default=60.0)
    parser.add_argument("--boot-timeout", type=float, default=240.0)
    parser.add_argument("--stop-timeout", type=float, default=120.0)
    parser.add_argument("--op-timeout", type=float, default=120.0)
    parser.add_argument("--callback-timeout", type=float, default=60.0)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    test = HostCallbacksTest(args)
    code = 0
    error: str | None = None
    try:
        code = test.run()
    except Failure as exc:
        error = str(exc)
        code = 1
        test.step("failure", error, False)
    except BaseException as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        code = 1
        test.report["traceback"] = traceback.format_exc()
        test.step("failure", error, False)
    if error is not None:
        test.report["error"] = error
        if args.keep or (test.work.exists() and test.daemon is not None):
            test.report["daemonStderrTail"] = tail(test.work / "logs" / "daemon.stderr.log")
    try:
        final = test.finish(code)
    except BaseException as exc:  # noqa: BLE001
        test.report["finishError"] = f"{type(exc).__name__}: {exc}"
        final = 1
    if args.json:
        print(json.dumps(test.report, ensure_ascii=False, indent=2))
    else:
        print(
            f"host-callbacks {'PASS' if final == 0 else 'FAIL'} "
            f"(steps={sum(1 for s in test.steps if s['ok'])}/{len(test.steps)}, work={test.work})"
        )
        if error:
            print("error:", error)
    return final


if __name__ == "__main__":
    raise SystemExit(main())
