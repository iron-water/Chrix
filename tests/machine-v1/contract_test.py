#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Machine API v1 contract tests — one script, two targets.

  * fake mode (default): spawns tests/machine-v1/fake_server.py (zero-dependency
    in-memory fake that reads api/machine-v1/openrpc.json at runtime) on an
    isolated pipe name and runs the whole suite against it;
  * real mode (--pipe NAME): runs the exact same suite against a live chrixd
    named pipe.  NAME may be "default" for the board's chrix-<current SID>.

Why a fake cannot pass by hardcoding: every successful response is validated
against the method's result schema from openrpc.json, every error code must be
declared for the method (or be a JSON-RPC protocol error), every method in the
contract is probed, and capability branches are derived from openrpc's
x-chrix-requires / x-chrix-capability-conditions, not from test-side guesses.

Exit code 0 = all executed tests passed; 1 = at least one failure.
"""

from __future__ import annotations

import argparse
import itertools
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

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEFAULT_OPENRPC = ROOT / "api" / "machine-v1" / "openrpc.json"
sys.path.insert(0, str(HERE))

import pipewin  # noqa: E402
from machinespec import (  # noqa: E402
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    MACHINE_CONFLICT,
    MACHINE_NOT_FOUND,
    MACHINE_NOT_INITIALIZED,
    MACHINE_UNSUPPORTED,
    MACHINE_UNSUPPORTED_VERSION,
    load_spec,
)

# Stream error codes pinned by x-chrix-transport.streams.errorCodes.
CROSS_CONNECTION_CODES = (MACHINE_NOT_FOUND,)
REUSED_STREAM_CODES = (MACHINE_NOT_FOUND,)
WRONG_DIRECTION_CODES = (-32602,)

# Snapshot operations that write/move large disk images on a real daemon.  A caller
# may opt into real image and broker transition budgets via --snapshot-timeout; the default 10s
# client timeout stays in force when the flag is not given.
SNAPSHOT_IMAGE_METHODS = frozenset({"snapshot.checkpoint", "snapshot.fork", "snapshot.restore", "snapshot.drop"})

# Real share/port authorization fixture (G3): only run_real.py hands these over for its
# isolated daemon (private CHRIX_HOME under a fresh temp root, private CLI/bundle copy).
# contract_test.py never invents a host directory or touches a user CHRIX_HOME; without
# this handoff a real share/port test skips instead of faking the authorization path.
REAL_FIXTURE_ENV = (
    "CHRIX_CONTRACT_CLI",
    "CHRIX_CONTRACT_BUNDLE",
    "CHRIX_CONTRACT_HOME",
    "CHRIX_CONTRACT_TEMP_ROOT",
    "CHRIX_CONTRACT_ASSETS",
    "CHRIX_CONTRACT_RUNTIME",
    "CHRIX_CONTRACT_PIPE",
    "CHRIX_CONTRACT_CACHE_PIPE",
    "CHRIX_CONTRACT_TMP",
    "CHRIX_CONTRACT_MOUNT_ROOT",
    "CHRIX_CONTRACT_STAGE_ROOT",
    "CHRIX_CONTRACT_SHARED_CACHE",
)
# Mainline exposes a single host 9P slot: /mnt/host or /mnt/a../mnt/z.
REAL_FIXTURE_GUEST_PATH = "/mnt/host"
SHARE_GRANT_PROJECT = HERE / "local_fixture" / "share_grant" / "ShareGrant.csproj"
_SHARE_GRANT_DLL: dict[str, Path] = {}
PASSTHROUGH_ENV = (
    "SystemRoot", "SystemDrive", "windir", "ComSpec", "OS", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramData",
    "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERNAME", "USERDOMAIN",
    "DOTNET_ROOT", "DOTNET_ROOT_X64",
)


class TestFailure(AssertionError):
    pass


class Skip(Exception):
    pass


def check(condition, message: str) -> None:
    if not condition:
        raise TestFailure(message)


def check_eq(actual, expected, message: str) -> None:
    if actual != expected:
        raise TestFailure(f"{message}: expected {expected!r}, got {actual!r}")


# --------------------------------------------------------------------------
# JSON-RPC client
# --------------------------------------------------------------------------

class Client:
    def __init__(self, spec, pipe_name: str, *, timeout: float = 10.0, created_sink=None, snapshot_timeout=None):
        self.spec = spec
        self.pipe_name = pipe_name
        self.timeout = timeout
        self.created_sink = created_sink  # set[str] filled by successful creates (per-test cleanup)
        self.snapshot_timeout = snapshot_timeout  # optional explicit timeout for SNAPSHOT_IMAGE_METHODS
        self.pipe = pipewin.connect_pipe(pipe_name, timeout)
        self._next_id = 0
        self.handshake = None
        self.capabilities: list[str] = []
        self.notifications: list[dict] = []

    def close(self) -> None:
        try:
            self.pipe.close()
        except Exception:
            pass

    def next_id(self):
        self._next_id += 1
        return self._next_id

    # -- raw wire --
    def send_raw(self, payload: bytes, timeout: float | None = None) -> None:
        pipewin.send_frame(self.pipe, payload, timeout=timeout or self.timeout)

    def send_json(self, obj, timeout: float | None = None) -> None:
        self.send_raw(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), timeout)

    def recv_payload(self, timeout: float | None = None):
        return pipewin.recv_frame(self.pipe, timeout if timeout is not None else self.timeout)

    def recv_json(self, timeout: float | None = None) -> dict:
        payload = self.recv_payload(timeout)
        if payload is None:
            raise TestFailure("server closed the connection while a response was expected")
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TestFailure(f"response is not UTF-8: {exc}") from None
        try:
            msg = json.loads(text)
        except json.JSONDecodeError as exc:
            raise TestFailure(f"response is not JSON: {exc}: {payload[:200]!r}") from None
        if not isinstance(msg, dict):
            raise TestFailure(f"response must be an object, got {type(msg).__name__}: {msg!r}")
        return msg

    # -- notifications --
    def _validate_notification(self, msg: dict) -> None:
        method = msg.get("method")
        if msg.get("jsonrpc") != "2.0":
            raise TestFailure(f"notification jsonrpc must be \"2.0\": {msg!r}")
        if "id" in msg:
            raise TestFailure(f"notification must not carry an id: {msg!r}")
        entry = self.spec.notification(method) if isinstance(method, str) else None
        if entry is None:
            declared = [n["name"] for n in self.spec.notifications]
            raise TestFailure(f"undeclared notification method {method!r} (declared: {declared})")
        extra = set(msg.keys()) - {"jsonrpc", "method", "params"}
        if extra:
            raise TestFailure(f"notification {method} carries unexpected members {sorted(extra)}")
        if "params" not in msg:
            raise TestFailure(f"notification {method} has no params")
        schema = entry.get("params_schema")
        if schema is not None:
            errors = self.spec.validate_instance(msg["params"], schema, f"{method}.params")
            if errors:
                raise TestFailure(f"notification {method} params violate schema: " + "; ".join(errors[:6]))
        envelope = entry.get("envelope_schema")
        if envelope is not None:
            errors = self.spec.validate_instance(msg, envelope, method)
            if errors:
                raise TestFailure(f"notification {method} envelope violates schema: " + "; ".join(errors[:6]))

    def _read_frame_message(self, timeout: float | None = None) -> dict:
        """Read the next non-notification message, buffering notifications."""
        while True:
            msg = self.recv_json(timeout)
            if "method" in msg and "id" not in msg:
                self._validate_notification(msg)
                self.notifications.append(msg)
                continue
            return msg

    def wait_notification(self, method: str = "events.item", timeout: float = 5.0, where=None) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            for i, note in enumerate(self.notifications):
                if note.get("method") == method and (where is None or where(note)):
                    return self.notifications.pop(i)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TestFailure(f"no {method} notification within {timeout}s")
            msg = self.recv_json(remaining)
            if "method" in msg and "id" not in msg:
                self._validate_notification(msg)
                self.notifications.append(msg)
            else:
                raise TestFailure(f"expected a {method} notification, got a response: {msg!r}")

    # -- validation --
    def _declared_error_codes(self, method_name: str) -> set[int]:
        codes = {JSONRPC_PARSE_ERROR, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND}
        method = self.spec.methods.get(method_name)
        if method is not None:
            codes |= {e["code"] for e in method.errors}
        return codes

    def _validate_response(self, method_name: str, req_id, resp: dict):
        if resp.get("jsonrpc") != "2.0":
            raise TestFailure(f"{method_name}: response jsonrpc must be \"2.0\", got {resp.get('jsonrpc')!r}")
        if "id" not in resp:
            raise TestFailure(f"{method_name}: response has no id: {resp!r}")
        if resp["id"] != req_id or isinstance(resp["id"], bool) != isinstance(req_id, bool):
            raise TestFailure(f"{method_name}: id mismatch, sent {req_id!r}, got {resp['id']!r}")
        has_result = "result" in resp
        has_error = "error" in resp
        if has_result == has_error:
            raise TestFailure(f"{method_name}: response must carry exactly one of result/error: {resp!r}")
        envelope = self.spec.envelopes.get("success" if has_result else "error")
        if envelope is not None:
            env_errors = self.spec.validate_instance(resp, envelope, f"{method_name}.envelope")
            if env_errors:
                raise TestFailure(f"{method_name}: response envelope violates openrpc: " + "; ".join(env_errors[:6]))
        if has_error:
            err = resp["error"]
            if not isinstance(err, dict):
                raise TestFailure(f"{method_name}: error must be an object: {err!r}")
            code = err.get("code")
            if not isinstance(code, int) or isinstance(code, bool):
                raise TestFailure(f"{method_name}: error.code must be an integer: {err!r}")
            if not isinstance(err.get("message"), str) or not err["message"]:
                raise TestFailure(f"{method_name}: error.message must be a non-empty string: {err!r}")
            declared = self._declared_error_codes(method_name)
            if code not in declared:
                raise TestFailure(
                    f"{method_name}: error code {code} is not declared for this method (declared: {sorted(declared)})"
                )
            return "error", err
        result = resp["result"]
        method = self.spec.methods.get(method_name)
        if method is not None:
            errors = self.spec.validate_result(method, result)
            if errors:
                raise TestFailure(f"{method_name}: result violates openrpc schema: " + "; ".join(errors[:8]))
        return "ok", result

    # -- calls --
    def try_request(self, method: str, params=None, *, timeout: float | None = None):
        """Send one request, return ('ok', result) or ('error', error_object)."""
        # A real cold broker has a 110s readiness budget, followed by at most
        # 90s on poweroff. Match those bounds only for opt-in isolated real runs,
        # without extending any negative protocol, stream or cancellation deadline.
        if timeout is None and self.snapshot_timeout is not None and method in ("machine.start", "machine.stop"):
            timeout = 120.0 if method == "machine.start" else 100.0
        if timeout is None and self.snapshot_timeout is not None and method in ("fs.mount", "fs.umount"):
            timeout = 65.0  # GuestFiles.ProjectionDeadline plus a bounded control reply
        if timeout is None and self.snapshot_timeout is not None and method in SNAPSHOT_IMAGE_METHODS:
            timeout = self.snapshot_timeout  # explicit --snapshot-timeout only; None keeps the 10s default
        req_id = self.next_id()
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send_json(msg, timeout=timeout)
        resp = self._read_frame_message(timeout=timeout)
        kind, value = self._validate_response(method, req_id, resp)
        # Tracking only (no assertion changes): record machines this connection created,
        # so --cleanup-between-tests can remove exactly the test's own machines.
        if kind == "ok" and self.created_sink is not None and isinstance(params, dict):
            if method == "machine.create" and isinstance(params.get("name"), str):
                self.created_sink.add(params["name"])
            elif method in ("snapshot.fork", "snapshot.restore", "replay.start") and isinstance(params.get("target"), str):
                self.created_sink.add(params["target"])
        return kind, value

    def request(self, method: str, params=None, *, expect_error=None, timeout: float | None = None):
        kind, value = self.try_request(method, params, timeout=timeout)
        if expect_error is not None:
            expected = expect_error if isinstance(expect_error, (tuple, list, set)) else (expect_error,)
            if kind != "error":
                raise TestFailure(f"{method}: expected error {sorted(expected)}, got result {value!r}")
            if value["code"] not in expected:
                raise TestFailure(
                    f"{method}: expected error {sorted(expected)}, got {value['code']}: {value.get('message')!r}"
                    f" data={value.get('data')!r}"
                )
            return value
        if kind == "error":
            raise TestFailure(f"{method}: unexpected error {value['code']}: {value.get('message')!r} data={value.get('data')!r}")
        return value

    def initialize(self) -> dict:
        result = self.request("initialize", {"major": 1})
        self.handshake = result
        self.capabilities = list(result["capabilities"])
        return result


# --------------------------------------------------------------------------
# test context / helpers
# --------------------------------------------------------------------------

class Ctx:
    def __init__(self, spec, pipe_name: str, mode: str, expected_capabilities=None, stream_ttl_ms=None,
                 snapshot_timeout=None):
        self.spec = spec
        self.pipe_name = pipe_name
        self.mode = mode  # "fake" | "real"
        self.expected_capabilities = expected_capabilities
        self.stream_ttl_ms = stream_ttl_ms
        self.snapshot_timeout = snapshot_timeout  # real mode only; None keeps the default 10s client timeout
        self._names = itertools.count(1)
        self.clients: list[Client] = []
        self.notes: list[str] = []
        self.created_names: set[str] = set()  # machines created through this test's connections

    def name(self, prefix: str = "m") -> str:
        n = next(self._names)
        base = "".join(ch for ch in prefix.lower() if ch.isalnum() or ch == "-")
        base = (base or "t")[:22]
        if not base or not base[0].isalpha():
            base = "t" + base
        candidate = f"{base}-{os.getpid() % 10000}-{n}"
        return candidate[:40]

    def connect(self, initialize: bool = True) -> Client:
        client = Client(self.spec, self.pipe_name, created_sink=self.created_names,
                        snapshot_timeout=self.snapshot_timeout)
        self.clients.append(client)
        if initialize:
            client.initialize()
        return client

    def close_all(self) -> None:
        for client in self.clients:
            client.close()
        self.clients.clear()

    def note(self, text: str) -> None:
        self.notes.append(text)


def make_machine(ctx: Ctx, client: Client, prefix: str = "m", start: bool = False, **fields) -> str:
    name = ctx.name(prefix)
    params = {"name": name, **fields}
    record = client.request("machine.create", params)
    check_eq(record["name"], name, "machine.create returned a different name")
    if start:
        record = client.request("machine.start", {"name": name})
        check_eq(record["state"], "running", "machine.start must return state=running")
    return name


def wait_machine_state(client: Client, name: str, expected: str, timeout: float = 10.0):
    deadline = time.monotonic() + timeout
    while True:
        state = client.request("machine.get", {"name": name})["state"]
        if state == expected:
            return
        if state == "failed" or time.monotonic() >= deadline:
            raise TestFailure(f"{name} did not reach {expected} within {timeout}s, last state {state}")
        time.sleep(0.1)


def open_stream(client: Client, direction: str):
    res = client.request("stream.open", {"direction": direction})
    stream_id = res["streamId"]
    pipe_name = res["pipeName"]
    check(isinstance(pipe_name, str) and pipe_name, f"stream.open pipeName must be a non-empty string: {res!r}")
    check(not pipe_name.startswith("\\\\"), f"stream pipeName must be a bare local pipe name: {pipe_name!r}")
    return stream_id, pipe_name


def connect_stream(pipe_name: str) -> pipewin.PipeHandle:
    return pipewin.connect_pipe(pipe_name, 10.0)


def read_all_stream(handle: pipewin.PipeHandle, timeout: float = 5.0) -> bytes:
    """Read a raw stream to server EOF within a deadline."""
    out = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        remain = deadline - time.monotonic()
        if remain <= 0:
            raise TestFailure(f"stream did not reach server EOF within {timeout}s")
        chunk = handle.read_some(65536, remain)
        if not chunk:
            return bytes(out)
        out.extend(chunk)


def run_exec(
    client: Client,
    name: str,
    argv,
    *,
    stdin: bytes | None = None,
    want_stdout: bool = False,
    want_stderr: bool = False,
    cwd: str | None = None,
    timeout_ms: int | None = None,
    execution_id: str | None = None,
    task_id: str | None = None,
    op_timeout: float = 30.0,
):
    """Run exec.run with raw stream pipes wired up; returns (result, stdout, stderr)."""
    params: dict = {"name": name, "argv": list(argv)}
    if cwd is not None:
        params["cwd"] = cwd
    if timeout_ms is not None:
        params["timeoutMs"] = timeout_ms
    if execution_id is not None:
        params["executionId"] = execution_id
    if task_id is not None:
        params["taskId"] = task_id
    return run_with_streams(
        client,
        "exec.run",
        params,
        stdin=stdin,
        want_stdout=want_stdout,
        want_stderr=want_stderr,
        op_timeout=op_timeout,
    )


def run_with_streams(
    client: Client,
    method: str,
    params: dict,
    *,
    stdin: bytes | None = None,
    want_stdout: bool = False,
    want_stderr: bool = False,
    op_timeout: float = 30.0,
):
    """Call a stream-carrying method with raw pipes wired up; returns (result, stdout, stderr)."""
    params = dict(params)
    threads: list[threading.Thread] = []
    thread_errors: list[BaseException] = []
    readers: dict[str, bytearray] = {}

    if stdin is not None:
        stream_id, pipe_name = open_stream(client, "upload")
        params["stdin"] = stream_id
        handle = connect_stream(pipe_name)

        def write_stdin(handle=handle, data=stdin):
            try:
                if data:
                    handle.write_all(data, 30.0)
            except BaseException as exc:  # noqa: BLE001
                thread_errors.append(exc)
            finally:
                handle.close()

        thread = threading.Thread(target=write_stdin, name="stdin-writer", daemon=True)
        thread.start()
        threads.append(thread)

    for field, wanted in (("stdout", want_stdout), ("stderr", want_stderr)):
        if not wanted:
            continue
        stream_id, pipe_name = open_stream(client, "download")
        params[field] = stream_id
        handle = connect_stream(pipe_name)
        box = bytearray()
        readers[field] = box

        def read_stream(handle=handle, box=box):
            try:
                while True:
                    chunk = handle.read_some(65536, 30.0)
                    if not chunk:
                        break
                    box += chunk
            except BaseException as exc:  # noqa: BLE001
                thread_errors.append(exc)
            finally:
                handle.close()

        thread = threading.Thread(target=read_stream, name=f"{field}-reader", daemon=True)
        thread.start()
        threads.append(thread)

    result = client.request(method, params, timeout=op_timeout)
    for thread in threads:
        thread.join(20.0)
        if thread.is_alive():
            raise TestFailure(f"stream thread {thread.name} did not finish")
    if thread_errors:
        raise TestFailure(f"stream thread failed: {thread_errors[0]!r}")
    return result, bytes(readers.get("stdout", b"")), bytes(readers.get("stderr", b""))


def upload_bytes(client: Client, data: bytes):
    """Open an upload stream, connect it and start writing; returns (streamId, thread)."""
    stream_id, pipe_name = open_stream(client, "upload")
    handle = connect_stream(pipe_name)
    errors: list[BaseException] = []

    def writer():
        try:
            if data:
                handle.write_all(data, 30.0)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            handle.close()

    thread = threading.Thread(target=writer, name="upload-writer", daemon=True)
    thread.start()
    return stream_id, thread, errors


def open_download_reader(client: Client):
    """Open a download stream, connect it and start reading to EOF."""
    stream_id, pipe_name = open_stream(client, "download")
    handle = connect_stream(pipe_name)
    box = bytearray()
    errors: list[BaseException] = []

    def reader():
        try:
            while True:
                chunk = handle.read_some(65536, 30.0)
                if not chunk:
                    break
                box.extend(chunk)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            handle.close()

    thread = threading.Thread(target=reader, name="download-reader", daemon=True)
    thread.start()
    return stream_id, box, errors, thread


def finish_reader(thread, errors, box, timeout: float = 20.0) -> bytes:
    thread.join(timeout)
    check(not thread.is_alive(), "download reader thread did not finish")
    if errors:
        raise TestFailure(f"download reader failed: {errors[0]!r}")
    return bytes(box)


def finish_writer(thread, errors, timeout: float = 20.0) -> None:
    thread.join(timeout)
    check(not thread.is_alive(), "upload writer thread did not finish")
    if errors:
        raise TestFailure(f"upload writer failed: {errors[0]!r}")


def require_method_caps(ctx: Ctx, client: Client, method_name: str) -> None:
    if not ctx.spec.has_method(method_name):
        raise Skip(f"contract has no method {method_name}")
    required = ctx.spec.method_capabilities(ctx.spec.method(method_name))
    missing = [c for c in required if c not in client.capabilities]
    if missing:
        raise Skip(f"server does not declare capabilities {missing} required by {method_name}")


def wait_closed(client: Client, timeout: float = 3.0):
    """After a framing violation the server must close without sending a reply."""
    try:
        payload = client.recv_payload(timeout)
    except (pipewin.PipeError, OSError):
        return
    except pipewin.PipeTimeout:
        raise TestFailure("server did not close the connection after a framing violation") from None
    if payload is None:
        return
    raise TestFailure(f"server replied to an invalid frame instead of closing: {payload[:200]!r}")


# --------------------------------------------------------------------------
# real share/port authorization fixture (G3; handoff from run_real.py only)
# --------------------------------------------------------------------------

def _is_within(child: Path, parent: Path) -> bool:
    c = os.path.normcase(os.path.normpath(os.path.abspath(str(child))))
    p = os.path.normcase(os.path.normpath(os.path.abspath(str(parent))))
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:  # different drives
        return False


def _same_path(a: Path, b: Path) -> bool:
    return os.path.normcase(os.path.normpath(os.path.abspath(str(a)))) == os.path.normcase(
        os.path.normpath(os.path.abspath(str(b)))
    )


def real_fixture(ctx: "Ctx") -> dict:
    """Validate the isolated fixture handoff written by run_real.py (never guess paths)."""
    raw = {key: os.environ.get(key, "") for key in REAL_FIXTURE_ENV}
    present = [key for key, value in raw.items() if value]
    if not present:
        raise Skip(
            "real share/port authorization fixture is not provided (run through tests/machine-v1/"
            "run_real.py for the isolated temp root, private CLI and real chrix.dll pre-approval; "
            "refusing to touch a non-isolated CHRIX_HOME)"
        )
    missing = [key for key, value in raw.items() if not value]
    if missing:
        raise TestFailure("incomplete real contract fixture environment: missing " + ", ".join(missing))
    paths: dict[str, Path] = {}
    for key in ("CLI", "BUNDLE", "HOME", "TEMP_ROOT", "ASSETS", "RUNTIME",
                "TMP", "MOUNT_ROOT", "STAGE_ROOT", "SHARED_CACHE"):
        value = Path(raw["CHRIX_CONTRACT_" + key])
        if not value.is_absolute():
            raise TestFailure(f"real contract fixture path is not absolute: CHRIX_CONTRACT_{key}={value}")
        paths[key.lower()] = value
    cli = paths["cli"]
    if not cli.is_file() or cli.suffix.lower() != ".exe":
        raise TestFailure(f"real contract fixture --cli is not a chrix apphost executable: {cli}")
    chrix_dll = cli.parent / "chrix.dll"
    if not chrix_dll.is_file():
        raise TestFailure(f"real contract fixture apphost directory has no chrix.dll: {cli.parent}")
    if not paths["bundle"].is_dir():
        raise TestFailure(f"real contract fixture bundle directory missing: {paths['bundle']}")
    if not paths["runtime"].is_dir():
        raise TestFailure(f"real contract fixture runtime directory missing: {paths['runtime']}")
    if not paths["assets"].is_file():
        raise TestFailure(f"real contract fixture assets manifest missing: {paths['assets']}")
    for key in ("home", "temp_root", "tmp", "mount_root", "stage_root", "shared_cache"):
        if not paths[key].is_dir():
            raise TestFailure(f"real contract fixture directory missing: {key}={paths[key]}")
    if not _is_within(paths["home"], paths["temp_root"]):
        raise TestFailure("real contract fixture CHRIX_HOME must live inside the test temp root")
    if not _is_within(paths["tmp"], paths["temp_root"]):
        raise TestFailure("real contract fixture TEMP must live inside the test temp root")
    local = os.environ.get("LOCALAPPDATA")
    if local and _is_within(paths["temp_root"], Path(local) / "Chrix"):
        raise TestFailure("real contract fixture temp root must not be inside real Chrix data")
    caller_home = os.environ.get("CHRIX_HOME")
    if caller_home and os.path.isabs(caller_home):
        caller = Path(caller_home)
        if _is_within(paths["temp_root"], caller) or _is_within(caller, paths["temp_root"]):
            raise TestFailure("real contract fixture must not reuse the caller's CHRIX_HOME")
    if raw["CHRIX_CONTRACT_PIPE"] != ctx.pipe_name:
        raise TestFailure(
            f"real contract fixture pipe {raw['CHRIX_CONTRACT_PIPE']!r} does not match --pipe {ctx.pipe_name!r}"
        )
    return {
        "cli": cli,
        "chrix_dll": chrix_dll,
        "bundle": paths["bundle"],
        "home": paths["home"],
        "temp_root": paths["temp_root"],
        "assets": paths["assets"],
        "runtime": paths["runtime"],
        "pipe": ctx.pipe_name,
        "cache_pipe": raw["CHRIX_CONTRACT_CACHE_PIPE"],
        "tmp": paths["tmp"],
        "mount_root": paths["mount_root"],
        "stage_root": paths["stage_root"],
        "shared_cache": paths["shared_cache"],
    }


def _fixture_cli_env(fx: dict) -> dict:
    env = {key: os.environ[key] for key in PASSTHROUGH_ENV if os.environ.get(key)}
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    env["PATH"] = os.path.join(system_root, "System32")
    env["TEMP"] = str(fx["tmp"])
    env["TMP"] = str(fx["tmp"])
    env["CHRIX_HOME"] = str(fx["home"])
    env["CHRIX_PIPE"] = fx["pipe"]
    env["CHRIX_ASSETS"] = str(fx["assets"])
    env["CHRIX_RUNTIME"] = str(fx["runtime"])
    env["CHRIX_MOUNT_ROOT"] = str(fx["mount_root"])
    env["CHRIX_STAGE_ROOT"] = str(fx["stage_root"])
    env["CHRIX_SHARED_CACHE"] = str(fx["shared_cache"])
    env["CHRIX_CACHE_PIPE"] = fx["cache_pipe"]
    env["CHRIX_NO_WARM_POOL"] = "1"
    return env


def _build_share_grant(fx: dict) -> Path:
    key = str(fx["temp_root"])
    cached = _SHARE_GRANT_DLL.get(key)
    if cached is not None and cached.is_file():
        return cached
    if not SHARE_GRANT_PROJECT.is_file():
        raise TestFailure(f"missing local fixture helper project: {SHARE_GRANT_PROJECT}")
    dotnet = shutil.which("dotnet")
    if dotnet is None:
        raise TestFailure(
            "dotnet is required to build tests/machine-v1/local_fixture/share_grant "
            "for the real share pre-approval"
        )
    feed = fx["temp_root"] / "local-fixture-feed"
    feed.mkdir(parents=True, exist_ok=True)
    build = fx["temp_root"] / "local-fixture-build"
    env = dict(os.environ)
    env.update({
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
        "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
        "TEMP": str(fx["tmp"]), "TMP": str(fx["tmp"]),
    })
    try:
        completed = subprocess.run(
            [dotnet, "build", str(SHARE_GRANT_PROJECT), "-c", "Release", "--artifacts-path", str(build),
             "--source", str(feed), "-p:NuGetAudit=false", "--disable-build-servers", "--nologo"],
            cwd=str(fx["temp_root"]), env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=300,
        )
    except subprocess.TimeoutExpired:
        raise TestFailure("local fixture helper build timed out after 300s") from None
    if completed.returncode != 0:
        out = completed.stdout.decode("utf-8", "replace")[-1500:]
        err = completed.stderr.decode("utf-8", "replace")[-1500:]
        raise TestFailure(f"local fixture helper build failed rc={completed.returncode}: {out} {err}")
    matches = sorted(build.rglob("ShareGrant.dll"))
    if not matches:
        raise TestFailure("local fixture helper build produced no ShareGrant.dll")
    dll = next((p for p in matches if "bin" in p.parts), matches[0])
    if not _is_within(dll, fx["temp_root"]):
        raise TestFailure(f"local fixture helper build escaped the test temp root: {dll}")
    _SHARE_GRANT_DLL[key] = dll
    return dll


def _run_share_grant(fx: dict, machine: str, action: str, *,
                     host: str | None = None, guest: str | None = None, mode: str | None = None) -> dict:
    dll = _build_share_grant(fx)
    dotnet = shutil.which("dotnet")
    if dotnet is None:
        raise TestFailure("dotnet disappeared after building the local fixture helper")
    argv = [dotnet, str(dll), "--chrix", str(fx["chrix_dll"]), "--home", str(fx["home"]),
            "--root", str(fx["temp_root"]), "--machine", machine, "--action", action]
    if host is not None:
        argv += ["--host", host]
    if guest is not None:
        argv += ["--guest", guest]
    if mode is not None:
        argv += ["--mode", mode]
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("CHRIX_")}
    env.update({"CHRIX_HOME": str(fx["home"]), "TEMP": str(fx["tmp"]), "TMP": str(fx["tmp"]),
                "DOTNET_CLI_TELEMETRY_OPTOUT": "1"})
    try:
        completed = subprocess.run(argv, cwd=str(fx["temp_root"]), env=env, stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        raise TestFailure(f"local fixture ShareGrant {action} timed out after 120s") from None
    if completed.returncode != 0:
        out = completed.stdout.decode("utf-8", "replace")[-1000:]
        err = completed.stderr.decode("utf-8", "replace")[-1000:]
        raise TestFailure(f"local fixture ShareGrant {action} failed rc={completed.returncode}: {err} {out}")
    try:
        parsed = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TestFailure(f"local fixture ShareGrant output is not JSON: {exc}: "
                          f"{completed.stdout[:300]!r}") from None
    if not isinstance(parsed, dict):
        raise TestFailure(f"local fixture ShareGrant output must be an object: {parsed!r}")
    return parsed


def fixture_approve_share(fx: dict, machine: str, host_dir: Path, guest_path: str, mode: str) -> dict:
    """Real product pre-approval (LiveGrants.ApproveShare), bounded to the test temp root."""
    if not _is_within(host_dir, fx["temp_root"]) or _same_path(host_dir, fx["temp_root"]):
        raise TestFailure(
            f"share pre-approval host path must be a dedicated directory inside the test temp root: {host_dir}"
        )
    result = _run_share_grant(fx, machine, "approve", host=str(host_dir), guest=guest_path, mode=mode)
    if result.get("action") != "approve" or result.get("machine") != machine:
        raise TestFailure(f"unexpected local fixture approve result: {result!r}")
    grant = result.get("approved")
    if not (isinstance(grant, str) and len(grant) == 32 and all(c in "0123456789abcdef" for c in grant)
            and any(c != "0" for c in grant)):
        raise TestFailure(f"local fixture approve returned an invalid grant reference: {grant!r}")
    if result.get("shares") != result.get("sharesBefore"):
        raise TestFailure(
            f"pre-approval changed active shares before share.add: "
            f"before={result.get('sharesBefore')!r} after={result.get('shares')!r}"
        )
    if result.get("permissions") != result.get("permissionsBefore"):
        raise TestFailure(
            f"share pre-approval changed permissions: "
            f"before={result.get('permissionsBefore')!r} after={result.get('permissions')!r}"
        )
    if result.get("permissions") != []:
        raise TestFailure(f"share pre-approval added unexpected permissions: {result.get('permissions')!r}")
    return result


def real_cli_create_trusted(ctx: "Ctx", client: Client, fx: dict, prefix: str, *, start: bool = False) -> str:
    """Create a trusted, online machine with the private isolated local CLI; optionally start it."""
    name = ctx.name(prefix)
    ctx.created_names.add(name)  # track before the CLI runs so per-test cleanup can remove it
    try:
        completed = subprocess.run(
            [str(fx["cli"]), "create", name, "trusted", "--arch", "amd64", "--ram", "512"],
            cwd=str(fx["temp_root"]), env=_fixture_cli_env(fx), stdin=subprocess.DEVNULL,
            capture_output=True, timeout=180,
        )
    except subprocess.TimeoutExpired:
        raise TestFailure("isolated CLI chrix create timed out after 180s") from None
    if completed.returncode != 0:
        out = completed.stdout.decode("utf-8", "replace")[-1000:]
        err = completed.stderr.decode("utf-8", "replace")[-1000:]
        raise TestFailure(f"isolated CLI chrix create failed rc={completed.returncode}: {err} {out}")
    meta_path = fx["home"] / name / "environment.json"
    if not meta_path.is_file():
        raise TestFailure(f"isolated CLI create produced no environment.json: {meta_path}")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TestFailure(f"created environment.json is not readable JSON: {exc}") from None
    check_eq(meta.get("Name"), name, "isolated CLI create name")
    check_eq(meta.get("Profile"), "trusted", "isolated CLI create must use the trusted profile")
    check_eq(meta.get("Architecture"), "amd64", "isolated CLI create arch")
    check_eq(meta.get("Network"), True, "trusted create is online by default (--offline is the opt-out)")
    check(meta.get("Share") is None and meta.get("ShareWrite") is False and meta.get("Forwards") == [],
          f"trusted create must not carry a custom host grant: {meta!r}")
    record = client.request("machine.get", {"name": name})
    check_eq(record["name"], name, "machine.get after isolated CLI create")
    check_eq(record["state"], "stopped", "isolated CLI create leaves the machine stopped")
    check_eq(record["arch"], "amd64", "machine.get arch after isolated CLI create")
    if start:
        started = client.request("machine.start", {"name": name}, timeout=120.0)
        check_eq(started["name"], name, "explicit machine.start name")
        check_eq(started["state"], "running", "explicit machine.start must bring the trusted online machine to running")
    return name


# --------------------------------------------------------------------------
# per-test cleanup (real isolated daemons only; --cleanup-between-tests)
# --------------------------------------------------------------------------

def cleanup_test_machines(spec, pipe_name: str, candidates, snapshot_timeout=None) -> dict:
    """Stop, snapshot-drop and delete the machines one test created (real mode only).

    Called after the test's own connections were closed, on a fresh control
    connection.  Only names tracked for that test (successful machine.create /
    snapshot.fork / snapshot.restore / replay.start on its connections) are
    eligible; nothing else on the daemon is touched.  Steps:
      1. machine.list -> restrict to the tracked test machine names;
      2. stop every running one with its expectedId;
      3. in dependency passes: drop the test's snapshots, then machine.delete
         children before parents; -32005 ("in use"/dependent) waits for the next
         pass.  Failures are returned as independent errors, never raised.
    """
    candidates = set(candidates or ())
    result = {"ok": True, "candidates": sorted(candidates), "stopped": [], "dropped": [], "deleted": [], "errors": []}
    if not candidates:
        return result
    client = None
    try:
        client = Client(spec, pipe_name, snapshot_timeout=snapshot_timeout)
        client.initialize()
        kind, value = client.try_request("machine.list", {})
        if kind != "ok":
            result["errors"].append(f"machine.list: {value.get('code')} {value.get('message')}")
            return result
        pending = {m["name"]: m for m in value["machines"] if m["name"] in candidates}
        if not pending:
            return result
        # 1. stop running test machines first, guarded by the listed instanceId
        for name in sorted(pending):
            machine = pending[name]
            if machine["state"] == "stopped":
                continue
            for attempt in range(3):
                kind, value = client.try_request("machine.stop", {"name": name, "expectedId": machine["instanceId"]})
                if kind == "ok":
                    pending[name] = value
                    result["stopped"].append(name)
                    break
                if value.get("code") == MACHINE_NOT_FOUND:
                    pending.pop(name)
                    break
                if value.get("code") == MACHINE_CONFLICT and attempt < 2:
                    time.sleep(0.5)  # transitional state (starting/stopping): retry briefly
                    continue
                result["errors"].append(f"machine.stop {name}: {value.get('code')} {value.get('message')}")
                break
        # 2. dependency passes: drop snapshots, delete machines; dependents first
        tags: dict[str, list[str]] = {}
        for _ in range(len(pending) + 2):
            if not pending:
                break
            progress = False
            for name in sorted(pending):
                machine = pending[name]
                if name not in tags:
                    kind, value = client.try_request("snapshot.list", {"name": name, "expectedId": machine["instanceId"]})
                    tags[name] = [s["tag"] for s in value["snapshots"]] if kind == "ok" else []
                for tag in list(tags[name]):
                    kind, value = client.try_request(
                        "snapshot.drop", {"name": name, "tag": tag, "expectedId": machine["instanceId"]}
                    )
                    if kind == "ok":
                        tags[name].remove(tag)
                        result["dropped"].append(f"{name}/{tag}")
                        progress = True
                    elif value.get("code") == MACHINE_NOT_FOUND:
                        tags[name].remove(tag)
                    # -32005: checkpoint still in use by a dependent; retried next pass
            for name in sorted(pending):
                machine = pending[name]
                kind, value = client.try_request("machine.delete", {"name": name, "expectedId": machine["instanceId"]})
                if kind == "ok":
                    pending.pop(name)
                    result["deleted"].append(name)
                    progress = True
                elif value.get("code") == MACHINE_NOT_FOUND:
                    pending.pop(name)
                elif value.get("code") == MACHINE_CONFLICT:
                    pass  # stopped-race or dependent resource: retry after dependents are gone
                else:
                    result["errors"].append(f"machine.delete {name}: {value.get('code')} {value.get('message')}")
                    pending.pop(name)
            if not progress:
                break
        for name in sorted(pending):
            result["errors"].append(f"test machine left behind: {name}")
    except Exception as exc:  # noqa: BLE001 - cleanup errors are evidence, not test failures
        result["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        if client is not None:
            client.close()
    result["ok"] = not result["errors"]
    return result


# --------------------------------------------------------------------------
# schema-valid param sampler (for surface + capability probes)
# --------------------------------------------------------------------------

def _param_hints(ctx: "Ctx") -> dict:
    return {
        "name": lambda: ctx.name("probe"),
        "target": lambda: ctx.name("tgt"),
        "tag": lambda: ctx.name("tag"),
        "arch": "amd64",
        "cpus": 1,
        "ramMiB": 512,
        "image": "alpine",
        "live": False,
        "argv": ["/bin/true"],
        "cwd": "/",
        "timeoutMs": 1000,
        "executionId": "probe-exec",
        "taskId": "probe-task",
        "stdin": "probe-stream",
        "stdout": "probe-stream",
        "stderr": "probe-stream",
        "streamId": "probe-stream",
        "cols": 80,
        "rows": 24,
        "ptyId": "probe-pty",
        "path": "/tmp/probe",
        "offsetBytes": 0,
        "lengthBytes": 0,
        "overwrite": False,
        "hostPath": "C:\\chrix-probe",
        "hostPort": 0,
        "guestPort": 80,
        "hostIp": "127.0.0.1",
        "portId": "probe-port",
        "shareId": "probe-share",
        "grants": [],
        "enabled": True,
        "clipboardText": False,
        "writePrefixes": [],
        "retentionSeconds": 3600,
        "limits": {"cpuTimeNs": "1000"},
        "signal": 9,
        "subscriptionId": "0" * 31 + "1",
        "kinds": ["machine.started"],
        "after": {"epoch": "0" * 31 + "1", "seq": "1"},
        "limit": 16,
        "all": False,
        "direction": "upload",
        "major": 1,
        "grantRef": "0" * 31 + "1",
        "region": "probe-region",
        "sessionId": "probe-session",
        "callId": "probe-call",
        "containerId": "0" * 64,  # Well-formed, nonexistent Docker ID for capability probes.
        "command": "printf probe",
        "sizeBytes": 4096,
        "writable": True,
        "port": 80,
        "method": "GET",
        "backend": "auto",
    }


# Method-specific param overrides for the sampler (schema-valid but method-scoped shapes).
_METHOD_OVERRIDES = {
    "cli.invoke": {"argv": ["version"], "cwd": "/workspace", "stdout": "probe-stdout", "stderr": "probe-stderr"},
    "mcp.open": {"stdin": "probe-stdin", "stdout": "probe-stdout"},
}


_ENUM_PREFERENCES = {
    "kind": ["cold", "live"],
    "mode": ["engine", "isolated", "ro", "rw"],
    "arch": ["amd64", "arm64"],
    "action": ["pause", "terminate"],
    "scope": ["machine", "task"],
    "protocol": ["tcp", "udp"],
    "onPortConflict": ["fail", "allocate"],
    "direction": ["upload", "download"],
}


def _sample_param(spec, param, name_value: str, ctx: "Ctx"):
    schema = spec.validator.resolve(param.schema) if isinstance(param.schema, dict) else param.schema
    if not isinstance(schema, dict):
        return None
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        for pref in _ENUM_PREFERENCES.get(param.name, []):
            if pref in enum:
                return pref
        return enum[0]
    if "const" in schema:
        return schema["const"]
    hints = _param_hints(ctx)
    if param.name == "name":
        candidate = name_value
    elif param.name in hints:
        value = hints[param.name]
        candidate = value() if callable(value) else value
    else:
        t = schema.get("type")
        if t == "string":
            candidate = "probe"
        elif t == "integer":
            candidate = schema.get("minimum", 1)
        elif t == "boolean":
            candidate = False
        elif t == "array":
            return [] if not schema.get("minItems") else None
        elif t == "object":
            return None
        else:
            return None
    if spec.validate_instance(candidate, schema, param.name):
        return None
    return candidate


def sample_params(spec, method, ctx: "Ctx", overrides: dict | None = None):
    """Build schema-valid params for a method (required params only + minProperties fixes)."""
    merged = dict(_METHOD_OVERRIDES.get(method.name, {}))
    if overrides:
        merged.update(overrides)
    overrides = merged
    params: dict = {}
    name_value = ctx.name("probe")
    for param in method.params:
        if param.name in overrides:
            params[param.name] = overrides[param.name]
            continue
        if not param.required:
            continue
        value = _sample_param(spec, param, name_value, ctx)
        if value is None:
            return None
        params[param.name] = value
    for _ in range(len(method.params) + 1):
        errors = spec.validate_params(method, params)
        if not errors:
            return params
        if any(("minProperties" in e) or ("anyOf" in e) or ("oneOf" in e) or ("missing required" in e) for e in errors):
            added = False
            for param in method.params:
                if param.name in params:
                    continue
                value = _sample_param(spec, param, name_value, ctx)
                if value is not None:
                    params[param.name] = value
                    added = True
                    break
            if added:
                continue
        return None
    return params if not spec.validate_params(method, params) else None


def has_capabilities(client: Client, caps) -> bool:
    return all(c in client.capabilities for c in caps)


# --------------------------------------------------------------------------
# tests registry
# --------------------------------------------------------------------------

TESTS = []


def test(name: str, group: str = "general"):
    def deco(fn):
        TESTS.append({"name": name, "group": group, "fn": fn})
        return fn

    return deco


# --- protocol / transport negatives ---------------------------------------

@test("handshake_required", "protocol")
def test_handshake_required(ctx: Ctx):
    client = ctx.connect(initialize=False)
    name = ctx.name("hs")
    client.request("machine.list", {}, expect_error=MACHINE_NOT_INITIALIZED)
    client.request("machine.get", {"name": name}, expect_error=MACHINE_NOT_INITIALIZED)
    client.request("stream.open", {"direction": "upload"}, expect_error=MACHINE_NOT_INITIALIZED)
    client.request("exec.run", {"name": name, "argv": ["/bin/true"]}, expect_error=MACHINE_NOT_INITIALIZED)
    client.request("machine.create", {"name": name}, expect_error=MACHINE_NOT_INITIALIZED)
    result = client.initialize()
    check_eq(result["major"], 1, "initialize major")
    check(isinstance(client.request("machine.list", {}).get("machines"), list), "machine.list after initialize")


@test("initialize_ok", "protocol")
def test_initialize_ok(ctx: Ctx):
    client = ctx.connect(initialize=False)
    result = client.initialize()
    check_eq(result["major"], ctx.spec.protocol_major, "initialize major must equal the contract major")
    caps = result["capabilities"]
    check(isinstance(caps, list), "capabilities must be an array")
    check(len(caps) == len(set(caps)), "capabilities must be unique")
    for cap in caps:
        check(isinstance(cap, str) and 1 <= len(cap) <= 128, f"bad capability name: {cap!r}")
    closure = ctx.spec.capability_closure_errors(caps)
    check(not closure, "capability closure violated: " + "; ".join(closure))
    if ctx.expected_capabilities is not None:
        check_eq(sorted(caps), sorted(ctx.expected_capabilities), "fake must advertise exactly its configured capabilities")


@test("initialize_idempotent", "protocol")
def test_initialize_idempotent(ctx: Ctx):
    client = ctx.connect(initialize=False)
    first = client.request("initialize", {"major": 1})
    second = client.request("initialize", {"major": 1})
    check_eq(second, first, "repeating initialize with major 1 must return the same result")


@test("initialize_version_mismatch", "protocol")
def test_initialize_version_mismatch(ctx: Ctx):
    client = ctx.connect(initialize=False)
    for major in (2, 0, 3, 9007199254740991):
        client.request("initialize", {"major": major}, expect_error=MACHINE_UNSUPPORTED_VERSION)
    # connection survives a rejected version and can still negotiate major 1
    result = client.initialize()
    check_eq(result["major"], 1, "initialize major after version mismatch")


@test("initialize_invalid_params", "protocol")
def test_initialize_invalid_params(ctx: Ctx):
    client = ctx.connect(initialize=False)
    bad = [
        {},
        {"major": "1"},
        {"major": -1},
        {"major": 1.5},
        {"major": 9007199254740992},
        {"major": None},
        {"major": True},
        {"major": 1, "bogus": True},
    ]
    for params in bad:
        client.request("initialize", params, expect_error=-32602)
    result = client.initialize()
    check_eq(result["major"], 1, "initialize after invalid params")


@test("jsonrpc_parse_error", "protocol")
def test_jsonrpc_parse_error(ctx: Ctx):
    client = ctx.connect(initialize=False)
    for payload in (b"{not json", b"\xff\xfe", b'{"jsonrpc":', b'{"a": }'):
        client.send_raw(payload)
        resp = client.recv_json()
        check("error" in resp and "result" not in resp, f"parse error must be an error response: {resp!r}")
        check_eq(resp["error"]["code"], JSONRPC_PARSE_ERROR, f"parse error code for payload {payload[:16]!r}")
        check(resp.get("id") is None, f"parse error id must be null, got {resp.get('id')!r}")
    result = client.initialize()
    check_eq(result["major"], 1, "connection must stay usable after parse errors")


@test("jsonrpc_invalid_request", "protocol")
def test_jsonrpc_invalid_request(ctx: Ctx):
    client = ctx.connect(initialize=False)
    # batch is explicitly not accepted
    batch = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"major": 1}}]
    client.send_json(batch)
    resp = client.recv_json()
    check_eq(resp.get("error", {}).get("code"), JSONRPC_INVALID_REQUEST, "batch request must be Invalid Request")
    check(resp.get("id") is None, "batch rejection id must be null")

    cases = [
        42,
        "x",
        None,
        {"id": 1, "method": "machine.list"},
        {"jsonrpc": "1.0", "id": 2, "method": "machine.list"},
        {"jsonrpc": "2.0", "id": 3},
        {"jsonrpc": "2.0", "id": 4, "method": 17},
        {"jsonrpc": "2.0", "id": {"a": 1}, "method": "machine.list"},
        {"jsonrpc": "2.0", "id": [1], "method": "machine.list"},
    ]
    for case in cases:
        client.send_json(case)
        resp = client.recv_json()
        check("error" in resp and "result" not in resp, f"invalid request {case!r} must be rejected: {resp!r}")
        check_eq(resp["error"]["code"], JSONRPC_INVALID_REQUEST, f"invalid request code for {case!r}")
    result = client.initialize()
    check_eq(result["major"], 1, "connection must stay usable after invalid requests")


@test("jsonrpc_unknown_method", "protocol")
def test_jsonrpc_unknown_method(ctx: Ctx):
    client = ctx.connect()
    for method in ("no.such.method", "machine.nope", "exec.run2"):
        client.request(method, {}, expect_error=JSONRPC_METHOD_NOT_FOUND)


@test("jsonrpc_invalid_params", "protocol")
def test_jsonrpc_invalid_params(ctx: Ctx):
    client = ctx.connect()
    name = ctx.name("ip")
    client.request("machine.get", {}, expect_error=-32602)
    client.request("machine.get", {"name": 123}, expect_error=-32602)
    client.request("machine.get", {"name": name, "extra": 1}, expect_error=-32602)
    client.request("machine.get", [name], expect_error=-32602)
    client.request("machine.get", "x", expect_error=-32602)
    client.request("machine.list", {"bogus": True}, expect_error=-32602)
    client.request("machine.create", {"name": name, "bogus": True}, expect_error=-32602)
    client.request("stream.open", {"direction": "sideways"}, expect_error=-32602)
    client.request("stream.open", {}, expect_error=-32602)


@test("id_echo_and_response_shape", "protocol")
def test_id_echo_and_response_shape(ctx: Ctx):
    client = ctx.connect()
    for req_id in (7, "abc", 0, "id-1"):
        msg = {"jsonrpc": "2.0", "id": req_id, "method": "machine.list", "params": {}}
        client.send_json(msg)
        resp = client.recv_json()
        check_eq(resp["id"], req_id, "response id must echo the request id")
        check("result" in resp and "error" not in resp, f"success response shape: {resp!r}")
        check_eq(set(resp.keys()), {"jsonrpc", "id", "result"}, "success response keys")
    client.request("machine.get", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)
    client.send_json({"jsonrpc": "2.0", "id": "e1", "method": "machine.get", "params": {"name": "zz-no-such"}})
    resp = client.recv_json()
    check_eq(set(resp.keys()), {"jsonrpc", "id", "error"}, "error response keys")
    check_eq(resp["id"], "e1", "error response id")
    check(isinstance(resp["error"]["code"], int), "error.code type")
    check(isinstance(resp["error"]["message"], str) and resp["error"]["message"], "error.message")


@test("notification_no_response", "protocol")
def test_notification_no_response(ctx: Ctx):
    client = ctx.connect()
    client.send_json({"jsonrpc": "2.0", "method": "machine.list"})  # notification: no id
    req_id = client.next_id()
    client.send_json({"jsonrpc": "2.0", "id": req_id, "method": "machine.list", "params": {}})
    resp = client.recv_json()
    check_eq(resp.get("id"), req_id, "notification must not produce a response; next frame must be the request's reply")


@test("pipelined_requests", "protocol")
def test_pipelined_requests(ctx: Ctx):
    client = ctx.connect()
    ids = [client.next_id() for _ in range(4)]
    for req_id in ids:
        client.send_json({"jsonrpc": "2.0", "id": req_id, "method": "machine.list", "params": {}})
    seen = []
    for _ in ids:
        resp = client.recv_json()
        seen.append(resp.get("id"))
        check("result" in resp, f"pipelined response must succeed: {resp!r}")
    check_eq(sorted(seen, key=str), sorted(ids, key=str), "pipelined responses must match all request ids")


@test("frame_max_boundary", "protocol")
def test_frame_max_boundary(ctx: Ctx):
    max_frame = ctx.spec.transport_value("localPipe", "maxFrameBytes", default=pipewin.MAX_FRAME)
    check_eq(pipewin.MAX_FRAME, max_frame, "pipewin MAX_FRAME must match openrpc maxFrameBytes")
    client = ctx.connect(initialize=False)
    base = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"major": 1}}, separators=(",", ":")).encode()
    payload = base + b" " * (max_frame - len(base))
    check_eq(len(payload), max_frame, "padded frame length")
    client.send_raw(payload)
    resp = client.recv_json()
    check("result" in resp and resp["result"]["major"] == 1, f"frame of exactly maxFrameBytes must be accepted: {resp!r}")


@test("oversize_frame_closes", "protocol")
def test_oversize_frame_closes(ctx: Ctx):
    max_frame = ctx.spec.transport_value("localPipe", "maxFrameBytes", default=pipewin.MAX_FRAME)
    client = ctx.connect(initialize=False)
    client.pipe.write_all(pipewin.HEADER.pack(max_frame + 1))
    wait_closed(client)
    # the server must survive and keep serving new connections
    other = ctx.connect()
    check(isinstance(other.request("machine.list", {})["machines"], list), "server must keep serving after an oversize frame")


@test("zero_length_frame_rejected", "protocol")
def test_zero_length_frame_rejected(ctx: Ctx):
    min_frame = ctx.spec.transport_value("localPipe", "minFrameBytes", default=1)
    check_eq(min_frame, 1, "openrpc minFrameBytes must be 1")
    client = ctx.connect(initialize=False)
    client.send_raw(b"")  # length prefix 0: below minFrameBytes
    try:
        payload = client.recv_payload(1.5)
    except (pipewin.PipeError, OSError):
        payload = None  # closed: a framing violation
    if payload is not None:
        resp = json.loads(payload.decode("utf-8"))
        check("error" in resp and resp["error"]["code"] == JSONRPC_PARSE_ERROR, f"zero-length frame must be rejected: {resp!r}")
        check(resp.get("id") is None, "zero-length frame rejection id must be null")
    other = ctx.connect()
    check(isinstance(other.request("machine.list", {})["machines"], list), "server must keep serving after a zero-length frame")


@test("truncated_frame_survives", "protocol")
def test_truncated_frame_survives(ctx: Ctx):
    client = ctx.connect(initialize=False)
    client.pipe.write_all(pipewin.HEADER.pack(100) + b"0123456789")
    client.close()  # peer closes mid-frame
    other = ctx.connect()
    check(isinstance(other.request("machine.list", {})["machines"], list), "server must survive a truncated frame")
    if ctx.mode == "fake":
        # the fake process must still be alive
        check(ctx.fake_alive(), "fake server process died on a truncated frame")


@test("acl_current_user_only", "protocol")
def test_acl_current_user_only(ctx: Ctx):
    client = ctx.connect(initialize=False)
    sec = pipewin.pipe_security(client.pipe)
    sid = pipewin.current_user_sid()
    check_eq(sec["owner"], sid, "pipe owner must be the current user")
    check(sec["daclProtected"], f"pipe DACL must be protected (D:P), got {sec['sddl']!r}")
    broad = {"WD", "AU", "BU", "AN", "BG", "IU", "SU", "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-544", "SY", "BA"}
    trustees = {ace["trustee"] for ace in sec["aces"]}
    check(sid in trustees, f"DACL must grant the current user {sid}: {sec['sddl']!r}")
    leaked = trustees & broad
    check(not leaked, f"DACL must not grant broad trustees {sorted(leaked)}: {sec['sddl']!r}")
    for ace in sec["aces"]:
        check_eq(ace["type"], "A", f"pipe DACL should only carry allow ACEs: {sec['sddl']!r}")


@test("pipe_byte_mode", "protocol")
def test_pipe_byte_mode(ctx: Ctx):
    client = ctx.connect(initialize=False)
    info = client.pipe.info()
    check(info["byteMode"], f"control pipe must be byte mode: {info}")


# --- machine lifecycle -----------------------------------------------------

@test("machine_create_defaults", "lifecycle")
def test_machine_create_defaults(ctx: Ctx):
    client = ctx.connect()
    name = ctx.name("def")
    record = client.request("machine.create", {"name": name})
    check_eq(record["name"], name, "create name")
    check_eq(record["arch"], "amd64", "default arch must be amd64")
    check_eq(record["live"], False, "default live must be false")
    check_eq(record["state"], "stopped", "a created machine must be stopped")
    check(isinstance(record["cpus"], int) and record["cpus"] >= 1, f"cpus default: {record['cpus']!r}")
    check(isinstance(record["ramMiB"], int) and record["ramMiB"] >= 1, f"ramMiB default: {record['ramMiB']!r}")
    check(isinstance(record["image"], str) and record["image"], f"image default: {record['image']!r}")
    check_eq(client.request("machine.get", {"name": name}), record, "machine.get must return the create record")
    machines = client.request("machine.list", {})["machines"]
    match = [m for m in machines if m["name"] == name]
    check_eq(match, [record], "machine.list must contain the created machine")


@test("machine_configuration_revision", "lifecycle")
def test_machine_configuration_revision(ctx: Ctx):
    a, b = ctx.connect(), ctx.connect()
    name = make_machine(ctx, a, "rev", cpus=1, ramMiB=512)
    original = b.request("machine.get", {"name": name})
    key = {"name": name, "expectedId": original["instanceId"]}
    if "machineRevision" not in a.capabilities:
        check("revision" not in original, "no revision without capability")
        return
    revision = original["revision"]
    first = a.request("machine.configure", {**key, "cpus": 2, "expectedRevision": revision})
    check(first["revision"] != revision, "revision must change on update")
    b.request("machine.configure", {**key, "ramMiB": 768, "expectedRevision": revision}, expect_error=MACHINE_CONFLICT)
    check_eq(b.request("machine.get", key), first, "stale write must not change any field")
    same = b.request("machine.configure", {**key, "cpus": 2, "expectedRevision": first["revision"]})
    check_eq(same, first, "no-op preserves revision")
    reverted = b.request("machine.configure", {**key, "cpus": 1, "expectedRevision": first["revision"]})
    check(reverted["revision"] not in (revision, first["revision"]), "ABA must not revive an old token")
    a.request("machine.configure", {**key, "cpus": 2, "expectedRevision": revision}, expect_error=MACHINE_CONFLICT)
    a.request("machine.configure", {**key, "cpus": 2, "expectedRevision": "0" * 63}, expect_error=-32602)
    check_eq(a.request("machine.get", key), reverted, "bad revision must leave topology unchanged")


@test("machine_create_explicit", "lifecycle")
def test_machine_create_explicit(ctx: Ctx):
    client = ctx.connect()
    name = ctx.name("exp")
    record = client.request(
        "machine.create",
        {"name": name, "arch": "amd64", "cpus": 4, "ramMiB": 2048, "image": "alpine-test", "live": False},
    )
    check_eq(record["arch"], "amd64", "explicit arch")
    check_eq(record["cpus"], 4, "explicit cpus")
    check_eq(record["ramMiB"], 2048, "explicit ramMiB")
    check_eq(record["image"], "alpine-test", "explicit image")
    check_eq(record["live"], False, "explicit live")
    check_eq(record["state"], "stopped", "explicit state")


@test("machine_create_conflict", "lifecycle")
def test_machine_create_conflict(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "dup")
    client.request("machine.create", {"name": name}, expect_error=MACHINE_CONFLICT)
    listed = [m for m in client.request("machine.list", {})["machines"] if m["name"] == name]
    check_eq(len(listed), 1, "conflicting create must not add a second machine")


@test("machine_create_invalid", "lifecycle")
def test_machine_create_invalid(ctx: Ctx):
    client = ctx.connect()
    bad_names = ["", "A", "1abc", "-a", "a_b", "a" * 41, "con", "nul", "com1", "lpt9", "a b", "a/b", "é"]
    for bad in bad_names:
        client.request("machine.create", {"name": bad}, expect_error=-32602)
    name = ctx.name("inv")
    cases = [
        {"name": name, "cpus": 0},
        {"name": name, "cpus": -1},
        {"name": name, "cpus": 2**31},
        {"name": name, "cpus": 1.5},
        {"name": name, "ramMiB": 0},
        {"name": name, "ramMiB": -5},
        {"name": name, "arch": "x86"},
        {"name": name, "arch": "amd64 "},
        {"name": name, "image": ""},
        {"name": name, "live": "yes"},
        {"name": name, "bogus": 1},
        {},
    ]
    for params in cases:
        client.request("machine.create", params, expect_error=-32602)
    names = {m["name"] for m in client.request("machine.list", {})["machines"]}
    check(name not in names, "invalid create requests must not create a machine")
    # valid name boundaries
    short = f"a{os.getpid() % 100000}"
    client.request("machine.create", {"name": short})
    long_name = ("n" + "x" * 30 + str(os.getpid() % 100000))[:40]
    check(len(long_name) <= 40, "test bug: long name")
    client.request("machine.create", {"name": long_name})
    client.request("machine.create", {"name": f"{short}-b9"})


@test("machine_lifecycle", "lifecycle")
def test_machine_lifecycle(ctx: Ctx):
    client = ctx.connect()
    name = ctx.name("life")
    record = client.request("machine.create", {"name": name})
    check_eq(record["state"], "stopped", "created state")
    client.request("exec.run", {"name": name, "argv": ["/bin/true"]}, expect_error=MACHINE_CONFLICT)

    started = client.request("machine.start", {"name": name})
    check_eq(started["state"], "running", "start state")
    check_eq(client.request("machine.get", {"name": name})["state"], "running", "get after start")
    again = client.request("machine.start", {"name": name})
    check_eq(again, started, "start on a running machine must return it unchanged")
    result = client.request("exec.run", {"name": name, "argv": ["/bin/true"]})
    check_eq(result["exit"], 0, "exec on a running machine")

    stopped = client.request("machine.stop", {"name": name})
    check_eq(stopped["state"], "stopped", "stop state")
    check_eq(client.request("machine.stop", {"name": name}), stopped, "stop on a stopped machine must return it unchanged")
    client.request("exec.run", {"name": name, "argv": ["/bin/true"]}, expect_error=MACHINE_CONFLICT)

    deleted = client.request("machine.delete", {"name": name})
    check_eq(deleted, {"deleted": True}, "machine.delete result")
    client.request("machine.get", {"name": name}, expect_error=MACHINE_NOT_FOUND)
    check(all(m["name"] != name for m in client.request("machine.list", {})["machines"]), "deleted machine must leave the list")
    client.request("machine.delete", {"name": name}, expect_error=MACHINE_NOT_FOUND)


@test("machine_unknown_not_found", "lifecycle")
def test_machine_unknown_not_found(ctx: Ctx):
    client = ctx.connect()
    unknown = "zz-no-such-" + str(os.getpid() % 1000)
    for method in ("machine.get", "machine.start", "machine.stop", "machine.delete"):
        client.request(method, {"name": unknown}, expect_error=MACHINE_NOT_FOUND)
    client.request("machine.configure", {"name": unknown, "cpus": 1}, expect_error=MACHINE_NOT_FOUND)
    client.request("exec.run", {"name": unknown, "argv": ["/bin/true"]}, expect_error=MACHINE_NOT_FOUND)
    client.request("exec.cancel", {"name": unknown, "executionId": "x"}, expect_error=MACHINE_NOT_FOUND)


@test("machine_configure", "lifecycle")
def test_machine_configure(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "cfg", cpus=2, ramMiB=1024)
    updated = client.request("machine.configure", {"name": name, "cpus": 4})
    check_eq(updated["cpus"], 4, "configure cpus")
    check_eq(updated["ramMiB"], 1024, "configure must keep omitted fields")
    check_eq(updated["name"], name, "configure must not rename")
    check_eq(updated["arch"], "amd64", "configure must keep arch")
    updated = client.request("machine.configure", {"name": name, "ramMiB": 2048, "cpus": 3})
    check_eq((updated["cpus"], updated["ramMiB"]), (3, 2048), "configure multiple fields")
    check_eq(client.request("machine.get", {"name": name}), updated, "configure must persist")
    client.request("machine.configure", {"name": name}, expect_error=-32602)  # minProperties/anyOf: no patch field
    client.request("machine.configure", {"name": name, "expectedId": client.request("machine.get", {"name": name})["instanceId"]}, expect_error=-32602)
    client.request("machine.configure", {"name": name, "arch": "arm64"}, expect_error=-32602)
    client.request("machine.configure", {"name": name, "image": "x"}, expect_error=-32602)
    client.request("machine.configure", {"name": name, "cpus": 0}, expect_error=-32602)

    client.request("machine.start", {"name": name})
    client.request("machine.configure", {"name": name, "cpus": 8}, expect_error=MACHINE_CONFLICT)
    check_eq(client.request("machine.get", {"name": name})["cpus"], 3, "rejected configure must not change state")
    client.request("machine.stop", {"name": name})
    check_eq(client.request("machine.configure", {"name": name, "cpus": 8})["cpus"], 8, "configure after stop")


@test("machine_delete_running_conflict", "lifecycle")
def test_machine_delete_running_conflict(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "delrun", start=True)
    client.request("machine.delete", {"name": name}, expect_error=MACHINE_CONFLICT)
    check_eq(client.request("machine.get", {"name": name})["state"], "running", "running machine must survive a rejected delete")
    client.request("machine.stop", {"name": name})
    check_eq(client.request("machine.delete", {"name": name}), {"deleted": True}, "delete after stop")


@test("machine_instance_identity", "lifecycle")
def test_machine_instance_identity(ctx: Ctx):
    client = ctx.connect()
    name = ctx.name("iid")
    created = client.request("machine.create", {"name": name})
    iid = created["instanceId"]
    check(isinstance(iid, str) and len(iid) == 32 and all(c in "0123456789abcdef" for c in iid), f"instanceId must be 32 lowercase hex: {iid!r}")
    check(iid != "0" * 32, "instanceId must be nonzero")
    check_eq(client.request("machine.get", {"name": name})["instanceId"], iid, "get keeps instanceId")
    check_eq(client.request("machine.start", {"name": name})["instanceId"], iid, "instanceId is stable across start")
    check_eq(client.request("machine.stop", {"name": name})["instanceId"], iid, "instanceId is stable across stop")
    check_eq(client.request("machine.configure", {"name": name, "cpus": 3})["instanceId"], iid, "instanceId is stable across configure")
    client.request("machine.delete", {"name": name})
    recreated = client.request("machine.create", {"name": name})
    check(recreated["instanceId"] != iid, "a deleted and recreated machine must get a new instanceId")


@test("expected_id_guard", "lifecycle")
def test_expected_id_guard(ctx: Ctx):
    spec = ctx.spec
    bound = [m for m in spec.methods.values() if m.raw.get("x-chrix-instance-bound")]
    if not bound:
        raise Skip("contract declares no x-chrix-instance-bound methods")
    client = ctx.connect()
    name = make_machine(ctx, client, "guard", start=True)
    instance_id = client.request("machine.get", {"name": name})["instanceId"]
    wrong = ("0" * 31 + "1") if instance_id != "0" * 31 + "1" else ("0" * 31 + "2")
    checked = 0
    gated = 0
    for method in bound:
        if "name" not in {p.name for p in method.params if p.required}:
            continue
        params = sample_params(spec, method, ctx)
        if params is None:
            ctx.note(f"{method.name}: could not sample params for the expectedId guard")
            continue
        params["name"] = name
        params["expectedId"] = wrong
        kind, value = client.try_request(method.name, params)
        missing = [c for c in spec.method_capabilities(method) if c not in client.capabilities]
        if missing:
            check(
                kind == "error" and value["code"] == MACHINE_UNSUPPORTED,
                f"{method.name} without {missing} must be -32003, got {kind} {value!r}",
            )
            gated += 1
            continue
        check(
            kind == "error" and value["code"] == MACHINE_CONFLICT,
            f"{method.name} with a stale expectedId must be Conflict, got {kind} {value!r}",
        )
        checked += 1
    check(checked + gated >= 15, f"expected to probe instance-bound methods, checked {checked} + gated {gated}")
    if all(c in client.capabilities for c in spec.capabilities):
        check(checked >= 15, f"expected to probe every instance-bound method, checked only {checked}")

    # a matching expectedId passes the guard
    got = client.request("machine.get", {"name": name, "expectedId": instance_id})
    check_eq(got["instanceId"], instance_id, "matching expectedId returns the machine")
    client.request("machine.start", {"name": name, "expectedId": instance_id})
    client.request("exec.run", {"name": name, "argv": ["/bin/true"], "expectedId": instance_id})
    # the guard follows the instance, not the name
    client.request("machine.stop", {"name": name, "expectedId": instance_id})
    client.request("machine.delete", {"name": name, "expectedId": instance_id})
    recreated = client.request("machine.create", {"name": name})
    client.request("machine.get", {"name": name, "expectedId": instance_id}, expect_error=MACHINE_CONFLICT)
    check_eq(
        client.request("machine.get", {"name": name, "expectedId": recreated["instanceId"]})["instanceId"],
        recreated["instanceId"],
        "the new instanceId passes the guard",
    )
    # expectedId on an unknown machine is NotFound, not Conflict
    client.request("machine.get", {"name": "zz-no-such", "expectedId": wrong}, expect_error=MACHINE_NOT_FOUND)
    # where name is optional, supplying expectedId without name is Invalid params (schema allOf)
    if "snapshot.tree" in spec.methods:
        client.request("snapshot.tree", {"expectedId": recreated["instanceId"]}, expect_error=-32602)


# --- dual connections ------------------------------------------------------

@test("dual_connection_consistency", "dual")
def test_dual_connection_consistency(ctx: Ctx):
    a = ctx.connect()
    b = ctx.connect()
    check_eq(sorted(a.capabilities), sorted(b.capabilities), "both connections must see the same capabilities")
    name = ctx.name("dual")
    created = a.request("machine.create", {"name": name, "cpus": 2, "ramMiB": 1024})
    listed = [m for m in b.request("machine.list", {})["machines"] if m["name"] == name]
    check_eq(listed, [created], "second connection must see the machine created on the first")
    check_eq(b.request("machine.get", {"name": name}), created, "machine.get on the second connection")
    b.request("machine.create", {"name": name}, expect_error=MACHINE_CONFLICT)

    a.request("machine.start", {"name": name})
    check_eq(b.request("machine.get", {"name": name})["state"], "running", "start must be visible on the other connection")
    b.request("machine.stop", {"name": name})
    check_eq(a.request("machine.get", {"name": name})["state"], "stopped", "stop must be visible on the other connection")
    a.request("machine.configure", {"name": name, "cpus": 6})
    check_eq(b.request("machine.get", {"name": name})["cpus"], 6, "configure must be visible on the other connection")
    b.request("machine.delete", {"name": name})
    a.request("machine.get", {"name": name}, expect_error=MACHINE_NOT_FOUND)
    check(all(m["name"] != name for m in a.request("machine.list", {})["machines"]), "delete must leave the other list")


@test("dual_stream_isolation", "dual")
def test_dual_stream_isolation(ctx: Ctx):
    a = ctx.connect()
    b = ctx.connect()
    name = make_machine(ctx, a, "dualst", start=True)
    stream_id, pipe_name = open_stream(a, "upload")
    handle = connect_stream(pipe_name)
    # B references A's streamId: must be rejected without consuming A's stream
    err = b.request("exec.run", {"name": name, "argv": ["/bin/cat"], "stdin": stream_id}, expect_error=CROSS_CONNECTION_CODES)
    check(err["code"] in CROSS_CONNECTION_CODES, "cross-connection stream reference must be rejected")
    b.request("stream.close", {"streamId": stream_id}, expect_error=MACHINE_NOT_FOUND)
    # A's stream still works
    out_id, out_pipe = open_stream(a, "download")
    out_handle = connect_stream(out_pipe)
    reader_box = bytearray()
    errors = []

    def reader():
        try:
            while True:
                chunk = out_handle.read_some(65536, 20.0)
                if not chunk:
                    break
                reader_box.extend(chunk)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            out_handle.close()

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    handle.write_all(b"still mine", 10.0)
    handle.close()
    result = a.request("exec.run", {"name": name, "argv": ["/bin/cat"], "stdin": stream_id, "stdout": out_id})
    thread.join(10.0)
    check(not thread.is_alive() and not errors, f"stream reader failed: {errors!r}")
    check_eq(result["exit"], 0, "exec after rejected cross-connection attempt")
    check_eq(bytes(reader_box), b"still mine", "A's stream must still deliver its data")

    # two connections opening streams concurrently get distinct reservations
    a_id, a_pipe = open_stream(a, "download")
    b_id, b_pipe = open_stream(b, "download")
    check(a_id != b_id, "stream ids must be distinct")
    check(a_pipe != b_pipe, "stream pipe names must be distinct")
    for p in (a_pipe, b_pipe):
        pipewin.connect_pipe(p, 10.0).close()


@test("dual_concurrent_requests", "dual")
def test_dual_concurrent_requests(ctx: Ctx):
    a = ctx.connect()
    b = ctx.connect()
    results = {"a": [], "b": []}
    errors = []

    def worker(client, key):
        try:
            for _ in range(8):
                res = client.request("machine.list", {})
                check(isinstance(res["machines"], list), "machine.list result")
                results[key].append(True)
        except BaseException as exc:  # noqa: BLE001
            errors.append((key, exc))

    threads = [threading.Thread(target=worker, args=(a, "a")), threading.Thread(target=worker, args=(b, "b"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20.0)
    check(not errors, f"concurrent requests failed: {errors!r}")
    check_eq((len(results["a"]), len(results["b"])), (8, 8), "both connections must complete all requests")


# --- streams ---------------------------------------------------------------

@test("stream_download_echo", "stream")
def test_stream_download_echo(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "dl", start=True)
    result, stdout, _ = run_exec(client, name, ["/bin/echo", "hello"], want_stdout=True)
    check_eq(result["exit"], 0, "echo exit")
    check_eq(stdout, b"hello\n", "echo stdout through the download stream")
    # single use: the streamId is consumed by the operation
    stream_id, pipe_name = open_stream(client, "download")
    handle = connect_stream(pipe_name)
    handle.close()
    result = client.request("exec.run", {"name": name, "argv": ["/bin/true"], "stdout": stream_id})
    check_eq(result["exit"], 0, "first use of a download stream")
    client.request("exec.run", {"name": name, "argv": ["/bin/true"], "stdout": stream_id}, expect_error=REUSED_STREAM_CODES)
    client.request("stream.close", {"streamId": stream_id}, expect_error=MACHINE_NOT_FOUND)  # claimed streams are gone


@test("stream_upload_stdin", "stream")
def test_stream_upload_stdin(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "ul", start=True)
    result, stdout, _ = run_exec(client, name, ["/bin/cat"], stdin=b"hello stdin\n", want_stdout=True)
    check_eq(result["exit"], 0, "cat exit")
    check_eq(stdout, b"hello stdin\n", "stdin upload -> cat -> stdout download")


@test("stream_large_binary_roundtrip", "stream")
def test_stream_large_binary_roundtrip(ctx: Ctx):
    max_frame = ctx.spec.transport_value("localPipe", "maxFrameBytes", default=pipewin.MAX_FRAME)
    size = max(1 << 20, max_frame * 4)  # 1 MiB: four times the JSON frame cap
    data = bytes((i * 37 + (i >> 8) * 11) & 0xFF for i in range(size))
    client = ctx.connect()
    name = make_machine(ctx, client, "big", start=True)
    result, stdout, stderr = run_exec(client, name, ["/bin/cat"], stdin=data, want_stdout=True, want_stderr=True, op_timeout=60.0)
    check_eq(result["exit"], 0, "large cat exit")
    check_eq(len(stdout), size, "large binary length through raw pipes")
    check_eq(stdout, data, "large binary bytes through raw pipes")
    check_eq(stderr, b"", "large binary stderr must be empty")
    check(size > max_frame, "test bug: payload must exceed the JSON frame cap")


@test("stream_stderr_separate", "stream")
def test_stream_stderr_separate(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "err", start=True)
    result, stdout, stderr = run_exec(client, name, ["/bin/sh", "-c", "printf out; printf err >&2"], want_stdout=True, want_stderr=True)
    check_eq(result["exit"], 0, "script exit")
    check_eq(stdout, b"out", "stdout stream")
    check_eq(stderr, b"err", "stderr stream")


@test("stream_three_in_one", "stream")
def test_stream_three_in_one(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "tri", start=True)
    result, stdout, stderr = run_exec(client, name, ["/bin/cat"], stdin=b"triple", want_stdout=True, want_stderr=True)
    check_eq(result["exit"], 0, "triple stream exit")
    check_eq(stdout, b"triple", "stdin -> stdout")
    check_eq(stderr, b"", "stderr stays empty but is closed by the server")


@test("stream_not_connected_conflict", "stream")
def test_stream_not_connected_conflict(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "nc", start=True)
    stream_id, _pipe_name = open_stream(client, "upload")  # never connect
    client.request("exec.run", {"name": name, "argv": ["/bin/cat"], "stdin": stream_id}, expect_error=MACHINE_CONFLICT)


@test("stream_close_unattached", "stream")
def test_stream_close_unattached(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "cls", start=True)
    stream_id, pipe_name = open_stream(client, "upload")
    check_eq(client.request("stream.close", {"streamId": stream_id}), {"closed": True}, "stream.close result")
    client.request("stream.close", {"streamId": stream_id}, expect_error=MACHINE_NOT_FOUND)
    client.request("exec.run", {"name": name, "argv": ["/bin/cat"], "stdin": stream_id}, expect_error=MACHINE_NOT_FOUND)
    # the released pipe must be gone
    try:
        handle = pipewin.connect_pipe(pipe_name, 1.0)
    except (pipewin.PipeTimeout, pipewin.PipeError):
        pass
    else:
        handle.close()
        raise TestFailure("closed stream reservation still accepts connections")


@test("stream_close_attached_conflict", "stream")
def test_stream_close_attached_conflict(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "clsa", start=True)
    stream_id, pipe_name = open_stream(client, "upload")
    handle = connect_stream(pipe_name)
    time.sleep(0.15)  # let the server observe the accepted connection before stream.close
    client.request("stream.close", {"streamId": stream_id}, expect_error=MACHINE_CONFLICT)
    # the attached stream still finishes with its operation
    out_id, out_pipe = open_stream(client, "download")
    out_handle = connect_stream(out_pipe)
    box = bytearray()
    errors = []

    def reader():
        try:
            while True:
                chunk = out_handle.read_some(65536, 20.0)
                if not chunk:
                    break
                box.extend(chunk)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            out_handle.close()

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    handle.write_all(b"attached", 10.0)
    handle.close()
    result = client.request("exec.run", {"name": name, "argv": ["/bin/cat"], "stdin": stream_id, "stdout": out_id})
    thread.join(10.0)
    check(not thread.is_alive() and not errors, f"reader failed: {errors!r}")
    check_eq(result["exit"], 0, "exec on attached stream")
    check_eq(bytes(box), b"attached", "attached stream data")


@test("stream_wrong_direction", "stream")
def test_stream_wrong_direction(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "dir", start=True)
    download_id, download_pipe = open_stream(client, "download")
    d_handle = connect_stream(download_pipe)
    try:
        client.request("exec.run", {"name": name, "argv": ["/bin/cat"], "stdin": download_id}, expect_error=WRONG_DIRECTION_CODES)
    finally:
        d_handle.close()
    upload_id, upload_pipe = open_stream(client, "upload")
    u_handle = connect_stream(upload_pipe)
    try:
        client.request("exec.run", {"name": name, "argv": ["/bin/true"], "stdout": upload_id}, expect_error=WRONG_DIRECTION_CODES)
    finally:
        u_handle.close()


@test("stream_duplicate_reference", "stream")
def test_stream_duplicate_reference(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "dupref", start=True)
    stream_id, pipe_name = open_stream(client, "download")
    handle = connect_stream(pipe_name)
    try:
        client.request(
            "exec.run", {"name": name, "argv": ["/bin/echo", "x"], "stdout": stream_id, "stderr": stream_id},
            expect_error=MACHINE_CONFLICT,
        )
    finally:
        handle.close()


@test("stream_multiple_open", "stream")
def test_stream_multiple_open(ctx: Ctx):
    client = ctx.connect()
    opened = [open_stream(client, "download") for _ in range(3)] + [open_stream(client, "upload") for _ in range(2)]
    ids = [sid for sid, _ in opened]
    pipes = [p for _, p in opened]
    check_eq(len(set(ids)), len(ids), "stream ids must be unique")
    check_eq(len(set(pipes)), len(pipes), "stream pipe names must be unique")
    for sid, _ in opened:
        check_eq(client.request("stream.close", {"streamId": sid}), {"closed": True}, "close unused stream")


@test("stream_pipe_acl_and_mode", "stream")
def test_stream_pipe_acl_and_mode(ctx: Ctx):
    client = ctx.connect()
    _sid, pipe_name = open_stream(client, "download")
    handle = connect_stream(pipe_name)
    try:
        sec = pipewin.pipe_security(handle)
        sid = pipewin.current_user_sid()
        check_eq(sec["owner"], sid, "stream pipe owner must be the current user")
        check(sec["daclProtected"], f"stream pipe DACL must be protected: {sec['sddl']!r}")
        trustees = {ace["trustee"] for ace in sec["aces"]}
        check(sid in trustees, f"stream pipe DACL must grant the current user: {sec['sddl']!r}")
        leaked = trustees & {"WD", "AU", "BU", "AN", "S-1-1-0", "S-1-5-11", "S-1-5-32-545"}
        check(not leaked, f"stream pipe DACL must not grant broad trustees {sorted(leaked)}")
        info = handle.info()
        check(info["byteMode"], f"stream pipe must be byte mode: {info}")
    finally:
        handle.close()


@test("stream_ttl_expiry", "stream")
def test_stream_ttl_expiry(ctx: Ctx):
    if ctx.stream_ttl_ms is None:
        raise Skip("stream TTL is implementation-defined; pass --stream-ttl-ms to exercise expiry")
    client = ctx.connect()
    name = make_machine(ctx, client, "ttl", start=True)
    stream_id, pipe_name = open_stream(client, "upload")
    time.sleep(ctx.stream_ttl_ms / 1000.0 * 2 + 0.3)
    client.request("exec.run", {"name": name, "argv": ["/bin/cat"], "stdin": stream_id}, expect_error=MACHINE_NOT_FOUND)
    client.request("stream.close", {"streamId": stream_id}, expect_error=MACHINE_NOT_FOUND)
    try:
        handle = pipewin.connect_pipe(pipe_name, 0.5)
    except (pipewin.PipeTimeout, pipewin.PipeError):
        pass
    else:
        handle.close()
        raise TestFailure("expired stream reservation still accepts connections")


# --- exec ------------------------------------------------------------------

@test("exec_echo_stdout", "exec")
def test_exec_echo_stdout(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "ex", start=True)
    result, stdout, _ = run_exec(client, name, ["/bin/echo", "hello", "world"], want_stdout=True)
    check_eq(result, {"exit": 0}, "exec.run result shape")
    check_eq(stdout, b"hello world\n", "echo output")


@test("exec_exit_codes", "exec")
def test_exec_exit_codes(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "rc", start=True)
    check_eq(client.request("exec.run", {"name": name, "argv": ["/bin/true"]})["exit"], 0, "true exit")
    check_eq(client.request("exec.run", {"name": name, "argv": ["/bin/false"]})["exit"], 1, "false exit")
    check_eq(client.request("exec.run", {"name": name, "argv": ["/bin/sh", "-c", "exit 7"]})["exit"], 7, "sh exit 7")
    check_eq(client.request("exec.run", {"name": name, "argv": ["/bin/sh", "-c", "exit 0"]})["exit"], 0, "sh exit 0")


@test("exec_cwd", "exec")
def test_exec_cwd(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "cwd", start=True)
    result, stdout, _ = run_exec(client, name, ["/bin/sh", "-c", "pwd"], cwd="/tmp", want_stdout=True)
    check_eq(result["exit"], 0, "pwd exit")
    check_eq(stdout, b"/tmp\n", "cwd must be honored")


@test("exec_timeout", "exec")
def test_exec_timeout(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "to", start=True)
    started = time.monotonic()
    result = client.request("exec.run", {"name": name, "argv": ["/bin/sleep", "30"], "timeoutMs": 250}, timeout=20.0)
    elapsed = time.monotonic() - started
    check_eq(result["exit"], 124, "deadline-terminated execution must exit 124")
    check(elapsed < 8.0, f"timeoutMs must bound the execution, took {elapsed:.2f}s")


@test("exec_cancel", "exec")
def test_exec_cancel(ctx: Ctx):
    a = ctx.connect()
    b = ctx.connect()
    name = make_machine(ctx, a, "can", start=True)
    exec_id = "cancel-" + secrets.token_hex(4)
    box: dict = {}

    def run():
        try:
            box["result"] = run_exec(a, name, ["/bin/sleep", "30"], execution_id=exec_id, op_timeout=30.0)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 6.0
    cancelled = None
    # The assertions below require an actual guest signal exit. Registration
    # alone does not establish that a process exists: an earlier cancellation
    # prevents launch entirely (covered by live/cli_stream_cancel_test.py).
    if "events" in b.capabilities:
        while time.monotonic() < deadline:
            items = b.request("events.query", {"name": name, "kinds": ["exec.started"]})["items"]
            if any(item["kind"] == "exec.started" and item["data"].get("executionId") == exec_id for item in items):
                break
            time.sleep(0.02)
        else:
            raise TestFailure("execution did not report guest start before the cancel test")
    while time.monotonic() < deadline:
        kind, value = b.try_request("exec.cancel", {"name": name, "executionId": exec_id})
        if kind == "ok":
            cancelled = value
            break
        if value["code"] == MACHINE_NOT_FOUND:
            time.sleep(0.02)
            continue
        raise TestFailure(f"exec.cancel failed unexpectedly: {value!r}")
    check(cancelled is not None, "exec.cancel never observed the running execution")
    check_eq(cancelled, {"cancelled": True}, "exec.cancel of a running execution")
    thread.join(10.0)
    check(not thread.is_alive(), "cancelled exec.run did not return")
    check("error" not in box, f"exec.run failed after cancel: {box.get('error')!r}")
    exit_code = box["result"][0]["exit"]
    check(128 < exit_code <= 255, f"signal termination must be 128+signal, got {exit_code}")

    kind, value = b.try_request("exec.cancel", {"name": name, "executionId": exec_id})
    check(kind == "ok" and value == {"cancelled": False}, f"cancel after completion must return cancelled=false, got {kind} {value!r}")
    kind, value = b.try_request("exec.cancel", {"name": name, "executionId": "zz-no-such-exec"})
    check(kind == "error" and value["code"] == MACHINE_NOT_FOUND, f"unknown executionId must be not found, got {kind} {value!r}")


@test("exec_duplicate_execution_id", "exec")
def test_exec_duplicate_execution_id(ctx: Ctx):
    a = ctx.connect()
    b = ctx.connect()
    name = make_machine(ctx, a, "dupx", start=True)
    exec_id = "dup-" + secrets.token_hex(4)
    box: dict = {}

    def run():
        try:
            box["result"] = run_exec(a, name, ["/bin/sleep", "30"], execution_id=exec_id, op_timeout=30.0)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 8.0
    conflict = False
    while time.monotonic() < deadline:
        kind, value = b.try_request(
            "exec.run",
            {"name": name, "argv": ["/bin/sleep", "30"], "executionId": exec_id, "timeoutMs": 250},
            timeout=15.0,
        )
        if kind == "error" and value["code"] == MACHINE_CONFLICT:
            conflict = True
            break
        if kind == "ok":
            continue  # raced ahead of A; our run timed out quickly, retry until A is registered
        raise TestFailure(f"duplicate executionId probe failed unexpectedly: {value!r}")
    check(conflict, "an active executionId must not be reused on the same machine")
    b.try_request("exec.cancel", {"name": name, "executionId": exec_id})
    thread.join(10.0)
    check(not thread.is_alive(), "exec.run did not return after cleanup cancel")


@test("exec_invalid_params", "exec")
def test_exec_invalid_params(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "exinv", start=True)
    stopped = make_machine(ctx, client, "exstop")
    client.request("exec.run", {"name": "zz-no-such", "argv": ["/bin/true"]}, expect_error=MACHINE_NOT_FOUND)
    client.request("exec.run", {"name": stopped, "argv": ["/bin/true"]}, expect_error=MACHINE_CONFLICT)
    cases = [
        {"name": name, "argv": []},
        {"name": name, "argv": [""]},
        {"name": name, "argv": ["/bin/echo\u0000x"]},
        {"name": name, "argv": ["/bin/true", 5]},
        {"name": name, "argv": "echo"},
        {"name": name, "argv": ["/bin/true"], "cwd": "relative"},
        {"name": name, "argv": ["/bin/true"], "cwd": ""},
        {"name": name, "argv": ["/bin/true"], "timeoutMs": 0},
        {"name": name, "argv": ["/bin/true"], "timeoutMs": 2**31},
        {"name": name, "argv": ["/bin/true"], "executionId": ""},
        {"name": name, "argv": ["/bin/true"], "stdin": ""},
        {"name": name, "argv": ["/bin/true"], "bogus": 1},
        {"argv": ["/bin/true"]},
    ]
    for params in cases:
        client.request("exec.run", params, expect_error=-32602)


@test("exec_task_id", "exec")
def test_exec_task_id(ctx: Ctx):
    client = ctx.connect()
    name = make_machine(ctx, client, "task", start=True)
    result = client.request("exec.run", {"name": name, "argv": ["/bin/true"], "taskId": "task-123"})
    check_eq(result, {"exit": 0}, "taskId is a non-secret correlation id and must be accepted")


@test("exec_spawn_wait_signal", "exec")
def test_exec_spawn_wait_signal(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "exec.spawn")
    name = make_machine(ctx, client, "spawn", start=True)
    stdin_id, writer, writer_errors = upload_bytes(client, b"spawned\n")
    stdout_id, out_box, out_errors, reader = open_download_reader(client)
    res = client.request("exec.spawn", {"name": name, "argv": ["/bin/cat"], "stdin": stdin_id, "stdout": stdout_id})
    exec_id = res["executionId"]
    check(isinstance(exec_id, str) and exec_id, "spawn executionId")
    finish_writer(writer, writer_errors)
    final = client.request("exec.wait", {"name": name, "executionId": exec_id, "timeoutMs": 10000})
    check_eq(final, {"exit": 0}, "spawned exec exit")
    check_eq(finish_reader(reader, out_errors, out_box), b"spawned\n", "spawned stdout stream")
    client.request("exec.wait", {"name": name, "executionId": "zz-no-such-exec"}, expect_error=MACHINE_NOT_FOUND)
    client.request("exec.signal", {"name": name, "executionId": "zz-no-such-exec", "signal": 9}, expect_error=MACHINE_NOT_FOUND)

    spawn_id = "sig-" + secrets.token_hex(4)
    res = client.request("exec.spawn", {"name": name, "argv": ["/bin/sleep", "30"], "executionId": spawn_id})
    check_eq(res["executionId"], spawn_id, "spawn must honor an explicit executionId")
    client.request("exec.wait", {"name": name, "executionId": spawn_id, "timeoutMs": 50}, expect_error=MACHINE_CONFLICT)
    check_eq(client.request("exec.signal", {"name": name, "executionId": spawn_id, "signal": 9}), {"sent": True}, "exec.signal result")
    final = client.request("exec.wait", {"name": name, "executionId": spawn_id, "timeoutMs": 10000})
    check_eq(final, {"exit": 137}, "SIGKILL exit must be 128+9")
    check_eq(client.request("exec.wait", {"name": name, "executionId": spawn_id}), {"exit": 137}, "exec.wait after completion returns the retained exit")
    client.request("exec.spawn", {"name": "zz-no-such", "argv": ["/bin/true"]}, expect_error=MACHINE_NOT_FOUND)


@test("pty_lifecycle", "pty")
def test_pty_lifecycle(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "pty.open")
    name = make_machine(ctx, client, "pty", start=True)
    stdin_id, writer, writer_errors = upload_bytes(client, b"terminal\n")
    stdout_id, out_box, out_errors, reader = open_download_reader(client)
    opened = client.request(
        "pty.open", {"name": name, "argv": ["/bin/cat"], "cols": 80, "rows": 24, "stdin": stdin_id, "stdout": stdout_id}
    )
    pty_id = opened["ptyId"]
    exec_id = opened["executionId"]
    check(isinstance(pty_id, str) and pty_id, "ptyId")
    check(isinstance(exec_id, str) and exec_id, "pty executionId")
    finish_writer(writer, writer_errors)
    resized = client.request("pty.resize", {"name": name, "ptyId": pty_id, "cols": 120, "rows": 40})
    check_eq(resized, {"cols": 120, "rows": 40}, "pty.resize result")
    final = client.request("exec.wait", {"name": name, "executionId": exec_id, "timeoutMs": 10000})
    check_eq(final, {"exit": 0}, "pty process exit")
    check_eq(finish_reader(reader, out_errors, out_box), b"terminal\n", "pty stdout stream")
    check_eq(client.request("pty.close", {"name": name, "ptyId": pty_id}), {"closed": True}, "pty.close result")
    client.request("pty.close", {"name": name, "ptyId": pty_id}, expect_error=MACHINE_NOT_FOUND)
    client.request("pty.resize", {"name": name, "ptyId": "zz-no-such-pty", "cols": 80, "rows": 24}, expect_error=MACHINE_NOT_FOUND)
    client.request("pty.open", {"name": name, "cols": 0, "rows": 24, "stdin": "x", "stdout": "y"}, expect_error=-32602)


@test("fs_roundtrip", "fs")
def test_fs_roundtrip(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "fs.write")
    name = make_machine(ctx, client, "fs", start=True)
    info = client.request("fs.stat", {"name": name, "path": "/"})
    check_eq(info["kind"], "directory", "root must be a directory")
    check_eq(info["path"], "/", "stat path")

    data = b"hello fs\n"
    stream_id, writer, writer_errors = upload_bytes(client, data)
    written = client.request("fs.write", {"name": name, "path": "/tmp/hello.txt", "streamId": stream_id})
    finish_writer(writer, writer_errors)
    check_eq(written, {"bytesWritten": len(data)}, "fs.write bytesWritten")
    stat = client.request("fs.stat", {"name": name, "path": "/tmp/hello.txt"})
    check_eq(stat["kind"], "file", "file kind")
    check_eq(stat["sizeBytes"], len(data), "file size")

    stream_id, box, errors, reader = open_download_reader(client)
    read = client.request("fs.read", {"name": name, "path": "/tmp/hello.txt", "streamId": stream_id})
    check_eq(read, {"bytesRead": len(data)}, "fs.read bytesRead")
    check_eq(finish_reader(reader, errors, box), data, "fs.read content")

    # offset/length window
    stream_id, box, errors, reader = open_download_reader(client)
    read = client.request(
        "fs.read", {"name": name, "path": "/tmp/hello.txt", "streamId": stream_id, "offsetBytes": 6, "lengthBytes": 2}
    )
    check_eq(read, {"bytesRead": 2}, "fs.read window bytesRead")
    check_eq(finish_reader(reader, errors, box), b"fs", "fs.read window content")

    listing = client.request("fs.list", {"name": name, "path": "/tmp"})
    paths = [e["path"] for e in listing["entries"]]
    check("/tmp/hello.txt" in paths, f"fs.list must include /tmp/hello.txt, got {paths}")
    check(all(e["path"].startswith("/") for e in listing["entries"]), "fs.list entries must be absolute guest paths")

    # overwrite=false conflicts, overwrite=true replaces
    stream_id, writer, writer_errors = upload_bytes(client, b"x")
    client.request("fs.write", {"name": name, "path": "/tmp/hello.txt", "streamId": stream_id}, expect_error=MACHINE_CONFLICT)
    finish_writer(writer, writer_errors)
    stream_id, writer, writer_errors = upload_bytes(client, b"replaced")
    written = client.request("fs.write", {"name": name, "path": "/tmp/hello.txt", "streamId": stream_id, "overwrite": True})
    finish_writer(writer, writer_errors)
    check_eq(written, {"bytesWritten": 8}, "fs.write overwrite bytesWritten")

    # expectedBytes: a mismatch must not publish the file; a match publishes it
    stream_id, writer, writer_errors = upload_bytes(client, b"abc")
    client.request(
        "fs.write", {"name": name, "path": "/tmp/expected.bin", "streamId": stream_id, "expectedBytes": 5},
        expect_error=MACHINE_CONFLICT,
    )
    finish_writer(writer, writer_errors)
    client.request("fs.stat", {"name": name, "path": "/tmp/expected.bin"}, expect_error=MACHINE_NOT_FOUND)
    stream_id, writer, writer_errors = upload_bytes(client, b"abcde")
    written = client.request(
        "fs.write", {"name": name, "path": "/tmp/expected.bin", "streamId": stream_id, "expectedBytes": 5}
    )
    finish_writer(writer, writer_errors)
    check_eq(written, {"bytesWritten": 5}, "fs.write with matching expectedBytes")

    client.request("fs.stat", {"name": name, "path": "/nope"}, expect_error=MACHINE_NOT_FOUND)
    client.request("fs.list", {"name": name, "path": "/nope"}, expect_error=MACHINE_NOT_FOUND)
    client.request("fs.read", {"name": name, "path": "/nope", "streamId": "zz-none"}, expect_error=MACHINE_NOT_FOUND)
    client.request("fs.stat", {"name": "zz-no-such", "path": "/"}, expect_error=MACHINE_NOT_FOUND)
    client.request("fs.stat", {"name": name, "path": "relative"}, expect_error=-32602)

    # large binary roundtrip through the guest filesystem
    big = bytes((i * 37 + (i >> 8) * 11) & 0xFF for i in range(1 << 20))
    stream_id, writer, writer_errors = upload_bytes(client, big)
    written = client.request("fs.write", {"name": name, "path": "/tmp/big.bin", "streamId": stream_id}, timeout=60.0)
    finish_writer(writer, writer_errors, 30.0)
    check_eq(written, {"bytesWritten": len(big)}, "fs.write large bytesWritten")
    stream_id, box, errors, reader = open_download_reader(client)
    read = client.request("fs.read", {"name": name, "path": "/tmp/big.bin", "streamId": stream_id}, timeout=60.0)
    check_eq(read, {"bytesRead": len(big)}, "fs.read large bytesRead")
    check_eq(finish_reader(reader, errors, box, 30.0), big, "fs.read large content")


@test("snapshot_lifecycle", "snapshot")
def test_snapshot_lifecycle(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "snapshot.checkpoint")
    name = make_machine(ctx, client, "snap", cpus=1, ramMiB=512)
    tag = ctx.name("cp")
    snap = client.request("snapshot.checkpoint", {"name": name, "tag": tag})
    check_eq(snap["name"], name, "snapshot name")
    check_eq(snap["tag"], tag, "snapshot tag")
    check_eq(snap["kind"], "cold", "a stopped machine defaults to a cold checkpoint")
    check_eq(snap["arch"], "amd64", "snapshot arch")
    listed = client.request("snapshot.list", {"name": name})["snapshots"]
    check(any(s["tag"] == tag for s in listed), "snapshot.list must include the checkpoint")
    client.request("snapshot.checkpoint", {"name": name, "tag": tag}, expect_error=MACHINE_CONFLICT)

    fork_tag = ctx.name("cpf")
    target = ctx.name("fork")
    child = client.request("snapshot.fork", {"name": name, "target": target, "tag": fork_tag})
    check_eq(child["name"], target, "fork target")
    check_eq(child["state"], "stopped", "a cold fork child is stopped")
    check_eq(child["cpus"], 1, "fork copies configuration")
    check_eq(child["ramMiB"], 512, "fork copies memory size")
    parent_id = client.request("machine.get", {"name": name})["instanceId"]
    check(child["instanceId"] != parent_id, "a fork child gets its own instanceId")
    client.request("snapshot.fork", {"name": name, "target": target}, expect_error=MACHINE_CONFLICT)

    target2 = ctx.name("rest")
    restored = client.request("snapshot.restore", {"name": name, "tag": tag, "target": target2})
    check_eq(restored["name"], target2, "restore target")
    check_eq(restored["state"], "stopped", "a cold restore is stopped")
    check(restored["instanceId"] not in (parent_id, child["instanceId"]), "a restored machine gets its own instanceId")
    client.request(
        "snapshot.restore", {"name": name, "tag": ctx.name("missing"), "target": ctx.name("rest2")},
        expect_error=MACHINE_NOT_FOUND,
    )

    tree = client.request("snapshot.tree", {"name": name})["nodes"]
    nodes = {n["name"]: n for n in tree}
    check(name in nodes and target in nodes and target2 in nodes, f"tree must include root and children: {sorted(nodes)}")
    check_eq(nodes[target].get("parent"), name, "fork parent link")
    check_eq(nodes[target].get("tag"), fork_tag, "fork checkpoint tag link")

    check_eq(client.request("snapshot.drop", {"name": name, "tag": tag}), {"removed": True}, "snapshot.drop result")
    client.request("snapshot.drop", {"name": name, "tag": tag}, expect_error=MACHINE_NOT_FOUND)
    client.request("snapshot.list", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)
    client.request("snapshot.checkpoint", {"name": "zz-no-such", "tag": ctx.name("x")}, expect_error=MACHINE_NOT_FOUND)


@test("snapshot_live_checkpoint", "snapshot")
def test_snapshot_live_checkpoint(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "snapshot.checkpoint")
    if not has_capabilities(client, ("liveFork",)):
        name = make_machine(ctx, client, "snapl")
        client.request("snapshot.checkpoint", {"name": name, "tag": ctx.name("lv"), "kind": "live"}, expect_error=MACHINE_UNSUPPORTED)
        return
    name = make_machine(ctx, client, "snapl", start=True, live=True)
    snap = client.request("snapshot.checkpoint", {"name": name, "tag": ctx.name("lv"), "kind": "live"})
    check_eq(snap["kind"], "live", "live checkpoint kind")
    target = ctx.name("lvf")
    child = client.request("snapshot.fork", {"name": name, "target": target, "kind": "live"})
    check_eq(child["state"], "running", "a live fork child resumes")
    client.request("machine.stop", {"name": name})
    client.request("snapshot.checkpoint", {"name": name, "tag": ctx.name("lv2"), "kind": "live"}, expect_error=MACHINE_CONFLICT)
    plain = make_machine(ctx, client, "plain", start=True)
    client.request("snapshot.checkpoint", {"name": plain, "tag": ctx.name("lv3"), "kind": "live"}, expect_error=MACHINE_UNSUPPORTED)


@test("share_lifecycle", "share")
def test_share_lifecycle(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "share.add")
    if ctx.mode == "fake":
        # Fake server models multi-mount freely; keep the original assertions unchanged.
        name = make_machine(ctx, client, "shr")
        host_dir = "C:\\chrix-share-test"
        share = client.request("share.add", {"name": name, "hostPath": host_dir, "path": "/mnt/data"})
        check_eq(share["hostPath"], host_dir, "share hostPath")
        check_eq(share["path"], "/mnt/data", "share guest path")
        check_eq(share["mode"], "ro", "default share mode is ro")
        share2 = client.request("share.add", {"name": name, "hostPath": host_dir, "path": "/mnt/rw", "mode": "rw"})
        check_eq(share2["mode"], "rw", "explicit share mode")
        client.request("share.add", {"name": name, "hostPath": host_dir, "path": "/mnt/data"}, expect_error=MACHINE_CONFLICT)
        listed = client.request("share.list", {"name": name})["shares"]
        check_eq(sorted(s["path"] for s in listed), ["/mnt/data", "/mnt/rw"], "share.list contents")
        check_eq(client.request("share.remove", {"name": name, "shareId": share["shareId"]}), {"removed": True}, "share.remove result")
        client.request("share.remove", {"name": name, "shareId": share["shareId"]}, expect_error=MACHINE_NOT_FOUND)
        listed = client.request("share.list", {"name": name})["shares"]
        check_eq([s["path"] for s in listed], ["/mnt/rw"], "share.list after remove")
        client.request("share.list", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)
        return
    _share_lifecycle_real(ctx, client)


def _share_lifecycle_real(ctx: Ctx, client: Client):
    """G3 real share contract: real pre-approval + single-slot mainline behavior."""
    fx = real_fixture(ctx)
    name = real_cli_create_trusted(ctx, client, fx, "shr")
    share_parent = fx["temp_root"] / "share-fixture"
    approved = share_parent / "approved"
    unapproved = share_parent / "unapproved"
    approved.mkdir(parents=True, exist_ok=True)
    unapproved.mkdir(parents=True, exist_ok=True)
    # Production authorization is never bypassed: an unapproved host directory is refused.
    client.request("share.add", {"name": name, "hostPath": str(unapproved), "path": REAL_FIXTURE_GUEST_PATH},
                  expect_error=MACHINE_CONFLICT)
    # Real product pre-approval (LiveGrants.ApproveShare by reflection in local_fixture),
    # bounded to the directory under this run's isolated temp root.
    fixture_approve_share(fx, name, approved, REAL_FIXTURE_GUEST_PATH, "rw")
    share = client.request("share.add", {"name": name, "hostPath": str(approved), "path": REAL_FIXTURE_GUEST_PATH})
    check(os.path.normcase(share["hostPath"]) == os.path.normcase(str(approved)),
          f"share hostPath: {share['hostPath']!r} != {str(approved)!r}")
    check_eq(share["path"], REAL_FIXTURE_GUEST_PATH, "share guest path")
    check_eq(share["mode"], "ro", "default share mode is ro")
    check(isinstance(share["shareId"], str) and share["shareId"], "shareId must be a non-empty string")
    client.request("share.add", {"name": name, "hostPath": str(approved), "path": REAL_FIXTURE_GUEST_PATH},
                  expect_error=MACHINE_CONFLICT)
    client.request("share.add", {"name": name, "hostPath": str(approved), "path": REAL_FIXTURE_GUEST_PATH, "mode": "rw"},
                  expect_error=MACHINE_CONFLICT)
    # Single-slot: a pre-approved second guest path cannot bind while the slot is occupied.
    fixture_approve_share(fx, name, approved, "/mnt/a", "rw")
    client.request("share.add", {"name": name, "hostPath": str(approved), "path": "/mnt/a", "mode": "ro"},
                  expect_error=MACHINE_CONFLICT)
    listed = client.request("share.list", {"name": name})["shares"]
    check_eq(listed, [share], "share.list must return the single bound share")
    check_eq(client.request("share.remove", {"name": name, "shareId": share["shareId"]}), {"removed": True}, "share.remove result")
    client.request("share.remove", {"name": name, "shareId": share["shareId"]}, expect_error=MACHINE_NOT_FOUND)
    check_eq(client.request("share.list", {"name": name})["shares"], [], "share.list after remove")
    # Explicit rw needs a fresh real pre-approval after the active entry was removed.
    fixture_approve_share(fx, name, approved, REAL_FIXTURE_GUEST_PATH, "rw")
    rw_share = client.request("share.add", {"name": name, "hostPath": str(approved), "path": REAL_FIXTURE_GUEST_PATH,
                                              "mode": "rw"})
    check_eq(rw_share["mode"], "rw", "explicit share mode")
    check_eq(rw_share["path"], REAL_FIXTURE_GUEST_PATH, "rw share guest path")
    check(os.path.normcase(rw_share["hostPath"]) == os.path.normcase(str(approved)),
          f"rw share hostPath: {rw_share['hostPath']!r} != {str(approved)!r}")
    check_eq(client.request("share.list", {"name": name})["shares"], [rw_share], "share.list after rw add")
    check_eq(client.request("share.remove", {"name": name, "shareId": rw_share["shareId"]}), {"removed": True},
             "rw share.remove result")
    check_eq(client.request("share.list", {"name": name})["shares"], [], "share.list after rw remove")
    client.request("share.remove", {"name": name, "shareId": "zz-no-such-share"}, expect_error=MACHINE_NOT_FOUND)
    client.request("share.list", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)
    ctx.note("G3 real share contract: real chrix.dll pre-approval bounded to the isolated temp root; "
             "mainline single-slot (/mnt/host or /mnt/a../mnt/z) — multi-mount is a mainline gap; "
             "the original multi-mount assertions remain fake-only")


@test("port_lifecycle", "port")
def test_port_lifecycle(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "port.publish")
    if ctx.mode == "fake":
        # Fake server publishes on any simulated machine; keep the original assertions unchanged.
        name = make_machine(ctx, client, "prt")
        pub = client.request("port.publish", {"name": name, "hostPort": 0, "guestPort": 8080})
        check_eq(pub["hostIp"], "127.0.0.1", "default hostIp is loopback")
        check_eq(pub["protocol"], "tcp", "default protocol is tcp")
        check_eq(pub["guestPort"], 8080, "guestPort")
        check(1 <= pub["hostPort"] <= 65535, f"allocated host port must be concrete, got {pub['hostPort']!r}")
        fixed = 45000 + (os.getpid() % 2000)
        pub2 = client.request("port.publish", {"name": name, "hostPort": fixed, "guestPort": 80})
        check_eq(pub2["hostPort"], fixed, "fixed host port")
        client.request("port.publish", {"name": name, "hostPort": fixed, "guestPort": 81}, expect_error=MACHINE_CONFLICT)
        client.request("port.publish", {"name": name, "hostPort": 0, "guestPort": 80, "hostIp": "0.0.0.0"}, expect_error=-32602)
        listed = client.request("port.list", {"name": name})["ports"]
        check_eq(len(listed), 2, "port.list count")
        check_eq(client.request("port.unpublish", {"name": name, "portId": pub["portId"]}), {"removed": True}, "port.unpublish result")
        client.request("port.unpublish", {"name": name, "portId": pub["portId"]}, expect_error=MACHINE_NOT_FOUND)
        client.request("port.unpublish", {"name": name, "portId": pub2["portId"]})
        republished = client.request("port.publish", {"name": name, "hostPort": fixed, "guestPort": 81})
        check_eq(republished["hostPort"], fixed, "a released port can be published again")
        client.request("port.list", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)
        return
    _port_lifecycle_real(ctx, client)


def _port_lifecycle_real(ctx: Ctx, client: Client):
    """G3 real port contract: trusted online machine from the isolated CLI, explicitly started."""
    fx = real_fixture(ctx)
    name = real_cli_create_trusted(ctx, client, fx, "prt", start=True)
    pub = client.request("port.publish", {"name": name, "hostPort": 0, "guestPort": 8080})
    check_eq(pub["hostIp"], "127.0.0.1", "default hostIp is loopback")
    check_eq(pub["protocol"], "tcp", "default protocol is tcp")
    check_eq(pub["guestPort"], 8080, "guestPort")
    check(1 <= pub["hostPort"] <= 65535, f"allocated host port must be concrete, got {pub['hostPort']!r}")
    fixed = 45000 + (os.getpid() % 2000)
    pub2 = client.request("port.publish", {"name": name, "hostPort": fixed, "guestPort": 80})
    check_eq(pub2["hostPort"], fixed, "fixed host port")
    client.request("port.publish", {"name": name, "hostPort": fixed, "guestPort": 81}, expect_error=MACHINE_CONFLICT)
    client.request("port.publish", {"name": name, "hostPort": 0, "guestPort": 80, "hostIp": "0.0.0.0"}, expect_error=-32602)
    listed = client.request("port.list", {"name": name})["ports"]
    check_eq(len(listed), 2, "port.list count")
    check_eq(client.request("port.unpublish", {"name": name, "portId": pub["portId"]}), {"removed": True}, "port.unpublish result")
    client.request("port.unpublish", {"name": name, "portId": pub["portId"]}, expect_error=MACHINE_NOT_FOUND)
    client.request("port.unpublish", {"name": name, "portId": pub2["portId"]})
    republished = client.request("port.publish", {"name": name, "hostPort": fixed, "guestPort": 81})
    check_eq(republished["hostPort"], fixed, "a released port can be published again")
    client.request("port.list", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)
    ctx.note("G3 real port contract: trusted online machine from the isolated local CLI, "
             "explicitly started before port.publish")


@test("permissions_lifecycle", "permissions")
def test_permissions_lifecycle(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "permissions.get")
    name = make_machine(ctx, client, "prm")
    check_eq(client.request("permissions.get", {"name": name}), {"grants": []}, "a fresh machine has no permission grants")
    check_eq(client.request("permissions.configure", {"name": name, "grants": []}), {"grants": []}, "revoking with an empty list")
    bad_grants = [
        [{"kind": "hostCommands", "grantRef": "not-a-ref"}],
        [{"kind": "egress", "grantRef": "0" * 32}],
        [{"kind": "nope", "grantRef": "0" * 31 + "1"}],
        [{"kind": "egress", "grantRef": "0" * 31 + "1", "secret": "x"}],
    ]
    for grants in bad_grants:
        client.request("permissions.configure", {"name": name, "grants": grants}, expect_error=-32602)
    dup = {"kind": "egress", "grantRef": "0" * 31 + "1"}
    client.request("permissions.configure", {"name": name, "grants": [dup, dup]}, expect_error=-32602)
    client.request("permissions.get", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)


@test("image_catalog", "image")
def test_image_catalog(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "image.list")
    images = client.request("image.list", {})["images"]
    check(isinstance(images, list) and len(images) >= 1, "image.list must return a non-empty catalog")
    for img in images:
        check(img["arch"] in ("amd64", "arm64"), f"image arch must be amd64/arm64: {img!r}")
        check(isinstance(img["label"], str) and img["label"], f"image label: {img!r}")
    amd64 = client.request("image.list", {"arch": "amd64"})["images"]
    check(all(i["arch"] == "amd64" for i in amd64), "arch filter must restrict the catalog")
    entry = client.request("image.get", {"image": images[0]["image"], "arch": images[0]["arch"]})
    check_eq(entry["image"], images[0]["image"], "image.get image")
    check_eq(entry["arch"], images[0]["arch"], "image.get arch")
    client.request("image.get", {"image": "zz-no-such-image"}, expect_error=MACHINE_NOT_FOUND)


@test("docker_endpoints_and_containers", "docker")
def test_docker_endpoints_and_containers(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "docker.endpoints")
    caps = set(client.capabilities)
    result = client.request("docker.endpoints", {})
    modes = {e["mode"]: e for e in result["endpoints"]}
    check(set(modes) <= {"engine", "isolated"}, f"unexpected docker modes: {sorted(modes)}")
    check_eq("engine" in modes, "dockerEngine" in caps, "engine endpoint must follow the dockerEngine capability")
    check_eq("isolated" in modes, "dockerIsolated" in caps, "isolated endpoint must follow the dockerIsolated capability")
    for mode, entry in modes.items():
        expected_context = "chrix-engine" if mode == "engine" else "chrix"
        check_eq(entry["contextName"], expected_context, f"docker context name for {mode}")
        check(isinstance(entry["endpoint"], str) and entry["endpoint"], f"docker endpoint uri for {mode}")
    for mode, capability in (("engine", "dockerEngine"), ("isolated", "dockerIsolated")):
        kind, value = client.try_request("docker.containers", {"mode": mode})
        if capability in caps:
            check(kind == "ok" and isinstance(value["containers"], list), f"docker.containers {mode}: {kind} {value!r}")
        else:
            check(
                kind == "error" and value["code"] == MACHINE_UNSUPPORTED,
                f"docker.containers {mode} without {capability} must be -32003, got {kind} {value!r}",
            )


@test("wayland_status_configure", "wayland")
def test_wayland_status_configure(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "wayland.status")
    name = make_machine(ctx, client, "wl")
    status = client.request("wayland.status", {"name": name})
    check_eq(status["name"], name, "wayland status name")
    check_eq(status["enabled"], False, "wayland disabled by default")
    check_eq(status["clipboardText"], False, "clipboard text off by default")
    check_eq(status["state"], "disabled", "wayland state default")
    check_eq(status["features"], [], "features empty without a relay")
    updated = client.request("wayland.configure", {"name": name, "enabled": True})
    check_eq(updated["enabled"], True, "wayland enabled")
    check(updated["state"] in ("disabled", "waiting", "connected"), f"wayland state after enable: {updated['state']!r}")
    off = client.request("wayland.configure", {"name": name, "enabled": False, "clipboardText": False})
    check_eq(off["enabled"], False, "wayland disabled again")
    client.request("wayland.status", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)


@test("events_subscribe_and_query", "events")
def test_events_subscribe_and_query(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "events.subscribe")
    if ctx.spec.notification("events.item") is None:
        raise Skip("contract declares no events.item notification")
    name = make_machine(ctx, client, "evt")
    sub = client.request("events.subscribe", {"name": name, "kinds": ["machine.started", "machine.stopped", "machine.created"]})
    sub_id = sub["subscriptionId"]
    check(isinstance(sub_id, str) and len(sub_id) == 32, f"subscriptionId must be an opaque 32-hex id, got {sub_id!r}")
    head = sub["head"]
    check(isinstance(head, dict) and "epoch" in head and "seq" in head, "subscribe result must carry a head cursor")
    client.request("machine.start", {"name": name})
    note = client.wait_notification(
        "events.item",
        timeout=5.0,
        where=lambda n: n["params"]["subscriptionId"] == sub_id and n["params"]["item"]["kind"] == "machine.started",
    )
    item = note["params"]["item"]
    check_eq(item["name"], name, "event item machine name")
    check("runId" in item, "machine.started must carry runId")
    query = client.request("events.query", {"name": name, "after": head})
    kinds = [i["kind"] for i in query["items"]]
    check("machine.started" in kinds, f"events.query must include machine.started, got {kinds}")
    seqs = [int(i["cursor"]["seq"]) for i in query["items"]]
    check(seqs == sorted(seqs), "events.query items must be in cursor order")
    check(isinstance(query["hasMore"], bool), "events.query hasMore flag")
    check(int(query["next"]["seq"]) >= int(query["items"][-1]["cursor"]["seq"]), "events.query next must not trail the last returned item")
    check_eq(query["hasMore"], int(query["next"]["seq"]) < int(query["head"]["seq"]), "hasMore must equal next.seq < head.seq")
    check(int(query["head"]["seq"]) >= int(query["next"]["seq"]), "events.query head must not trail next")
    check_eq(client.request("events.unsubscribe", {"subscriptionId": sub_id}), {}, "events.unsubscribe result")
    client.request("events.unsubscribe", {"subscriptionId": sub_id}, expect_error=MACHINE_NOT_FOUND)
    client.request("machine.stop", {"name": name})
    time.sleep(0.3)
    leaked = [n for n in client.notifications if n["params"]["subscriptionId"] == sub_id]
    check(not leaked, f"no events may be delivered after unsubscribe, got {leaked!r}")
    # an unknown name is not a NotFound for subscribe/query (not declared); it must not crash
    kind, value = client.try_request("events.subscribe", {"name": "zz-no-such"})
    if kind == "ok":
        client.request("events.unsubscribe", {"subscriptionId": value["subscriptionId"]})
    else:
        check_eq(value["code"], MACHINE_CONFLICT, "subscribe on an unknown name must be Conflict when rejected")
    kind, value = client.try_request("events.query", {"name": "zz-no-such"})
    if kind == "ok":
        check_eq(value["items"], [], "query on an unknown name must yield no items")
    else:
        check_eq(value["code"], MACHINE_CONFLICT, "query on an unknown name must be Conflict when rejected")
    # explicit kernel kinds need kernelEvents (x-chrix-event-kind-capabilities)
    kind, value = client.try_request("events.subscribe", {"kinds": ["kernel.exec"]})
    if "kernelEvents" in client.capabilities:
        check(kind == "ok", f"subscribing to kernel.exec with kernelEvents must succeed: {kind} {value!r}")
        client.request("events.unsubscribe", {"subscriptionId": value["subscriptionId"]})
    else:
        check(
            kind == "error" and value["code"] == MACHINE_UNSUPPORTED,
            f"subscribing to kernel.exec without kernelEvents must be -32003, got {kind} {value!r}",
        )


@test("events_cursor_backfill_ordering", "events")
def test_events_cursor_backfill_ordering(ctx: Ctx):
    client = ctx.connect()
    other = ctx.connect()
    require_method_caps(ctx, client, "events.subscribe")
    if ctx.spec.notification("events.item") is None:
        raise Skip("contract declares no events.item notification")
    name = make_machine(ctx, client, "evb")
    base = client.request("events.query", {"name": name})
    h0 = base["head"]
    check(int(h0["seq"]) >= 1, "journal head cursor must be positive after machine.created")
    check(all(i["kind"] == "machine.created" for i in base["items"]), f"only machine.created precedes the cursor: {base['items']!r}")
    client.request("machine.start", {"name": name})
    client.request("machine.stop", {"name": name})
    # Meter samples can interleave with lifecycle events. Take a stable reference
    # while stopped and compare the entire subscription, including those samples.
    def retained(after):
        rows = []
        cursor = after
        while True:
            page = other.request("events.query", {"name": name, "after": cursor, "limit": 64})
            rows.extend(page["items"])
            if not page["hasMore"]:
                check_eq(page["next"], page["head"], "the final query advances to head")
                break
            check(int(page["next"]["seq"]) > int(cursor["seq"]), "query must make progress")
            cursor = page["next"]
        check_eq([i["kind"] for i in rows if i["kind"].startswith("machine.")],
                 ["machine.started", "machine.stopped"], "each run has one ordered start and stop")
        check_eq([int(i["cursor"]["seq"]) for i in rows],
                 list(range(int(after["seq"]) + 1, int(page["head"]["seq"]) + 1)), "contiguous event cursors")
        return rows, page["head"]

    history, h1 = retained(h0)
    # subscribe with after=h0: the response must be written before any backfill notification
    req_id = client.next_id()
    client.send_json(
        {"jsonrpc": "2.0", "id": req_id, "method": "events.subscribe", "params": {"name": name, "after": h0}}
    )
    first = client.recv_json(10.0)
    check("id" in first and first["id"] == req_id, f"the subscribe response must precede any notification, got {first!r}")
    kind, sub = client._validate_response("events.subscribe", req_id, first)
    check_eq(kind, "ok", f"subscribe result: {sub!r}")
    sub_id = sub["subscriptionId"]
    check_eq(sub["head"], h1, "subscribe head matches the stopped journal")
    items = []
    for _ in history:
        note = client.recv_json(10.0)
        check_eq(note.get("method"), "events.item", f"expected an events.item backfill, got {note!r}")
        client._validate_notification(note)
        check_eq(note["params"]["subscriptionId"], sub_id, "backfill subscriptionId")
        items.append(note["params"]["item"])
    check_eq(items, history, "subscriber receives all retained events exactly in order")
    # The foreign connection cannot unsubscribe or receive the owner's events.
    other.request("machine.start", {"name": name})
    other.request("events.unsubscribe", {"subscriptionId": sub_id}, expect_error=MACHINE_NOT_FOUND)
    other.request("machine.stop", {"name": name})
    live, h2 = retained(h1)
    for expected in live:
        note = client.wait_notification("events.item", timeout=5.0, where=lambda n: n["params"]["subscriptionId"] == sub_id)
        check_eq(note["params"]["item"], expected, "live delivery follows backfill exactly once")
    leaked = [n for n in other.notifications if n.get("params", {}).get("subscriptionId") == sub_id]
    check(not leaked, f"the other connection must not receive this subscription: {leaked!r}")
    # paging with next: no duplicates, no gaps, ends at head
    seen = []
    cursor = h0
    for _ in history + live:
        page = client.request("events.query", {"name": name, "after": cursor, "limit": 1})
        check_eq(len(page["items"]), 1, "limit=1 must return one retained item before head")
        seen.extend(page["items"])
        cursor = page["next"]
        check_eq(page["hasMore"], int(page["next"]["seq"]) < int(page["head"]["seq"]), "hasMore must equal next.seq < head.seq")
        if not page["hasMore"]:
            break
    check_eq(seen, history + live, "paging covers every retained event exactly once")
    check_eq(cursor, h2, "single-item pages end on the same head")
    # a filter that matches nothing still advances next to head
    empty = client.request("events.query", {"name": name, "kinds": ["machine.failed"], "after": h0})
    check_eq(empty["items"], [], "no machine.failed events exist")
    check_eq(empty["next"]["seq"], empty["head"]["seq"], "next advances to head even without matches")
    check_eq(empty["hasMore"], False, "hasMore is false at head")
    # boundary rules: after ahead of head is invalid; a stale epoch yields stream.gap/epochChanged first
    ahead = {"epoch": h0["epoch"], "seq": str(int(empty["head"]["seq"]) + 1000)}
    client.request("events.query", {"after": ahead}, expect_error=-32602)
    client.request("events.subscribe", {"after": ahead}, expect_error=-32602)
    old_epoch = {"epoch": "0" * 31 + "1", "seq": "1"}
    gap_page = client.request("events.query", {"name": name, "after": old_epoch, "limit": 1})
    check_eq(len(gap_page["items"]), 1, "a limit=1 page with an epoch gap holds only the gap")
    gap = gap_page["items"][0]
    check_eq(gap["kind"], "stream.gap", "an old epoch must produce stream.gap first")
    check_eq(gap["data"], {"reason": "epochChanged"}, "epoch gap reason")
    check_eq(gap["cursor"]["epoch"], h0["epoch"], "gap cursor uses the current epoch")
    check("name" not in gap and "runId" not in gap, "synthetic gap items carry no name/runId")
    check_eq(gap_page["next"]["seq"], gap["cursor"]["seq"], "the gap occupies the page and sets next to its cursor")
    # invalid cursor shapes / kinds / limits are Invalid params
    bad_afters = [
        {"epoch": h0["epoch"], "seq": "01"},
        {"epoch": h0["epoch"], "seq": "-1"},
        {"epoch": "xyz", "seq": "1"},
        {"epoch": h0["epoch"], "seq": "18446744073709551616"},
        {"epoch": h0["epoch"]},
    ]
    for bad_after in bad_afters:
        client.request("events.query", {"after": bad_after}, expect_error=-32602)
    client.request("events.query", {"kinds": ["no.such.kind"]}, expect_error=-32602)
    client.request("events.query", {"limit": 0}, expect_error=-32602)
    client.request("events.query", {"limit": 65}, expect_error=-32602)
    check_eq(client.request("events.unsubscribe", {"subscriptionId": sub_id}), {}, "owner unsubscribe")
    check(not any(n.get("params", {}).get("subscriptionId") == sub_id for n in client.notifications),
          "no duplicate deliveries queued after the stopped head")


@test("events_retention_gap", "events")
def test_events_retention_gap(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "events.configure")
    if ctx.spec.notification("events.item") is None:
        raise Skip("contract declares no events.item notification")
    name = make_machine(ctx, client, "evr")
    configured = client.request(
        "events.configure", {"name": name, "enabled": True, "writePrefixes": [], "retentionSeconds": 1}
    )
    check_eq(configured["retentionSeconds"], 1, "retentionSeconds applied")
    before = client.request("events.query", {"name": name})["head"]
    client.request("machine.start", {"name": name})
    time.sleep(1.4)
    client.request("machine.stop", {"name": name})  # appending trims expired entries
    page = client.request("events.query", {"name": name, "after": before})
    check(len(page["items"]) >= 1, f"retention gap page must not be empty: {page!r}")
    gap = page["items"][0]
    check_eq(gap["kind"], "stream.gap", "an expired cursor must yield stream.gap first")
    check_eq(gap["data"], {"reason": "retention"}, "retention gap reason")
    check(int(gap["cursor"]["seq"]) > int(before["seq"]), "retention gap cursor advances to the floor")
    rest = page["items"][1:]
    check("machine.stopped" in [i["kind"] for i in rest], f"the retained suffix still holds the fresh event: {rest!r}")
    check(all(int(i["cursor"]["seq"]) > int(gap["cursor"]["seq"]) for i in rest), "items after the gap start above the floor")
    # without after the query starts at the retained segment (no synthetic historical gap)
    plain = client.request("events.query", {"name": name})
    check(all(i["kind"] != "stream.gap" for i in plain["items"]), "query without after must not synthesize a gap")
    check("machine.stopped" in [i["kind"] for i in plain["items"]], "the fresh event is still retained")


@test("events_subscription_limits", "events")
def test_events_subscription_limits(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "events.subscribe")
    subs = []
    for _ in range(4):
        subs.append(client.request("events.subscribe", {})["subscriptionId"])
    check_eq(len(set(subs)), 4, "subscription ids must be unique")
    client.request("events.subscribe", {}, expect_error=MACHINE_CONFLICT)  # per-connection quota
    check_eq(client.request("events.unsubscribe", {"subscriptionId": subs[0]}), {}, "unsubscribe frees a slot")
    fresh = client.request("events.subscribe", {})["subscriptionId"]
    check(fresh not in subs, "a new subscription gets a fresh id")
    # closing a control connection releases its subscriptions
    other = ctx.connect()
    client.close()
    time.sleep(0.15)
    other.request("events.unsubscribe", {"subscriptionId": fresh}, expect_error=MACHINE_NOT_FOUND)
    check_eq(other.request("events.query", {})["head"]["epoch"], other.request("events.query", {})["head"]["epoch"], "journal stays readable")


@test("events_configure_capture", "events")
def test_events_configure_capture(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "events.configure")
    name = make_machine(ctx, client, "evc")
    configured = client.request(
        "events.configure", {"name": name, "enabled": True, "writePrefixes": ["/tmp"], "retentionSeconds": 60}
    )
    check_eq(configured["name"], name, "configure name")
    check_eq(configured["enabled"], True, "configure enabled")
    check_eq(configured["writePrefixes"], ["/tmp"], "configure writePrefixes")
    check_eq(configured["retentionSeconds"], 60, "configure retentionSeconds")
    # omitted writePrefixes/retentionSeconds keep the previous values (no reset to defaults)
    again = client.request("events.configure", {"name": name, "enabled": False})
    check_eq(again["enabled"], False, "configure disabled")
    check_eq(again["writePrefixes"], ["/tmp"], "omitted writePrefixes must keep the previous value")
    check_eq(again["retentionSeconds"], 60, "omitted retentionSeconds must keep the previous value")
    cleared = client.request("events.configure", {"name": name, "enabled": True, "writePrefixes": [], "retentionSeconds": 3600})
    check_eq(cleared["writePrefixes"], [], "empty writePrefixes disables file-write capture")
    check_eq(cleared["retentionSeconds"], 3600, "explicit retentionSeconds")
    client.request("events.configure", {"name": name, "enabled": True, "writePrefixes": ["relative"]}, expect_error=-32602)
    client.request("events.configure", {"name": name, "enabled": True, "retentionSeconds": 0}, expect_error=-32602)
    client.request("events.configure", {"name": name, "enabled": True, "retentionSeconds": 86401}, expect_error=-32602)
    client.request("events.configure", {"name": "zz-no-such", "enabled": True}, expect_error=MACHINE_NOT_FOUND)
    # G1b: events.configure carries optional expectedId once the contract declares it
    method = ctx.spec.method("events.configure")
    if any(p.name == "expectedId" for p in method.params):
        instance_id = client.request("machine.get", {"name": name})["instanceId"]
        wrong = ("0" * 31 + "1") if instance_id != "0" * 31 + "1" else ("0" * 31 + "2")
        client.request("events.configure", {"name": name, "enabled": True, "expectedId": wrong}, expect_error=MACHINE_CONFLICT)
        matched = client.request("events.configure", {"name": name, "enabled": True, "expectedId": instance_id})
        check_eq(matched["enabled"], True, "a matching expectedId configures capture")
        client.request(
            "events.configure", {"name": "zz-no-such", "enabled": True, "expectedId": instance_id},
            expect_error=MACHINE_NOT_FOUND,
        )
        client.request("events.configure", {"name": name, "enabled": True, "expectedId": "not-an-id"}, expect_error=-32602)
        client.request("events.configure", {"name": name, "expectedId": instance_id}, expect_error=-32602)  # enabled required
        check("x-chrix-instance-bound" in method.raw, "events.configure must be marked x-chrix-instance-bound")
    else:
        ctx.note("events.configure has no expectedId in this contract revision yet (G1b pending)")


@test("events_kernel_kind_gating", "capability")
def test_events_kernel_kind_gating(ctx: Ctx):
    client = ctx.connect()
    # A server without the base method capability must reject even a
    # well-formed filter. Exercise this for reduced and empty handshakes.
    checked = 0
    for kind, capability in sorted(ctx.spec.event_kind_capabilities.items()):
        result_kind, value = client.try_request("events.subscribe", {"kinds": [kind]})
        if "events" in client.capabilities and capability in client.capabilities:
            check(result_kind == "ok", f"subscribing to {kind} with {capability} must succeed: {result_kind} {value!r}")
            client.request("events.unsubscribe", {"subscriptionId": value["subscriptionId"]})
        else:
            check(
                result_kind == "error" and value["code"] == MACHINE_UNSUPPORTED,
                f"subscribing to {kind} requires events and {capability}, expected -32003, got {result_kind} {value!r}",
            )
        checked += 1
    check(checked >= 1, "contract declares no event kind capabilities to gate")


@test("metrics_and_budget", "events")
def test_metrics_and_budget(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "metrics.get")
    require_method_caps(ctx, client, "budget.set")
    name = make_machine(ctx, client, "met", start=True, arch="amd64", cpus=1)
    task = {"name": name, "taskId": "task-1"}
    client.request("metrics.get", task, expect_error=MACHINE_NOT_FOUND)
    check_eq(client.request("exec.run", {**task, "argv": ["/bin/true"]}), {"exit": 0}, "run the metered task")
    m = client.request("metrics.get", {"name": name})
    check_eq(m["name"], name, "metrics name")
    check_eq(m["sample"]["scope"], "machine", "machine-scope sample")
    counters = m["sample"]["counters"]
    check(isinstance(counters, dict) and len(counters) >= 1, "sample counters must not be empty")
    for key, value in counters.items():
        check(isinstance(value, str) and value.isdigit(), f"counter {key} must be an unsigned decimal string, got {value!r}")
    t = client.request("metrics.get", task)
    check_eq(t["runId"], m["runId"], "task belongs to the current run")
    check_eq(client.request("metrics.get", task)["sample"]["accountingId"], t["sample"]["accountingId"], "stable task identity")
    check_eq(t["sample"]["scope"], "task", "task-scope sample")
    check_eq(t["sample"]["taskId"], "task-1", "task sample taskId")
    client.request("metrics.get", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)

    check(int(counters["cpuTimeNs"]) > 1, "completed task must have consumed CPU time")
    limits = {"cpuTimeNs": "1"}
    client.request("budget.resume", {"name": name}, expect_error=MACHINE_CONFLICT)
    budget = client.request("budget.set", {"name": name, "limits": limits, "action": "pause"})
    check_eq(budget["name"], name, "budget name")
    check_eq(budget["scope"], "machine", "budget scope")
    check_eq(budget["limits"], limits, "budget limits")
    check_eq(budget["action"], "pause", "budget action")
    got = client.request("budget.get", {"name": name})
    check_eq(got["limits"], limits, "budget.get limits")
    wait_machine_state(client, name, "paused")
    client.request("budget.resume", {"name": name}, expect_error=MACHINE_CONFLICT)
    check_eq(client.request("budget.clear", {"name": name}), {"removed": True}, "budget.clear result")
    client.request("budget.get", {"name": name}, expect_error=MACHINE_NOT_FOUND)
    client.request("budget.clear", {"name": name}, expect_error=MACHINE_NOT_FOUND)
    check_eq(client.request("machine.get", {"name": name})["state"], "paused", "clear must not resume")
    check_eq(client.request("budget.resume", {"name": name}), {"resumed": True}, "explicit resume after clear")
    wait_machine_state(client, name, "running")
    tb = client.request(
        "budget.set", {"name": name, "taskId": "task-9", "limits": {"memoryBytes": "1048576"}, "action": "terminate"}
    )
    check_eq(tb["scope"], "task", "task budget scope")
    check_eq(tb["taskId"], "task-9", "task budget taskId")
    task_key = {"name": name, "taskId": "task-9"}
    check_eq(client.request("budget.clear", task_key), {"removed": True}, "remove prearmed task budget")
    client.request("budget.clear", task_key, expect_error=MACHINE_NOT_FOUND)
    client.request("budget.set", {"name": name, "limits": {}, "action": "pause"}, expect_error=-32602)
    client.request("budget.set", {"name": name, "limits": {"cpuTimeNs": "1"}, "action": "nope"}, expect_error=-32602)
    client.request("budget.set", {"name": name, "limits": {"cpuTimeNs": "0"}, "action": "pause"}, expect_error=-32602)


@test("replay_lifecycle", "replay")
def test_replay_lifecycle(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "replay.record")
    name = make_machine(ctx, client, "rep", arch="amd64", live=True, cpus=1, ramMiB=384)
    tag = ctx.name("rec")
    timeout = client.snapshot_timeout or client.timeout
    rec = client.request("replay.record", {"name": name, "tag": tag}, timeout=timeout)
    check_eq(rec["state"], "recording", "recording state")
    client.request("replay.record", {"name": name, "tag": tag}, expect_error=MACHINE_CONFLICT)
    client.request("replay.drop", {"name": name, "tag": tag}, expect_error=MACHINE_CONFLICT)
    check_eq(client.request("exec.run", {"name": name, "argv": ["/bin/true"]}), {"exit": 0}, "recorded execution")
    stopped = client.request("replay.stop", {"name": name, "tag": tag}, timeout=timeout)
    check_eq(stopped["state"], "ready", "recording must be ready after stop")
    listed = client.request("replay.list", {"name": name})["recordings"]
    check(any(r["tag"] == tag and r["state"] == "ready" for r in listed), "replay.list must include the recording")
    target = ctx.name("play")
    played = client.request("replay.start", {"name": name, "tag": tag, "target": target}, timeout=timeout)
    check_eq(played["name"], target, "replay target machine")
    client.request("replay.start", {"name": name, "tag": tag, "target": target}, expect_error=MACHINE_CONFLICT)
    client.request(
        "replay.start", {"name": name, "tag": ctx.name("missing"), "target": ctx.name("play2")},
        expect_error=MACHINE_NOT_FOUND,
    )
    wait_machine_state(client, target, "stopped", timeout=timeout)
    check_eq(client.request("replay.drop", {"name": name, "tag": tag}), {"removed": True}, "replay.drop result")
    client.request("replay.drop", {"name": name, "tag": tag}, expect_error=MACHINE_NOT_FOUND)
    client.request("replay.list", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)


@test("fs_workspace_projection", "fs")
def test_fs_workspace_projection(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "fs.mount")
    stopped = make_machine(ctx, client, "projstop")
    client.request("fs.mount", {"name": stopped, "path": "/workspace"}, expect_error=MACHINE_CONFLICT)
    name = make_machine(ctx, client, "proj", start=True)
    instance_id = client.request("machine.get", {"name": name})["instanceId"]
    mounted = client.request("fs.mount", {"name": name, "path": "/workspace"})
    check_eq(mounted["name"], name, "projection name")
    check_eq(mounted["instanceId"], instance_id, "projection instanceId")
    check_eq(mounted["path"], "/workspace", "projection guest path")
    check_eq(mounted["mounted"], True, "projection mounted")
    check(mounted["backend"] in ("projfs", "cloudfiles"), f"projection backend must be concrete: {mounted['backend']!r}")
    check(isinstance(mounted["hostPath"], str) and mounted["hostPath"], "projection hostPath")
    again = client.request("fs.mount", {"name": name, "path": "/workspace"})
    check_eq(again["path"], "/workspace", "an identical mount reconciles")
    client.request("fs.mount", {"name": name, "path": "/other"}, expect_error=MACHINE_CONFLICT)
    check_eq(client.request("fs.umount", {"name": name}), {"mounted": False}, "fs.umount result")
    check_eq(client.request("fs.umount", {"name": name}), {"mounted": False}, "umount when already unmounted is success")
    client.request("fs.mount", {"name": "zz-no-such", "path": "/workspace"}, expect_error=MACHINE_NOT_FOUND)
    client.request("fs.mount", {"name": name, "path": "relative"}, expect_error=-32602)


@test("session_lifecycle", "session")
def test_session_lifecycle(ctx: Ctx):
    client = ctx.connect()
    other = ctx.connect()
    require_method_caps(ctx, client, "session.open")
    stopped = make_machine(ctx, client, "sessstop")
    client.request("session.open", {"name": stopped}, expect_error=MACHINE_CONFLICT)
    name = make_machine(ctx, client, "sess", start=True)
    instance_id = client.request("machine.get", {"name": name})["instanceId"]
    opened = client.request("session.open", {"name": name})
    session_id = opened["sessionId"]
    check(isinstance(session_id, str) and session_id, "sessionId")
    check_eq(opened["instanceId"], instance_id, "session instanceId")
    check_eq(opened["persistentShell"], True, "persistent shell is the default")
    check_eq(client.request("session.status", {"name": name, "sessionId": session_id}), opened, "session.status")
    result, stdout, _ = run_with_streams(
        client, "session.run", {"name": name, "sessionId": session_id, "argv": ["/bin/echo", "session-run"]}, want_stdout=True
    )
    check_eq(result["exit"], 0, "session.run exit")
    check_eq(stdout, b"session-run\n", "session.run stdout")
    result, stdout, _ = run_with_streams(
        client, "session.exec", {"name": name, "sessionId": session_id, "command": "printf exec-ok"}, want_stdout=True
    )
    check_eq(result["exit"], 0, "session.exec exit")
    check_eq(stdout, b"exec-ok", "session.exec stdout")
    # a session lease is scoped to the opening control connection
    other.request("session.status", {"name": name, "sessionId": session_id}, expect_error=MACHINE_NOT_FOUND)
    other.request("session.run", {"name": name, "sessionId": session_id, "argv": ["/bin/true"]}, expect_error=MACHINE_NOT_FOUND)
    other.request("session.close", {"name": name, "sessionId": session_id}, expect_error=MACHINE_NOT_FOUND)
    check_eq(client.request("session.close", {"name": name, "sessionId": session_id}), {"closed": True}, "session.close result")
    client.request("session.status", {"name": name, "sessionId": session_id}, expect_error=MACHINE_NOT_FOUND)
    client.request("session.close", {"name": name, "sessionId": session_id}, expect_error=MACHINE_NOT_FOUND)
    client.request("session.run", {"name": name, "sessionId": "zz-no-such", "argv": ["/bin/true"]}, expect_error=MACHINE_NOT_FOUND)
    client.request("session.exec", {"name": name, "sessionId": "zz-no-such", "command": "printf x"}, expect_error=MACHINE_NOT_FOUND)
    client.request("session.open", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)


@test("shm_requires_grant", "shm")
def test_shm_requires_grant(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "shm.list")
    name = make_machine(ctx, client, "shm")
    check_eq(client.request("shm.list", {"name": name}), {"regions": []}, "shm.list without a grant is empty")
    client.request("shm.create", {"name": name, "region": "r1", "sizeBytes": 4096}, expect_error=(MACHINE_NOT_FOUND, MACHINE_UNSUPPORTED))
    client.request("shm.stat", {"name": name, "region": "r1"}, expect_error=(MACHINE_NOT_FOUND, MACHINE_UNSUPPORTED))
    client.request("shm.close", {"name": name, "region": "r1"}, expect_error=(MACHINE_NOT_FOUND, MACHINE_UNSUPPORTED))
    client.request("shm.create", {"name": name, "region": "bad region!", "sizeBytes": 4096}, expect_error=-32602)
    client.request("shm.create", {"name": name, "region": "r1", "sizeBytes": 0}, expect_error=-32602)
    client.request("shm.create", {"name": name, "region": "r1", "sizeBytes": 4194305}, expect_error=-32602)
    client.request("shm.list", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)
    if ctx.mode == "fake":
        # the fake models the granted path end-to-end; a real daemon only accepts host-authorized grants
        grant = {"kind": "sharedMemory", "grantRef": "0" * 31 + "1"}
        client.request("permissions.configure", {"name": name, "grants": [grant]})
        created = client.request("shm.create", {"name": name, "region": "r1", "sizeBytes": 4096})
        check_eq(created["region"], "r1", "shm region name")
        check_eq(created["sizeBytes"], 4096, "shm region size")
        check_eq(created["writable"], True, "shm writable default")
        check(int(created["generation"]) >= 1, "shm generation")
        client.request("shm.create", {"name": name, "region": "r1", "sizeBytes": 16}, expect_error=MACHINE_CONFLICT)
        stream_id, writer, writer_errors = upload_bytes(client, b"hello-shm")
        written = client.request(
            "shm.write", {"name": name, "region": "r1", "offsetBytes": 8, "lengthBytes": 9, "streamId": stream_id}
        )
        finish_writer(writer, writer_errors)
        check_eq(written["bytesWritten"], 9, "shm.write bytesWritten")
        check(int(written["generation"]) > int(created["generation"]), "shm generation advances on write")
        stream_id, box, errors, reader = open_download_reader(client)
        read = client.request(
            "shm.read", {"name": name, "region": "r1", "offsetBytes": 8, "lengthBytes": 9, "streamId": stream_id}
        )
        check_eq(read["bytesRead"], 9, "shm.read bytesRead")
        check_eq(finish_reader(reader, errors, box), b"hello-shm", "shm.read content")
        listed = client.request("shm.list", {"name": name})["regions"]
        check_eq([r["region"] for r in listed], ["r1"], "shm.list contents")
        check_eq(client.request("shm.close", {"name": name, "region": "r1"}), {"closed": True}, "shm.close result")
        client.request("shm.stat", {"name": name, "region": "r1"}, expect_error=MACHINE_NOT_FOUND)


@test("hostcommands_and_cli", "hostcommands")
def test_hostcommands_and_cli(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "hostCommands.list")
    name = make_machine(ctx, client, "hc")
    check_eq(client.request("hostCommands.list", {"name": name}), {"commands": []}, "no host command aliases by default")
    grant_ref = "0" * 31 + "1"
    stream_id, pipe_name = open_stream(client, "download")
    handle = connect_stream(pipe_name)
    time.sleep(0.05)
    kind, value = client.try_request("hostCommands.poll", {"name": name, "grantRef": grant_ref, "streamId": stream_id})
    if kind == "ok":
        check_eq(value, {"pending": False}, "poll with no pending callback must report pending=false")
        check_eq(read_all_stream(handle, 5.0), b"", "poll must complete the download stream even when not pending")
    else:
        check(
            value["code"] in (MACHINE_NOT_FOUND, MACHINE_UNSUPPORTED),
            f"poll without an authorized binding must be NotFound/Unsupported, got {value!r}",
        )
    handle.close()
    client.request("hostCommands.reply", {"name": name, "callId": "zz-no-such", "exit": 0}, expect_error=(MACHINE_NOT_FOUND, MACHINE_UNSUPPORTED))
    client.request("hostCommands.list", {"name": "zz-no-such"}, expect_error=MACHINE_NOT_FOUND)

    require_method_caps(ctx, client, "cli.invoke")
    out_id, out_pipe = open_stream(client, "download")
    out_handle = connect_stream(out_pipe)
    err_id, err_pipe = open_stream(client, "download")
    err_handle = connect_stream(err_pipe)
    time.sleep(0.05)
    kind, value = client.try_request(
        "cli.invoke", {"argv": ["version"], "cwd": "/workspace", "stdout": out_id, "stderr": err_id}
    )
    if kind == "ok":
        check_eq(value, {"exit": 0}, "cli.invoke version exit")
        check(isinstance(read_all_stream(out_handle, 5.0), bytes), "cli.invoke stdout stream must end with server EOF")
        check(isinstance(read_all_stream(err_handle, 5.0), bytes), "cli.invoke stderr stream must end with server EOF")
    else:
        check(
            value["code"] in (MACHINE_UNSUPPORTED, MACHINE_NOT_FOUND),
            f"cli.invoke version must succeed or be rejected as unsupported, got {value!r}",
        )
    out_handle.close()
    err_handle.close()
    client.request("cli.invoke", {"argv": [], "cwd": "/workspace", "stdout": "x", "stderr": "y"}, expect_error=-32602)
    client.request("cli.invoke", {"argv": ["Not-Allowed"], "cwd": "/workspace", "stdout": "x", "stderr": "y"}, expect_error=-32602)
    client.request("cli.invoke", {"argv": ["version"], "cwd": "relative", "stdout": "x", "stderr": "y"}, expect_error=-32602)


@test("mcp_open_bridge", "compat")
def test_mcp_open_bridge(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "mcp.open")
    name = make_machine(ctx, client, "mcp", start=True)
    in_id, writer, writer_errors = upload_bytes(client, b'{"jsonrpc":"2.0","id":1,"method":"initialize"}\n')
    out_id, out_pipe = open_stream(client, "download")
    out_handle = connect_stream(out_pipe)
    result = client.request("mcp.open", {"name": name, "stdin": in_id, "stdout": out_id}, timeout=30.0)
    finish_writer(writer, writer_errors)
    check(isinstance(result["exit"], int), "mcp.open must return an exit code")
    check(isinstance(read_all_stream(out_handle, 10.0), bytes), "mcp.open stdout stream must end with server EOF")
    out_handle.close()


@test("guest_fetch_loopback", "compat")
def test_guest_fetch_loopback(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "guest.fetch")
    name = make_machine(ctx, client, "gf", start=True)
    stopped = make_machine(ctx, client, "gfstop")
    client.request("guest.fetch", {"name": stopped, "port": 80, "path": "/"}, expect_error=MACHINE_CONFLICT)
    client.request("guest.fetch", {"name": name, "port": 0, "path": "/"}, expect_error=-32602)
    client.request("guest.fetch", {"name": name, "port": 80, "path": "no-slash"}, expect_error=-32602)
    client.request("guest.fetch", {"name": name, "port": 80, "path": "/", "method": "GET", "stdin": "x"}, expect_error=-32602)
    out_id, out_pipe = open_stream(client, "download")
    out_handle = connect_stream(out_pipe)
    time.sleep(0.05)
    kind, value = client.try_request("guest.fetch", {"name": name, "port": 80, "path": "/health", "stdout": out_id})
    if kind == "ok":
        check(100 <= value["status"] <= 599, f"guest.fetch status: {value['status']}")
        check(isinstance(value["statusText"], str), "guest.fetch statusText")
        check(isinstance(value["headers"], dict), "guest.fetch headers")
        body = read_all_stream(out_handle, 5.0)
        check_eq(value["bodyBytes"], len(body), "guest.fetch bodyBytes must equal the bytes on stdout")
    else:
        check(
            value["code"] in (MACHINE_NOT_FOUND, MACHINE_CONFLICT, MACHINE_UNSUPPORTED),
            f"guest.fetch to an unserved loopback port must be a declared error, got {value!r}",
        )
    out_handle.close()
    client.request("guest.fetch", {"name": "zz-no-such", "port": 80, "path": "/"}, expect_error=MACHINE_NOT_FOUND)


@test("docker_template_mark_ready", "docker")
def test_docker_template_mark_ready(ctx: Ctx):
    client = ctx.connect()
    require_method_caps(ctx, client, "docker.template.markReady")
    kind, value = client.try_request("docker.template.markReady", {"containerId": "0" * 64})
    check(
        kind == "error" and value["code"] in (MACHINE_NOT_FOUND, MACHINE_UNSUPPORTED),
        f"markReady on an unknown container must be NotFound/Unsupported, got {kind} {value!r}",
    )
    for malformed in ("", "zz-no-such-container", "a" * 63, "A" * 64, "1" * 65):
        client.request("docker.template.markReady", {"containerId": malformed}, expect_error=-32602)


# --- contract surface ------------------------------------------------------

@test("surface_invalid_params_all_methods", "surface")
def test_surface_invalid_params_all_methods(ctx: Ctx):
    for method in ctx.spec.methods.values():
        client = ctx.connect(initialize=(method.name != "initialize"))
        missing_caps = [c for c in ctx.spec.method_capabilities(method) if c not in client.capabilities]
        # empty params: required params missing -> -32602, otherwise success (or -32003 when a required capability is absent)
        kind, value = client.try_request(method.name, {})
        if method.required_params:
            check(kind == "error" and value["code"] == -32602, f"{method.name} {{}} must be Invalid params, got {kind} {value!r}")
        elif missing_caps:
            check(
                kind == "error" and value["code"] == MACHINE_UNSUPPORTED,
                f"{method.name} without {missing_caps} must be -32003, got {kind} {value!r}",
            )
        else:
            check(kind == "ok", f"{method.name} {{}} must succeed, got {value!r}")
        # unknown params are rejected by every closed params schema
        kind, value = client.try_request(method.name, {"__unknown_param__": 1})
        allowed = (-32602,) if not missing_caps else (-32602, MACHINE_UNSUPPORTED)
        check(
            kind == "error" and value["code"] in allowed,
            f"{method.name} with an unknown param must be Invalid params, got {kind} {value!r}",
        )
        client.close()


@test("surface_unknown_resource_all_methods", "surface")
def test_surface_unknown_resource_all_methods(ctx: Ctx):
    client = ctx.connect()
    unknown = "zz-no-such-" + str(os.getpid() % 1000)
    resource_keys = ("name", "streamId", "image", "ptyId", "shareId", "portId", "subscriptionId")
    probed = []
    for method in ctx.spec.methods.values():
        if method.name in ("initialize", "machine.create", "machine.list"):
            continue
        declared = {e["code"] for e in method.errors}
        if MACHINE_NOT_FOUND not in declared:
            continue
        params = sample_params(ctx.spec, method, ctx)
        if params is None or not any(key in params for key in resource_keys):
            continue
        for key in resource_keys:
            if key not in params:
                continue
            if key == "name":
                params[key] = unknown
            elif key == "image":
                params[key] = "zz-no-such-image"
            elif key == "subscriptionId":
                params[key] = "0" * 31 + "1"
            else:
                params[key] = "zz-no-such-" + key.lower()
        kind, value = client.try_request(method.name, params)
        missing_caps = [c for c in ctx.spec.method_capabilities(method) if c not in client.capabilities]
        if missing_caps:
            # the capability gate runs before resource lookup
            check(
                kind == "error" and value["code"] == MACHINE_UNSUPPORTED,
                f"{method.name} without {missing_caps} must be -32003 before resource lookup, got {kind} {value!r}",
            )
        else:
            check(
                kind == "error" and value["code"] == MACHINE_NOT_FOUND,
                f"{method.name} on an unknown resource must be NotFound, got {kind} {value!r}",
            )
        probed.append(method.name)
    check(len(probed) >= 20, f"expected to probe the resource methods, probed only {probed}")


@test("openrpc_notifications_declared", "surface")
def test_openrpc_notifications_declared(ctx: Ctx):
    names = [n["name"] for n in ctx.spec.notifications]
    check(len(names) == len(set(names)), "notification names must be unique")
    for entry in ctx.spec.notifications:
        check_eq(entry["direction"], "serverToClient", f"notification {entry['name']} direction")
        check(entry["params_schema"] is not None, f"notification {entry['name']} must declare a params schema")
    if names:
        check("events.item" in names, "events.item must be declared when notifications exist")
        entry = ctx.spec.notification("events.item")
        check(entry["params_schema"] is not None, "events.item params schema")
        check(entry["envelope_schema"] is not None, "events.item envelope schema")


@test("openrpc_transport_matches_wire", "surface")
def test_openrpc_transport_matches_wire(ctx: Ctx):
    spec = ctx.spec
    check_eq(spec.protocol_major, 1, "x-chrix-protocol-major")
    transport = spec.transport
    check_eq(transport.get("rpc"), "JSON-RPC 2.0", "transport.rpc")
    check_eq(transport.get("batch"), False, "transport.batch")
    check_eq(transport.get("params"), "by-name", "transport.params")
    check_eq(transport.get("initializeMethod"), "initialize", "transport.initializeMethod")
    envelopes = transport.get("envelopes") or {}
    for key in ("request", "success", "error"):
        check(key in envelopes, f"transport.envelopes.{key} must be declared")
        check(isinstance(spec.envelopes.get(key), dict), f"transport.envelopes.{key} must resolve to a schema")
    local = transport.get("localPipe") or {}
    check_eq(local.get("currentUserOnly"), True, "localPipe.currentUserOnly")
    check_eq(local.get("transmissionMode"), "byte", "localPipe.transmissionMode")
    check_eq(local.get("lengthPrefixBytes"), 4, "localPipe.lengthPrefixBytes")
    check_eq(local.get("lengthPrefixType"), "uint32", "localPipe.lengthPrefixType")
    check_eq(local.get("lengthPrefixByteOrder"), "littleEndian", "localPipe.lengthPrefixByteOrder")
    check_eq(str(local.get("encoding", "")).upper(), "UTF-8", "localPipe.encoding")
    check_eq(local.get("minFrameBytes"), 1, "localPipe.minFrameBytes")
    check_eq(local.get("maxFrameBytes"), pipewin.MAX_FRAME, "localPipe.maxFrameBytes")
    streams = transport.get("streams") or {}
    check_eq(streams.get("openMethod"), "stream.open", "streams.openMethod")
    check_eq(streams.get("closeMethod"), "stream.close", "streams.closeMethod")
    check_eq(streams.get("connectionBound"), True, "streams.connectionBound")
    check_eq(streams.get("singleUse"), True, "streams.singleUse")
    check_eq(streams.get("timeLimited"), True, "streams.timeLimited")
    check_eq(streams.get("connectBeforeOperation"), True, "streams.connectBeforeOperation")
    check_eq(streams.get("framing"), "raw", "streams.framing")
    check_eq(streams.get("uploadEofBy"), "client", "streams.uploadEofBy")
    check_eq(streams.get("downloadEofBy"), "server", "streams.downloadEofBy")
    check_eq(streams.get("pipeNameForm"), "bareName", "streams.pipeNameForm")
    error_codes = streams.get("errorCodes") or {}
    check_eq(error_codes.get("unknownExpiredConsumedOrForeign"), MACHINE_NOT_FOUND, "streams.errorCodes unknown/expired/consumed/foreign")
    check_eq(error_codes.get("notConnectedOrDuplicateReference"), MACHINE_CONFLICT, "streams.errorCodes not-connected/duplicate-reference")
    check_eq(error_codes.get("closeConnectedUnclaimed"), MACHINE_CONFLICT, "streams.errorCodes close-connected-unclaimed")
    check_eq(error_codes.get("wrongDirection"), -32602, "streams.errorCodes wrong-direction")
    pipe_schema = spec.find_schema("PipeName")
    if pipe_schema is not None:
        check(bool(spec.validate_instance("\\\\.\\pipe\\chrix-x", pipe_schema, "PipeName")), "PipeName schema must reject a Windows path prefix")
        check(bool(spec.validate_instance("a" * 257, pipe_schema, "PipeName")), "PipeName schema must reject names over 256 chars")
        check(not spec.validate_instance("chrix-stream-abc", pipe_schema, "PipeName"), "PipeName schema must accept a bare local pipe name")
    request_checks = transport.get("requestChecks") or []
    for step in ("requestEnvelope", "knownMethod", "handshake", "parameterSchema", "capabilities", "instancePrecondition", "resourceAndOperationChecks"):
        check(step in request_checks, f"transport.requestChecks must include {step}")
    check(
        request_checks.index("parameterSchema") < request_checks.index("capabilities") < request_checks.index("instancePrecondition") < request_checks.index("resourceAndOperationChecks"),
        f"transport.requestChecks order: {request_checks}",
    )
    for code in (-32700, -32600, -32601, -32602, -32603, -32001, -32002, -32003, -32004, -32005):
        check(code in spec.errors, f"error code {code} must be declared in components.errors")
    names = [m.name for m in spec.methods.values()]
    check_eq(len(names), len(set(names)), "method names must be unique")
    check("initialize" in spec.methods, "initialize method must exist")
    for name in ("machine.create", "machine.list", "machine.get", "machine.configure", "machine.start", "machine.stop", "machine.delete", "stream.open", "exec.run"):
        check(name in spec.methods, f"required method {name} missing from openrpc")
    for method in spec.methods.values():
        if method.name != "initialize":
            codes = {e["code"] for e in method.errors}
            check(MACHINE_NOT_INITIALIZED in codes, f"{method.name} must declare NotInitialized (-32001)")
        # x-chrix-stream-params must reference declared StreamId params with a valid direction
        stream_params = spec.stream_params(method)
        declared_params = {p.name: p for p in method.params}
        for field, direction in stream_params.items():
            check(field in declared_params, f"{method.name}: x-chrix-stream-params references undeclared param {field!r}")
            check(direction in ("upload", "download"), f"{method.name}: bad stream direction {direction!r} for {field}")
    # the documented capability vocabulary itself must be closed under requires
    closure = spec.capability_closure_errors(spec.capabilities)
    check(not closure, "x-chrix-capabilities closure violated: " + "; ".join(closure))
    # event kind -> capability mapping must only reference declared capabilities
    for kind, capability in spec.event_kind_capabilities.items():
        check(capability in spec.capabilities, f"x-chrix-event-kind-capabilities[{kind!r}] = {capability!r} is not a declared capability")


@test("openrpc_generator_in_sync", "surface")
def test_openrpc_generator_in_sync(ctx: Ctx):
    generator = ctx.spec.path.parent / "build_openrpc.py"
    if not generator.exists():
        raise Skip("no build_openrpc.py next to the contract file")
    proc = subprocess.run(
        [sys.executable, "-B", str(generator), "--check"],
        cwd=str(generator.parent),
        capture_output=True,
        text=True,
        timeout=60,
    )
    check_eq(proc.returncode, 0, f"openrpc.json is stale vs build_openrpc.py: {proc.stderr.strip() or proc.stdout.strip()}")


# --- capabilities ----------------------------------------------------------

@test("capability_declaration", "capability")
def test_capability_declaration(ctx: Ctx):
    client = ctx.connect()
    caps = client.capabilities
    check(isinstance(caps, list), "capabilities array")
    check(len(caps) == len(set(caps)), "capabilities must be unique")
    for cap in caps:
        check(isinstance(cap, str) and 1 <= len(cap) <= 128, f"bad capability name {cap!r}")
    closure = ctx.spec.capability_closure_errors(caps)
    check(not closure, "capability closure violated: " + "; ".join(closure))
    if ctx.expected_capabilities is not None:
        check_eq(sorted(caps), sorted(ctx.expected_capabilities), "advertised capabilities must equal the configured set")
    again = client.request("initialize", {"major": 1})
    check_eq(again["capabilities"], caps, "capabilities are fixed per connection")


def _condition_params(ctx: Ctx, client: Client, method, condition: dict):
    """Build schema-valid params that trigger one x-chrix-capability-conditions entry."""
    param, equals = condition["param"], condition["equals"]
    if method.name == "machine.create":
        params = {"name": ctx.name("cap"), param: equals}
    elif method.name == "machine.configure":
        machine = make_machine(ctx, client, "capcfg")
        params = {"name": machine, param: equals}
    elif method.name in ("snapshot.checkpoint", "snapshot.fork"):
        if has_capabilities(client, ("liveFork",)):
            machine = make_machine(ctx, client, "caplive", start=True, live=True)
        else:
            machine = make_machine(ctx, client, "capcold")
        params = {"name": machine, "tag": ctx.name("captag"), "kind": equals}
        if method.name == "snapshot.fork":
            params["target"] = ctx.name("captgt")
    elif method.name in ("image.list", "image.get"):
        params = {param: equals}
        if method.name == "image.get":
            params["image"] = "alpine"
    elif method.name == "docker.containers":
        params = {param: equals}
    else:
        params = sample_params(ctx.spec, method, ctx)
        if params is None:
            return None, None
        params[param] = equals
    if ctx.spec.validate_params(method, params):
        return None, None
    return params, params.get("name")


@test("capability_conditions", "capability")
def test_capability_conditions(ctx: Ctx):
    client = ctx.connect()
    caps = set(client.capabilities)
    evaluated = 0
    for method in ctx.spec.methods.values():
        method_requires = set(ctx.spec.method_capabilities(method))
        for condition in ctx.spec.capability_conditions(method):
            params, name = _condition_params(ctx, client, method, condition)
            if params is None:
                ctx.note(f"{method.name}: condition {condition} could not be sampled")
                continue
            evaluated += 1
            need = set(str(c) for c in condition["requires"]) | method_requires
            kind, value = client.try_request(method.name, params)
            if need <= caps:
                check(kind == "ok", f"{method.name} {condition['param']}={condition['equals']!r} must succeed when {sorted(need)} are declared; got {value!r}")
            else:
                check(
                    kind == "error" and value["code"] == MACHINE_UNSUPPORTED,
                    f"{method.name} {condition['param']}={condition['equals']!r} without {sorted(need - caps)} must be -32003, got {kind} {value!r}",
                )
                if method.name == "machine.create":
                    listed = {m["name"] for m in client.request("machine.list", {})["machines"]}
                    check(name not in listed, "rejected capability-gated create must not register the machine")
    check(evaluated >= 1, "openrpc declares no capability conditions to evaluate")


@test("capability_gating_methods", "capability")
def test_capability_gating_methods(ctx: Ctx):
    client = ctx.connect()
    caps = set(client.capabilities)
    checked = 0
    for method in ctx.spec.methods.values():
        required = ctx.spec.method_capabilities(method)
        if not required:
            continue
        params = sample_params(ctx.spec, method, ctx)
        if params is None:
            ctx.note(f"{method.name}: could not sample params for capability gating")
            continue
        checked += 1
        missing = [c for c in required if c not in caps]
        kind, value = client.try_request(method.name, params)
        if missing:
            check(
                kind == "error" and value["code"] == MACHINE_UNSUPPORTED,
                f"{method.name} without {missing} must be -32003, got {kind} {value!r}",
            )
        elif kind == "error":
            check(
                value["code"] not in (MACHINE_UNSUPPORTED, -32602),
                f"{method.name} with declared capabilities must not be unsupported or invalid-params: {value!r}",
            )
    check(checked >= 15, f"expected to probe gated methods, checked only {checked}")


# --------------------------------------------------------------------------
# fake server process management
# --------------------------------------------------------------------------

class FakeServer:
    def __init__(self, spec_path: Path, *, capabilities: str = "all", stream_ttl_ms: int | None = None):
        self.pipe = f"chrix-test-{os.getpid()}-{secrets.token_hex(5)}"
        self.log_path = Path(os.environ.get("TEMP", str(HERE))) / f"{self.pipe}.log"
        try:
            self.log_path.unlink()
        except OSError:
            pass
        args = [
            sys.executable,
            "-B",
            str(HERE / "fake_server.py"),
            "--pipe",
            self.pipe,
            "--openrpc",
            str(spec_path),
            "--capabilities",
            capabilities,
            "--log",
            str(self.log_path),
        ]
        if stream_ttl_ms is not None:
            args += ["--stream-ttl-ms", str(stream_ttl_ms)]
        self.proc = subprocess.Popen(args, cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.capabilities = capabilities
        self._wait_ready()

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError(f"fake_server exited early ({self.proc.returncode}): {err.decode('utf-8', 'replace')}")
            try:
                probe = pipewin.connect_pipe(self.pipe, 0.25)
            except (pipewin.PipeTimeout, pipewin.PipeError):
                time.sleep(0.05)
                continue
            probe.close()
            return
        self.stop()
        raise RuntimeError("fake_server did not start listening within 20s")

    def alive(self) -> bool:
        return self.proc.poll() is None

    def log_tail(self, lines: int = 12) -> str:
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return "\n".join(text.splitlines()[-lines:])

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="replace")
            violations = [line for line in text.splitlines() if "VIOLATION" in line]
            if violations:
                print("FAKE SCHEMA VIOLATION LOG:\n  " + "\n  ".join(violations[:10]), file=sys.stderr, flush=True)
            self.log_path.unlink()
        except OSError:
            pass


# --------------------------------------------------------------------------
# runner
# --------------------------------------------------------------------------

def run_test(entry, spec, pipe_name, mode, expected_capabilities=None, stream_ttl_ms=None, fake=None,
             cleanup_between_tests=False, snapshot_timeout=None):
    ctx = Ctx(spec, pipe_name, mode, expected_capabilities=expected_capabilities, stream_ttl_ms=stream_ttl_ms,
              snapshot_timeout=(snapshot_timeout if mode == "real" else None))
    if fake is not None:
        ctx.fake_alive = fake.alive  # type: ignore[attr-defined]
    started = time.monotonic()
    try:
        entry["fn"](ctx)
        status, detail = "pass", ""
    except Skip as exc:
        status, detail = "skip", str(exc)
    except TestFailure as exc:
        status, detail = "fail", str(exc)
    except Exception as exc:  # noqa: BLE001
        status, detail = "fail", f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=4)}"
    finally:
        ctx.close_all()
    # --cleanup-between-tests (isolated real daemon only): after every assertion of the
    # test completed and its connections were closed, stop and delete only the machines
    # this test created.  Cleanup failures are reported as independent errors.
    cleanup = None
    if cleanup_between_tests and mode == "real" and ctx.created_names:
        cleanup = cleanup_test_machines(spec, pipe_name, ctx.created_names, snapshot_timeout=ctx.snapshot_timeout)
    elapsed = time.monotonic() - started
    result = {
        "group": entry["group"],
        "name": entry["name"],
        "status": status,
        "detail": detail,
        "seconds": round(elapsed, 3),
        "notes": ctx.notes,
    }
    if cleanup is not None:
        result["cleanup"] = cleanup
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--openrpc", default=str(DEFAULT_OPENRPC), help="path to api/machine-v1/openrpc.json")
    parser.add_argument("--pipe", default=None, help="real server pipe name; 'default' means chrix-<current SID>. Omit for fake mode")
    parser.add_argument("--stream-ttl-ms", type=int, default=None, help="exercise the TTL expiry test with this TTL")
    parser.add_argument("--filter", default=None, help="only run tests whose name contains this substring")
    parser.add_argument("--json", action="store_true", help="emit the result summary as JSON")
    parser.add_argument(
        "--cleanup-between-tests",
        action="store_true",
        help="real mode only: after each test, stop and delete only the machines/snapshots that test created "
             "(fresh connection, isolated test daemon; never the default user pipe)",
    )
    parser.add_argument(
        "--snapshot-timeout",
        type=float,
        default=None,
        help="real mode only: explicit client read timeout in seconds for snapshot operations that write or move "
             "large disk images (snapshot.checkpoint/fork/restore/drop); omitted keeps the 10s client default",
    )
    args = parser.parse_args(argv)
    if args.cleanup_between_tests and (not args.pipe or args.pipe == "default"):
        parser.error("--cleanup-between-tests requires an explicit isolated --pipe name (never 'default')")
    if args.snapshot_timeout is not None and not (args.pipe and args.snapshot_timeout > 0):
        parser.error("--snapshot-timeout requires real mode (--pipe) and a positive number of seconds")

    spec = load_spec(args.openrpc)
    results = []
    targets = []  # (label, pipe, mode, expected_caps, ttl, fake, test_filter)

    selected = [t for t in TESTS if not args.filter or args.filter in t["name"]]
    fake_servers: list[FakeServer] = []

    try:
        if args.pipe:
            pipe_name = args.pipe
            if pipe_name == "default":
                pipe_name = f"chrix-{pipewin.current_user_sid()}"
            ttl = args.stream_ttl_ms
            targets.append(("real:" + pipe_name, pipe_name, "real", None, ttl, None, None))
        else:
            default_fake = FakeServer(Path(args.openrpc), capabilities="all")
            fake_servers.append(default_fake)
            targets.append(("fake:all", default_fake.pipe, "fake", spec.capabilities, None, default_fake, None))

            # capability degradation matrix (only capability tests)
            for cfg_name, cfg in (("reduced", "arch.arm64"), ("none", ""), ("events", "events")):
                fake = FakeServer(Path(args.openrpc), capabilities=cfg)
                fake_servers.append(fake)
                expected = [] if cfg == "" else [c.strip() for c in cfg.split(",") if c.strip()]
                targets.append((f"fake:{cfg_name}", fake.pipe, "fake", expected, None, fake, "capability"))

            # stream TTL expiry on a short-TTL fake
            ttl_fake = FakeServer(Path(args.openrpc), capabilities="all", stream_ttl_ms=400)
            fake_servers.append(ttl_fake)
            targets.append(("fake:ttl", ttl_fake.pipe, "fake", spec.capabilities, 400, ttl_fake, "stream_ttl_expiry"))

        for label, pipe_name, mode, expected_caps, ttl, fake, only in targets:
            for entry in selected:
                if only is not None:
                    if only == "capability":
                        if entry["group"] != "capability":
                            continue
                    elif only not in entry["name"]:
                        continue
                elif entry["name"] == "stream_ttl_expiry" and mode == "fake":
                    continue  # covered by the dedicated short-TTL fake target
                res = run_test(entry, spec, pipe_name, mode, expected_caps, ttl, fake,
                               cleanup_between_tests=args.cleanup_between_tests,
                               snapshot_timeout=args.snapshot_timeout)
                res["target"] = label
                results.append(res)
                if not args.json:
                    line = f"[{res['status'].upper():4}] {label} :: {res['group']}/{res['name']} ({res['seconds']}s)"
                    if res["detail"]:
                        line += f" — {res['detail'].splitlines()[0]}"
                    print(line, flush=True)
                    for note in res["notes"]:
                        print(f"         note: {note}", flush=True)
                    for err in (res.get("cleanup") or {}).get("errors", []):
                        print(f"         CLEANUP-FAIL: {err}", flush=True)
                    if res["status"] == "fail" and fake is not None:
                        tail = fake.log_tail()
                        if tail:
                            print("         fake log tail:\n           " + tail.replace("\n", "\n           "), flush=True)

        # fake-only meta checks: invalid capability closure must be rejected at startup
        if not args.pipe and (not args.filter or "capability_closure" in args.filter or args.filter is None):
            name = "fake_rejects_invalid_capability_closure"
            bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(HERE / "fake_server.py"),
                    "--pipe",
                    f"chrix-bad-{os.getpid()}-{secrets.token_hex(3)}",
                    "--openrpc",
                    args.openrpc,
                    "--capabilities",
                    "dockerEngine",  # requires liveFork, hostShares, portForward
                ],
                cwd=str(HERE),
                capture_output=True,
                text=True,
                timeout=30,
            )
            ok = bad.returncode != 0 and "closure" in (bad.stderr + bad.stdout)
            results.append(
                {
                    "target": "fake:all",
                    "group": "capability",
                    "name": name,
                    "status": "pass" if ok else "fail",
                    "detail": "" if ok else f"expected non-zero exit mentioning closure, got rc={bad.returncode}: {bad.stderr.strip()}",
                    "seconds": 0.0,
                    "notes": [],
                }
            )
            if not args.json:
                res = results[-1]
                print(f"[{res['status'].upper():4}] fake:all :: capability/{name} — {res['detail']}".rstrip(" —"), flush=True)
    finally:
        for fake in fake_servers:
            fake.stop()

    passed = sum(1 for r in results if r["status"] == "pass")
    failed = sum(1 for r in results if r["status"] == "fail")
    skipped = sum(1 for r in results if r["status"] == "skip")
    cleanup_failures = sum(1 for r in results if (r.get("cleanup") or {}).get("errors"))
    summary = {
        "openrpc": str(spec.path),
        "openrpcSha256": spec.sha256,
        "mode": "real" if args.pipe else "fake",
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "cleanupBetweenTests": bool(args.cleanup_between_tests),
        "cleanupFailures": cleanup_failures,
        "snapshotTimeout": args.snapshot_timeout,
        "results": results,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        suffix = f", {cleanup_failures} cleanup errors" if cleanup_failures else ""
        print(f"\n{passed} passed, {failed} failed, {skipped} skipped{suffix} (openrpc sha256 {spec.sha256[:16]}…, mode {summary['mode']})")
    return 1 if (failed or cleanup_failures) else 0


if __name__ == "__main__":
    raise SystemExit(main())
