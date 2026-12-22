#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared Machine API v1 Python SDK tests (fake and real targets).

Default (fake) mode spawns ``tests/machine-v1/fake_server.py`` on an isolated
pipe name and runs the whole SDK suite against it, plus reduced-capability
fakes (``none`` and ``events``) that prove client-side capability gating.
``--pipe NAME`` runs the same suite against a live chrix daemon pipe
(``default`` resolves ``chrix-<SID>`` plus the ``CHRIX_HOME`` suffix rule).
Tests whose capability is not declared by a real daemon are reported as
``skip`` with the missing capability; fake:all must never skip.

Examples:
  python -B -u tests/sdk/python_machine.py
  python -B -u tests/sdk/python_machine.py --pipe default
  python -B -u tests/sdk/python_machine.py --pipe chrix-test-1 --filter exec
  python -B -u tests/sdk/python_machine.py --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SDK = ROOT / "sdk" / "python"
FAKE = ROOT / "tests" / "machine-v1" / "fake_server.py"
OPENRPC = ROOT / "api" / "machine-v1" / "openrpc.json"
sys.path.insert(0, str(SDK))

import chrix  # noqa: E402
from chrix import (  # noqa: E402
    Cancelled,
    ChrixError,
    ChrixTimeout,
    ConflictError,
    ConnectionClosedError,
    InvalidParamsError,
    MachineClient,
    MethodNotFoundError,
    NotFoundError,
    NotInitializedError,
    NotSupportedError,
    ProtocolError,
    Runtime,
    UnsupportedError,
    VersionMismatchError,
)


# ---------------------------------------------------------------------------
# test framework
# ---------------------------------------------------------------------------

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


def expect_error(fn, error_types, code=None, message: str = ""):
    """Call fn(), require it to raise one of error_types (and code if given)."""
    try:
        result = fn()
    except error_types as exc:
        if code is not None and getattr(exc, "code", None) != code:
            raise TestFailure(
                f"{message or 'call'}: expected code {code}, got {getattr(exc, 'code', None)} ({exc!r})"
            ) from None
        return exc
    raise TestFailure(f"{message or 'call'}: expected {error_types}, got result {result!r}")


TESTS: list[dict] = []


def test(name: str, group: str = "general"):
    def decorate(fn):
        TESTS.append({"name": name, "group": group, "fn": fn})
        return fn

    return decorate


class Ctx:
    def __init__(self, pipe_name: str, mode: str, label: str, expected_caps=None):
        self.pipe_name = pipe_name
        self.mode = mode  # "fake" | "real"
        self.label = label
        self.expected_caps = expected_caps
        self._names = 0
        self.clients: list[MachineClient] = []
        self.runtimes: list[Runtime] = []
        self.machines: list[str] = []

    def name(self, prefix: str = "m") -> str:
        self._names += 1
        base = "".join(ch for ch in prefix.lower() if ch.isalnum() or ch == "-")
        if not base or not base[0].isalpha():
            base = "p" + base
        candidate = f"py{base[:16]}-{os.getpid() % 10000}-{self._names}"
        return candidate[:40]

    def track(self, name: str) -> str:
        if name not in self.machines:
            self.machines.append(name)
        return name

    def connect(self, initialize: bool = True) -> MachineClient:
        client = MachineClient.connect(
            self.pipe_name, timeout=120.0, connect_timeout=10.0, initialize=initialize
        )
        self.clients.append(client)
        return client

    def runtime(self) -> Runtime:
        rt = Runtime(pipe_name=self.pipe_name)
        self.runtimes.append(rt)
        return rt

    def make(self, client: MachineClient, prefix: str = "m", *, start: bool = False, **fields) -> str:
        name = self.track(self.name(prefix))
        record = client.machine_create(name, **fields)
        check_eq(record.get("name"), name, "machine.create name")
        if start:
            record = client.machine_start(name)
            check_eq(record.get("state"), "running", "machine.start state")
        return name

    def require(self, client: MachineClient, *caps: str) -> None:
        missing = [cap for cap in caps if not client.has_capability(cap)]
        if missing:
            raise Skip("missing capability: " + ", ".join(missing))

    def cleanup(self) -> None:
        if not self.machines:
            return
        try:
            client = MachineClient.connect(self.pipe_name, timeout=10.0, connect_timeout=5.0)
        except Exception:
            return
        try:
            for name in list(self.machines):
                try:
                    client.machine_stop(name)
                except ChrixError:
                    pass
                try:
                    client.machine_delete(name)
                except ChrixError:
                    pass
        finally:
            try:
                client.close()
            except Exception:
                pass
        self.machines.clear()

    def close_all(self) -> None:
        for rt in self.runtimes:
            try:
                rt.close()
            except Exception:
                pass
        self.runtimes.clear()
        for client in self.clients:
            try:
                client.close()
            except Exception:
                pass
        self.clients.clear()


def require_caps(ctx: Ctx, client: MachineClient, *caps: str) -> None:
    ctx.require(client, *caps)


# ---------------------------------------------------------------------------
# fake server helper
# ---------------------------------------------------------------------------

class FakeServer:
    def __init__(self, capabilities: str = "all", stream_ttl_ms: int | None = None):
        self.pipe = f"chrix-pysdk-{os.getpid()}-{secrets.token_hex(5)}"
        self._tmp = tempfile.TemporaryDirectory(prefix="chrix-pysdk-")
        self.log_path = Path(self._tmp.name) / f"{self.pipe}.log"
        args = [
            sys.executable,
            "-B",
            "-u",
            str(FAKE),
            "--pipe",
            self.pipe,
            "--openrpc",
            str(OPENRPC),
            "--capabilities",
            capabilities,
            "--log",
            str(self.log_path),
        ]
        if stream_ttl_ms is not None:
            args += ["--stream-ttl-ms", str(stream_ttl_ms)]
        self.proc = subprocess.Popen(
            args, cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        self.capabilities = capabilities
        self._wait_ready()

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"fake_server exited early ({self.proc.returncode})")
            try:
                probe = MachineClient.connect(self.pipe, timeout=2.0, connect_timeout=0.25)
            except (ChrixError, OSError):
                time.sleep(0.05)
                continue
            probe.close()
            return
        self.stop()
        raise RuntimeError("fake_server did not start listening within 20s")

    def log_tail(self, lines: int = 12) -> str:
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return "\n".join(text.splitlines()[-lines:])

    def violations(self) -> list[str]:
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        return [line for line in text.splitlines() if "VIOLATION" in line]

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        try:
            self._tmp.cleanup()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# helpers shared by tests
# ---------------------------------------------------------------------------

def start_reader(client: MachineClient):
    """Open a download stream, connect it and read it to EOF in a thread."""
    opened = client.open_stream("download")
    box = bytearray()
    errors: list[BaseException] = []

    def reader():
        try:
            while True:
                chunk = opened.stream.read_some(65536, 30.0)
                if not chunk:
                    break
                box.extend(chunk)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            opened.stream.close()

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    return opened.stream_id, box, errors, thread


def start_writer(client: MachineClient, data: bytes):
    """Open an upload stream, connect it and write data + client EOF in a thread."""
    opened = client.open_stream("upload")
    errors: list[BaseException] = []

    def writer():
        try:
            if data:
                opened.stream.write(data)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            opened.stream.close()

    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    return opened.stream_id, errors, thread


def finish(thread, errors, message: str, timeout: float = 20.0) -> None:
    thread.join(timeout)
    check(not thread.is_alive(), f"{message}: stream thread did not finish")
    if errors:
        raise TestFailure(f"{message}: stream thread failed: {errors[0]!r}")


def wait_until(predicate, timeout: float, message: str, interval: float = 0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise TestFailure(message)


def instance_id_of(client: MachineClient, name: str) -> str:
    return client.machine_get(name)["instanceId"]


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------

@test("pipe_name_resolution", "protocol")
def test_pipe_name_resolution(ctx: Ctx):
    check_eq(chrix.resolve_pipe_name("chrix-test-1"), "chrix-test-1", "bare explicit pipe name")
    check_eq(
        chrix.resolve_pipe_name("\\\\.\\pipe\\chrix-test-1"), "chrix-test-1", "full pipe path is normalized"
    )
    for bad in ("", "a\\b", "a/b", "x" * 300, "bad\x01name"):
        expect_error(lambda bad=bad: chrix.resolve_pipe_name(bad), ValueError, message=f"invalid pipe {bad!r}")
    saved_pipe = os.environ.get("CHRIX_PIPE")
    saved_home = os.environ.get("CHRIX_HOME")
    try:
        os.environ.pop("CHRIX_PIPE", None)
        os.environ["CHRIX_HOME"] = ""
        sid = chrix.current_user_sid()
        check(sid.startswith("S-1-"), f"current user SID: {sid!r}")
        check_eq(chrix.default_pipe_name(), f"chrix-{sid}", "default pipe uses the current user SID")
        os.environ["CHRIX_HOME"] = "C:\\Temp\\ChrixHome\\"
        digest = hashlib.sha256("C:\\TEMP\\CHRIXHOME".encode("utf-8")).hexdigest()[:16]
        check_eq(
            chrix.default_pipe_name(),
            f"chrix-{sid}-{digest}",
            "CHRIX_HOME suffix rule (absolute canonical root, trailing slash removed, uppercase UTF-8 SHA-256)",
        )
        os.environ["CHRIX_PIPE"] = "chrix-isolated"
        check_eq(chrix.default_pipe_name(), "chrix-isolated", "CHRIX_PIPE is used verbatim (no home suffix)")
        check_eq(
            chrix.resolve_pipe_name("chrix-explicit"),
            "chrix-explicit",
            "explicit pipe name wins over environment",
        )
        os.environ.pop("CHRIX_PIPE", None)
        check_eq(
            chrix.resolve_pipe_name(None, home="c:/temp/chrixhome"),
            f"chrix-{sid}-{digest}",
            "explicit home argument follows the same suffix rule",
        )
    finally:
        if saved_pipe is None:
            os.environ.pop("CHRIX_PIPE", None)
        else:
            os.environ["CHRIX_PIPE"] = saved_pipe
        if saved_home is None:
            os.environ.pop("CHRIX_HOME", None)
        else:
            os.environ["CHRIX_HOME"] = saved_home
    # Missing daemon: connect retries until the timeout, then fails cleanly.
    started = time.monotonic()
    expect_error(
        lambda: MachineClient.connect(f"chrix-missing-{os.getpid()}-{secrets.token_hex(4)}", timeout=1.0, connect_timeout=0.25),
        ChrixTimeout,
        message="connecting to a missing daemon pipe",
    )
    check(time.monotonic() - started < 5.0, "missing-pipe connect timeout must be bounded")


@test("handshake_and_errors", "protocol")
def test_handshake_and_errors(ctx: Ctx):
    client = ctx.connect()
    check_eq(client.major, 1, "negotiated major")
    check(isinstance(client.capabilities, frozenset), "capabilities must be a frozenset")
    check(client.initialized, "client must be initialized after connect")
    repeated = client.initialize()
    check_eq(repeated["major"], 1, "repeated initialize major")
    check_eq(frozenset(repeated["capabilities"]), client.capabilities, "repeated initialize returns the same capabilities")
    check_eq(client.call("initialize", {"major": 1})["major"], 1, "call('initialize') is accepted")

    uninit = MachineClient.connect(ctx.pipe_name, initialize=False, timeout=10.0, connect_timeout=5.0)
    ctx.clients.append(uninit)
    check(not uninit.initialized, "initialize=False must leave the connection uninitialized")
    expect_error(lambda: uninit.call("machine.list", {}), NotInitializedError, -32001, "call before initialize")
    expect_error(lambda: uninit.initialize(2), VersionMismatchError, -32002, "unsupported protocol major")
    check(not uninit.initialized, "failed initialize must not establish a session")
    result = uninit.initialize(1)
    check_eq(result["major"], 1, "initialize after a rejected major")
    check(uninit.initialized, "connection becomes initialized")

    expect_error(lambda: client.call("no.such.method", {}), MethodNotFoundError, -32601, "unknown method")
    expect_error(lambda: client.call("machine.create", {}), InvalidParamsError, -32602, "missing required params")
    expect_error(lambda: client.call("machine.create", {"name": "Bad Name!"}), InvalidParamsError, -32602, "invalid machine name")
    expect_error(lambda: client.call("machine.get", {"name": "zz-no-such-machine"}), NotFoundError, -32004, "unknown machine")
    expect_error(lambda: client.call("machine.list", ["not", "an", "object"]), ValueError, message="non-object params")
    expect_error(lambda: client.call("", {}), ValueError, message="empty method name")
    expect_error(lambda: client.call("machine.list", {"unexpected": 1}), InvalidParamsError, -32602, "unknown parameter")
    err = expect_error(lambda: client.call("machine.create", {"name": "zz-no-such-machine" * 4}), InvalidParamsError, -32602, "long invalid name")
    check(isinstance(err.code, int) and isinstance(err.message, str) and err.message, "RpcError exposes code/message")

    # Oversized outgoing frame is rejected locally before any byte reaches the pipe.
    huge = expect_error(
        lambda: client.call("machine.create", {"name": ctx.name("big"), "image": "a" * 300000}),
        ProtocolError,
        message="oversized outgoing frame",
    )
    check("262144" in str(huge), f"frame size error should mention the limit: {huge}")
    check(isinstance(client.machine_list(), dict), "connection stays usable after a local frame rejection")

    # Closed clients fail cleanly.
    other = ctx.connect()
    other.close()
    check(other.closed, "client reports closed")
    expect_error(lambda: other.call("machine.list", {}), ConnectionClosedError, message="call after close")
    other.close()  # idempotent


@test("machine_lifecycle", "machine")
def test_machine_lifecycle(ctx: Ctx):
    client = ctx.connect()
    name = ctx.track(ctx.name("life"))
    record = client.machine_create(name)
    check_eq(record["name"], name, "created name")
    check_eq(record["state"], "stopped", "new machine is stopped")
    check_eq(record["arch"], "amd64", "default arch")
    check(isinstance(record["cpus"], int) and record["cpus"] >= 1, f"cpus default: {record['cpus']!r}")
    check(isinstance(record["ramMiB"], int) and record["ramMiB"] >= 1, f"ramMiB default: {record['ramMiB']!r}")
    check(isinstance(record["image"], str) and record["image"], f"image default: {record['image']!r}")
    check_eq(record["live"], False, "default live")
    expect_error(lambda: client.exec_run(name, ["/bin/true"]), ConflictError, -32005, "exec.run on a stopped machine")
    iid = record["instanceId"]
    check(bool(re.fullmatch(r"[0-9a-f]{32}", iid)) and iid != "0" * 32, f"instanceId shape: {iid!r}")
    check_eq(client.machine_get(name), record, "machine.get returns the same record")
    listed = client.machine_list()["machines"]
    check(any(m["name"] == name and m["instanceId"] == iid for m in listed), "machine.list contains the machine")

    expect_error(lambda: client.machine_create(name), ConflictError, -32005, "duplicate create")
    configured = client.machine_configure(name, cpus=4, ram_mib=2048)
    check_eq((configured["cpus"], configured["ramMiB"], configured["instanceId"]), (4, 2048, iid), "configure updates")
    expect_error(lambda: client.machine_configure(name), InvalidParamsError, -32602, "configure with no fields")
    if client.has_capability("liveFork"):
        check_eq(client.machine_configure(name, live=True)["live"], True, "configure live=true")
        check_eq(client.machine_configure(name, live=False)["live"], False, "configure live=false")
    else:
        expect_error(lambda: client.machine_configure(name, live=True), UnsupportedError, -32003, "configure live without liveFork")

    started = client.machine_start(name)
    check_eq((started["state"], started["instanceId"]), ("running", iid), "start keeps instanceId")
    check_eq(client.machine_start(name)["state"], "running", "start is idempotent")
    expect_error(lambda: client.machine_configure(name, cpus=1), ConflictError, -32005, "configure running machine")
    expect_error(lambda: client.machine_delete(name), ConflictError, -32005, "delete running machine")
    stopped = client.machine_stop(name)
    check_eq((stopped["state"], stopped["instanceId"]), ("stopped", iid), "stop keeps instanceId")
    check_eq(client.machine_stop(name)["state"], "stopped", "stop is idempotent")

    wrong = "0" * 31 + "1"
    check(wrong != iid, "test bug: wrong id must differ")
    check_eq(client.machine_get(name, expected_id=iid)["instanceId"], iid, "expectedId match")
    expect_error(lambda: client.machine_get(name, expected_id=wrong), ConflictError, -32005, "expectedId mismatch on get")
    expect_error(lambda: client.machine_start(name, expected_id=wrong), ConflictError, -32005, "expectedId mismatch on start")
    expect_error(lambda: client.machine_get("zz-no-such", expected_id=wrong), NotFoundError, -32004, "expectedId on unknown machine")

    check_eq(client.machine_delete(name, expected_id=iid), {"deleted": True}, "delete stopped machine")
    expect_error(lambda: client.machine_get(name), NotFoundError, -32004, "deleted machine is gone")
    check(not any(m["name"] == name for m in client.machine_list()["machines"]), "deleted machine leaves the list")
    recreated = client.machine_create(name)
    check(recreated["instanceId"] != iid, "recreated machine gets a new instanceId")
    client.machine_delete(name)

    if client.has_capability("arch.arm64"):
        arm = ctx.track(ctx.name("arm"))
        rec = client.machine_create(arm, arch="arm64")
        check_eq(rec["arch"], "arm64", "arm64 machine arch")
        client.machine_delete(arm)
    else:
        expect_error(
            lambda: client.machine_create(ctx.name("arm"), arch="arm64"),
            UnsupportedError,
            -32003,
            "arm64 without arch.arm64 capability",
        )
    if client.has_capability("liveFork"):
        live = ctx.track(ctx.name("live"))
        rec = client.machine_create(live, live=True)
        check_eq(rec["live"], True, "live machine flag")
        client.machine_delete(live)
    else:
        expect_error(
            lambda: client.machine_create(ctx.name("live"), live=True),
            UnsupportedError,
            -32003,
            "live machine without liveFork capability",
        )


@test("dual_connection_concurrency", "protocol")
def test_dual_connection_concurrency(ctx: Ctx):
    a = ctx.connect()
    b = ctx.connect()
    name = ctx.make(a, "dual")
    rec = a.machine_get(name)
    check_eq(b.machine_get(name), rec, "second connection sees the same machine record")
    b.machine_configure(name, cpus=3)
    check_eq(a.machine_get(name)["cpus"], 3, "configure on one connection is visible on the other")

    reservation = a.call("stream.open", {"direction": "upload"})
    stream_id = reservation["streamId"]
    expect_error(
        lambda: b.stream_close(stream_id), NotFoundError, -32004, "stream reservation is bound to its connection"
    )
    check_eq(a.stream_close(stream_id), {"closed": True}, "owning connection can close the reservation")

    errors: list[BaseException] = []

    def worker(index: int):
        try:
            for _ in range(5):
                listed = a.machine_list()["machines"]
                check(any(m["name"] == name for m in listed), "concurrent machine.list result")
                got = a.machine_get(name)
                check_eq(got["instanceId"], rec["instanceId"], "concurrent machine.get result")
                check_eq(b.machine_get(name)["instanceId"], rec["instanceId"], "concurrent second connection get")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30.0)
        check(not thread.is_alive(), "concurrent client thread did not finish")
    if errors:
        raise TestFailure(f"concurrent calls failed: {errors[0]!r}")
    b.close()
    check_eq(a.machine_get(name)["instanceId"], rec["instanceId"], "remaining connection still works")


@test("stream_lifecycle", "stream")
def test_stream_lifecycle(ctx: Ctx):
    client = ctx.connect()
    name = ctx.make(client, "strm", start=True)

    # Unconnected reservation: operation -> conflict, close works until consumed.
    reservation = client.call("stream.open", {"direction": "download"})
    stream_id = reservation["streamId"]
    pipe_name = reservation["pipeName"]
    check(isinstance(stream_id, str) and stream_id, "streamId")
    check(isinstance(pipe_name, str) and pipe_name and "\\" not in pipe_name and "/" not in pipe_name, "bare pipeName")
    expect_error(
        lambda: client.call("exec.run", {"name": name, "argv": ["/bin/true"], "stdout": stream_id}),
        ConflictError,
        -32005,
        "operation with an unconnected stream",
    )
    check_eq(client.stream_close(stream_id), {"closed": True}, "close unconnected reservation")
    expect_error(lambda: client.stream_close(stream_id), NotFoundError, -32004, "double stream.close")

    # Connected reservation cannot be released with stream.close.
    opened = client.open_stream("upload")
    time.sleep(0.15)
    expect_error(
        lambda: client.stream_close(opened.stream_id), ConflictError, -32005, "stream.close on a connected stream"
    )
    opened.stream.close()

    # Wrong direction.
    upload = client.open_stream("upload")
    expect_error(
        lambda: client.call("exec.run", {"name": name, "argv": ["/bin/true"], "stdout": upload.stream_id}),
        InvalidParamsError,
        -32602,
        "download parameter given an upload stream",
    )
    upload.stream.close()

    # Duplicate reference in one operation.
    download = client.open_stream("download")
    expect_error(
        lambda: client.call(
            "exec.run",
            {"name": name, "argv": ["/bin/echo", "x"], "stdout": download.stream_id, "stderr": download.stream_id},
        ),
        ConflictError,
        -32005,
        "duplicate stream reference",
    )
    download.stream.close()

    # Single use: the stream id is consumed by the operation.
    stream_id, box, errors, thread = start_reader(client)
    result = client.call("exec.run", {"name": name, "argv": ["/bin/echo", "single"], "stdout": stream_id})
    check_eq(result, {"exit": 0}, "exec.run with a raw download stream")
    finish(thread, errors, "single-use download")
    check_eq(bytes(box), b"single\n", "download bytes")
    expect_error(
        lambda: client.call("exec.run", {"name": name, "argv": ["/bin/true"], "stdout": stream_id}),
        NotFoundError,
        -32004,
        "reused stream id",
    )


@test("exec_streams", "exec")
def test_exec_streams(ctx: Ctx):
    client = ctx.connect()
    name = ctx.make(client, "exec", start=True)

    code, out, err = client.exec_run(name, ["/bin/echo", "hello"], capture_stdout=True)
    check_eq((code, out, err), (0, b"hello\n", b""), "echo stdout")
    code, out, err = client.exec_run(name, ["/bin/sh", "-c", "printf out; printf err >&2"], capture_stdout=True, capture_stderr=True)
    check_eq((code, out, err), (0, b"out", b"err"), "separate stdout/stderr streams")
    code, out, err = client.exec_run(name, ["/bin/cat"], stdin=b"abc", capture_stdout=True)
    check_eq((code, out), (0, b"abc"), "stdin upload -> cat -> stdout")
    code, out, err = client.exec_run(name, ["/bin/cat"], stdin=b"", capture_stdout=True)
    check_eq((code, out), (0, b""), "empty stdin still sends client EOF")
    code, out, err = client.exec_run(name, ["/bin/cat"], stdin=b"triple", capture_stdout=True, capture_stderr=True)
    check_eq((code, out, err), (0, b"triple", b""), "three streams in one call")
    check_eq(client.exec_run(name, ["/bin/true"])[0], 0, "true exit")
    check_eq(client.exec_run(name, ["/bin/false"])[0], 1, "false exit")
    check_eq(client.exec_run(name, ["/bin/sh", "-c", "exit 7"])[0], 7, "sh exit 7")
    code, out, err = client.exec_run(name, ["/bin/sh", "-c", "pwd"], cwd="/tmp", capture_stdout=True)
    check_eq((code, out), (0, b"/tmp\n"), "cwd")
    started = time.monotonic()
    code = client.exec_run(name, ["/bin/sleep", "5"], timeout_ms=250, timeout=15)[0]
    check_eq(code, 124, "timeoutMs exit code 124")
    check(time.monotonic() - started < 5.0, "timeoutMs must bound the execution")

    # 1 MiB binary roundtrip over raw pipes (four times the JSON frame limit).
    data = bytes((i * 37 + (i >> 8) * 11) & 0xFF for i in range(1 << 20))
    code, out, err = client.exec_run(name, ["/bin/cat"], stdin=data, capture_stdout=True, capture_stderr=True, timeout=60.0)
    check_eq((code, len(out), err), (0, len(data), b""), "1 MiB binary roundtrip")
    check_eq(out, data, "1 MiB binary bytes")

    expect_error(lambda: client.exec_run(name, "not-a-list"), ValueError, message="argv must be a sequence")
    expect_error(lambda: client.exec_run(name, []), ValueError, message="argv must be nonempty")

    if client.has_capability("execAsync"):
        # exec.spawn with explicit streams, then wait/signal.
        stdin_id, writer_errors, writer = start_writer(client, b"spawned\n")
        stdout_id, out_box, reader_errors, reader = start_reader(client)
        exec_id = "py-spawn-" + secrets.token_hex(4)
        result = client.call(
            "exec.spawn",
            {"name": name, "argv": ["/bin/cat"], "executionId": exec_id, "stdin": stdin_id, "stdout": stdout_id},
        )
        check_eq(result, {"executionId": exec_id}, "exec.spawn honors explicit executionId")
        finish(writer, writer_errors, "spawn stdin")
        check_eq(client.exec_wait(name, exec_id, timeout_ms=10000), {"exit": 0}, "spawn wait")
        finish(reader, reader_errors, "spawn stdout")
        check_eq(bytes(out_box), b"spawned\n", "spawn stdout bytes")
        check_eq(client.exec_wait(name, exec_id), {"exit": 0}, "wait after completion keeps the exit code")

        sleep_id = "py-sig-" + secrets.token_hex(4)
        check_eq(client.exec_spawn(name, ["/bin/sleep", "30"], execution_id=sleep_id), {"executionId": sleep_id}, "spawn sleep")
        expect_error(lambda: client.exec_wait(name, sleep_id, timeout_ms=50), ConflictError, -32005, "wait timeout")
        check_eq(client.exec_signal(name, sleep_id, 9), {"sent": True}, "signal 9")
        check_eq(client.exec_wait(name, sleep_id, timeout_ms=10000), {"exit": 137}, "SIGKILL exit is 128+9")
        check_eq(client.exec_cancel(name, sleep_id), {"cancelled": False}, "cancel after completion")
        expect_error(lambda: client.exec_wait(name, "zz-no-such-exec"), NotFoundError, -32004, "wait unknown")
        expect_error(lambda: client.exec_signal(name, "zz-no-such-exec", 9), NotFoundError, -32004, "signal unknown")
        expect_error(lambda: client.exec_cancel(name, "zz-no-such-exec"), NotFoundError, -32004, "cancel unknown")
        expect_error(lambda: client.exec_spawn("zz-no-such", ["/bin/true"]), NotFoundError, -32004, "spawn unknown machine")

        # Duplicate active executionId.
        dup_id = "py-dup-" + secrets.token_hex(4)
        client.exec_spawn(name, ["/bin/sleep", "30"], execution_id=dup_id)
        try:
            expect_error(
                lambda: client.call("exec.run", {"name": name, "argv": ["/bin/sleep", "30"], "executionId": dup_id}),
                ConflictError,
                -32005,
                "duplicate active executionId",
            )
        finally:
            client.exec_cancel(name, dup_id)
            client.exec_wait(name, dup_id, timeout_ms=10000)
    else:
        raise Skip("missing capability: execAsync")

    # Cross-connection exec.cancel of a running exec.run (contract cancel pattern).
    canceller = ctx.connect()
    cancel_id = "py-cancel-" + secrets.token_hex(4)
    box: dict = {}

    def run_sleep():
        try:
            box["result"] = client.exec_run(name, ["/bin/sleep", "30"], execution_id=cancel_id, timeout=30.0)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    worker = threading.Thread(target=run_sleep, daemon=True)
    worker.start()

    def cancel_probe():
        try:
            return canceller.exec_cancel(name, cancel_id)
        except NotFoundError:
            return None

    ack = wait_until(lambda: cancel_probe() or None, 8.0, "exec.cancel never observed the running execution")
    check_eq(ack, {"cancelled": True}, "exec.cancel of a running execution")
    worker.join(10.0)
    check(not worker.is_alive(), "cancelled exec.run did not return")
    check("error" not in box, f"exec.run failed after cancel: {box.get('error')!r}")
    check(128 < box["result"][0] <= 255, f"signal termination must be 128+signal, got {box['result'][0]}")
    check_eq(canceller.exec_cancel(name, cancel_id), {"cancelled": False}, "cancel after completion")

    # Environment compatibility validation + cancellation semantics.
    rt = ctx.runtime()
    env = rt.create(ctx.track(ctx.name("execenv")))
    with env.start():
        check_eq(env.execute("printf hello; exit 7"), (7, "hello"), "Environment.execute")
        check_eq(env.run("/bin/cat", [], stdin=b"xyz"), (0, b"xyz", b""), "Environment.run")
        expect_error(lambda: env.execute("x", timeout=0), ValueError, message="execute timeout 0")
        expect_error(lambda: env.execute("x", timeout=121), ValueError, message="execute timeout 121")
        expect_error(lambda: env.run("relative"), ValueError, message="relative guest path")
        expect_error(lambda: env.run("/bin/true", "arg"), ValueError, message="args must be a sequence")
        expect_error(lambda: env.run("/bin/true", timeout=0), ValueError, message="run timeout 0")
        expect_error(lambda: env.run("/bin/true", stdin="text"), ValueError, message="run stdin must be bytes")
        expect_error(lambda: env.run("/bin/true", abi="mips"), ValueError, message="unknown abi")
        expect_error(lambda: env.run("/bin/true", abi="amd64"), NotSupportedError, message="non-native abi")
        cancel = threading.Event()
        timer = threading.Timer(0.3, cancel.set)
        timer.start()
        try:
            expect_error(lambda: env.execute("sleep 30", cancel=cancel), Cancelled, message="cancelled execute")
        finally:
            timer.join()
        check_eq(env.execute("printf alive"), (0, "alive"), "channel remains usable after cancellation")
        # An early cancel may race ahead of the daemon registering the executionId;
        # the SDK retries exec.cancel on -32004 while the waiting call is pending.
        early = threading.Event()
        timer = threading.Timer(0.02, early.set)
        timer.start()
        started = time.monotonic()
        try:
            expect_error(lambda: env.execute("sleep 30", cancel=early), Cancelled, message="early cancelled execute")
        finally:
            timer.join()
        check(time.monotonic() - started < 15.0, "early cancel must not wait for the full command")
        check_eq(env.execute("printf after-early"), (0, "after-early"), "channel usable after early cancel")


@test("pty_terminal", "pty")
def test_pty_terminal(ctx: Ctx):
    client = ctx.connect()
    require_caps(ctx, client, "pty")
    name = ctx.make(client, "pty", start=True)
    rt = ctx.runtime()
    env = rt.environment(name)

    with env.terminal(80, 24, argv=["/bin/cat"]) as term:
        check(isinstance(term.pty_id, str) and term.pty_id, "ptyId")
        check(isinstance(term.execution_id, str) and term.execution_id, "pty executionId")
        accepted, _out, _code = term.exchange(b"hello\n")
        check_eq(accepted, 6, "accepted input bytes")
        check_eq(term.resize(120, 40), {"cols": 120, "rows": 40}, "pty.resize result")
        term.close_stdin()
        collected = bytearray()
        code = None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            _a, chunk, code = term.exchange(b"", wait=0.2)
            collected.extend(chunk)
            if code is not None:
                break
        check_eq(code, 0, "pty process exit")
        check(b"hello" in bytes(collected), f"pty output should contain hello: {bytes(collected)!r}")
    expect_error(lambda: term.exchange(b""), ValueError, message="exchange after close")
    term.close()  # idempotent

    expect_error(lambda: client.pty_resize(name, "zz-no-such-pty", 80, 24), NotFoundError, -32004, "unknown pty resize")
    expect_error(lambda: client.pty_close(name, "zz-no-such-pty"), NotFoundError, -32004, "unknown pty close")
    expect_error(lambda: client.pty_resize(name, "zz-no-such-pty", 0, 24), InvalidParamsError, -32602, "invalid geometry")

    stopped = ctx.make(client, "ptystop")
    expect_error(lambda: client.pty_open(stopped, 80, 24), ConflictError, -32005, "pty.open on a stopped machine")


@test("fs_ops", "fs")
def test_fs_ops(ctx: Ctx):
    client = ctx.connect()
    require_caps(ctx, client, "guestFs")
    name = ctx.make(client, "fs", start=True)
    check_eq(client.fs_stat(name, "/")["kind"], "directory", "fs.stat /")
    expect_error(lambda: client.fs_stat(name, "/zz-no-such"), NotFoundError, -32004, "fs.stat unknown")
    expect_error(lambda: client.fs_stat(name, "relative"), InvalidParamsError, -32602, "fs.stat relative path")

    written = client.fs_write(name, "/tmp/a.bin", b"hello", overwrite=False)
    check_eq(written, {"bytesWritten": 5}, "fs.write result")
    check_eq(client.fs_read(name, "/tmp/a.bin"), b"hello", "fs.read roundtrip")
    check_eq(client.fs_read(name, "/tmp/a.bin", offset_bytes=1, length_bytes=3), b"ell", "fs.read offset window")
    check_eq(client.fs_stat(name, "/tmp/a.bin")["sizeBytes"], 5, "fs.stat size")
    expect_error(lambda: client.fs_write(name, "/tmp/a.bin", b"no", overwrite=False), ConflictError, -32005, "no overwrite")
    check_eq(client.fs_write(name, "/tmp/a.bin", b"HELLO!", overwrite=True), {"bytesWritten": 6}, "overwrite")
    check_eq(client.fs_read(name, "/tmp/a.bin"), b"HELLO!", "overwritten bytes")
    expect_error(
        lambda: client.fs_write(name, "/tmp/a.bin", b"abc", overwrite=True, expected_bytes=4),
        ConflictError,
        -32005,
        "expectedBytes mismatch",
    )
    check_eq(client.fs_read(name, "/tmp/a.bin"), b"HELLO!", "mismatched write must not replace the file")
    expect_error(lambda: client.fs_read(name, "/zz-no-such"), NotFoundError, -32004, "fs.read unknown")
    expect_error(lambda: client.fs_read(name, "relative"), InvalidParamsError, -32602, "fs.read relative path")

    for index in range(3):
        client.fs_write(name, f"/tmp/l{index}", b"x", overwrite=True)
    seen: list[str] = []
    cursor = None
    for _ in range(50):
        listing = client.fs_list(name, "/tmp", cursor=cursor, limit=1)
        check(len(listing["entries"]) <= 1, "fs.list honors limit")
        for entry in listing["entries"]:
            seen.append(entry["path"])
        cursor = listing.get("cursor")
        if not cursor:
            break
    check_eq(len(seen), len(set(seen)), "fs.list pagination must not duplicate entries")
    check("/tmp/a.bin" in seen and "/tmp/l0" in seen, f"fs.list entries: {seen!r}")
    expect_error(lambda: client.fs_list(name, "/tmp", limit=0), InvalidParamsError, -32602, "fs.list limit 0")

    big = bytes((i * 31 + (i >> 8) * 7) & 0xFF for i in range(1 << 20))
    check_eq(client.fs_write(name, "/tmp/big.bin", big, overwrite=True), {"bytesWritten": len(big)}, "1 MiB write")
    check_eq(client.fs_read(name, "/tmp/big.bin"), big, "1 MiB read")
    check_eq(client.fs_stat(name, "/tmp/big.bin")["sizeBytes"], len(big), "1 MiB stat")

    rt = ctx.runtime()
    env = rt.environment(name)
    env.create_file("/tmp/compat.bin", b"compat-data")
    check_eq(env.read_file("/tmp/compat.bin"), b"compat-data", "Environment read_file")
    expect_error(lambda: env.create_file("/tmp/compat.bin", b"again"), ConflictError, -32005, "create_file no overwrite")
    expect_error(lambda: env.create_file("relative", b"x"), ValueError, message="create_file relative path")
    expect_error(lambda: env.create_file("/tmp/x", b"x" * 65537), ValueError, message="create_file 64 KiB limit")
    expect_error(lambda: env.read_file("relative"), ValueError, message="read_file relative path")
    check_eq(env.fs_read("/tmp/compat.bin"), b"compat-data", "Environment.fs_read")


@test("snapshots", "snapshot")
def test_snapshots(ctx: Ctx):
    client = ctx.connect()
    require_caps(ctx, client, "snapshots")
    name = ctx.make(client, "snap")
    snap = client.snapshot_checkpoint(name, "s1")
    check_eq(snap["name"], name, "snapshot name")
    check_eq(snap["tag"], "s1", "snapshot tag")
    check_eq(snap["kind"], "cold", "cold default for a stopped machine")
    check(isinstance(snap["createdAt"], str) and snap["createdAt"], "snapshot timestamp")
    expect_error(lambda: client.snapshot_checkpoint(name, "s1"), ConflictError, -32005, "duplicate tag")
    client.snapshot_checkpoint(name, "s2")
    listed = client.snapshot_list(name)
    check({s["tag"] for s in listed["snapshots"]} == {"s1", "s2"}, "snapshot.list contents")
    expect_error(lambda: client.snapshot_list(name, expected_id="0" * 31 + "1"), ConflictError, -32005, "snapshot expectedId")
    expect_error(lambda: client.snapshot_list("zz-no-such"), NotFoundError, -32004, "snapshot.list unknown machine")

    fork_target = ctx.track(ctx.name("fork"))
    child = client.snapshot_fork(name, fork_target, tag="f1")
    check_eq(child["name"], fork_target, "fork target name")
    check_eq(child["state"], "stopped", "cold fork child is stopped")
    check(child["instanceId"] != client.machine_get(name)["instanceId"], "fork child gets a new instanceId")
    expect_error(lambda: client.snapshot_fork(name, fork_target), ConflictError, -32005, "fork target exists")
    tree = client.snapshot_tree(name)
    nodes = {node["name"]: node for node in tree["nodes"]}
    check(fork_target in nodes and nodes[fork_target].get("parent") == name, f"snapshot.tree parent link: {tree!r}")
    check_eq(nodes[fork_target].get("tag"), "f1", "snapshot.tree tag link")

    restore_target = ctx.track(ctx.name("rest"))
    restored = client.snapshot_restore(name, "s1", restore_target)
    check_eq(restored["name"], restore_target, "restore target name")
    check(restored["instanceId"] not in (child["instanceId"], client.machine_get(name)["instanceId"]), "restore new instanceId")
    expect_error(lambda: client.snapshot_restore(name, "zz-no-such", ctx.name("rest2")), NotFoundError, -32004, "restore unknown tag")
    check_eq(client.snapshot_drop(name, "s1"), {"removed": True}, "snapshot.drop")
    expect_error(lambda: client.snapshot_drop(name, "s1"), NotFoundError, -32004, "drop unknown tag")

    if client.has_capability("liveFork"):
        expect_error(
            lambda: client.snapshot_checkpoint(name, "live0", kind="live"),
            UnsupportedError,
            -32003,
            "live checkpoint of a non-live machine",
        )
        live = ctx.make(client, "live", start=True, live=True)
        live_snap = client.snapshot_checkpoint(live, "lv1", kind="live")
        check_eq(live_snap["kind"], "live", "live checkpoint kind")
    else:
        expect_error(
            lambda: client.snapshot_checkpoint(name, "live0", kind="live"),
            UnsupportedError,
            -32003,
            "live checkpoint without liveFork",
        )


@test("events_notifications", "events")
def test_events_notifications(ctx: Ctx):
    client = ctx.connect()
    require_caps(ctx, client, "events")
    name = ctx.make(client, "evt")
    seen_generic: list[tuple[str, dict]] = []
    lock = threading.Lock()

    def handler(method: str, params: dict):
        with lock:
            seen_generic.append((method, params))

    client.add_notification_handler(handler)
    check_eq(
        client.events_query(name=name, kinds=["machine.started"], limit=1)["items"],
        [],
        "no machine.started events before the first transition",
    )
    initial = client.events_query(name=name, limit=1)
    head0 = initial["head"]
    check(isinstance(head0["epoch"], str) and len(head0["epoch"]) == 32, "cursor epoch")
    check(isinstance(head0["seq"], str) and head0["seq"].isdigit(), "cursor seq is a decimal string")

    lifecycle = ["machine.started", "machine.stopped"]
    sub = client.subscribe_events(name=name, kinds=lifecycle)
    check(bool(re.fullmatch(r"[0-9a-f]{32}", sub.subscription_id)), f"subscriptionId shape: {sub.subscription_id!r}")
    check_eq(sub.head["epoch"], head0["epoch"], "subscription head epoch")

    client.machine_start(name)
    item = sub.get(timeout=5.0)
    check(isinstance(item, dict), "events.item item")
    check_eq(item["kind"], "machine.started", "machine.started notification")
    check_eq(item["name"], name, "event name")
    check(bool(re.fullmatch(r"[0-9a-f]{32}", item["runId"])), f"runId shape: {item['runId']!r}")
    check(isinstance(item["cursor"]["seq"], str) and item["cursor"]["seq"].isdigit(), "item cursor seq string")
    check(int(item["cursor"]["seq"]) > int(sub.head["seq"]), "event cursor advances past head")
    check_eq(item["data"], {}, "machine.started data")

    def generic_seen():
        with lock:
            return any(
                method == "events.item" and params.get("subscriptionId") == sub.subscription_id
                for method, params in seen_generic
            )

    wait_until(generic_seen, 3.0, "generic notification handler did not see events.item")

    other = ctx.connect()
    other_seen: list[tuple[str, dict]] = []
    other.add_notification_handler(lambda m, p: other_seen.append((m, p)))
    client.machine_stop(name)
    stopped_item = sub.get(timeout=5.0)
    check_eq(stopped_item["kind"], "machine.stopped", "machine.stopped notification")
    time.sleep(0.2)
    check_eq(other_seen, [], "events must stay on the subscribed connection")

    query = client.events_query(name=name, kinds=["machine.started"], after=head0, limit=1)
    check_eq([i["kind"] for i in query["items"]], ["machine.started"], "events.query after cursor")
    check_eq(query["next"]["epoch"], head0["epoch"], "events.query next epoch")
    check(isinstance(query["hasMore"], bool), "events.query hasMore")
    check_eq(query["head"]["epoch"], head0["epoch"], "events.query head")

    # Backfill after a cursor: notifications follow the response in order.
    backfill = client.subscribe_events(name=name, kinds=lifecycle, after=head0)
    kinds = []
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and "machine.stopped" not in kinds:
        entry = backfill.get(timeout=2.0)
        check(entry is not None, "backfill subscription closed unexpectedly")
        kinds.append(entry["kind"])
    check_eq(kinds, lifecycle, "after-cursor backfill order")
    backfill.unsubscribe()

    # Pagination with limit=1 covers the retained range without duplicates.
    collected: list[tuple[str, str]] = []
    cursor = head0
    for _ in range(int(stopped_item["cursor"]["seq"]) - int(head0["seq"]) + 1):
        page = client.events_query(name=name, after=cursor, limit=1)
        for entry in page["items"]:
            collected.append((entry["kind"], entry["cursor"]["seq"]))
        cursor = page["next"]
        if not page["hasMore"]:
            break
    check_eq([k for k, _ in collected if k in lifecycle], lifecycle, "unfiltered pagination includes both transitions once")
    check_eq(cursor, stopped_item["cursor"], "unfiltered pagination ends at stopped")
    check_eq(len(collected), len(set(collected)), "pagination must not duplicate events")

    expect_error(lambda: client.events_query(after={"epoch": head0["epoch"], "seq": "01"}), InvalidParamsError, -32602, "leading-zero cursor")
    expect_error(lambda: client.events_query(limit=0), InvalidParamsError, -32602, "limit 0")
    gap = client.events_query(after={"epoch": "0" * 32, "seq": "1"}, limit=1)
    check_eq(gap["items"][0]["kind"], "stream.gap", "old epoch produces stream.gap")
    check_eq(gap["items"][0]["data"].get("reason"), "epochChanged", "old epoch gap reason")

    check_eq(sub.unsubscribe(), {}, "events.unsubscribe")
    check(sub.get(timeout=0.2) is None, "closed subscription yields None")
    client.machine_start(name)
    time.sleep(0.3)
    check_eq(sub.get(timeout=0.1) if not sub.closed else None, None, "unsubscribed queue is closed")

    # Per-connection subscription limit (4) and release.
    subs = [client.subscribe_events(name=name) for _ in range(4)]
    expect_error(lambda: client.subscribe_events(name=name), ConflictError, -32005, "fifth subscription")
    for extra in subs:
        extra.unsubscribe()
    replacement = client.subscribe_events(name=name)
    replacement.unsubscribe()

    if client.has_capability("kernelEvents"):
        configured = client.events_configure(name, True, write_prefixes=["/tmp"], retention_seconds=60)
        check_eq(
            (configured["name"], configured["enabled"], configured["writePrefixes"], configured["retentionSeconds"]),
            (name, True, ["/tmp"], 60),
            "events.configure result",
        )
        kept = client.events_configure(name, False)
        check_eq((kept["writePrefixes"], kept["retentionSeconds"]), (["/tmp"], 60), "events.configure keeps omitted fields")
        expect_error(
            lambda: client.events_configure(name, True, expected_id="0" * 31 + "1"),
            ConflictError,
            -32005,
            "events.configure expectedId guard",
        )
        expect_error(lambda: client.call("events.configure", {"name": name}), InvalidParamsError, -32602, "missing enabled")
    else:
        expect_error(
            lambda: client.events_configure(name, True), UnsupportedError, -32003, "events.configure without kernelEvents"
        )


@test("sessions", "session")
def test_sessions(ctx: Ctx):
    client = ctx.connect()
    require_caps(ctx, client, "execSessions")
    stopped = ctx.make(client, "sessstop")
    expect_error(lambda: client.session_open(stopped), ConflictError, -32005, "session.open on a stopped machine")
    expect_error(lambda: client.session_open("zz-no-such"), NotFoundError, -32004, "session.open unknown machine")
    name = ctx.make(client, "sess", start=True)
    iid = instance_id_of(client, name)
    rt = ctx.runtime()
    env = rt.environment(name)
    other = ctx.connect()

    with env.open_session() as session:
        check(isinstance(session.session_id, str) and session.session_id, "sessionId")
        status = session.status()
        check_eq(status["sessionId"], session.session_id, "session.status id")
        check_eq(status["instanceId"], iid, "session.status instanceId")
        check_eq(status["persistentShell"], True, "persistent shell default")
        check_eq(session.exec("printf hi"), (0, "hi"), "session.exec")
        check_eq(session.run("/bin/echo", ["sess-run"]), (0, b"sess-run\n", b""), "session.run")
        check_eq(session.run("/bin/cat", [], stdin=b"sin"), (0, b"sin", b""), "session.run with stdin")

        # Raw protocol cancellation: exec.cancel promises that the waiting call
        # still receives the final exit after output is finalized (the same rule
        # session.run inherits from exec.run), not an RPC error.
        def raw_cancel_case(method, extra, exec_prefix):
            opened = client.session_open(name, persistent_shell=True, expected_id=iid)
            sid = opened["sessionId"]
            exec_id = f"{exec_prefix}-{secrets.token_hex(4)}"
            params = {
                "name": name,
                "sessionId": sid,
                "timeoutMs": 60000,
                "executionId": exec_id,
                "expectedId": iid,
            }
            params.update(extra)
            box: dict = {}

            def invoke():
                try:
                    box["result"] = client.call(method, params, timeout=30.0)
                except BaseException as exc:  # noqa: BLE001
                    box["error"] = exc

            worker = threading.Thread(target=invoke, daemon=True)
            worker.start()
            canceller = ctx.connect()

            def probe():
                try:
                    return canceller.exec_cancel(name, exec_id, expected_id=iid)
                except NotFoundError:
                    return None

            ack = wait_until(
                lambda: probe() or None, 8.0, f"{method} exec.cancel never observed the running execution"
            )
            check_eq(ack, {"cancelled": True}, f"{method} exec.cancel acknowledgement")
            worker.join(15.0)
            check(not worker.is_alive(), f"cancelled {method} did not return")
            if "error" in box:
                raise TestFailure(
                    f"cancelled {method} must settle with the final exit result, got {box['error']!r}"
                )
            result = box["result"]
            check(
                isinstance(result, dict) and isinstance(result.get("elapsedMs"), int),
                f"{method} cancel result: {result!r}",
            )
            exit_code = result.get("exit")
            check(
                isinstance(exit_code, int) and 128 < exit_code <= 255,
                f"cancelled {method} must exit 128+signal, got {exit_code!r}",
            )
            check_eq(
                canceller.exec_cancel(name, exec_id, expected_id=iid),
                {"cancelled": False},
                f"{method} cancel after completion",
            )
            try:
                client.session_close(name, sid, expected_id=iid)
            except NotFoundError:
                pass

        raw_cancel_case("session.exec", {"command": "sleep 30"}, "py-rawsess")
        raw_cancel_case("session.run", {"argv": ["/bin/sleep", "30"], "cwd": "/"}, "py-rawrun")

        cancel = threading.Event()
        timer = threading.Timer(0.3, cancel.set)
        timer.start()
        try:
            expect_error(lambda: session.exec("sleep 30", timeout=60, cancel=cancel), Cancelled, message="cancelled session.exec")
        finally:
            timer.join()
        check_eq(session.exec("printf alive"), (0, "alive"), "session remains usable after cancel")

        cancel_run = threading.Event()
        timer = threading.Timer(0.3, cancel_run.set)
        timer.start()
        try:
            expect_error(
                lambda: session.run("/bin/sleep", ["30"], timeout=60, cancel=cancel_run),
                Cancelled,
                message="cancelled session.run",
            )
        finally:
            timer.join()
        check_eq(session.exec("printf alive-run"), (0, "alive-run"), "session remains usable after run cancel")
        expect_error(
            lambda: other.session_status(name, session.session_id), NotFoundError, -32004, "session lease is connection-bound"
        )
        expect_error(
            lambda: other.session_close(name, session.session_id), NotFoundError, -32004, "foreign session.close"
        )
    expect_error(lambda: client.session_status(name, session.session_id), NotFoundError, -32004, "closed session")
    expect_error(lambda: client.session_close(name, session.session_id), NotFoundError, -32004, "double session.close")
    expect_error(lambda: client.session_status(name, "zz-no-such"), NotFoundError, -32004, "unknown session status")


@test("guest_fetch_and_compat", "compat")
def test_guest_fetch_and_compat(ctx: Ctx):
    client = ctx.connect()
    name = ctx.make(client, "gf", start=True)
    stopped = ctx.make(client, "gfstop")
    rt = ctx.runtime()
    env = rt.environment(name)

    if client.has_capability("guestFetch"):
        expect_error(lambda: client.guest_fetch(stopped, 18080, "/"), ConflictError, -32005, "fetch on a stopped machine")
        expect_error(lambda: client.call("guest.fetch", {"name": name, "port": 0, "path": "/"}), InvalidParamsError, -32602, "invalid fetch port")
        expect_error(lambda: client.call("guest.fetch", {"name": name, "port": 80, "path": "no-slash"}), InvalidParamsError, -32602, "invalid fetch path")
        expect_error(lambda: client.guest_fetch("zz-no-such", 80, "/"), NotFoundError, -32004, "fetch unknown machine")
        expect_error(lambda: env.fetch(80, "/", method="GET", body=b"x"), ValueError, message="GET with body")
        try:
            response = env.fetch(18080, "/health")
        except (NotFoundError, ConflictError, UnsupportedError) as exc:
            if ctx.mode == "fake":
                raise TestFailure(f"fake guest.fetch /health failed: {exc!r}") from None
            # A real daemon talking to an unserved guest loopback port is a declared error.
        else:
            check_eq(response["status"], 200, "fetch /health status")
            check_eq(response["statusText"], "OK", "fetch statusText")
            check(isinstance(response["headers"], dict), "fetch headers")
            check_eq(response["body"], b'{"ok":true}', "fetch body bytes")
            check_eq(response["text"], '{"ok":true}', "fetch text")
            check_eq(response["body"], response["text"].encode("utf-8"), "fetch body/text agree")
            post = env.fetch(18080, "/health", method="POST", body=b"abc")
            check_eq(post["status"], 200, "fetch POST status")
            missing = env.fetch(18080, "/nope")
            check_eq(missing["status"], 404, "fetch 404 status")
            check_eq(missing["body"], b"not found", "fetch 404 body")
    else:
        raise Skip("missing capability: guestFetch")

    if client.has_capability("cliCompat"):
        try:
            code, out, err = client.cli_invoke(["version"], "/")
        except (UnsupportedError, NotFoundError):
            if ctx.mode == "fake":
                raise
            code, out, err = 0, b"", b""
        else:
            if ctx.mode == "fake":
                check_eq((code, out, err), (0, b"chrix 1.0.0\n", b""), "cli.invoke version")
        expect_error(lambda: client.cli_invoke(["Not-Allowed"], "/"), InvalidParamsError, -32602, "invalid CLI selector")
        if ctx.mode == "fake":
            expect_error(lambda: client.cli_invoke(["rm"], "/"), UnsupportedError, -32003, "disallowed CLI selector")
        else:
            try:
                client.cli_invoke(["rm"], "/")
            except (UnsupportedError, NotFoundError, InvalidParamsError):
                pass
            else:
                raise TestFailure("disallowed CLI selector must be rejected")
    else:
        expect_error(lambda: client.cli_invoke(["version"], "/"), UnsupportedError, -32003, "cli.invoke without cliCompat")

    if client.has_capability("mcpCompat"):
        exit_code, out = client.mcp_open(name=None, stdin=b'{"jsonrpc":"2.0","id":1,"method":"initialize"}\n', timeout=30.0)
        check(isinstance(exit_code, int), "mcp.open exit code")
        check(isinstance(out, bytes), "mcp.open stdout bytes")
        if ctx.mode == "fake":
            check_eq((exit_code, out), (0, b""), "fake mcp.open")
        exit2, out2 = client.mcp_open(
            name=name, stdin=b'{"jsonrpc":"2.0","id":1,"method":"initialize"}\n', timeout=30.0
        )
        check(isinstance(exit2, int) and isinstance(out2, bytes), "mcp.open with machine name")
    else:
        expect_error(lambda: client.mcp_open(), UnsupportedError, -32003, "mcp.open without mcpCompat")


@test("shm", "shm")
def test_shm(ctx: Ctx):
    client = ctx.connect()
    require_caps(ctx, client, "shm")
    name = ctx.make(client, "shm")
    rt = ctx.runtime()
    env = rt.environment(name)
    check_eq(client.shm_list(name), {"regions": []}, "shm.list without grants is empty")
    expect_error(
        lambda: client.shm_create(name, "r1", 1024), (NotFoundError, UnsupportedError), None, "shm without grant"
    )
    expect_error(lambda: client.shm_create(name, "bad region!", 1024), InvalidParamsError, -32602, "bad region name")
    expect_error(lambda: client.shm_create(name, "r1", 0), InvalidParamsError, -32602, "zero region size")
    expect_error(lambda: client.shm_list("zz-no-such"), NotFoundError, -32004, "shm.list unknown machine")

    if ctx.mode == "fake":
        grants = [
            {"kind": "sharedMemory", "grantRef": "0" * 31 + "1"},
            {"kind": "hostCommands", "grantRef": "0" * 31 + "2"},
        ]
        configured = client.permissions_configure(name, grants)
        check_eq(configured["grants"], grants, "permissions.configure")
        created = client.shm_create(name, "r1", 1024)
        check_eq((created["region"], created["sizeBytes"], created["writable"]), ("r1", 1024, True), "shm.create")
        check(int(created["generation"]) >= 1, "shm generation")
        expect_error(lambda: client.shm_create(name, "r1", 16), ConflictError, -32005, "duplicate shm region")
        written = client.shm_write(name, "r1", 8, b"hello-shm")
        check_eq(written["bytesWritten"], 9, "shm.write bytesWritten")
        check(int(written["generation"]) > int(created["generation"]), "shm generation advances")
        check_eq(client.shm_read(name, "r1", 8, 9), b"hello-shm", "shm.read bytes")
        check_eq(client.shm_stat(name, "r1")["sizeBytes"], 1024, "shm.stat")
        check_eq([r["region"] for r in client.shm_list(name)["regions"]], ["r1"], "shm.list contents")
        # Too-short upload must not modify the region.
        opened = client.open_stream("upload")
        opened.stream.write(b"short")
        opened.stream.close()
        expect_error(
            lambda: client.call(
                "shm.write",
                {"name": name, "region": "r1", "offsetBytes": 0, "lengthBytes": 20, "streamId": opened.stream_id},
            ),
            ConflictError,
            -32005,
            "shm.write length mismatch",
        )
        check_eq(client.shm_read(name, "r1", 8, 9), b"hello-shm", "mismatched shm write must not modify the region")
        # env.shm compatibility client.
        check_eq(env.shm.stat("r1")["region"], "r1", "env.shm.stat")
        env.shm.write("r1", 0, b"XYZ")
        check_eq(env.shm.read("r1", 0, 3), b"XYZ", "env.shm read/write")
        env.shm.create("r2", 64)
        check_eq(env.shm.close("r2"), {"closed": True}, "env.shm.close")
        check_eq(env.shm.close("r1"), {"closed": True}, "env.shm.close r1")
        expect_error(lambda: client.shm_stat(name, "r1"), NotFoundError, -32004, "shm.stat after close")
    else:
        # A real daemon only accepts host-authorized grants; the protocol
        # surface above is still exercised without creating regions.
        pass


@test("host_commands", "shm")
def test_host_commands(ctx: Ctx):
    client = ctx.connect()
    require_caps(ctx, client, "hostCommands")
    name = ctx.make(client, "hc")
    check_eq(client.host_commands_list(name), {"commands": []}, "hostCommands.list default")
    expect_error(lambda: client.host_commands_list("zz-no-such"), NotFoundError, -32004, "hostCommands.list unknown")
    expect_error(
        lambda: client.host_commands_poll(name, "f" * 32),
        (NotFoundError, UnsupportedError),
        None,
        "poll without an authorized binding",
    )
    expect_error(
        lambda: client.host_commands_reply(name, "zz-no-such", 0),
        (NotFoundError, UnsupportedError),
        None,
        "reply unknown callId",
    )
    if ctx.mode == "fake":
        client.permissions_configure(name, [{"kind": "hostCommands", "grantRef": "0" * 31 + "2"}])
        result, data = client.host_commands_poll(name, "0" * 31 + "2")
        check_eq(result, {"pending": False}, "poll with no pending callback")
        check_eq(data, b"", "poll closes the download stream")


@test("runtime_compat", "compat")
def test_runtime_compat(ctx: Ctx):
    rt = ctx.runtime()
    name = ctx.track(ctx.name("rt"))
    env = rt.create(name)
    check_eq(env.name, name, "Runtime.create returns an Environment handle")
    listed = rt.list_environments()
    check(any(m["name"] == name and m["state"] == "stopped" for m in listed), "Runtime.list_environments")
    payload = bytes(range(256))
    with env.start() as handle:
        check(handle is env, "start returns self for context-manager use")
        check_eq(rt.get_machine(name)["state"], "running", "machine is running after start")
        check_eq(env.execute("printf hello; exit 7"), (7, "hello"), "execute exit/text")
        check_eq(env.execute("printf alive"), (0, "alive"), "execute second call")
        check_eq(env.run("/bin/cat", [], stdin=b"b\na\n"), (0, b"b\na\n", b""), "run stdin/stdout")
        check_eq(env.run("/bin/echo", ["hi"]), (0, b"hi\n", b""), "run argv")
        env.create_file("/tmp/compat.bin", payload)
        check_eq(env.read_file("/tmp/compat.bin"), payload, "create_file/read_file")
        expect_error(lambda: env.create_file("/tmp/compat.bin", b"again"), ChrixError, message="create_file refuses overwrite")
        rec = env.machine()
        check_eq(rec["state"], "running", "Environment.machine record")
    check_eq(rt.get_machine(name)["state"], "stopped", "leaving start() context stops the machine")
    with env.start():
        check_eq(env.read_file("/tmp/compat.bin"), payload, "files persist across stop/start")

    # connect() attaches and never stops the machine on close.
    env.start()
    try:
        with rt.connect(name) as attached:
            check_eq(attached.execute("printf attached"), (0, "attached"), "Runtime.connect execute")
        check_eq(rt.get_machine(name)["state"], "running", "connect() close leaves the machine running")
    finally:
        env.stop()
    check_eq(rt.get_machine(name)["state"], "stopped", "Environment.stop")

    # A stale handle must not operate a recreated machine with the same name.
    old_instance = env.instance_id
    env.delete()
    expect_error(lambda: rt.get_machine(name), NotFoundError, -32004, "deleted machine")
    fresh = rt.create(name)
    check(fresh.instance_id != old_instance, "recreated machine has a new instanceId")
    expect_error(lambda: env.execute("printf stale"), ConflictError, -32005, "stale Environment handle")
    fresh.delete()
    expect_error(lambda: rt.connect("zz-no-such-machine"), NotFoundError, -32004, "connect unknown machine")

    # Legacy CLI/bundle surfaces fail clearly instead of spawning chrix.exe.
    for call in (
        lambda: rt.cli("list"),
        lambda: rt.popen(["list"]),
        lambda: rt.host_info(),
        lambda: rt.recommend_resources(),
        lambda: rt.kernel_status(name),
        lambda: rt.audit_elf("x"),
        lambda: rt.rollback(name, "x"),
        lambda: rt.branch_list(name),
    ):
        expect_error(call, NotSupportedError, message="legacy Runtime method")
    expect_error(lambda: env.host_capabilities(), NotSupportedError, message="legacy Environment method")
    expect_error(lambda: env.revoke("x"), NotSupportedError, message="legacy Environment.revoke")
    expect_error(lambda: env.branch_mcp("status"), NotSupportedError, message="legacy branch_mcp")
    expect_error(lambda: env.start(host_commands={"x": lambda c: "y"}), NotSupportedError, message="host_commands callbacks")

    # Runtime.discover keeps its signature but connects to the daemon pipe.
    discovered = Runtime.discover(pipe_name=ctx.pipe_name)
    try:
        check(isinstance(discovered.list_environments(), list), "Runtime.discover lists machines")
    finally:
        discovered.close()

    # One-call open_vm creates and starts; its handle owns the runtime connection.
    vm_name = ctx.track(ctx.name("ovm"))
    vm = chrix.open_vm(name=vm_name, pipe_name=ctx.pipe_name, ram=256, arch="amd64", profile="lightweight")
    with vm:
        check_eq(vm.execute("printf vm-ok"), (0, "vm-ok"), "open_vm execute")
    check_eq(rt.get_machine(vm_name)["state"], "stopped", "open_vm close stops the machine")
    expect_error(
        lambda: chrix.open_vm(name=ctx.name("ovm2"), pipe_name=ctx.pipe_name, host_commands={"x": lambda c: ""}),
        NotSupportedError,
        message="open_vm host_commands callbacks",
    )

    # Runtime connection lifecycle.
    rt2 = Runtime(pipe_name=ctx.pipe_name)
    rt2.close()
    expect_error(lambda: rt2.client, ChrixError, message="client after Runtime.close")
    rt2.close()


@test("capability_checks", "capability")
def test_capability_checks(ctx: Ctx):
    client = ctx.connect()
    caps = client.capabilities
    if ctx.expected_caps is not None:
        check_eq(caps, frozenset(ctx.expected_caps), "handshake capabilities")
    else:
        check(isinstance(caps, frozenset), "capabilities type")
        check(all(isinstance(cap, str) and cap for cap in caps), "capability names")
        closure = {
            "pty": ("execAsync",),
            "shm": ("hostPermissions",),
            "hostCommands": ("hostPermissions",),
            "liveFork": ("snapshots",),
            "dockerEngine": ("liveFork", "hostShares", "portForward"),
            "dockerIsolated": ("liveFork", "hostShares", "portForward"),
            "kernelEvents": ("events",),
            "resourceBudgets": ("events",),
            "replay": ("liveFork",),
        }
        for cap, requires in closure.items():
            if cap in caps:
                for required in requires:
                    check(required in caps, f"capability {cap} requires {required} in the handshake")

    checks = [
        ("exec.spawn", {"name": "zz-x", "argv": ["/bin/true"]}, "execAsync"),
        ("pty.open", {"name": "zz-x", "cols": 80, "rows": 24, "stdin": "s", "stdout": "t"}, "pty"),
        ("fs.stat", {"name": "zz-x", "path": "/"}, "guestFs"),
        ("snapshot.list", {"name": "zz-x"}, "snapshots"),
        ("share.list", {"name": "zz-x"}, "hostShares"),
        ("port.list", {"name": "zz-x"}, "portForward"),
        ("permissions.get", {"name": "zz-x"}, "hostPermissions"),
        ("fs.mount", {"name": "zz-x", "path": "/w"}, "workspaceProjection"),
        ("guest.fetch", {"name": "zz-x", "port": 1, "path": "/"}, "guestFetch"),
        ("shm.list", {"name": "zz-x"}, "shm"),
        ("hostCommands.list", {"name": "zz-x"}, "hostCommands"),
        ("session.open", {"name": "zz-x"}, "execSessions"),
        ("cli.invoke", {"argv": ["version"], "cwd": "/", "stdout": "o", "stderr": "e"}, "cliCompat"),
        ("mcp.open", {"stdin": "i", "stdout": "o"}, "mcpCompat"),
        ("image.list", {}, "imageCatalog"),
        ("wayland.status", {"name": "zz-x"}, "wayland"),
        ("events.subscribe", {}, "events"),
        ("events.configure", {"name": "zz-x", "enabled": True}, "kernelEvents"),
        ("metrics.get", {"name": "zz-x"}, "resourceBudgets"),
        ("replay.list", {"name": "zz-x"}, "replay"),
        ("docker.template.markReady", {"containerId": "c"}, "dockerIsolated"),
    ]
    for method, params, cap in checks:
        if cap not in caps:
            exc = expect_error(lambda m=method, p=params: client.call(m, p), UnsupportedError, -32003, f"{method} without {cap}")
            check(cap in str(exc), f"{method} error should name the missing capability {cap}: {exc}")
        else:
            check(client.has_capability(cap), f"has_capability({cap!r})")

    if "arch.arm64" not in caps:
        expect_error(
            lambda: client.call("machine.create", {"name": ctx.name("arm"), "arch": "arm64"}),
            UnsupportedError,
            -32003,
            "arm64 create without arch.arm64",
        )
    if "liveFork" not in caps:
        expect_error(
            lambda: client.call("machine.create", {"name": ctx.name("live"), "live": True}),
            UnsupportedError,
            -32003,
            "live create without liveFork",
        )
        expect_error(
            lambda: client.call("machine.configure", {"name": "zz-missing", "live": True}),
            UnsupportedError,
            -32003,
            "live configure without liveFork",
        )
        expect_error(
            lambda: client.call("snapshot.checkpoint", {"name": "zz-missing", "tag": "t", "kind": "live"}),
            UnsupportedError,
            -32003,
            "live checkpoint without liveFork",
        )
    if "events" in caps and "kernelEvents" not in caps:
        expect_error(
            lambda: client.call("events.subscribe", {"kinds": ["kernel.exec"]}),
            UnsupportedError,
            -32003,
            "kernel event kind without kernelEvents",
        )
    if "events" in caps and "resourceBudgets" not in caps:
        expect_error(
            lambda: client.call("events.query", {"kinds": ["meter.sample"]}),
            UnsupportedError,
            -32003,
            "meter event kind without resourceBudgets",
        )
    if "dockerEngine" not in caps:
        expect_error(
            lambda: client.call("docker.containers", {"mode": "engine"}),
            UnsupportedError,
            -32003,
            "docker engine containers without dockerEngine",
        )

    if not caps:
        # The base P0 surface (machine + exec.run) works without any capability.
        name = ctx.make(client, "base", start=True)
        code, out, _err = client.exec_run(name, ["/bin/echo", "base"], capture_stdout=True)
        check_eq((code, out), (0, b"base\n"), "base exec without capabilities")
        expect_error(lambda: client.exec_spawn(name, ["/bin/true"]), UnsupportedError, -32003, "spawn gated")
    if caps == frozenset({"events"}):
        sub = client.subscribe_events()
        check(isinstance(sub.subscription_id, str) and sub.subscription_id, "events subscription with events capability")
        sub.unsubscribe()
        expect_error(lambda: client.events_configure("zz-missing", True), UnsupportedError, -32003, "configure gated")


# ---------------------------------------------------------------------------
# runner
# ---------------------------------------------------------------------------

def run_test(entry, ctx: Ctx) -> dict:
    started = time.monotonic()
    try:
        entry["fn"](ctx)
        status, detail = "pass", ""
    except Skip as exc:
        status, detail = "skip", str(exc)
    except TestFailure as exc:
        status, detail = "fail", str(exc)
    except Exception as exc:  # noqa: BLE001
        status, detail = "fail", f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=5)}"
    finally:
        try:
            ctx.cleanup()
        except Exception:
            pass
        ctx.close_all()
    return {
        "group": entry["group"],
        "name": entry["name"],
        "status": status,
        "detail": detail,
        "seconds": round(time.monotonic() - started, 3),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pipe", default=None, help="real daemon pipe name; 'default' resolves chrix-<SID> + CHRIX_HOME suffix")
    parser.add_argument("--filter", default=None, help="only run tests whose name contains this substring")
    parser.add_argument("--json", action="store_true", help="emit the result summary as JSON")
    args = parser.parse_args(argv)

    selected = [entry for entry in TESTS if not args.filter or args.filter in entry["name"]]
    if not selected:
        print(f"no tests match filter {args.filter!r}", file=sys.stderr)
        return 1
    results: list[dict] = []
    fake_servers: list[FakeServer] = []
    real_pipe: str | None = None

    targets: list[tuple[str, str, str, list[str] | None, list[dict]]] = []
    try:
        if args.pipe:
            pipe_name = chrix.resolve_pipe_name(None) if args.pipe == "default" else args.pipe
            real_pipe = pipe_name
            targets.append((f"real:{pipe_name}", pipe_name, "real", None, selected))
        else:
            all_fake = FakeServer(capabilities="all")
            fake_servers.append(all_fake)
            targets.append(("fake:all", all_fake.pipe, "fake", None, selected))
            if not args.filter or "capability" in args.filter:
                none_fake = FakeServer(capabilities="none")
                fake_servers.append(none_fake)
                cap_tests = [e for e in selected if e["name"] == "capability_checks"]
                targets.append(("fake:none", none_fake.pipe, "fake", [], cap_tests))
                events_fake = FakeServer(capabilities="events")
                fake_servers.append(events_fake)
                targets.append(("fake:events", events_fake.pipe, "fake", ["events"], cap_tests))

        for label, pipe_name, mode, expected_caps, entries in targets:
            for entry in entries:
                ctx = Ctx(pipe_name, mode, label, expected_caps=expected_caps)
                res = run_test(entry, ctx)
                res["target"] = label
                if label.startswith("fake:") and res["status"] == "skip":
                    res["status"] = "fail"
                    res["detail"] = "fake target must not skip: " + res["detail"]
                results.append(res)
                if not args.json:
                    line = f"[{res['status'].upper():4}] {label} :: {res['group']}/{res['name']} ({res['seconds']}s)"
                    if res["detail"]:
                        line += f" — {res['detail'].splitlines()[0]}"
                    print(line, flush=True)
        for fake in fake_servers:
            violations = fake.violations()
            if violations:
                results.append(
                    {
                        "target": "fake:all",
                        "group": "protocol",
                        "name": "fake_schema_violations",
                        "status": "fail",
                        "detail": "; ".join(violations[:5]),
                        "seconds": 0.0,
                    }
                )
    finally:
        for fake in fake_servers:
            fake.stop()

    passed = sum(1 for r in results if r["status"] == "pass")
    failed = sum(1 for r in results if r["status"] == "fail")
    skipped = sum(1 for r in results if r["status"] == "skip")
    summary = {
        "mode": "real" if args.pipe else "fake",
        "pipe": real_pipe,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "results": results,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"\n{passed} passed, {failed} failed, {skipped} skipped (mode {summary['mode']})")
    return 1 if failed or passed == 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
