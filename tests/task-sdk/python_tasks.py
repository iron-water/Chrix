#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Contract and interoperability tests for sdk/python/chrix_tasks.py."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shlex
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from chrix_tasks import (  # noqa: E402
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TIMEOUT,
    TASK_METHODS,
    TaskCancelledError,
    TaskClient,
    TaskError,
    TaskProtocolError,
    TaskRpcError,
    TaskTimeoutError,
    TaskTransportError,
)

MOCK = HERE / "mock_task_rpc.py"
VECTORS = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
TOKEN = VECTORS["token"]
HOME = VECTORS["home"]
PYTHON = sys.executable
WINDOWS = os.name == "nt"


def base_env(extra=None):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("MOCK_TASK_") and key not in ("CHRIX_TASK_TOKEN", "CHRIX_HOME")
    }
    if extra:
        env.update(extra)
    return env


def make_client(
    scenario,
    *,
    extra_env=None,
    token=None,
    home=None,
    timeout=None,
    max_output_bytes=DEFAULT_MAX_OUTPUT_BYTES,
    cwd=None,
    base=None,
):
    child_env = dict(base) if base is not None else base_env()
    child_env.setdefault("MOCK_TASK_SCENARIO", scenario)
    if extra_env:
        child_env.update(extra_env)
    kwargs = {"env": child_env, "max_output_bytes": max_output_bytes}
    if token is not None:
        kwargs["token"] = token
    if home is not None:
        kwargs["home"] = home
    if timeout is not None:
        kwargs["timeout"] = timeout
    if cwd is not None:
        kwargs["cwd"] = cwd
    return TaskClient([PYTHON, str(MOCK)], **kwargs)


def raises(exc_type, fn):
    try:
        fn()
    except exc_type as exc:
        return exc
    except Exception as exc:  # noqa: BLE001
        raise AssertionError(f"expected {exc_type.__name__}, got {type(exc).__name__}: {exc}") from exc
    raise AssertionError(f"expected {exc_type.__name__}, nothing was raised")


def _process_alive(pid):
    if WINDOWS:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel32.OpenProcess(0x1000, False, int(pid))
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def wait_dead(pid, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _process_alive(pid):
            return
        time.sleep(0.05)
    raise AssertionError(f"process {pid} is still alive after {timeout}s")


def call_count(path):
    if not Path(path).exists():
        return 0
    return len(Path(path).read_text(encoding="utf-8").splitlines())


TESTS = []


def test(fn):
    TESTS.append(fn)
    return fn


@test
def test_constants_and_constructor_validation():
    assert TASK_METHODS == (
        "task.run", "task.observe", "case.capture", "case.try",
        "case.compare", "artifact.take", "task.handover", "task.release",
        "task.cancel", "task.exec", "task.output", "effect.request", "effect.status", "effect.decide", "effect.send",
    )
    assert DEFAULT_MAX_OUTPUT_BYTES == 1024 * 1024
    assert DEFAULT_TIMEOUT > 0
    raises(TypeError, lambda: TaskClient("python"))
    raises(ValueError, lambda: TaskClient([]))
    raises(TypeError, lambda: TaskClient([1]))
    raises(ValueError, lambda: TaskClient(["   "]))
    raises(ValueError, lambda: TaskClient(["python"], token=""))
    raises(ValueError, lambda: TaskClient(["python"], token="   "))
    raises(TypeError, lambda: TaskClient(["python"], token=1))
    raises(ValueError, lambda: TaskClient(["python"], timeout=0))
    raises(ValueError, lambda: TaskClient(["python"], timeout=-1))
    raises(ValueError, lambda: TaskClient(["python"], timeout=math.inf))
    raises(TypeError, lambda: TaskClient(["python"], timeout=True))
    raises(ValueError, lambda: TaskClient(["python"], max_output_bytes=0))
    raises(TypeError, lambda: TaskClient(["python"], max_output_bytes=True))
    raises(TypeError, lambda: TaskClient(["python"], env={"A": 1}))
    raises(ValueError, lambda: TaskClient(["python"], env={"A": "x\x00"}))


@test
def test_invalid_call_arguments_do_not_spawn():
    with tempfile.TemporaryDirectory() as tmp:
        calls = Path(tmp) / "calls.txt"
        client = make_client("echo", extra_env={"MOCK_TASK_CALLS_FILE": str(calls)})
        raises(ValueError, lambda: client.call("unknown.method", {}))
        raises(TypeError, lambda: client.call(42, {}))
        raises(TypeError, lambda: client.call("task.observe", []))
        raises(TypeError, lambda: client.call("task.observe", "text"))
        raises(TypeError, lambda: client.call("task.observe", {1: "x"}))
        raises(ValueError, lambda: client.call("task.observe", {"x": float("nan")}))
        raises(TypeError, lambda: client.call("task.observe", {"x": object()}))
        raises(ValueError, lambda: client.call("task.observe", {}, timeout=0))
        raises(TypeError, lambda: client.call("task.observe", {}, cancel=object()))
        assert not calls.exists(), "local validation must not launch the RPC process"


@test
def test_all_methods_echo_verbatim_params():
    vectors = VECTORS["requests"]
    client = make_client("echo", token=TOKEN, home=HOME)
    wrappers = {
        "task.run": client.task_run,
        "task.observe": client.task_observe,
        "case.capture": client.case_capture,
        "case.try": client.case_try,
        "case.compare": client.case_compare,
        "artifact.take": client.artifact_take,
        "task.handover": client.task_handover,
        "task.release": client.task_release,
        "task.cancel": client.task_cancel,
        "task.exec": client.task_exec,
        "task.output": client.task_output,
        "effect.request": client.effect_request,
        "effect.status": client.effect_status,
        "effect.decide": client.effect_decide,
        "effect.send": client.effect_send,
    }
    assert set(wrappers) == set(TASK_METHODS)
    for vector in vectors:
        result = wrappers[vector["method"]](vector["params"])
        assert result["method"] == vector["method"], vector["method"]
        assert result["params"] == vector["params"], vector["method"]
        assert result["paramsKeys"] == list(vector["params"].keys()), vector["method"]
        assert result["requestTopKeys"] == ["method", "params"]
        assert result["argv"] == ["task", "rpc"]
        assert result["tokenSha256"] == hashlib.sha256(TOKEN.encode("utf-8")).hexdigest()
        assert result["tokenLength"] == len(TOKEN)
        assert result["home"] == HOME
        assert result["requestContainsToken"] is False
        assert result["argvContainsToken"] is False


@test
def test_empty_and_rich_params():
    client = make_client("echo")
    result = client.call("task.observe", None)
    assert result["params"] == {} and result["paramsKeys"] == []
    result = client.task_observe()
    assert result["params"] == {} and result["paramsKeys"] == []
    params = {
        "taskId": "t-1",
        "note": None,
        "options": {"cwd": "/tmp", "text": "中文🙂", "line": "a\nb"},
        "flags": [True, False, None, 3, 4.5],
    }
    result = client.call("case.capture", params)
    assert result["params"] == params
    assert result["paramsKeys"] == ["taskId", "note", "options", "flags"]


@test
def test_token_and_home_forwarding_and_redaction():
    client = make_client("echo", token=TOKEN, home=HOME)
    assert TOKEN not in repr(client) and TOKEN not in str(client)
    assert not hasattr(client, "__dict__")

    error_client = make_client("error-token", token=TOKEN)
    exc = raises(TaskRpcError, lambda: error_client.task_observe({}))
    assert exc.code == "denied" and exc.message == "rejected token [redacted]"
    assert exc.method == "task.observe"
    assert TOKEN not in str(exc) and "[redacted]" in str(exc)
    assert isinstance(exc, TaskError)

    transport_client = make_client("stderr-token", token=TOKEN)
    exc = raises(TaskTransportError, lambda: transport_client.task_observe({}))
    assert exc.exit_code == 7 and "7" in str(exc)
    assert "was rejected" in str(exc) and "[redacted]" in str(exc)
    assert TOKEN not in str(exc)

    inherited = base_env({"CHRIX_TASK_TOKEN": TOKEN, "CHRIX_HOME": HOME})
    client = make_client("echo", base=inherited)
    result = client.task_observe({})
    assert result["tokenSha256"] == hashlib.sha256(TOKEN.encode("utf-8")).hexdigest()
    assert result["home"] == HOME
    exc = raises(TaskRpcError, lambda: make_client("error-token", base=inherited).task_observe({}))
    assert exc.message == "rejected token [redacted]"

    overridden = base_env({"CHRIX_TASK_TOKEN": "old-token", "CHRIX_HOME": "C:/old"})
    client = make_client("echo", token=TOKEN, home=HOME, base=overridden)
    result = client.task_observe({})
    assert result["tokenSha256"] == hashlib.sha256(TOKEN.encode("utf-8")).hexdigest()
    assert result["home"] == HOME

    saved = {key: os.environ.get(key) for key in ("CHRIX_TASK_TOKEN", "CHRIX_HOME")}
    try:
        os.environ["CHRIX_TASK_TOKEN"] = "outer-secret-token"
        os.environ["CHRIX_HOME"] = "C:/outer-home"
        minimal = {"MOCK_TASK_SCENARIO": "echo"}
        if os.environ.get("SystemRoot"):
            minimal["SystemRoot"] = os.environ["SystemRoot"]
        client = make_client("echo", base=minimal)
        result = client.task_observe({})
        assert result["tokenSha256"] is None and result["tokenLength"] == 0
        assert result["home"] is None
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


@test
def test_remote_errors_and_tolerant_envelopes():
    exc = raises(TaskRpcError, lambda: make_client("error").task_observe({}))
    assert exc.code == "conflict" and exc.message == "task is already released"
    assert exc.method == "task.observe"
    assert str(exc) == "task is already released"

    exc = raises(TaskRpcError, lambda: make_client("error-result-null").task_observe({}))
    assert (exc.code, exc.message) == ("busy", "try later")

    assert make_client("ok-nonzero-exit").task_observe({}) == {"exit": 3}
    assert make_client("ok-extra").task_observe({}) == {"x": 1}
    assert make_client("bom-ok").task_observe({}) == {"bom": True}
    assert make_client("padded-ok").task_observe({}) == {"padded": True}


@test
def test_malformed_and_truncated_stdout_rejected():
    for scenario in VECTORS["malformed"]:
        client = make_client(scenario, token=TOKEN)
        exc = raises(TaskProtocolError, lambda: client.task_observe({}))
        assert str(exc), scenario
        assert TOKEN not in str(exc), scenario


@test
def test_output_limit():
    exc = raises(
        TaskProtocolError,
        lambda: make_client("size", extra_env={"MOCK_TASK_SIZE": "8192"}, max_output_bytes=1024).task_observe({}),
    )
    assert "1024" in str(exc) or "exceeded" in str(exc)
    result = make_client("size", extra_env={"MOCK_TASK_SIZE": "512"}, max_output_bytes=1024).task_observe({})
    assert result["size"] == 512 and len(result["blob"]) == 512
    result = make_client("size", extra_env={"MOCK_TASK_SIZE": "64"}).task_observe({})
    assert result == VECTORS["outcomes"]["size"]["result"]


@test
def test_timeout_kills_and_never_retries():
    with tempfile.TemporaryDirectory() as tmp:
        calls = Path(tmp) / "calls.txt"
        pidfile = Path(tmp) / "pid.txt"
        client = make_client(
            "slow",
            extra_env={
                "MOCK_TASK_SLEEP": "30",
                "MOCK_TASK_CALLS_FILE": str(calls),
                "MOCK_TASK_PID_FILE": str(pidfile),
            },
            timeout=0.3,
        )
        started = time.monotonic()
        exc = raises(TaskTimeoutError, lambda: client.task_observe({}))
        elapsed = time.monotonic() - started
        assert "timed out" in str(exc)
        assert elapsed < 5.0, f"timeout took {elapsed:.2f}s"
        assert call_count(calls) == 1, "timeout must not retry"
        assert pidfile.exists(), "mock did not record its pid"
        wait_dead(int(pidfile.read_text(encoding="utf-8")))


@test
def test_cancel_kills_and_never_retries():
    with tempfile.TemporaryDirectory() as tmp:
        calls = Path(tmp) / "calls.txt"
        pidfile = Path(tmp) / "pid.txt"
        client = make_client(
            "slow",
            extra_env={
                "MOCK_TASK_SLEEP": "30",
                "MOCK_TASK_CALLS_FILE": str(calls),
                "MOCK_TASK_PID_FILE": str(pidfile),
            },
            timeout=10,
        )
        cancel = threading.Event()
        timer = threading.Timer(0.2, cancel.set)
        timer.start()
        started = time.monotonic()
        try:
            raises(TaskCancelledError, lambda: client.task_observe({}, cancel=cancel))
        finally:
            timer.join()
        elapsed = time.monotonic() - started
        assert elapsed < 5.0, f"cancel took {elapsed:.2f}s"
        assert call_count(calls) == 1, "cancel must not retry"
        assert pidfile.exists()
        wait_dead(int(pidfile.read_text(encoding="utf-8")))


@test
def test_transport_failures():
    exc = raises(TaskTransportError, lambda: make_client("empty").task_observe({}))
    assert exc.exit_code == 0 and "without a response" in str(exc)

    exc = raises(TaskTransportError, lambda: make_client("empty-exit-3").task_observe({}))
    assert exc.exit_code == 3 and "3" in str(exc) and "boom" in str(exc)

    exc = raises(TaskTransportError, lambda: make_client("no-read").task_observe({}))
    assert exc.exit_code == 3

    client = TaskClient(["definitely-not-a-real-executable-xyz-123"], env=base_env())
    exc = raises(TaskTransportError, lambda: client.task_observe({}))
    assert exc.exit_code is None and "could not start" in str(exc)


@test
def test_cwd_and_split_utf8_and_unicode_params():
    with tempfile.TemporaryDirectory() as tmp:
        result = make_client("echo", cwd=tmp).task_observe({})
        assert os.path.normcase(os.path.realpath(result["cwd"])) == os.path.normcase(os.path.realpath(tmp))

    result = make_client("split-utf8").task_observe({})
    assert result == VECTORS["outcomes"]["split-utf8"]["result"]

    params = {"text": "中文🙂\nline", "nested": {"escaped": "é", "space": "a b"}}
    result = make_client("echo").task_observe(params)
    assert result["params"] == params


@test
def test_concurrent_calls_on_shared_client():
    client = make_client("echo")

    def run(index):
        params = {"index": index, "label": f"并发-{index}"}
        result = client.task_observe(params)
        assert result["params"] == params
        return index

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sorted(pool.map(run, range(8))) == list(range(8))


def normalize_outcome(scenario, *, extra_env=None, token=None):
    client = make_client(scenario, extra_env=extra_env, token=token)
    try:
        return {"kind": "ok", "result": client.task_observe({})}
    except TaskRpcError as exc:
        return {"kind": "rpc", "code": exc.code, "message": exc.message}
    except TaskProtocolError:
        return {"kind": "protocol"}
    except TaskTransportError as exc:
        return {"kind": "transport", "exitCode": exc.exit_code}
    except TaskTimeoutError:
        return {"kind": "timeout"}
    except TaskCancelledError:
        return {"kind": "cancelled"}


def write_dump(path):
    requests = []
    client = make_client("echo", token=TOKEN, home=HOME)
    for vector in VECTORS["requests"]:
        result = client.call(vector["method"], vector["params"])
        requests.append({
            "method": result["method"],
            "params": result["params"],
            "paramsKeys": result["paramsKeys"],
            "requestTopKeys": result["requestTopKeys"],
            "argv": result["argv"],
            "requestContainsToken": result["requestContainsToken"],
            "argvContainsToken": result["argvContainsToken"],
        })
    outcomes = {}
    for scenario in VECTORS["outcomes"]:
        extra = {"MOCK_TASK_SIZE": "64"} if scenario == "size" else None
        token = TOKEN if scenario == "error-token" else None
        outcomes[scenario] = normalize_outcome(scenario, extra_env=extra, token=token)
    for scenario in VECTORS["malformed"]:
        outcomes[scenario] = normalize_outcome(scenario, token=TOKEN)
    dump = {"language": "python", "requests": requests, "outcomes": outcomes}
    Path(path).write_text(json.dumps(dump, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def parse_cli_prefix(value):
    try:
        parsed = json.loads(value)
    except ValueError:
        parsed = None
    if isinstance(parsed, list) and parsed and all(isinstance(item, str) for item in parsed):
        return parsed
    if isinstance(parsed, str) and parsed.strip():
        return [parsed]
    parts = [part.strip('"').strip("'") for part in shlex.split(value, posix=False)]
    if not parts:
        raise SystemExit("--cli must not be empty")
    return parts


def real_cli_query():
    raw = os.environ.get("CHRIX_TASK_QUERY")
    if not raw:
        return "task.observe", {}
    query = json.loads(raw)
    if not isinstance(query, dict) or query.get("method") not in TASK_METHODS:
        raise SystemExit('CHRIX_TASK_QUERY must be {"method": <task method>, "params": {...}}')
    params = query.get("params", {})
    if not isinstance(params, dict):
        raise SystemExit("CHRIX_TASK_QUERY params must be an object")
    return query["method"], params


def run_real_cli(prefix):
    method, params = real_cli_query()
    client = TaskClient(prefix)
    try:
        result = client.call(method, params)
        print(f"real CLI: {method} -> ok ({len(result)} result keys)")
    except TaskRpcError as exc:
        print(f"real CLI: {method} -> error {exc.code}: {exc.message}")


def main(argv=None):
    if not __debug__:
        raise SystemExit("tests require Python without -O")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", help='real CLI argv prefix (JSON array or quoted command), e.g. \'["dotnet","chrix.dll"]\'')
    parser.add_argument("--dump", help="write the canonical interoperability dump to this path")
    parser.add_argument("--filter", default="", help="only run tests whose name contains this substring")
    args = parser.parse_args(argv)

    passed = 0
    failed = 0
    for fn in TESTS:
        if args.filter and args.filter not in fn.__name__:
            continue
        try:
            fn()
            passed += 1
            print(f"PASS {fn.__name__}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FAIL {fn.__name__}: {type(exc).__name__}: {exc}")

    if args.cli:
        try:
            run_real_cli(parse_cli_prefix(args.cli))
            passed += 1
            print("PASS real-cli")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FAIL real-cli: {type(exc).__name__}: {exc}")
    else:
        print("SKIP real-cli (pass --cli to query a real task RPC CLI)")

    if args.dump:
        try:
            write_dump(args.dump)
            passed += 1
            print("PASS dump")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FAIL dump: {type(exc).__name__}: {exc}")

    print(f"python task SDK: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
