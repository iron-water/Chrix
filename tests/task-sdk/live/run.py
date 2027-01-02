#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Live relay trial for the three real Chrix task SDKs (Python, Node, .NET).

Every call below goes through one of the real task SDKs:

    sdk/python/chrix_tasks.py      -> `chrix task rpc` (real CLI, one process per call)
    sdk/js/chrix-tasks.mjs         -> `chrix task rpc` (real CLI, one process per call)
    sdk/dotnet/TaskClient.cs       -> `chrix task rpc` (real CLI, one process per call)

The three SDKs take turns against the same CLI and the same isolated CHRIX_HOME
(so the same task daemon and the same per-task journal).  The trial is
repeatable: each run creates fresh random task ids/tokens and a fresh temporary
state directory, never touches an existing Chrix home or real credentials, and
leaves no files behind (unless --keep is given).

Scenarios exercised:
  * relay: task.run -> task.observe -> case.capture -> task.handover ->
    case.compare -> artifact.take, rotating Python/Node/.NET at every step;
  * old authority: the handed-over token and the old lease epoch/revision are
    rejected, while the new owner keeps the original failure and budget;
  * same key: identical requestId+params replays the exact stored receipt
    (including across SDKs and reordered JSON keys), a changed payload is a
    requestConflict, and failed guards never consume budget;
  * result equality: Python, Node and .NET observe the same view and replay
    the same compare/artifact receipts;
  * isolation: a second task with swapped sources keeps its own state, source
    mapping, artifacts and request table; cross-task tokens are accessDenied;
  * cancel / disconnect: a Node SDK call is cancelled while running, a raw CLI
    client is killed mid-request; the daemon completes the admitted work and a
    same-key retry from another SDK returns the same executionId/receipt
    without charging the budget twice; each SDK also cancels a blocking
    task.observe;
  * journal hygiene: persisted journals contain token hashes, never raw tokens.

Usage (from the repository root):

    python -B -u tests/task-sdk/live/run.py
    python -B -u tests/task-sdk/live/run.py --cli native/whp/worker/bin/Release/net11.0/chrix-tasks.dll
    python -B -u tests/task-sdk/live/run.py --linux        # runtime=chrix-linux (needs CHRIX_TASK_ASSETS)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

HERE = Path(__file__).resolve().parent
DEFAULT_REPO = HERE.parents[2]
DEFAULT_CLI = Path("native/whp/worker/bin/Release/net11.0/chrix-tasks.dll")
AUTH_ENV = "CHRIX_TASK_TOKEN"

SOURCES = {
    "S0": "SELECT subtotal - discount FROM orders ORDER BY id",
    "S1": "SELECT subtotal - COALESCE(discount, 0) FROM orders ORDER BY id",
    "S2": "SELECT CAST(subtotal - discount AS INTEGER) FROM orders ORDER BY id",
}
STAMP_FIELDS = ("taskId", "revision", "leaseEpoch", "remainingChecks", "runtime", "expires")
HEX = "0123456789abcdef"


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

class CheckFailure(AssertionError):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def short(value: Any, limit: int = 700) -> str:
    if isinstance(value, str):
        text = value
    else:
        try:
            text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError):
            text = repr(value)
    return text if len(text) <= limit else text[:limit] + f"… ({len(text)} chars)"


def check_equal(actual: Any, expected: Any, label: str) -> None:
    if actual != expected:
        raise CheckFailure(f"{label}: expected {short(expected)}, got {short(actual)}")


def expect_fields(obj: Any, expected: dict[str, Any], label: str) -> None:
    check(isinstance(obj, dict), f"{label}: expected an object, got {short(obj)}")
    for key, value in expected.items():
        check(key in obj, f"{label}: missing field {key!r} in {short(obj)}")
        check_equal(obj[key], value, f"{label}.{key}")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in HEX for c in value)


def is_hex32(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 32 and all(c in HEX for c in value)


def unstamped(receipt: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in receipt.items() if key not in STAMP_FIELDS}


# ---------------------------------------------------------------------------
# normalized SDK outcomes
# ---------------------------------------------------------------------------

@dataclass
class Outcome:
    ok: bool
    result: dict[str, Any] | None = None
    kind: str | None = None
    code: str | None = None
    message: str | None = None
    exit_code: int | None = None

    def describe(self) -> str:
        if self.ok:
            return "ok"
        if self.code:
            return f"{self.kind}:{self.code}"
        return f"{self.kind}:{self.message or ''}"


def outcome_from_driver(message: dict[str, Any]) -> Outcome:
    if message.get("ok") is True:
        return Outcome(True, result=message.get("result"))
    error = message.get("error") or {}
    return Outcome(
        False,
        kind=error.get("kind") or "error",
        code=error.get("code"),
        message=error.get("message"),
        exit_code=error.get("exitCode"),
    )


# ---------------------------------------------------------------------------
# Python SDK adapter (in-process, real sdk/python/chrix_tasks.py)
# ---------------------------------------------------------------------------

class PythonStarted:
    def __init__(self, sdk: "PythonSdk", method: str, params: dict[str, Any], token: str, timeout: float) -> None:
        self._sdk = sdk
        self.method = method
        self._params = params
        self._token = token
        self._timeout = timeout
        self._cancel = threading.Event()
        self._done = threading.Event()
        self._outcome: Outcome | None = None
        self._thread = threading.Thread(target=self._run, name=f"python-{method}", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            self._outcome = self._sdk.call(
                self.method, self._params, self._token, timeout=self._timeout, cancel=self._cancel
            )
        finally:
            self._done.set()

    def cancel(self) -> bool:
        self._cancel.set()
        return True

    def wait(self, timeout: float = 30.0) -> Outcome:
        if not self._done.wait(timeout):
            raise CheckFailure(f"python {self.method} did not settle within {timeout}s")
        assert self._outcome is not None
        return self._outcome


class PythonSdk:
    name = "python"

    def __init__(self, sdk_dir: Path, cli_prefix: list[str], home: Path) -> None:
        sys.path.insert(0, str(sdk_dir))
        import chrix_tasks as module  # type: ignore

        self._module = module
        self._prefix = list(cli_prefix)
        self._home = str(home)

    def call(self, method: str, params: dict[str, Any], token: str, timeout: float = 60.0, cancel: Any = None) -> Outcome:
        module = self._module
        client = module.TaskClient(self._prefix, token=token, home=self._home, timeout=timeout)
        try:
            result = client.call(method, params, cancel=cancel)
            return Outcome(True, result=result)
        except module.TaskRpcError as exc:
            return Outcome(False, kind="rpc", code=exc.code, message=exc.message)
        except module.TaskCancelledError as exc:
            return Outcome(False, kind="cancelled", message=str(exc))
        except module.TaskTimeoutError as exc:
            return Outcome(False, kind="timeout", message=str(exc))
        except module.TaskProtocolError as exc:
            return Outcome(False, kind="protocol", message=str(exc))
        except module.TaskTransportError as exc:
            return Outcome(False, kind="transport", message=str(exc), exit_code=exc.exit_code)
        except (TypeError, ValueError) as exc:
            return Outcome(False, kind="invalid", message=str(exc))
        except Exception as exc:  # noqa: BLE001
            return Outcome(False, kind="error", message=f"{type(exc).__name__}: {exc}")

    def start(self, method: str, params: dict[str, Any], token: str, timeout: float = 60.0) -> PythonStarted:
        return PythonStarted(self, method, params, token, timeout)


# ---------------------------------------------------------------------------
# Node / .NET SDK adapters (long-lived JSON-lines bridge processes)
# ---------------------------------------------------------------------------

class DriverStarted:
    def __init__(self, sdk: "DriverSdk", id_: str, method: str) -> None:
        self._sdk = sdk
        self.id = id_
        self.method = method

    def cancel(self) -> bool:
        return self._sdk.cancel(self)

    def wait(self, timeout: float = 60.0) -> Outcome:
        return self._sdk.wait_done(self, timeout)


class DriverSdk:
    def __init__(self, name: str, argv: list[str], cli_prefix: list[str], home: Path, cwd: Path) -> None:
        self.name = name
        self._prefix = list(cli_prefix)
        self._home = str(home)
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            cwd=str(cwd),
        )
        self._cond = threading.Condition()
        self._messages: dict[tuple[str, Any], dict[str, Any]] = {}
        self._closed = False
        self._counter = 0
        self._stderr: list[str] = []
        self._reader = threading.Thread(target=self._read_stdout, name=f"{name}-driver-out", daemon=True)
        self._error_reader = threading.Thread(target=self._read_stderr, name=f"{name}-driver-err", daemon=True)
        self._reader.start()
        self._error_reader.start()

    def _read_stdout(self) -> None:
        try:
            for line in self.proc.stdout:  # type: ignore[union-attr]
                text = line.strip()
                if not text:
                    continue
                try:
                    message = json.loads(text)
                except ValueError:
                    self._stderr.append(f"non-JSON stdout: {text[:200]}")
                    continue
                key = ("event", message.get("id")) if message.get("event") == "done" else ("resp", message.get("id"))
                with self._cond:
                    self._messages[key] = message
                    self._cond.notify_all()
        except (OSError, ValueError):
            pass
        finally:
            with self._cond:
                self._closed = True
                self._cond.notify_all()

    def _read_stderr(self) -> None:
        try:
            for line in self.proc.stderr:  # type: ignore[union-attr]
                self._stderr.append(line.rstrip())
        except (OSError, ValueError):
            pass

    def _tail_stderr(self) -> str:
        return " | ".join(self._stderr[-5:])

    def _wait(self, key: tuple[str, Any], timeout: float, what: str) -> dict[str, Any]:
        with self._cond:
            deadline = time.monotonic() + timeout
            while key not in self._messages:
                if self._closed:
                    raise CheckFailure(f"{self.name} driver closed while waiting for {what}: {self._tail_stderr()}")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CheckFailure(f"{self.name} driver timed out waiting for {what}: {self._tail_stderr()}")
                self._cond.wait(min(remaining, 0.5))
            return self._messages.pop(key)

    def _send(self, command: dict[str, Any]) -> None:
        line = json.dumps(command, ensure_ascii=False, separators=(",", ":"))
        try:
            self.proc.stdin.write(line + "\n")  # type: ignore[union-attr]
            self.proc.stdin.flush()  # type: ignore[union-attr]
        except (OSError, ValueError) as exc:
            raise CheckFailure(f"{self.name} driver stdin failed: {exc}: {self._tail_stderr()}") from None

    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}{self._counter}"

    def _command(self, op: str, id_: str, method: str, params: dict[str, Any], token: str, timeout: float) -> dict[str, Any]:
        return {
            "id": id_,
            "op": op,
            "method": method,
            "params": params,
            "token": token,
            "home": self._home,
            "cli": self._prefix,
            "timeoutMs": max(1, int(timeout * 1000)),
        }

    def call(self, method: str, params: dict[str, Any], token: str, timeout: float = 60.0, cancel: Any = None) -> Outcome:
        if cancel is not None:
            raise ValueError("use start() for cancellable driver calls")
        id_ = self._next_id("c")
        self._send(self._command("call", id_, method, params, token, timeout))
        message = self._wait(("resp", id_), timeout + 20.0, f"{method} response")
        return outcome_from_driver(message)

    def start(self, method: str, params: dict[str, Any], token: str, timeout: float = 60.0) -> DriverStarted:
        id_ = self._next_id("s")
        self._send(self._command("start", id_, method, params, token, timeout))
        ack = self._wait(("resp", id_), 20.0, f"{method} start ack")
        if ack.get("ok") is not True or ack.get("started") is not True:
            raise CheckFailure(f"{self.name} driver refused start of {method}: {short(ack)}")
        return DriverStarted(self, id_, method)

    def cancel(self, handle: DriverStarted) -> bool:
        self._send({"id": handle.id, "op": "cancel"})
        ack = self._wait(("resp", handle.id), 20.0, "cancel ack")
        if ack.get("ok") is not True:
            raise CheckFailure(f"{self.name} driver cancel failed: {short(ack)}")
        return bool(ack.get("cancelRequested"))

    def wait_done(self, handle: DriverStarted, timeout: float = 60.0) -> Outcome:
        message = self._wait(("event", handle.id), timeout, f"{handle.method} done event")
        return outcome_from_driver(message)

    def close(self) -> None:
        try:
            if self.proc.poll() is None:
                try:
                    self._send({"id": "quit", "op": "quit"})
                    self._wait(("resp", "quit"), 5.0, "quit ack")
                except CheckFailure:
                    pass
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            try:
                self.proc.kill()
            except Exception:  # noqa: BLE001
                pass


# ---------------------------------------------------------------------------
# trial context
# ---------------------------------------------------------------------------

class LiveTrial:
    def __init__(
        self,
        sdks: dict[str, Any],
        home: Path,
        work: Path,
        runtime: str,
        cli_prefix: list[str],
    ) -> None:
        self.sdks = sdks
        self.home = home
        self.work = work
        self.runtime = runtime
        self.cli_prefix = list(cli_prefix)
        self.steps = 0
        self._started = time.monotonic()

    def _elapsed(self) -> str:
        return f"{time.monotonic() - self._started:7.2f}s"

    def log_event(self, text: str) -> None:
        print(f"[{self._elapsed()}]    {text}", flush=True)

    def call(
        self,
        lang: str,
        method: str,
        params: dict[str, Any],
        token: str,
        *,
        timeout: float = 60.0,
        note: str = "",
    ) -> Outcome:
        outcome = self.sdks[lang].call(method, params, token, timeout=timeout)
        self.steps += 1
        status = outcome.describe() if not outcome.ok else "ok"
        suffix = f"  {note}" if note else ""
        print(f"[{self._elapsed()}] {self.steps:02d} {lang:<6} {method:<14} {status}{suffix}", flush=True)
        return outcome

    def expect_ok(
        self,
        lang: str,
        method: str,
        params: dict[str, Any],
        token: str,
        *,
        timeout: float = 60.0,
        note: str = "",
    ) -> dict[str, Any]:
        outcome = self.call(lang, method, params, token, timeout=timeout, note=note)
        if not outcome.ok:
            raise CheckFailure(f"{lang} {method} failed: {outcome.describe()}" + (f" ({note})" if note else ""))
        if not isinstance(outcome.result, dict):
            raise CheckFailure(f"{lang} {method} returned a non-object result: {short(outcome.result)}")
        return outcome.result

    def expect_error(
        self,
        lang: str,
        method: str,
        params: dict[str, Any],
        token: str,
        code: str,
        *,
        kind: str = "rpc",
        timeout: float = 60.0,
        note: str = "",
    ) -> Outcome:
        outcome = self.call(lang, method, params, token, timeout=timeout, note=note)
        if outcome.ok:
            raise CheckFailure(f"{lang} {method} unexpectedly succeeded: {short(outcome.result)}")
        if outcome.kind != kind or outcome.code != code:
            raise CheckFailure(f"{lang} {method}: expected {kind}:{code}, got {outcome.describe()}")
        return outcome


# ---------------------------------------------------------------------------
# polling helpers for the reconnect task
# ---------------------------------------------------------------------------

def wait_until_running(trial: LiveTrial, lang: str, token: str, task_id: str, timeout: float) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        out = trial.call(lang, "task.observe", {"taskId": task_id}, token, timeout=30.0, note="poll for running")
        if not out.ok:
            raise CheckFailure(f"observe while polling for running failed: {out.describe()}")
        last = out.result
        assert last is not None
        if last.get("status") == "running":
            return last
        time.sleep(0.03)
    raise CheckFailure(f"task {task_id} never reached status=running within {timeout}s; last={short(last)}")


def wait_not_running(
    trial: LiveTrial, lang: str, token: str, task_id: str, since: int, timeout: float
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        out = trial.call(
            lang,
            "task.observe",
            {"taskId": task_id, "since": since, "waitMs": 5000},
            token,
            timeout=30.0,
            note="wait for completion",
        )
        if not out.ok:
            raise CheckFailure(f"observe while waiting for completion failed: {out.describe()}")
        last = out.result
        assert last is not None
        if last.get("status") != "running":
            return last
    raise CheckFailure(f"task {task_id} still running after {timeout}s; last={short(last)}")


# ---------------------------------------------------------------------------
# the trial
# ---------------------------------------------------------------------------

def run_trial(trial: LiveTrial, runtime: str) -> None:
    token_a = secrets.token_hex(32)
    token_b = secrets.token_hex(32)
    token_c = secrets.token_hex(32)
    token_d = secrets.token_hex(32)
    suffix = secrets.token_hex(4)
    t1 = f"relay-{suffix}"
    t2 = f"isolation-{suffix}"
    t3 = f"reconnect-{suffix}"
    goal1 = "Relay: fix null discount pricing"
    completion_timeout = 240.0 if runtime == "chrix-linux" else 90.0

    # ------------------------------------------------------------------
    print("== phase 1: accept, observe, capture, handover (relay task) ==", flush=True)
    run_params = {
        "taskId": t1,
        "requestId": "run-1",
        "runtime": runtime,
        "dataBaseline": "D0",
        "checkRef": "prices-v1",
        "maxExecutions": 8,
        "goal": goal1,
        "ttlSeconds": 600,
    }
    run = trial.expect_ok("python", "task.run", run_params, token_a, note="accept task")
    expect_fields(
        run,
        {
            "status": "completed",
            "scope": runtime,
            "taskId": t1,
            "revision": 2,
            "leaseEpoch": 1,
            "remainingChecks": 7,
            "runtime": runtime,
            "checksUsed": 1,
            "eligible": [],
            "trials": [],
            "expected": [100, 75],
            "advance": False,
            "effects": {"egress": "blocked"},
        },
        "run",
    )
    baseline = run.get("baseline")
    expect_fields(
        baseline,
        {
            "state": "S0",
            "data": "D0",
            "result": "reproduced",
            "observed": [None, 75],
            "loaded": "S0",
            "sourceDigest": sha256_hex(SOURCES["S0"]),
            "readSetComplete": False,
            "recovery": "rebuild",
        },
        "run.baseline",
    )
    check(is_hex64(baseline.get("environmentDigest")), "run.baseline.environmentDigest must be a sha256 hex digest")
    check(is_hex32(baseline.get("executionId")), "run.baseline.executionId must be 32 hex chars")
    check_equal(run.get("executionId"), baseline.get("executionId"), "run.executionId == baseline.executionId")
    check(isinstance(run.get("expires"), int) and run["expires"] > 0, "run.expires must be a positive integer")
    run_exec = run["executionId"]

    view = trial.expect_ok("node", "task.observe", {"taskId": t1}, token_a, note="first observe")
    expect_fields(
        view,
        {
            "status": "completed",
            "taskId": t1,
            "revision": 2,
            "leaseEpoch": 1,
            "remainingChecks": 7,
            "runtime": runtime,
            "checkRef": "prices-v1",
            "goal": goal1,
            "dataBaseline": "D0",
            "candidates": ["S1", "S2"],
            "caseId": None,
            "executionId": run_exec,
            "nextCursor": 2,
            "gap": False,
            "egress": "blocked",
            "trialIds": [],
            "artifactIds": [],
            "actions": ["case.capture", "task.handover", "task.release", "artifact.take"],
        },
        "observe#1",
    )
    check_equal(view.get("original"), baseline, "observe#1.original == run.baseline")
    check_equal(view.get("latest"), unstamped(run), "observe#1.latest == unstamped run receipt")
    check_equal(
        view.get("events"),
        [
            {"revision": 1, "kind": "admitted", "executionId": run_exec},
            {"revision": 2, "kind": "completed", "executionId": run_exec},
        ],
        "observe#1.events",
    )

    capture_params = {
        "taskId": t1,
        "requestId": "capture-1",
        "leaseEpoch": 1,
        "expectedRevision": 2,
        "caseId": "orders-null",
        "executionId": run_exec,
    }
    capture = trial.expect_ok("dotnet", "case.capture", capture_params, token_a, note="capture reproduced failure")
    expect_fields(
        capture,
        {
            "status": "captured",
            "caseId": "orders-null",
            "beforeTrigger": "D0",
            "recovery": "rebuild",
            "taskId": t1,
            "revision": 3,
            "leaseEpoch": 1,
            "remainingChecks": 7,
            "runtime": runtime,
        },
        "capture",
    )
    check_equal(capture.get("afterTrigger"), baseline, "capture.afterTrigger == baseline")

    view2 = trial.expect_ok("node", "task.observe", {"taskId": t1, "since": 2}, token_a, note="observe after capture")
    check_equal(view2.get("revision"), 3, "observe#2.revision")
    check_equal(view2.get("nextCursor"), 3, "observe#2.nextCursor")
    events2 = view2.get("events")
    check(
        isinstance(events2, list)
        and len(events2) == 1
        and events2[0].get("revision") == 3
        and events2[0].get("kind") == "case.capture"
        and is_hex32(events2[0].get("executionId")),
        f"observe#2.events unexpected: {short(events2)}",
    )
    check_equal(
        view2.get("actions"),
        ["case.try", "case.compare", "task.handover", "task.release", "artifact.take"],
        "observe#2.actions",
    )
    check_equal(view2.get("caseId"), "orders-null", "observe#2.caseId")

    handover_params = {
        "taskId": t1,
        "requestId": "handover-1",
        "leaseEpoch": 1,
        "expectedRevision": 3,
        "nextTokenHash": sha256_hex(token_b),
    }
    handover = trial.expect_ok("python", "task.handover", handover_params, token_a, note="hand over to token B")
    expect_fields(
        handover,
        {"status": "transferred", "taskId": t1, "revision": 4, "leaseEpoch": 2, "remainingChecks": 7, "runtime": runtime},
        "handover",
    )

    # ------------------------------------------------------------------
    print("== phase 2: old authority is rejected, new owner continues ==", flush=True)
    trial.expect_error("node", "task.observe", {"taskId": t1}, token_a, "accessDenied", note="old token observe")
    compare_params = {
        "taskId": t1,
        "requestId": "compare-1",
        "leaseEpoch": 2,
        "expectedRevision": 4,
        "caseId": "orders-null",
        "checkRef": "prices-v1",
        "dataBaseline": "D0",
        "vary": ["source"],
        "candidates": ["S1", "S2"],
        "maxExecutions": 3,
    }
    old_write = dict(compare_params, requestId="compare-old")
    trial.expect_error("dotnet", "case.compare", old_write, token_a, "accessDenied", note="old token write")
    trial.expect_error("python", "task.handover", handover_params, token_a, "accessDenied", note="old token replay handover")

    view_b = trial.expect_ok("node", "task.observe", {"taskId": t1}, token_b, note="new owner observe")
    expect_fields(
        view_b,
        {"status": "completed", "revision": 4, "leaseEpoch": 2, "remainingChecks": 7, "caseId": "orders-null"},
        "observe#3",
    )
    check_equal(view_b.get("original"), baseline, "observe#3.original")
    check_equal(
        [(e.get("revision"), e.get("kind")) for e in view_b.get("events", [])],
        [(1, "admitted"), (2, "completed"), (3, "case.capture"), (4, "task.handover")],
        "observe#3.event log",
    )

    stale_epoch = dict(compare_params, requestId="compare-stale-epoch", leaseEpoch=1)
    trial.expect_error("dotnet", "case.compare", stale_epoch, token_b, "leaseChanged", note="old lease epoch")
    stale_rev = dict(compare_params, requestId="compare-stale-rev", expectedRevision=3)
    trial.expect_error("python", "case.compare", stale_rev, token_b, "changed", note="old revision")
    guarded = trial.expect_ok("node", "task.observe", {"taskId": t1, "since": 4}, token_b, note="guards did not mutate")
    check_equal(guarded.get("revision"), 4, "guarded.revision")
    check_equal(guarded.get("events"), [], "guarded.events")
    check_equal(guarded.get("remainingChecks"), 7, "guarded.remainingChecks")

    # ------------------------------------------------------------------
    print("== phase 3: compare, same-key replay, artifact take (relay task) ==", flush=True)
    compare = trial.expect_ok("dotnet", "case.compare", compare_params, token_b, note="compare candidates S1/S2")
    expect_fields(
        compare,
        {
            "status": "completed",
            "scope": runtime,
            "taskId": t1,
            "revision": 6,
            "leaseEpoch": 2,
            "remainingChecks": 4,
            "checksUsed": 3,
            "eligible": ["S1"],
            "expected": [100, 75],
            "advance": False,
            "effects": {"egress": "blocked"},
        },
        "compare",
    )
    cmp_exec = compare.get("executionId")
    check(is_hex32(cmp_exec), "compare.executionId must be 32 hex chars")
    check(cmp_exec != run_exec, "compare.executionId must differ from the run executionId")
    compare_baseline = compare.get("baseline")
    expect_fields(
        compare_baseline,
        {
            "state": "S0",
            "data": "D0",
            "result": "reproduced",
            "observed": [None, 75],
            "loaded": "S0",
            "sourceDigest": sha256_hex(SOURCES["S0"]),
        },
        "compare.baseline",
    )
    check_equal(compare_baseline.get("executionId"), cmp_exec, "compare.baseline.executionId == compare.executionId")
    check_equal(compare_baseline.get("environmentDigest"), baseline.get("environmentDigest"), "compare env digest")

    trials = compare.get("trials")
    check(isinstance(trials, list) and len(trials) == 2, f"compare.trials must hold 2 entries: {short(trials)}")
    good, bad = trials
    expect_fields(
        good,
        {
            "state": "S1",
            "data": "D0",
            "result": "passed",
            "observed": [100, 75],
            "loaded": "S1",
            "sourceDigest": sha256_hex(SOURCES["S1"]),
            "readSetComplete": False,
            "recovery": "rebuild",
        },
        "compare.trials[S1]",
    )
    expect_fields(
        bad,
        {
            "state": "S2",
            "data": "D0",
            "result": "failed",
            "observed": [None, 75],
            "loaded": "S2",
            "sourceDigest": sha256_hex(SOURCES["S2"]),
            "readSetComplete": False,
            "recovery": "rebuild",
        },
        "compare.trials[S2]",
    )
    check_equal(good.get("environmentDigest"), compare_baseline.get("environmentDigest"), "S1 env digest")
    check_equal(bad.get("environmentDigest"), compare_baseline.get("environmentDigest"), "S2 env digest")
    check(is_hex32(good.get("trialId")), "S1 trialId must be 32 hex chars")
    check(is_hex32(bad.get("trialId")), "S2 trialId must be 32 hex chars")
    artifact_id = good.get("artifactId")
    check_equal(artifact_id, "patch-" + good["trialId"], "S1 artifactId")
    check("artifactId" not in bad or bad.get("artifactId") is None, "failed trial must not expose an artifactId")
    check(is_hex32(good.get("executionId")) and is_hex32(bad.get("executionId")), "trial executionIds must be 32 hex")
    check_equal(len({cmp_exec, good["executionId"], bad["executionId"]}), 3, "compare execution ids must be distinct")
    check(isinstance(good.get("elapsedMs"), (int, float)) and good["elapsedMs"] >= 0, "S1 elapsedMs")
    check(isinstance(good.get("processId"), int) and good["processId"] > 0, "S1 processId")

    replay_params = dict(reversed(list(compare_params.items())))
    replay = trial.expect_ok("python", "case.compare", replay_params, token_b, note="same-key replay (reordered keys)")
    check_equal(replay, compare, "compare replay must be the identical stored receipt")

    conflict = dict(compare_params, dataBaseline="D1")
    trial.expect_error("node", "case.compare", conflict, token_b, "requestConflict", note="same key, different params")
    stale_after = dict(compare_params, requestId="compare-broke", expectedRevision=4)
    trial.expect_error("node", "case.compare", stale_after, token_b, "changed", note="stale revision after compare")

    view4 = trial.expect_ok("dotnet", "task.observe", {"taskId": t1, "since": 4}, token_b, note="observe after compare")
    check_equal(view4.get("revision"), 6, "observe#4.revision")
    check_equal(view4.get("nextCursor"), 6, "observe#4.nextCursor")
    check_equal(view4.get("trialIds"), [good["trialId"], bad["trialId"]], "observe#4.trialIds")
    check_equal(view4.get("artifactIds"), [artifact_id], "observe#4.artifactIds")
    check_equal(view4.get("remainingChecks"), 4, "observe#4.remainingChecks")
    check_equal(view4.get("status"), "completed", "observe#4.status")
    check_equal(view4.get("executionId"), cmp_exec, "observe#4.executionId")
    check_equal(
        [(e.get("revision"), e.get("kind"), e.get("executionId")) for e in view4.get("events", [])],
        [(5, "admitted", cmp_exec), (6, "completed", cmp_exec)],
        "observe#4.events",
    )
    check_equal(view4.get("latest"), unstamped(compare), "observe#4.latest == unstamped compare receipt")

    take_params = {
        "taskId": t1,
        "requestId": "take-1",
        "leaseEpoch": 2,
        "expectedRevision": 6,
        "artifactId": artifact_id,
    }
    take = trial.expect_ok("python", "artifact.take", take_params, token_b, note="take verified patch")
    expect_fields(
        take,
        {
            "status": "taken",
            "artifactId": artifact_id,
            "advance": False,
            "taskId": t1,
            "revision": 7,
            "leaseEpoch": 2,
            "remainingChecks": 4,
            "runtime": runtime,
        },
        "take",
    )
    artifact = take.get("artifact")
    expect_fields(
        artifact,
        {
            "kind": "source-replacement",
            "path": "pricing.sql",
            "content": SOURCES["S1"],
            "sha256": sha256_hex(SOURCES["S1"]),
            "baseSha256": sha256_hex(SOURCES["S0"]),
            "checkRef": "prices-v1",
            "source": "S1",
            "executionId": good["executionId"],
            "environmentDigest": good["environmentDigest"],
            "scope": runtime,
        },
        "take.artifact",
    )
    check_equal(
        set(artifact.keys()),
        {"kind", "path", "content", "sha256", "baseSha256", "checkRef", "source", "executionId", "environmentDigest", "scope"},
        "take.artifact keys",
    )
    replay_take = trial.expect_ok("node", "artifact.take", take_params, token_b, note="same-key take replay")
    check_equal(replay_take, take, "take replay must be the identical stored receipt")

    view5 = trial.expect_ok("dotnet", "task.observe", {"taskId": t1, "since": 6}, token_b, note="observe after take")
    check_equal(view5.get("revision"), 7, "observe#5.revision")
    events5 = view5.get("events")
    check(
        isinstance(events5, list)
        and len(events5) == 1
        and events5[0].get("revision") == 7
        and events5[0].get("kind") == "artifact.take"
        and is_hex32(events5[0].get("executionId")),
        f"observe#5.events unexpected: {short(events5)}",
    )

    print("== phase 3b: Python, Node and .NET see identical views and replays ==", flush=True)
    views = [
        trial.expect_ok(lang, "task.observe", {"taskId": t1, "since": 0}, token_b, note="cross-SDK observe")
        for lang in ("python", "node", "dotnet")
    ]
    check_equal(views[1], views[0], "node observe == python observe")
    check_equal(views[2], views[0], "dotnet observe == python observe")
    check_equal(views[0].get("revision"), 7, "cross-SDK observe revision")
    check_equal(views[0].get("artifactIds"), [artifact_id], "cross-SDK observe artifactIds")
    t1_final_view = views[0]

    for index, lang in enumerate(("python", "node", "dotnet")):
        replayed = trial.expect_ok(lang, "case.compare", compare_params, token_b, note="cross-SDK compare replay")
        check_equal(replayed, compare, f"{lang} compare replay == stored receipt")
        taken = trial.expect_ok(lang, "artifact.take", take_params, token_b, note="cross-SDK take replay")
        check_equal(taken, take, f"{lang} take replay == stored receipt")

    # ------------------------------------------------------------------
    print("== phase 4: a second task is isolated (swapped sources) ==", flush=True)
    swapped = {"S0": SOURCES["S0"], "S1": SOURCES["S2"], "S2": SOURCES["S1"]}
    t2_run_params = {
        "taskId": t2,
        "requestId": "run-1",
        "runtime": runtime,
        "dataBaseline": "D0",
        "checkRef": "prices-v1",
        "maxExecutions": 3,
        "goal": "Isolated swapped sources",
        "sources": swapped,
    }
    t2_run = trial.expect_ok("node", "task.run", t2_run_params, token_c, note="accept isolated task")
    expect_fields(
        t2_run,
        {"status": "completed", "scope": runtime, "taskId": t2, "revision": 2, "leaseEpoch": 1, "remainingChecks": 2},
        "t2.run",
    )
    t2_exec = t2_run.get("executionId")
    check(is_hex32(t2_exec) and t2_exec != run_exec, "t2 executionId must be fresh")
    t2_baseline = t2_run.get("baseline")
    expect_fields(
        t2_baseline,
        {"state": "S0", "data": "D0", "result": "reproduced", "observed": [None, 75], "loaded": "S0"},
        "t2.run.baseline",
    )
    t2_capture_params = {
        "taskId": t2,
        "requestId": "capture-1",
        "leaseEpoch": 1,
        "expectedRevision": 2,
        "caseId": "orders-null",
        "executionId": t2_exec,
    }
    t2_capture = trial.expect_ok("dotnet", "case.capture", t2_capture_params, token_c, note="capture isolated task")
    expect_fields(
        t2_capture,
        {"status": "captured", "revision": 3, "leaseEpoch": 1, "remainingChecks": 2, "taskId": t2},
        "t2.capture",
    )

    t2_compare_params = {
        "taskId": t2,
        "requestId": "compare-1",
        "leaseEpoch": 1,
        "expectedRevision": 3,
        "caseId": "orders-null",
        "checkRef": "prices-v1",
        "dataBaseline": "D0",
        "vary": ["source"],
        "candidates": ["S2"],
        "maxExecutions": 2,
    }
    trial.expect_error("python", "task.observe", {"taskId": t2}, token_b, "accessDenied", note="T1 owner cannot observe T2")
    trial.expect_error("node", "task.observe", {"taskId": t1}, token_c, "accessDenied", note="T2 owner cannot observe T1")
    trial.expect_error(
        "dotnet", "case.compare", t2_compare_params, token_b, "accessDenied", note="T1 owner cannot write T2 with same key"
    )
    t1_take_again = {
        "taskId": t1,
        "requestId": "take-1",
        "leaseEpoch": 2,
        "expectedRevision": 7,
        "artifactId": artifact_id,
    }
    trial.expect_error(
        "python", "artifact.take", t1_take_again, token_c, "accessDenied", note="T2 owner cannot take T1 artifact"
    )

    t2_compare = trial.expect_ok("python", "case.compare", t2_compare_params, token_c, note="compare isolated task (same key)")
    expect_fields(
        t2_compare,
        {
            "status": "completed",
            "taskId": t2,
            "revision": 5,
            "leaseEpoch": 1,
            "remainingChecks": 0,
            "checksUsed": 2,
            "eligible": ["S2"],
            "scope": runtime,
        },
        "t2.compare",
    )
    t2_cmp_exec = t2_compare.get("executionId")
    check(is_hex32(t2_cmp_exec) and t2_cmp_exec != cmp_exec, "t2 compare executionId must be fresh")
    t2_trials = t2_compare.get("trials")
    check(isinstance(t2_trials, list) and len(t2_trials) == 1, f"t2.compare.trials: {short(t2_trials)}")
    t2_good = t2_trials[0]
    expect_fields(
        t2_good,
        {
            "state": "S2",
            "result": "passed",
            "observed": [100, 75],
            "loaded": "S2",
            "sourceDigest": sha256_hex(SOURCES["S1"]),
        },
        "t2.compare.trials[0]",
    )
    t2_artifact_id = t2_good.get("artifactId")
    check(
        isinstance(t2_artifact_id, str)
        and t2_artifact_id == "patch-" + t2_good.get("trialId", "")
        and t2_artifact_id != artifact_id,
        "t2 artifactId must be a distinct patch artifact",
    )
    check_equal(
        t2_compare.get("baseline", {}).get("environmentDigest"),
        baseline.get("environmentDigest"),
        "t2 environment digest equals T1 (same runtime and data baseline)",
    )

    t2_take_params = {
        "taskId": t2,
        "requestId": "take-1",
        "leaseEpoch": 1,
        "expectedRevision": 5,
        "artifactId": t2_artifact_id,
    }
    t2_take = trial.expect_ok("dotnet", "artifact.take", t2_take_params, token_c, note="take isolated artifact")
    expect_fields(
        t2_take,
        {"status": "taken", "artifactId": t2_artifact_id, "taskId": t2, "revision": 6, "leaseEpoch": 1, "remainingChecks": 0},
        "t2.take",
    )
    t2_artifact = t2_take.get("artifact")
    expect_fields(
        t2_artifact,
        {
            "kind": "source-replacement",
            "path": "pricing.sql",
            "content": SOURCES["S1"],
            "sha256": sha256_hex(SOURCES["S1"]),
            "baseSha256": sha256_hex(SOURCES["S0"]),
            "source": "S2",
            "scope": runtime,
        },
        "t2.take.artifact",
    )

    t1_again = trial.expect_ok("node", "task.observe", {"taskId": t1, "since": 0}, token_b, note="T1 unchanged after T2 work")
    check_equal(t1_again, t1_final_view, "T1 view must be untouched by the isolated task")
    t2_replay = trial.expect_ok("node", "case.compare", t2_compare_params, token_c, note="T2 same-key replay")
    check_equal(t2_replay, t2_compare, "T2 compare replay must be identical")
    t2_take_replay = trial.expect_ok("python", "artifact.take", t2_take_params, token_c, note="T2 take replay")
    check_equal(t2_take_replay, t2_take, "T2 take replay must be identical")
    t1_replay_again = trial.expect_ok("node", "case.compare", compare_params, token_b, note="T1 replay unchanged")
    check_equal(t1_replay_again, compare, "T1 compare replay must stay identical")

    # ------------------------------------------------------------------
    print("== phase 5: cancel and disconnect (reconnect task) ==", flush=True)
    custom_sources: dict[str, str] = {"S0": SOURCES["S0"]}
    for index in range(1, 17):
        custom_sources[f"C{index:02d}"] = (
            f"SELECT subtotal - COALESCE(discount, 0) FROM orders ORDER BY id /* c{index:02d} */"
        )
    all_candidates = [f"C{index:02d}" for index in range(1, 17)]
    n_cancel = 16 if runtime == "host-fixture" else 2
    n_drop = 16 if runtime == "host-fixture" else 1
    cancel_candidates = all_candidates[:n_cancel]
    drop_candidates = all_candidates[:n_drop]
    t3_max = 64
    t3_run_params = {
        "taskId": t3,
        "requestId": "run-1",
        "runtime": runtime,
        "dataBaseline": "D0",
        "checkRef": "prices-v1",
        "maxExecutions": t3_max,
        "goal": "Cancel and reconnect",
        "sources": custom_sources,
    }
    t3_run = trial.expect_ok("dotnet", "task.run", t3_run_params, token_d, note="accept reconnect task (17 sources)")
    expect_fields(
        t3_run,
        {
            "status": "completed",
            "scope": runtime,
            "taskId": t3,
            "revision": 2,
            "leaseEpoch": 1,
            "remainingChecks": t3_max - 1,
        },
        "t3.run",
    )
    t3_exec = t3_run.get("executionId")
    check(is_hex32(t3_exec), "t3 executionId must be 32 hex chars")
    t3_capture_params = {
        "taskId": t3,
        "requestId": "capture-1",
        "leaseEpoch": 1,
        "expectedRevision": 2,
        "caseId": "orders-null",
        "executionId": t3_exec,
    }
    t3_capture = trial.expect_ok("python", "case.capture", t3_capture_params, token_d, note="capture reconnect task")
    expect_fields(
        t3_capture,
        {"status": "captured", "revision": 3, "leaseEpoch": 1, "remainingChecks": t3_max - 1, "taskId": t3},
        "t3.capture",
    )

    def t3_compare_params(request_id: str, expected_revision: int, candidates: list[str]) -> dict[str, Any]:
        return {
            "taskId": t3,
            "requestId": request_id,
            "leaseEpoch": 1,
            "expectedRevision": expected_revision,
            "caseId": "orders-null",
            "checkRef": "prices-v1",
            "dataBaseline": "D0",
            "vary": ["source"],
            "candidates": list(candidates),
            "maxExecutions": 1 + len(candidates),
        }

    # --- compare-1: Node SDK call cancelled while the daemon is running it ---
    compare1_params = t3_compare_params("compare-1", 3, cancel_candidates)
    started = trial.sdks["node"].start("case.compare", compare1_params, token_d, timeout=300.0)
    trial.log_event(f"node   case.compare   started ({len(cancel_candidates)} candidates, will be cancelled while running)")
    running1 = wait_until_running(trial, "python", token_d, t3, timeout=30.0)
    exec1 = running1.get("executionId")
    check(is_hex32(exec1) and exec1 != t3_exec, "running compare executionId must be fresh")
    expect_fields(
        running1,
        {
            "status": "running",
            "revision": 4,
            "leaseEpoch": 1,
            "remainingChecks": (t3_max - 1) - (1 + n_cancel),
            "actions": ["task.observe", "task.cancel"],
            "trialIds": [],
            "artifactIds": [],
        },
        "running compare view",
    )
    running_events = running1.get("events", [])
    check_equal(
        [(e.get("revision"), e.get("kind")) for e in running_events],
        [(1, "admitted"), (2, "completed"), (3, "case.capture"), (4, "admitted")],
        "running compare event log",
    )
    check_equal(running_events[-1].get("executionId"), exec1, "running compare last event executionId")

    ack = started.cancel()
    trial.log_event(f"node   case.compare   cancel requested (ack={ack})")
    cancelled = started.wait(30.0)
    trial.log_event(f"node   case.compare   {cancelled.describe()}")
    check(
        not cancelled.ok and cancelled.kind == "cancelled",
        f"Node SDK cancellation must raise TaskCancelledError, got {cancelled.describe()}",
    )

    expected_after_compare1 = (t3_max - 1) - (1 + n_cancel)
    completed1 = wait_not_running(trial, "dotnet", token_d, t3, since=4, timeout=completion_timeout)
    expect_fields(
        completed1,
        {
            "status": "completed",
            "revision": 5,
            "executionId": exec1,
            "remainingChecks": expected_after_compare1,
        },
        "compare1 final view",
    )
    check_equal(len(completed1.get("trialIds", [])), n_cancel, "compare1 trial count")
    check_equal(len(completed1.get("artifactIds", [])), n_cancel, "compare1 artifact count")
    check_equal(
        [(e.get("revision"), e.get("kind")) for e in completed1.get("events", [])],
        [(5, "completed")],
        "compare1 completion event",
    )

    compare1 = trial.expect_ok(
        "python", "case.compare", compare1_params, token_d, timeout=180.0, note="same-key retry after cancelled client"
    )
    expect_fields(
        compare1,
        {
            "status": "completed",
            "taskId": t3,
            "revision": 5,
            "leaseEpoch": 1,
            "executionId": exec1,
            "remainingChecks": expected_after_compare1,
            "checksUsed": 1 + n_cancel,
            "eligible": cancel_candidates,
            "scope": runtime,
        },
        "compare1 receipt",
    )
    check_equal([item.get("state") for item in compare1.get("trials", [])], cancel_candidates, "compare1 trial order")
    for item in compare1.get("trials", []):
        expect_fields(item, {"result": "passed", "observed": [100, 75]}, "compare1 trial")
        check_equal(item.get("loaded"), item.get("state"), "compare1 trial loaded == state")
        check_equal(item.get("artifactId"), "patch-" + item.get("trialId", ""), "compare1 trial artifactId")
    replay1 = trial.expect_ok("dotnet", "case.compare", compare1_params, token_d, note="compare1 replay via .NET")
    check_equal(replay1, compare1, "compare1 replay must be identical")

    # --- compare-2: raw CLI client killed mid-request (disconnect) ---
    compare2_params = t3_compare_params("compare-2", 5, drop_candidates)
    raw_env = dict(os.environ)
    raw_env[AUTH_ENV] = token_d
    raw_env["CHRIX_HOME"] = str(trial.home)
    raw_proc = subprocess.Popen(
        [*trial.cli_prefix, "task", "rpc"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=raw_env,
        cwd=str(trial.work),
    )
    raw_payload = json.dumps(
        {"method": "case.compare", "params": compare2_params}, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    try:
        try:
            raw_proc.stdin.write(raw_payload)  # type: ignore[union-attr]
            raw_proc.stdin.flush()  # type: ignore[union-attr]
            raw_proc.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        trial.log_event(f"raw    case.compare   sent ({len(drop_candidates)} candidates, client will be killed mid-flight)")
        running2 = wait_until_running(trial, "python", token_d, t3, timeout=30.0)
        exec2 = running2.get("executionId")
        check(is_hex32(exec2) and exec2 != exec1, "running compare-2 executionId must be fresh")
        expect_fields(
            running2,
            {
                "status": "running",
                "revision": 6,
                "remainingChecks": expected_after_compare1 - (1 + n_drop),
            },
            "running compare-2 view",
        )
        running2_events = running2.get("events", [])
        check_equal(running2_events[-1], {"revision": 6, "kind": "admitted", "executionId": exec2}, "compare-2 admitted event")
    finally:
        if raw_proc.poll() is None:
            raw_proc.kill()
        raw_proc.wait(timeout=10)
    trial.log_event("raw    client killed (disconnected mid-request)")

    pending = trial.expect_ok(
        "python", "case.compare", compare2_params, token_d, timeout=180.0, note="same-key retry while disconnected request runs"
    )
    early_receipt: dict[str, Any] | None = None
    if pending.get("status") in ("running", "executionUnknown"):
        check_equal(set(pending.keys()), {"status", "executionId"}, "pending replay must carry only status and executionId")
        check_equal(pending.get("executionId"), exec2, "pending replay executionId")
        trial.log_event(f"same-key while running -> {pending['status']} {exec2}")
    elif pending.get("status") == "completed":
        check_equal(pending.get("executionId"), exec2, "early completed replay executionId")
        check_equal(len(pending.get("trials", [])), n_drop, "early completed replay trial count")
        trial.log_event("same-key while running -> already completed receipt")
        early_receipt = pending
    else:
        raise CheckFailure(f"unexpected pending replay: {short(pending)}")

    expected_after_compare2 = expected_after_compare1 - (1 + n_drop)
    completed2 = wait_not_running(trial, "dotnet", token_d, t3, since=6, timeout=completion_timeout)
    expect_fields(
        completed2,
        {
            "status": "completed",
            "revision": 7,
            "executionId": exec2,
            "remainingChecks": expected_after_compare2,
        },
        "compare2 final view",
    )
    check_equal(len(completed2.get("trialIds", [])), n_cancel + n_drop, "total trial count")
    check_equal(len(completed2.get("artifactIds", [])), n_cancel + n_drop, "total artifact count")

    compare2 = trial.expect_ok(
        "dotnet", "case.compare", compare2_params, token_d, timeout=180.0, note="same-key retry after disconnect completed"
    )
    expect_fields(
        compare2,
        {
            "status": "completed",
            "taskId": t3,
            "revision": 7,
            "leaseEpoch": 1,
            "executionId": exec2,
            "remainingChecks": expected_after_compare2,
            "checksUsed": 1 + n_drop,
            "eligible": drop_candidates,
            "scope": runtime,
        },
        "compare2 receipt",
    )
    check_equal([item.get("state") for item in compare2.get("trials", [])], drop_candidates, "compare2 trial order")
    for item in compare2.get("trials", []):
        expect_fields(item, {"result": "passed", "observed": [100, 75]}, "compare2 trial")
        check_equal(item.get("artifactId"), "patch-" + item.get("trialId", ""), "compare2 trial artifactId")
    if early_receipt is not None:
        check_equal(compare2, early_receipt, "early completed receipt must match the final receipt")
    replay2 = trial.expect_ok("node", "case.compare", compare2_params, token_d, note="compare2 replay via Node")
    check_equal(replay2, compare2, "compare2 replay must be identical")

    view_t3 = trial.expect_ok("python", "task.observe", {"taskId": t3, "since": 5}, token_d, note="observe after disconnect")
    check_equal(view_t3.get("revision"), 7, "t3 observe revision")
    check_equal(view_t3.get("executionId"), exec2, "t3 observe executionId")
    check_equal(
        [(e.get("revision"), e.get("kind"), e.get("executionId")) for e in view_t3.get("events", [])],
        [(6, "admitted", exec2), (7, "completed", exec2)],
        "disconnect event log",
    )

    # ------------------------------------------------------------------
    print("== phase 6: each SDK cancels a blocking task.observe ==", flush=True)
    current_rev = 7
    for index, lang in enumerate(("python", "node", "dotnet")):
        observe_params = {"taskId": t3, "since": current_rev, "waitMs": 2000}
        handle = trial.sdks[lang].start("task.observe", observe_params, token_d, timeout=30.0)
        trial.log_event(f"{lang:<6} task.observe   started (waitMs=2000, blocking)")
        time.sleep(0.3)
        handle.cancel()
        outcome = handle.wait(20.0)
        trial.log_event(f"{lang:<6} task.observe   {outcome.describe()}")
        check(
            not outcome.ok and outcome.kind == "cancelled",
            f"{lang} SDK cancel of blocking observe must yield cancelled, got {outcome.describe()}",
        )
        checker = ("python", "node", "dotnet")[(index + 1) % 3]
        after = trial.expect_ok(
            checker,
            "task.observe",
            {"taskId": t3, "since": current_rev},
            token_d,
            note=f"state unchanged after {lang} cancel",
        )
        expect_fields(
            after,
            {
                "status": "completed",
                "revision": current_rev,
                "remainingChecks": expected_after_compare2,
                "executionId": exec2,
            },
            f"after {lang} cancel",
        )
        check_equal(after.get("events"), [], f"after {lang} cancel events")
        check_equal(len(after.get("trialIds", [])), n_cancel + n_drop, f"after {lang} cancel trialIds")
        check_equal(len(after.get("artifactIds", [])), n_cancel + n_drop, f"after {lang} cancel artifactIds")

    # The daemon keeps serving a cancelled long-poll until its waitMs expires
    # (the client is gone, but the admitted observe still polls the journal).
    # Let those server-side handles finish before reading and removing the state.
    time.sleep(2.5)

    # ------------------------------------------------------------------
    print("== phase 7: journal hygiene ==", flush=True)
    secrets_by_name = {"A": token_a, "B": token_b, "C": token_c, "D": token_d}
    for task_id in (t1, t2, t3):
        path = trial.home / ".tasks-v1" / task_id / "journal.json"
        check(path.is_file(), f"journal.json missing for {task_id}: {path}")
        text = path.read_text(encoding="utf-8")
        for name, secret in secrets_by_name.items():
            check(secret not in text, f"journal for {task_id} must not contain raw token {name}")
    t1_journal = (trial.home / ".tasks-v1" / t1 / "journal.json").read_text(encoding="utf-8")
    check(sha256_hex(token_b) in t1_journal, "T1 journal must record the new owner as a token hash")

    print(
        f"PASS task-sdk live relay: python + node + dotnet, {trial.steps} synchronous RPCs + "
        f"started/cancelled calls, runtime={runtime}, tasks={t1},{t2},{t3}",
        flush=True,
    )


# ---------------------------------------------------------------------------
# .NET bridge build
# ---------------------------------------------------------------------------

def build_dotnet_driver(repo: Path, live_dir: Path, work: Path) -> Path:
    sdk_project = repo / "sdk" / "dotnet" / "Chrix.Sdk.csproj"
    program = live_dir / "dotnet" / "Program.cs"
    check(sdk_project.is_file(), f"missing .NET SDK project: {sdk_project}")
    check(program.is_file(), f"missing .NET live bridge source: {program}")
    build_dir = work / "dotnet-driver"
    build_dir.mkdir(parents=True, exist_ok=True)
    project = build_dir / "Chrix.TaskSdk.Live.csproj"
    project.write_text(
        f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <AssemblyName>Chrix.TaskSdk.Live</AssemblyName>
    <RootNamespace>Chrix.TaskSdk.Live</RootNamespace>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <LangVersion>latest</LangVersion>
    <IsPackable>false</IsPackable>
    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>
  </PropertyGroup>
  <ItemGroup>
    <Compile Include="{xml_escape(str(program))}" />
    <ProjectReference Include="{xml_escape(str(sdk_project))}" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    artifacts = work / "dotnet-artifacts"
    command = [
        "dotnet",
        "build",
        str(project),
        "-c",
        "Release",
        "--nologo",
        "-v",
        "q",
        "--artifacts-path",
        str(artifacts),
    ]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
    if proc.returncode != 0:
        raise RuntimeError(f"dotnet build failed ({proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
    matches = sorted(artifacts.rglob("Chrix.TaskSdk.Live.dll"))
    if not matches:
        raise RuntimeError(f"Chrix.TaskSdk.Live.dll not found under {artifacts}")
    return matches[0]


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--cli",
        default=None,
        help=f"real chrix-tasks CLI path (default: <repo>/{DEFAULT_CLI.as_posix()}; .dll runs through dotnet)",
    )
    parser.add_argument("--linux", action="store_true", help="run the trial with runtime=chrix-linux instead of host-fixture")
    parser.add_argument("--repo", default=None, help="repository root containing sdk/ (default: derived from this script)")
    parser.add_argument("--keep", action="store_true", help="keep the temporary CHRIX_HOME and print its path")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo = Path(args.repo).resolve() if args.repo else DEFAULT_REPO
    sdk_files = {
        "python": repo / "sdk" / "python" / "chrix_tasks.py",
        "node": repo / "sdk" / "js" / "chrix-tasks.mjs",
        "dotnet": repo / "sdk" / "dotnet" / "Chrix.Sdk.csproj",
    }
    for lang, path in sdk_files.items():
        if not path.is_file():
            print(f"FAIL task-sdk live: missing {lang} SDK file: {path}", flush=True)
            return 1

    cli = Path(args.cli).resolve() if args.cli else (repo / DEFAULT_CLI).resolve()
    if not cli.is_file():
        print(f"FAIL task-sdk live: real CLI not found: {cli}", flush=True)
        return 1
    cli_prefix = ["dotnet", str(cli)] if cli.suffix.lower() == ".dll" else [str(cli)]
    runtime = "chrix-linux" if args.linux else "host-fixture"

    asset_dir: Path | None = None
    if args.linux:
        configured = os.environ.get("CHRIX_TASK_ASSETS")
        asset_dir = Path(configured).resolve() if configured else (cli.parent / "linux")
        missing = [name for name in ("chrix-whp.exe", "bzImage", "orders.cpio") if not (asset_dir / name).is_file()]
        if missing:
            print(
                "SKIP task-sdk live: --linux requires chrix-whp.exe, bzImage and orders.cpio in "
                f"CHRIX_TASK_ASSETS or {cli.parent / 'linux'} (missing: {', '.join(missing)})",
                flush=True,
            )
            return 0

    node = shutil.which("node")
    if not node:
        print("FAIL task-sdk live: node is not on PATH", flush=True)
        return 1
    dotnet = shutil.which("dotnet")
    if not dotnet:
        print("FAIL task-sdk live: dotnet is not on PATH", flush=True)
        return 1

    work = Path(tempfile.mkdtemp(prefix="chrix-task-sdk-live-"))
    home = work / "home"
    home.mkdir()
    saved_env = {key: os.environ.get(key) for key in (AUTH_ENV, "CHRIX_HOME", "CHRIX_DAEMON_IDLE_SECONDS", "CHRIX_TASK_ASSETS")}
    os.environ.pop(AUTH_ENV, None)
    os.environ["CHRIX_HOME"] = str(home)
    os.environ["CHRIX_DAEMON_IDLE_SECONDS"] = "5"
    if asset_dir is not None:
        os.environ["CHRIX_TASK_ASSETS"] = str(asset_dir)

    node_sdk: DriverSdk | None = None
    dotnet_sdk: DriverSdk | None = None
    try:
        try:
            dotnet_driver = build_dotnet_driver(repo, HERE, work)
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL task-sdk live: .NET live bridge build failed: {exc}", flush=True)
            return 1

        python_sdk = PythonSdk(repo / "sdk" / "python", cli_prefix, home)
        node_sdk = DriverSdk(
            "node",
            [node, str(HERE / "node_driver.mjs"), str(repo / "sdk" / "js" / "chrix-tasks.mjs")],
            cli_prefix,
            home,
            HERE,
        )
        dotnet_sdk = DriverSdk("dotnet", [dotnet, str(dotnet_driver)], cli_prefix, home, HERE)
        trial = LiveTrial(
            {"python": python_sdk, "node": node_sdk, "dotnet": dotnet_sdk},
            home,
            work,
            runtime,
            cli_prefix,
        )
        print(f"task-sdk live: runtime={runtime} cli={cli_prefix}", flush=True)
        run_trial(trial, runtime)
        return 0
    except CheckFailure as exc:
        print(f"FAIL task-sdk live: {exc}", flush=True)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL task-sdk live: unexpected {type(exc).__name__}: {exc}", flush=True)
        return 1
    finally:
        for driver in (node_sdk, dotnet_sdk):
            if driver is not None:
                try:
                    driver.close()
                except Exception:  # noqa: BLE001
                    pass
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        if args.keep:
            print(f"kept temporary state: {work}", flush=True)
        else:
            for _ in range(40):
                try:
                    shutil.rmtree(work)
                    break
                except OSError:
                    time.sleep(0.25)


if __name__ == "__main__":
    raise SystemExit(main())
