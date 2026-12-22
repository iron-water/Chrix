"""Real-daemon regression for session.* execution, cancellation and concurrency.

Starts its own isolated daemon from a bundle directory (like ``tests/ports/machine.py``),
creates one trusted amd64 machine through the CLI and then drives ``session.*`` over the
Python SDK. It never touches the default pipe, the user's ``CHRIX_HOME`` or host settings.
"""
import argparse
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
import chrix  # noqa: E402

CHECKS = 0


def ok(label: str) -> None:
    global CHECKS
    CHECKS += 1
    print(f"PASS {label}", flush=True)


def fail(label: str, detail: str) -> None:
    raise AssertionError(f"{label}: {detail}")


def expect_error(label: str, fn, code: int) -> None:
    try:
        result = fn()
    except chrix.RpcError as exc:
        if exc.code != code:
            fail(label, f"expected {code}, got {exc.code} {exc.message!r}")
        return
    fail(label, f"expected RPC error {code}, got {result!r}")


def session_exec(client, name, iid, sid, command, *, timeout_ms=60000, persistent_shell=None,
                 capture_stdout=True, capture_stderr=False):
    """session.exec over raw streams; the daemon discards output of unclaimed streams."""
    params = {"name": name, "sessionId": sid, "command": command, "timeoutMs": timeout_ms, "expectedId": iid}
    if persistent_shell is not None:
        params["persistentShell"] = persistent_shell
    streams = {}
    if capture_stdout:
        streams["stdout"] = ("download", None)
    if capture_stderr:
        streams["stderr"] = ("download", None)
    result, outputs, _ack = client._call_with_streams(
        "session.exec", params, streams=streams, timeout=timeout_ms / 1000.0 + 30.0
    )
    return result, outputs.get("stdout", b""), outputs.get("stderr", b"")


def session_run(client, name, iid, sid, argv, *, cwd="/", stdin=b"", timeout_ms=60000, capture_stderr=True):
    params = {"name": name, "sessionId": sid, "argv": list(argv), "cwd": cwd,
              "timeoutMs": timeout_ms, "expectedId": iid}
    streams = {"stdout": ("download", None)}
    if capture_stderr:
        streams["stderr"] = ("download", None)
    if stdin:
        streams["stdin"] = ("upload", stdin)
    result, outputs, _ack = client._call_with_streams(
        "session.run", params, streams=streams, timeout=timeout_ms / 1000.0 + 30.0
    )
    return result, outputs.get("stdout", b""), outputs.get("stderr", b"")


def cancel_case(client, canceller, name, iid, sid, method, extra, label):
    """Start a long guest command, cancel it from another connection, expect a final exit."""
    exec_id = f"{label}-{secrets.token_hex(4)}"
    params = {"name": name, "sessionId": sid, "expectedId": iid, "timeoutMs": 60000, "executionId": exec_id}
    params.update(extra)
    box = {}

    def invoke():
        try:
            box["result"] = client.call(method, params, timeout=60.0)
        except BaseException as exc:  # noqa: BLE001 - reported as a check failure below
            box["error"] = exc

    worker = threading.Thread(target=invoke, daemon=True)
    worker.start()
    ack = None
    found = False
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            ack = canceller.exec_cancel(name, exec_id, expected_id=iid)
            found = True
            break
        except chrix.NotFoundError:
            time.sleep(0.05)
    if not found:
        fail(label, "exec.cancel never observed the running execution")
    if ack != {"cancelled": True}:
        fail(label, f"exec.cancel acknowledgement: {ack!r}")
    worker.join(25.0)
    if worker.is_alive():
        fail(label, "cancelled call did not settle with a final exit")
    if "error" in box:
        fail(label, f"cancelled call must settle with the final exit, got {box['error']!r}")
    result = box["result"]
    code = result.get("exit") if isinstance(result, dict) else None
    if not isinstance(code, int) or not 128 < code <= 255:
        fail(label, f"cancelled exit must be 128+signal, got {result!r}")
    if not isinstance(result.get("elapsedMs"), int):
        fail(label, f"cancelled result lacks elapsedMs: {result!r}")
    after = canceller.exec_cancel(name, exec_id, expected_id=iid)
    if after != {"cancelled": False}:
        fail(label, f"cancel after completion must be cancelled=false, got {after!r}")
    return code


def check_session_lifecycle(client, name, iid):
    stopped = "sess-stop"
    client.call("machine.create", {"name": stopped})
    try:
        expect_error("session.open on a stopped machine",
                     lambda: client.session_open(stopped), -32005)
        expect_error("session.open unknown machine",
                     lambda: client.session_open("zz-no-such"), -32004)
    finally:
        client.call("machine.delete", {"name": stopped})

    opened = client.session_open(name, persistent_shell=True, expected_id=iid)
    sid = opened["sessionId"]
    if not isinstance(sid, str) or not sid:
        fail("session.open", f"sessionId: {opened!r}")
    if opened["instanceId"] != iid or opened["persistentShell"] is not True:
        fail("session.open", f"result: {opened!r}")
    if client.session_status(name, sid, expected_id=iid) != opened:
        fail("session.status", f"expected {opened!r}")

    result, out, _ = session_exec(client, name, iid, sid, "printf hi")
    if (result["exit"], out) != (0, b"hi"):
        fail("session.exec", f"exit/output: {result!r} {out!r}")
    result, out, _ = session_exec(client, name, iid, sid, "printf x; false")
    if (result["exit"], out) != (1, b"x"):
        fail("session.exec exit status", f"{result!r} {out!r}")

    # The persistent shell keeps working directory and environment across session.exec.
    session_exec(client, name, iid, sid, "cd /tmp && export CHRIX_SESSION_MARK=kept")
    result, out, _ = session_exec(client, name, iid, sid, "printf '%s:%s' \"$PWD\" \"$CHRIX_SESSION_MARK\"")
    if (result["exit"], out) != (0, b"/tmp:kept"):
        fail("persistent shell state", f"{result!r} {out!r}")

    # One-shot guest shell keeps stdin and a separate stderr stream, and leaves the shell alive.
    result, out, err = session_exec(client, name, iid, sid, "cat; printf two >&2; exit 4",
                                    persistent_shell=False, capture_stderr=True)
    if (result["exit"], out, err) != (4, b"", b"two"):
        fail("one-shot session.exec", f"{result!r} {out!r} {err!r}")

    result, out, err = session_run(client, name, iid, sid, ["/bin/cat"], stdin=b"sin")
    if (result["exit"], out, err) != (0, b"sin", b""):
        fail("session.run with stdin", f"{result!r} {out!r} {err!r}")
    result, out, _ = session_exec(client, name, iid, sid, "printf alive")
    if (result["exit"], out) != (0, b"alive"):
        fail("persistent shell survives one-shot calls", f"{result!r} {out!r}")

    # A persistent PTY is one combined text channel: no separate stderr stream.
    expect_error("persistent shell rejects a separate stderr stream",
                 lambda: client._call_with_streams(
                     "session.exec",
                     {"name": name, "sessionId": sid, "command": "printf x", "expectedId": iid},
                     streams={"stderr": ("download", None)}, timeout=30.0),
                 -32003)

    # The lease is bound to the opening control connection.
    other = chrix.connect(client.pipe_name, timeout=60.0)
    try:
        expect_error("session lease is connection-bound",
                     lambda: other.session_status(name, sid, expected_id=iid), -32004)
        expect_error("foreign session.close",
                     lambda: other.session_close(name, sid, expected_id=iid), -32004)
        expect_error("foreign session.exec",
                     lambda: other.call("session.exec", {"name": name, "sessionId": sid,
                                                         "command": "printf x", "expectedId": iid}),
                     -32004)
    finally:
        other.close()

    if client.session_close(name, sid, expected_id=iid) != {"closed": True}:
        fail("session.close", "result")
    expect_error("status after close", lambda: client.session_status(name, sid, expected_id=iid), -32004)
    expect_error("double session.close", lambda: client.session_close(name, sid, expected_id=iid), -32004)
    expect_error("unknown session status", lambda: client.session_status(name, "zz-no-such", expected_id=iid), -32004)
    expect_error("unknown session exec", lambda: client.call(
        "session.exec", {"name": name, "sessionId": "zz-no-such", "command": "printf x", "expectedId": iid}), -32004)
    ok("session lifecycle, streams, shell state and lease binding")


def check_cancellation(client, canceller, name, iid):
    opened = client.session_open(name, persistent_shell=True, expected_id=iid)
    sid = opened["sessionId"]

    # 1. persistent session.exec: the shell survives and keeps its state.
    session_exec(client, name, iid, sid, "cd /tmp && export CHRIX_CANCEL_MARK=kept")
    code = cancel_case(client, canceller, name, iid, sid, "session.exec",
                       {"command": "sleep 30"}, "persistent-exec")
    if code not in (143, 137, 130):
        fail("persistent cancel exit", f"the guest shell must report the command's own signal status, got {code}")
    if client.session_status(name, sid, expected_id=iid)["sessionId"] != sid:
        fail("session after cancel", "the persistent lease was retired by the cancellation")
    result, out, _ = session_exec(client, name, iid, sid, "printf '%s:%s' \"$PWD\" \"$CHRIX_CANCEL_MARK\"")
    if (result["exit"], out) != (0, b"/tmp:kept"):
        fail("shell state survives a cancelled command", f"{result!r} {out!r}")
    ok(f"persistent session.exec cancel settles with exit {code} and keeps the shell")

    # 2. session.run: argv one-shot, cancelled through the broker.
    code = cancel_case(client, canceller, name, iid, sid, "session.run",
                       {"argv": ["/bin/sleep", "30"], "cwd": "/"}, "run")
    result, out, _ = session_exec(client, name, iid, sid, "printf alive")
    if (result["exit"], out) != (0, b"alive"):
        fail("session after session.run cancel", f"{result!r} {out!r}")
    ok(f"session.run cancel settles with exit {code} and keeps the session")

    # 3. one-shot session.exec (no persistent shell).
    code = cancel_case(client, canceller, name, iid, sid, "session.exec",
                       {"command": "sleep 30", "persistentShell": False}, "oneshot-exec")
    result, out, _ = session_exec(client, name, iid, sid, "printf alive")
    if (result["exit"], out) != (0, b"alive"):
        fail("session after one-shot cancel", f"{result!r} {out!r}")
    ok(f"one-shot session.exec cancel settles with exit {code}")

    # 4. unknown execution ids stay not-found for cancel.
    expect_error("cancel unknown executionId",
                 lambda: canceller.exec_cancel(name, "zz-no-such-exec", expected_id=iid), -32004)
    client.session_close(name, sid, expected_id=iid)


def check_sdk_cancel(client, name, iid):
    """The SDK cancel event must raise Cancelled and leave the same session usable."""
    opened = client.session_open(name, persistent_shell=True, expected_id=iid)
    sid = opened["sessionId"]
    exec_id = f"sdk-cancel-{secrets.token_hex(4)}"
    params = {"name": name, "sessionId": sid, "command": "sleep 30", "timeoutMs": 60000,
              "expectedId": iid, "executionId": exec_id}
    cancel = threading.Event()
    timer = threading.Timer(0.4, cancel.set)
    timer.start()
    raised = False
    try:
        client._call_with_streams(
            "session.exec", params, streams={"stdout": ("download", None)},
            timeout=75.0, cancel=cancel,
            cancel_params={"name": name, "executionId": exec_id, "expectedId": iid},
            raise_on_cancel=True,
        )
    except chrix.Cancelled:
        raised = True
    except BaseException as exc:  # noqa: BLE001
        fail("SDK cancel", f"expected Cancelled, got {exc!r}")
    finally:
        timer.join()
    if not raised:
        fail("SDK cancel", "the cancelled call did not raise Cancelled")
    result, out, _ = session_exec(client, name, iid, sid, "printf alive")
    if (result["exit"], out) != (0, b"alive"):
        fail("session after SDK cancel", f"{result!r} {out!r}")
    client.session_close(name, sid, expected_id=iid)
    ok("SDK cancel raises Cancelled and leaves the session usable")


def check_concurrency(client, name, iid):
    # 1. concurrent operations against the same persistent shell conflict, never hang.
    opened = client.session_open(name, persistent_shell=True, expected_id=iid)
    sid = opened["sessionId"]
    box = {}

    def first():
        try:
            box["result"] = client.call("session.exec", {"name": name, "sessionId": sid, "command": "sleep 3",
                                                         "timeoutMs": 20000, "expectedId": iid}, timeout=40.0)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    worker = threading.Thread(target=first, daemon=True)
    worker.start()
    time.sleep(0.4)
    expect_error("concurrent operation on one session",
                 lambda: client.call("session.exec", {"name": name, "sessionId": sid, "command": "printf busy",
                                                      "timeoutMs": 20000, "expectedId": iid}, timeout=30.0), -32005)
    worker.join(30.0)
    if worker.is_alive() or "error" in box or box["result"]["exit"] != 0:
        fail("busy session owner", f"alive={worker.is_alive()} box={box!r}")
    result, out, _ = session_exec(client, name, iid, sid, "printf ok")
    if (result["exit"], out) != (0, b"ok"):
        fail("session after conflict", f"{result!r} {out!r}")
    ok("concurrent operations on one session conflict without hanging")

    # 2. session.close aborts the running command and retires the lease.
    box = {}

    def long_run():
        try:
            box["result"] = client.call("session.exec", {"name": name, "sessionId": sid, "command": "sleep 30",
                                                         "timeoutMs": 60000, "expectedId": iid}, timeout=70.0)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    worker = threading.Thread(target=long_run, daemon=True)
    worker.start()
    time.sleep(0.8)
    started = time.monotonic()
    if client.session_close(name, sid, expected_id=iid) != {"closed": True}:
        fail("session.close during a command", "unexpected result")
    if time.monotonic() - started > 15.0:
        fail("session.close during a command", "close waited for the running command")
    worker.join(20.0)
    if worker.is_alive():
        fail("session.close during a command", "the running command did not settle")
    if "error" not in box:
        code = box.get("result", {}).get("exit")
        if not isinstance(code, int) or not 128 < code <= 255:
            fail("session.close during a command", f"unexpected settled result {box!r}")
    expect_error("closed session is gone", lambda: client.session_status(name, sid, expected_id=iid), -32004)
    ok("session.close aborts a running command and retires the lease")

    # 3. the per-run session budget is released when the owning connection goes away.
    holder = chrix.connect(client.pipe_name, timeout=60.0)
    try:
        for _ in range(8):
            holder.session_open(name, persistent_shell=False, expected_id=iid)
        expect_error("ninth session on the same run",
                     lambda: holder.session_open(name, persistent_shell=False, expected_id=iid), -32005)
    finally:
        holder.close()
    deadline = time.monotonic() + 20.0
    retry = None
    while time.monotonic() < deadline:
        checker = chrix.connect(client.pipe_name, timeout=60.0)
        try:
            first_id = checker.session_open(name, persistent_shell=False, expected_id=iid)["sessionId"]
            checker.session_close(name, first_id, expected_id=iid)
            retry = True
            break
        except chrix.RpcError as exc:
            retry = exc
            time.sleep(0.2)
        finally:
            checker.close()
    if retry is not True:
        fail("disconnect releases session budget", f"still blocked: {retry!r}")
    ok("connection loss releases the session registry budget")


def check_timeout(client, name, iid):
    opened = client.session_open(name, persistent_shell=True, expected_id=iid)
    sid = opened["sessionId"]
    started = time.monotonic()
    result = client.call("session.exec", {"name": name, "sessionId": sid, "command": "sleep 30",
                                          "timeoutMs": 1500, "expectedId": iid}, timeout=30.0)
    if result.get("exit") != 124:
        fail("session.exec deadline", f"expected exit 124, got {result!r}")
    if time.monotonic() - started > 20.0:
        fail("session.exec deadline", "deadline was not enforced promptly")
    expect_error("deadline retires the session", lambda: client.session_status(name, sid, expected_id=iid), -32004)
    ok("session.exec deadline returns 124 and retires the unknown shell state")


def check(client, name, iid):
    check_session_lifecycle(client, name, iid)
    canceller = chrix.connect(client.pipe_name, timeout=60.0)
    try:
        check_cancellation(client, canceller, name, iid)
        check_sdk_cancel(client, name, iid)
        check_concurrency(client, name, iid)
        check_timeout(client, name, iid)
    finally:
        canceller.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    parser.add_argument("--ram", type=int, default=512)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    exe = (args.bundle / "chrix.exe").resolve(strict=True)
    work = Path(tempfile.mkdtemp(prefix="chrix-session-test-"))
    name = "chrix-session-test-" + uuid.uuid4().hex[:8]
    pipe = "chrix-session-test-" + uuid.uuid4().hex
    env = dict(os.environ, CHRIX_PIPE=pipe, CHRIX_HOME=str(work / "home"),
               CHRIX_NO_AUTO_DEVDRIVE="1", CHRIX_NO_WARM_POOL="1")
    for key in ("CHRIX_ASSETS", "CHRIX_RUNTIME"):
        env.pop(key, None)
    server = subprocess.Popen([exe, "daemon", "--idle-seconds", "5"], env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        with chrix.connect(pipe, timeout=180) as client:
            subprocess.run([exe, "create", name, "trusted", "--arch", args.arch, "--ram", str(args.ram)],
                           env=env, check=True, timeout=180, stdout=subprocess.DEVNULL,
                           stdin=subprocess.DEVNULL)
            iid = client.call("machine.get", {"name": name})["instanceId"]
            client.machine_start(name, expected_id=iid)
            try:
                check(client, name, iid)
            finally:
                for machine in reversed(client.call("machine.list")["machines"]):
                    if machine["state"] != "stopped":
                        client.machine_stop(machine["name"], expected_id=machine["instanceId"])
    finally:
        try:
            server.wait(timeout=20)
        except subprocess.TimeoutExpired:
            server.terminate()
            server.wait(timeout=10)
            raise
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    print(f"session-real: {CHECKS} checks passed", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
