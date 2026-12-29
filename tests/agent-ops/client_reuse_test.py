#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Regression: reusable MachineClient + AgentClient adapter over private daemons.

Run from repository root (private bundle, private out directory; never point
--out at a shared tree):

    python -B tests/agent-ops/client_reuse_test.py --cli BUNDLE/chrix.exe --bundle BUNDLE --out NEW_OUTPUT_DIR

The test starts its own daemon in a fresh temp directory under --out, uses a
private CHRIX_HOME/pipe, and writes only report.json / failure.log and its
per-daemon log under --out. It verifies the read-only bundle identity hashes
before and after (source hashes are recorded in report.json).

Checks (no wall-clock thresholds):
  * Machine API raw stream reuse: one control connection, same instance
    expectedId, fresh executionIds, causal streaming first line before exit,
    binary stdout/stderr and exit 37; fresh-client equivalence.
  * AgentClient: borrowed client (close does not close upper client), owned
    connect context, instance_id/closed, callbacks receive bytes on distinct
    concurrent pump threads without blocking each other, binary stdin/stdout
    and stderr exactness, slow-callback backpressure, callback exception
    propagation without hanging the guest, pre-set cancel raises Cancelled and
    never dispatches, real cancel with daemon acknowledgement raises
    Cancelled and kills the guest process, same agent remains usable.
  * No silent rebind: a new instance with the same machine name rejects old
    AgentClient commands and old expectedId binding; no auto-reconnect after
    close/disconnect; disconnect while cancelling is not reported as Cancelled.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import threading
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.dont_write_bytecode = True
import chrix  # noqa: E402
from agent_exec import AgentClient  # noqa: E402
from chrix import (  # noqa: E402
    Cancelled, ChrixError, ConnectionClosedError, MachineClient,
)

STREAM_SCRIPT = "printf 'first-line\\n'; sleep 0.4; printf 'second-line\\n'"
STREAM_OUT = b"first-line\nsecond-line\n"
SHORT_SCRIPT = "printf 'out\\000\\377'; printf 'err\\001\\376' >&2; exit 37"
SHORT_OUT = b"out\x00\xff"
SHORT_ERR = b"err\x01\xfe"


def utcnow() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def source_manifest(exe: Path, bundle: Path) -> dict:
    """Private-source hash/provenance check (read-only)."""
    manifest_path = bundle / "assets/amd64/manifest.json"
    cpio_path = bundle / "assets/amd64/native.cpio"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    cpio_sha = sha256_file(cpio_path)
    if manifest.get("Initrd") != "native.cpio" or manifest.get("InitrdSha") != cpio_sha:
        raise AssertionError("bundle manifest InitrdSha does not match native.cpio")
    files = {
        "cli": exe,
        "bundle/chrix.exe": bundle / "chrix.exe",
        "bundle/chrix.dll": bundle / "chrix.dll",
        "bundle/x64/chrix-kernel.dll": bundle / "x64/chrix-kernel.dll",
        "bundle/worker/Chrix.Worker.dll": bundle / "worker/Chrix.Worker.dll",
        "bundle/assets/amd64/manifest.json": manifest_path,
        "bundle/assets/amd64/native.cpio": cpio_path,
    }
    out = {
        "bundle": str(bundle),
        "cli": str(exe),
        "manifest": manifest,
        "files": {},
        "sdk": {},
    }
    for label, path in files.items():
        out["files"][label] = {"path": str(path), "bytes": path.stat().st_size,
                               "sha256": sha256_file(path)}
    for name in ("chrix.py", "agent_exec.py"):
        p = ROOT / "sdk" / "python" / name
        out["sdk"][name] = {"path": str(p), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
    return out


def run_cli(exe, argv, env, opts, timeout=30):
    p = sp.run([str(exe), *argv], stdin=sp.DEVNULL, capture_output=True, timeout=timeout, **opts)
    if p.returncode != 0:
        raise RuntimeError(
            f"CLI {argv} rc={p.returncode}: {p.stderr.decode(errors='replace')[-400:]}"
        )
    return p


def call_with_streams(client, name, argv, expected_id, exec_id, timeout=20.0, probe_first=False):
    """Low-level raw exec.run check; return chunks/bytes/exit and timing."""
    t0 = time.perf_counter_ns()
    out_id, out_stream = client.open_stream("download")
    err_id, err_stream = client.open_stream("download")
    t_open = time.perf_counter_ns()
    chunks = []
    lock = threading.Lock()
    errors = []
    first_chunk = threading.Event()

    def pump(stream, label):
        try:
            while True:
                try:
                    data = stream.read_some(65536, None)
                except Exception as exc:
                    errors.append(f"{label}:{type(exc).__name__}:{exc}")
                    break
                if not data:
                    break
                with lock:
                    chunks.append({
                        "stream": label,
                        "tMs": round((time.perf_counter_ns() - t0) / 1e6, 3),
                        "bytes": data,
                    })
                    if label == "stdout":
                        first_chunk.set()
        finally:
            try:
                stream.close()
            except Exception:
                pass

    readers = [
        threading.Thread(target=pump, args=(out_stream, "stdout"), daemon=True),
        threading.Thread(target=pump, args=(err_stream, "stderr"), daemon=True),
    ]
    for t in readers:
        t.start()
    done = threading.Event()
    holder = {}

    def invoke():
        try:
            holder["result"] = client.call(
                "exec.run",
                {
                    "name": name,
                    "expectedId": expected_id,
                    "argv": argv,
                    "cwd": "/",
                    "timeoutMs": int(timeout * 1000),
                    "executionId": exec_id,
                    "stdout": out_id,
                    "stderr": err_id,
                },
                timeout=timeout,
            )
        except Exception as exc:
            holder["error"] = exc
        finally:
            done.set()

    call_thread = threading.Thread(target=invoke, daemon=True)
    call_thread.start()
    first_seen_before_done = None
    if probe_first:
        if not first_chunk.wait(timeout):
            raise TimeoutError("first stdout chunk did not arrive")
        first_seen_before_done = not done.is_set()
    call_thread.join(timeout=timeout + 5)
    if call_thread.is_alive():
        raise TimeoutError("exec.run did not return")
    for t in readers:
        t.join(timeout=10)
    if "error" in holder:
        raise holder["error"]
    result = holder.get("result")
    if not isinstance(result, dict):
        raise RuntimeError(f"unexpected exec.run result: {result!r}")
    out = b"".join(c["bytes"] for c in chunks if c["stream"] == "stdout")
    err = b"".join(c["bytes"] for c in chunks if c["stream"] == "stderr")
    return {
        "executionId": exec_id,
        "exit": result.get("exit"),
        "stdout": out,
        "stderr": err,
        "chunks": chunks,
        "errors": errors,
        "streamOpenMs": round((t_open - t0) / 1e6, 3),
        "totalMs": round((time.perf_counter_ns() - t0) / 1e6, 3),
        "firstSeenBeforeDone": first_seen_before_done,
    }


def exercise_machine_api(rpc, pipe, name, iid, report):
    reused_ids = set()
    mg = rpc.machine_get(name)
    assert mg["instanceId"] == iid, f"machine.get identity changed: {mg}"
    mg2 = rpc.machine_get(name, expected_id=iid)
    assert mg2["instanceId"] == iid and mg2["state"] == "running", mg2
    report["identity"] = {
        "instanceId": iid, "state": mg2["state"], "arch": mg2["arch"],
        "cpus": mg2["cpus"], "ramMiB": mg2["ramMiB"],
    }

    call1 = call_with_streams(
        rpc, name, ["/bin/sh", "-c", STREAM_SCRIPT], iid, "reuse-stream-1",
        probe_first=True,
    )
    assert call1["exit"] == 0 and call1["stdout"] == STREAM_OUT and call1["stderr"] == b"" \
        and not call1["errors"], call1
    assert call1["firstSeenBeforeDone"] is True, "first line was not visible before command exit"
    reused_ids.add(call1["executionId"])
    report["calls"].append({
        "label": "machine_reuse_stream", "exit": call1["exit"],
        "stdoutB64": base64.b64encode(call1["stdout"]).decode(),
        "stderrB64": base64.b64encode(call1["stderr"]).decode(),
        "firstSeenBeforeDone": call1["firstSeenBeforeDone"],
        "streamOpenMs": call1["streamOpenMs"], "totalMs": call1["totalMs"],
    })
    report["checks"].append("machine_api_reuse_stream_causal_first_line_before_exit")

    call2 = call_with_streams(
        rpc, name, ["/bin/sh", "-c", SHORT_SCRIPT], iid, "reuse-short-1", timeout=15.0,
    )
    assert call2["exit"] == 37 and call2["stdout"] == SHORT_OUT \
        and call2["stderr"] == SHORT_ERR and not call2["errors"], call2
    reused_ids.add(call2["executionId"])
    report["calls"].append({
        "label": "machine_reuse_short37", "exit": call2["exit"],
        "stdoutB64": base64.b64encode(call2["stdout"]).decode(),
        "stderrB64": base64.b64encode(call2["stderr"]).decode(),
        "streamOpenMs": call2["streamOpenMs"], "totalMs": call2["totalMs"],
    })
    report["checks"].append("machine_api_reuse_short37_binary_stderr_exit")

    with MachineClient.connect(pipe, timeout=15, connect_timeout=10) as fresh:
        call3 = call_with_streams(
            fresh, name, ["/bin/sh", "-c", SHORT_SCRIPT], iid, "fresh-short-1", timeout=15.0,
        )
    assert call3["exit"] == 37 and call3["stdout"] == SHORT_OUT \
        and call3["stderr"] == SHORT_ERR and not call3["errors"], call3
    reused_ids.add(call3["executionId"])
    report["calls"].append({
        "label": "machine_fresh_client_short37", "exit": call3["exit"],
        "stdoutB64": base64.b64encode(call3["stdout"]).decode(),
        "stderrB64": base64.b64encode(call3["stderr"]).decode(),
        "streamOpenMs": call3["streamOpenMs"], "totalMs": call3["totalMs"],
    })
    report["checks"].append("machine_api_fresh_client_short37")

    assert len(reused_ids) == 3, f"executionIds were not fresh: {reused_ids}"
    after = rpc.machine_get(name, expected_id=iid)
    assert after["instanceId"] == iid and after["state"] == "running", after
    report["checks"].append("same_instance_expected_id_and_fresh_execution_ids")


def _record_call(report, label, rc, out, err, extra=None):
    rec = {
        "label": label, "exit": rc,
        "stdoutB64": base64.b64encode(out).decode(), "stderrB64": base64.b64encode(err).decode(),
    }
    if extra:
        rec.update(extra)
    report["calls"].append(rec)


def exercise_agent(rpc, pipe, exe, env, opts, name, iid, report):
    # Borrowed adapter: close must not close the upper MachineClient.
    agent = AgentClient(rpc, name, expected_id=iid)
    assert agent.instance_id == iid and not agent.closed
    report["checks"].append("agent_borrowed_instance_id")
    try:
        AgentClient(rpc, name, expected_id="0" * 32)
        raise AssertionError("wrong expected_id unexpectedly bound")
    except ChrixError:
        pass
    report["checks"].append("agent_wrong_expected_id_rejected")

    # Owned connect context.
    out = []
    with AgentClient.connect(name, pipe_name=pipe, expected_id=iid) as owned:
        assert owned.instance_id == iid and not owned.closed
        rc = owned.run(["/bin/sh", "-c", "printf owned"], on_stdout=out.append, timeout_ms=15000)
        assert rc == 0 and b"".join(out) == b"owned"
    assert owned.closed
    try:
        owned.run(["/bin/true"])
        raise AssertionError("closed owned AgentClient accepted a command")
    except ConnectionClosedError:
        pass
    report["checks"].append("agent_owned_connect_and_closed_refusal")

    # Callback bytes on distinct concurrent pump threads, non-blocking.
    out_chunks, err_chunks, threads = [], [], {}
    stderr_seen = threading.Event()
    state = {"blocked_ok": None, "first": True}

    def on_out_nonblock(chunk):
        assert isinstance(chunk, bytes)
        out_chunks.append(chunk)
        threads["out"] = threading.get_ident()
        if state["first"]:
            state["first"] = False
            if not stderr_seen.wait(2.0):
                state["blocked_ok"] = False
                raise AssertionError("stderr callback blocked behind stdout callback")
            state["blocked_ok"] = True

    def on_err_nonblock(chunk):
        assert isinstance(chunk, bytes)
        err_chunks.append(chunk)
        threads["err"] = threading.get_ident()
        stderr_seen.set()

    rc = agent.run(
        ["/bin/sh", "-c", "printf 'OUT'; printf 'ERR' >&2; sleep 0.2; printf 'TAIL'"],
        on_stdout=on_out_nonblock, on_stderr=on_err_nonblock, timeout_ms=15000,
    )
    assert rc == 0 and b"".join(out_chunks) == b"OUTTAIL" and b"".join(err_chunks) == b"ERR"
    assert state["blocked_ok"] is True and threads.get("out") != threads.get("err") and threads.get("err")
    assert not agent.closed
    report["checks"].append("agent_callbacks_bytes_distinct_threads_nonblocking")
    _record_call(report, "agent_nonblocking_callbacks", rc, b"".join(out_chunks), b"".join(err_chunks))

    # Binary stdin/stdout and binary stderr exactness.
    payload = bytes(range(256)) * 32
    out_bin, err_bin = [], []
    rc = agent.run(["/bin/cat"], stdin=payload, on_stdout=out_bin.append, on_stderr=err_bin.append,
                   timeout_ms=15000)
    assert rc == 0 and b"".join(out_bin) == payload and b"".join(err_bin) == b""
    out_bin2, err_bin2 = [], []
    rc = agent.run(["/bin/sh", "-c", "cat >&2"], stdin=payload, on_stdout=out_bin2.append,
                   on_stderr=err_bin2.append, timeout_ms=15000)
    assert rc == 0 and b"".join(out_bin2) == b"" and b"".join(err_bin2) == payload
    report["checks"].append("agent_binary_stdin_stdout_stderr_exact")

    # Slow callback / backpressure: guest writes > pipe buffer; output exact, no hang.
    expected = "".join(f"line-{i:05d}-0123456789abcdefghijklmnopqrstuvwxyz\n" for i in range(3000)).encode()
    script = ('i=0; while [ $i -lt 3000 ]; do '
              'printf "line-%05d-0123456789abcdefghijklmnopqrstuvwxyz\\n" "$i"; '
              'i=$((i+1)); done')
    slow_chunks = []
    slept = {"done": False}

    def slow_sink(chunk):
        assert isinstance(chunk, bytes)
        if not slept["done"]:
            slept["done"] = True
            time.sleep(0.03)
        slow_chunks.append(chunk)

    rc = agent.run(["/bin/sh", "-c", script], on_stdout=slow_sink, timeout_ms=20000)
    assert rc == 0 and b"".join(slow_chunks) == expected and len(expected) > 65536
    report["checks"].append("agent_slow_callback_backpressure_exact")

    # Callback exception must propagate and guest must not remain blocked.
    def bad_sink(_chunk):
        raise RuntimeError("callback boom")

    try:
        agent.run(["/bin/sh", "-c", script], on_stdout=bad_sink, timeout_ms=20000)
        raise AssertionError("callback exception was swallowed")
    except RuntimeError as exc:
        assert "callback boom" in str(exc)
    after_out = []
    rc = agent.run(["/bin/sh", "-c", "printf after"], on_stdout=after_out.append, timeout_ms=15000)
    assert rc == 0 and b"".join(after_out) == b"after" and not agent.closed
    report["checks"].append("agent_callback_exception_propagates_and_binding_stays_usable")

    # Pre-set cancel: raises Cancelled and never dispatches.
    marker_pre = f"/tmp/agent-regress-precancel-{uuid.uuid4().hex}"
    pre_cancel = threading.Event()
    pre_cancel.set()
    pre_out, pre_err = [], []
    try:
        agent.run(["/bin/sh", "-c", f"touch {marker_pre}; printf dispatched"],
                  on_stdout=pre_out.append, on_stderr=pre_err.append, cancel=pre_cancel)
        raise AssertionError("pre-cancelled run returned normally")
    except Cancelled:
        pass
    assert not pre_out and not pre_err and not agent.closed
    rc = agent.run(["/bin/sh", "-c", f"test ! -e {marker_pre}"], timeout_ms=15000)
    assert rc == 0, "pre-cancelled command was dispatched"
    report["checks"].append("agent_pre_cancel_no_dispatch_and_not_closed")

    # Real cancel: acknowledged cancellation raises Cancelled and kills guest process.
    marker_cancel = f"/tmp/agent-regress-runcancel-{uuid.uuid4().hex}"
    started = threading.Event()
    cancel = threading.Event()
    out_cancel = []
    holder = {}

    def on_cancel_out(chunk):
        assert isinstance(chunk, bytes)
        out_cancel.append(chunk)
        if b"started" in b"".join(out_cancel):
            started.set()

    def cancel_worker():
        try:
            holder["rc"] = agent.run(
                ["/bin/sh", "-c", f"printf started; sleep 2; touch {marker_cancel}; printf finished"],
                on_stdout=on_cancel_out, cancel=cancel, timeout_ms=15000,
            )
        except BaseException as exc:  # noqa: BLE001
            holder["exc"] = exc

    thread = threading.Thread(target=cancel_worker, daemon=True)
    thread.start()
    assert started.wait(5.0), "cancel command did not start"
    cancel.set()
    thread.join(10.0)
    assert not thread.is_alive()
    assert isinstance(holder.get("exc"), Cancelled), holder
    assert not agent.closed
    time.sleep(2.2)
    assert b"finished" not in b"".join(out_cancel)
    rc = agent.run(["/bin/sh", "-c", f"test ! -e {marker_cancel}"], timeout_ms=15000)
    assert rc == 0, "cancelled command still created its marker"
    again = []
    rc = agent.run(["/bin/sh", "-c", "printf again"], on_stdout=again.append, timeout_ms=15000)
    assert rc == 0 and b"".join(again) == b"again"
    report["checks"].append("agent_real_cancel_ack_cancelled_kills_and_reusable")

    # Borrowed close leaves upper control connection open.
    borrow2 = AgentClient(rpc, name, expected_id=iid)
    b_out = []
    rc = borrow2.run(["/bin/sh", "-c", "printf borrow"], on_stdout=b_out.append, timeout_ms=15000)
    assert rc == 0 and b"".join(b_out) == b"borrow"
    borrow2.close()
    assert borrow2.closed and not rpc.closed
    try:
        borrow2.run(["/bin/true"])
        raise AssertionError("closed borrowed adapter accepted a command")
    except ConnectionClosedError:
        pass
    assert rpc.machine_get(name, expected_id=iid)["instanceId"] == iid
    report["checks"].append("agent_borrowed_close_keeps_upper_client_open")

    # Mid-run disconnect + cancel without ack: never Cancelled, no reconnect.
    disc_client = MachineClient.connect(pipe, timeout=15, connect_timeout=10)
    disc_agent = AgentClient(disc_client, name, expected_id=iid)
    disc_started = threading.Event()
    disc_cancel = threading.Event()
    disc_holder = {}
    disc_out = []

    def on_disc_out(chunk):
        assert isinstance(chunk, bytes)
        disc_out.append(chunk)
        if b"started" in b"".join(disc_out):
            disc_started.set()

    def disc_worker():
        try:
            disc_holder["rc"] = disc_agent.run(
                ["/bin/sh", "-c", "printf started; sleep 1; printf end"],
                on_stdout=on_disc_out, cancel=disc_cancel, timeout_ms=15000,
            )
        except BaseException as exc:  # noqa: BLE001
            disc_holder["exc"] = exc

    thread = threading.Thread(target=disc_worker, daemon=True)
    thread.start()
    assert disc_started.wait(5.0), "disconnect test command did not start"
    disc_cancel.set()
    disc_client.close()
    thread.join(10.0)
    assert not thread.is_alive()
    exc = disc_holder.get("exc")
    assert isinstance(exc, ChrixError) and not isinstance(exc, Cancelled), disc_holder
    assert disc_agent.closed and disc_client.closed
    try:
        disc_agent.run(["/bin/true"])
        raise AssertionError("disconnected AgentClient accepted a command")
    except ConnectionClosedError:
        pass
    assert not rpc.closed and rpc.machine_get(name, expected_id=iid)["state"] == "running"
    report["checks"].append("agent_disconnect_no_cancel_claim_no_reconnect")

    # Rebind/new-instance test on a separate machine name: old commands rejected.
    rebind_name = "rebind"
    iid_old = None
    try:
        run_cli(exe, ["create", rebind_name, "restricted", "--arch", "amd64", "--offline",
                      "--cpus", "4", "--ram", "512"], env, opts)
        iid_old = rpc.machine_get(rebind_name)["instanceId"]
        run_cli(exe, ["live", "start", rebind_name, "--detach"], env, opts, timeout=60)
        old_agent = AgentClient(rpc, rebind_name, expected_id=iid_old)
        out = []
        rc = old_agent.run(["/bin/sh", "-c", "printf one"], on_stdout=out.append, timeout_ms=15000)
        assert rc == 0 and b"".join(out) == b"one"
        rpc.machine_stop(rebind_name, expected_id=iid_old, timeout=30)
        rpc.machine_delete(rebind_name, expected_id=iid_old, timeout=30)
        run_cli(exe, ["create", rebind_name, "restricted", "--arch", "amd64", "--offline",
                      "--cpus", "4", "--ram", "512"], env, opts)
        run_cli(exe, ["live", "start", rebind_name, "--detach"], env, opts, timeout=60)
        iid_new = rpc.machine_get(rebind_name)["instanceId"]
        assert iid_new != iid_old
        marker_rebind = f"/tmp/agent-regress-rebind-{uuid.uuid4().hex}"
        try:
            old_agent.run(["/bin/sh", "-c", f"touch {marker_rebind}; printf stale"],
                          timeout_ms=15000)
            raise AssertionError("old binding executed on new instance")
        except ChrixError as exc:
            assert not isinstance(exc, Cancelled)
        assert old_agent.closed
        try:
            old_agent.run(["/bin/true"])
            raise AssertionError("retired old binding accepted a command")
        except ConnectionClosedError:
            pass
        try:
            AgentClient(rpc, rebind_name, expected_id=iid_old)
            raise AssertionError("binding with old expectedId accepted new instance")
        except ChrixError:
            pass
        new_agent = AgentClient(rpc, rebind_name, expected_id=iid_new)
        rc = new_agent.run(["/bin/sh", "-c", f"test ! -e {marker_rebind}"], timeout_ms=15000)
        assert rc == 0, "old binding leaked a command onto the new instance"
        out = []
        rc = new_agent.run(["/bin/sh", "-c", "printf two"], on_stdout=out.append, timeout_ms=15000)
        assert rc == 0 and b"".join(out) == b"two"
        new_agent.close()
        rpc.machine_stop(rebind_name, expected_id=iid_new, timeout=30)
        rpc.machine_delete(rebind_name, expected_id=iid_new, timeout=30)
        report["checks"].append("agent_rebind_new_instance_rejects_old_commands")
    finally:
        try:
            mg = rpc.machine_get(rebind_name)
            rpc.machine_stop(rebind_name, expected_id=mg["instanceId"], timeout=30)
            try:
                rpc.machine_delete(rebind_name, expected_id=mg["instanceId"], timeout=30)
            except ChrixError:
                pass
        except ChrixError:
            pass

    agent.close()
    assert agent.closed and not rpc.closed
    report["checks"].append("all_agent_checks")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, help="read-only worker/assets root (default: CLI directory)")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--name", default="client-reuse")
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--ram", type=int, default=512)
    args = parser.parse_args(argv)
    exe = args.cli.resolve(strict=True)
    bundle = args.bundle.resolve(strict=True) if args.bundle else exe.parent
    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    pipe = "chrix-client-reuse-" + uuid.uuid4().hex
    report_path = out_dir / "report.json"
    if report_path.exists():
        report_path.unlink()
    source_before = source_manifest(exe, bundle)
    report = {
        "startedUtc": utcnow(), "source": source_before, "checks": [], "calls": [],
        "passed": False,
    }
    failure = None
    with tempfile.TemporaryDirectory(dir=out_dir) as tmp, \
            (out_dir / f"{pipe}.log").open("wb") as log:
        tmp_path = Path(tmp).resolve()
        assert tmp_path.is_relative_to(out_dir), "temp dir escaped --out"
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("CHRIX_")}
        for key in ("HOME", "SHARED_CACHE", "MOUNT_ROOT", "STAGE_ROOT"):
            env["CHRIX_" + key] = str(tmp_path / key.lower())
        env.update(
            CHRIX_PIPE=pipe,
            CHRIX_ASSETS=str(bundle / "assets/amd64/manifest.json"),
            CHRIX_RUNTIME=str(bundle / "worker"),
            CHRIX_USER_MODE="1", CHRIX_NO_WARM_POOL="1",
            CHRIX_NO_WINTUN="1", CHRIX_NO_AUTO_DEVDRIVE="1",
            CHRIX_DAEMON_IDLE_SECONDS="2",
            TEMP=str(tmp_path), TMP=str(tmp_path),
        )
        opts = {"cwd": str(tmp_path), "env": env,
                "creationflags": getattr(sp, "CREATE_NO_WINDOW", 0)}
        daemon = sp.Popen(
            [str(exe), "daemon", "--pipe", pipe, "--idle-seconds", "2"],
            stdin=sp.DEVNULL, stdout=log, stderr=log, **opts,
        )
        try:
            with MachineClient.connect(pipe, timeout=20, connect_timeout=10) as rpc:
                run_cli(exe, ["create", args.name, "restricted", "--arch", "amd64", "--offline",
                              "--cpus", str(args.cpus), "--ram", str(args.ram)], env, opts)
                iid = rpc.machine_get(args.name)["instanceId"]
                try:
                    run_cli(exe, ["live", "start", args.name, "--detach"], env, opts, timeout=60)
                    report["machine"] = {"name": args.name, "instanceId": iid,
                                         "cpus": args.cpus, "ramMiB": args.ram}
                    exercise_machine_api(rpc, pipe, args.name, iid, report)
                    exercise_agent(rpc, pipe, exe, env, opts, args.name, iid, report)
                    report["passed"] = True
                finally:
                    try:
                        rpc.machine_stop(args.name, expected_id=iid, timeout=30)
                    except Exception:
                        pass
        except BaseException as exc:  # noqa: BLE001
            failure = exc
            raise
        finally:
            try:
                daemon.wait(timeout=8)
            except sp.TimeoutExpired:
                daemon.terminate()  # own fixture child only
                daemon.wait(timeout=5)
                raise
            source_after = source_manifest(exe, bundle)
            report["sourceAfter"] = source_after
            report["sourceUnchanged"] = (
                source_after["files"] == source_before["files"]
                and source_after["sdk"] == source_before["sdk"]
            )
            report["daemonLogBytes"] = (out_dir / f"{pipe}.log").stat().st_size
            report["endedUtc"] = utcnow()
            if failure is not None:
                (out_dir / "failure.log").write_text(traceback.format_exc(), encoding="utf-8")
            report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                   encoding="utf-8")
            if not report["sourceUnchanged"]:
                raise AssertionError("bundle/SDK source hash changed during regression")
            if failure is not None:
                raise failure
    print("PASS client_reuse_test:", json.dumps({
        "instanceId": iid,
        "checks": report["checks"],
        "sourceUnchanged": report["sourceUnchanged"],
        "calls": [{k: c.get(k) for k in ("label", "exit", "totalMs", "firstSeenBeforeDone")}
                  for c in report["calls"]],
    }), flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception:
        try:
            out_arg = next((a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--out=")), None)
            if out_arg is None and "--out" in sys.argv:
                out_arg = sys.argv[sys.argv.index("--out") + 1]
            if out_arg:
                out_dir = Path(out_arg).resolve()
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "failure.log").write_text(traceback.format_exc(), encoding="utf-8")
        except Exception:
            pass
        traceback.print_exc()
        sys.exit(1)
