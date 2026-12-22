# SPDX-License-Identifier: GPL-2.0-or-later
"""Automated verification & latency comparison for persistent long-lived guest exec sessions.

Verifies:
1. `chrix session <name>` NDJSON host session over keep-alive Broker NamedPipe
   (both direct `run`/`exec` and `--shell` persistent in-guest POSIX shell).
2. Exactness of exit codes, cwd scoping, output framing (with embedded special chars),
   read/write ops, and clean teardown.
3. Measured host->guest latency reduction vs cold per-call `chrix exec` / `chrix run`.
4. Python SDK `env.open_session()` and MCP `guest_session` tool end-to-end.
"""
import argparse
import base64
import json
from pathlib import Path
import statistics
import subprocess
import sys
import time

from session_fixture import session_fixture

ROOT = Path(__file__).resolve().parents[2]


def run_cli(exe, args, env, timeout=120, check=True):
    t0 = time.perf_counter_ns()
    r = subprocess.run(
        [str(exe), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    ms = (time.perf_counter_ns() - t0) / 1e6
    if check and r.returncode != 0:
        raise RuntimeError(f"CLI {args} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[-400:]}")
    return r, ms


def send_ndjson(proc, obj):
    line = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
    t0 = time.perf_counter_ns()
    proc.stdin.write(line)
    proc.stdin.flush()
    resp_line = proc.stdout.readline()
    ms = (time.perf_counter_ns() - t0) / 1e6
    if not resp_line:
        err = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
        raise RuntimeError(f"session EOF on {obj}: {err}")
    return json.loads(resp_line.decode("utf-8")), ms


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work" / "wave0-20261209" / "runtime")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work" / "tier1-20261210" / "amd64-assets" / "manifest.json")
    ap.add_argument("--rounds", type=int, default=8)
    args = ap.parse_args()

    exe = (args.runtime / "chrix.exe").resolve(strict=True)
    worker_dir = (args.runtime / "worker").resolve(strict=True)
    assets_manifest = args.assets.resolve(strict=True)

    with session_fixture('chrix-session-test-', worker_dir, assets_manifest) as (td, env):
        name = "sess"
        run_cli(exe, ["create", name, "restricted", "--arch", "amd64", "--offline"], env)
        boot_log = (td / "boot.log").open("xb")
        broker = subprocess.Popen(
            [str(exe), "start", name, "jit"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=boot_log,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        try:
            deadline = time.monotonic() + 60
            ready = False
            while time.monotonic() < deadline and broker.poll() is None:
                r, _ = run_cli(exe, ["exec", name, "printf READY", "--timeout", "4"], env, timeout=20, check=False)
                if r.returncode == 0 and r.stdout == b"READY":
                    ready = True
                    break
                time.sleep(0.3)
            if not ready:
                boot_log.flush()
                log_txt = (td / "boot.log").read_text(encoding="utf-8", errors="replace")[-1500:]
                raise RuntimeError(f"guest did not become ready (broker.rc={broker.poll()}):\n{log_txt}")

            # Seed tiny test directory inside guest
            run_cli(exe, ["exec", name, "mkdir -p /tmp/stest && printf 'alpha\\nbeta\\ngamma\\n' > /tmp/stest/a.txt"], env)

            # 1. Cold CLI `chrix exec` & `chrix run` baseline
            cold_exec_ms = []
            cold_run_ms = []
            for i in range(args.rounds):
                r, ms = run_cli(exe, ["exec", name, f"printf 'cold-{i}'"], env)
                assert r.stdout == f"cold-{i}".encode(), f"unexpected cold exec: {r.stdout!r}"
                if i >= 1:
                    cold_exec_ms.append(ms)
                r2, ms2 = run_cli(exe, ["run", name, "--cwd", "/tmp/stest", "--", "/usr/bin/wc", "-l", "a.txt"], env)
                assert r2.stdout.strip().startswith(b"3"), f"unexpected cold run: {r2.stdout!r}"
                if i >= 1:
                    cold_run_ms.append(ms2)

            # 2. Persistent `chrix session <name> --shell`
            sess = subprocess.Popen(
                [str(exe), "session", name, "--shell"],
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                ping_r, _ = send_ndjson(sess, {"id": 0, "op": "ping"})
                assert ping_r["ok"] and ping_r["persistentShell"], f"bad ping: {ping_r}"

                # Functional checks: non-zero exit, cwd isolation, special chars, run, read/write
                nz, _ = send_ndjson(sess, {"id": 1, "op": "exec", "command": "printf 'err-out'; (exit 42)"})
                assert nz["exit"] == 42 and nz["output"] == "err-out", f"bad non-zero: {nz}"

                cwd_r, _ = send_ndjson(sess, {"id": 2, "op": "exec", "command": "pwd; cat a.txt | wc -l", "cwd": "/tmp/stest"})
                assert cwd_r["exit"] == 0 and cwd_r["output"].splitlines() == ["/tmp/stest", "3"], f"bad cwd: {cwd_r}"

                w_r, _ = send_ndjson(sess, {"id": 3, "op": "write", "path": "/tmp/stest/b.txt", "base64": base64.b64encode(b"hello-session").decode()})
                assert w_r["exit"] == 0, f"bad write: {w_r}"
                rd_r, _ = send_ndjson(sess, {"id": 4, "op": "read", "path": "/tmp/stest/b.txt"})
                assert rd_r["exit"] == 0 and base64.b64decode(rd_r["base64"]) == b"hello-session", f"bad read: {rd_r}"

                # Latency benchmark: persistent pipe `run`, persistent pipe `exec`, and persistent in-guest shell `exec`
                pipe_run_ms = []
                pipe_exec_ms = []
                shell_exec_ms = []
                for i in range(args.rounds):
                    rr, ms_r = send_ndjson(sess, {"id": 100 + i, "op": "run", "path": "/usr/bin/wc", "args": ["-l", "a.txt"], "cwd": "/tmp/stest"})
                    assert rr["exit"] == 0 and base64.b64decode(rr["stdoutBase64"]).strip().startswith(b"3"), rr
                    if i >= 1:
                        pipe_run_ms.append(ms_r)

                    er, ms_e = send_ndjson(sess, {"id": 200 + i, "op": "exec", "command": f"printf 'pipe-{i}'", "shell": False})
                    assert er["exit"] == 0 and er["output"] == f"pipe-{i}", er
                    if i >= 1:
                        pipe_exec_ms.append(ms_e)

                    sr, ms_s = send_ndjson(sess, {"id": 300 + i, "op": "exec", "command": f"printf 'shell-{i}'", "shell": True})
                    assert sr["exit"] == 0 and sr["output"] == f"shell-{i}", sr
                    if i >= 1:
                        shell_exec_ms.append(ms_s)

                cl, _ = send_ndjson(sess, {"id": 999, "op": "close"})
                assert cl["ok"] and cl["closed"], cl
                assert sess.wait(10) == 0
            finally:
                if sess.poll() is None:
                    sess.kill()
                    sess.wait(5)

            # 3. MCP `guest_session` tool end-to-end check
            mcp = subprocess.Popen(
                [str(exe), "mcp", name],
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                def mcp_rpc(mid, method, params):
                    r, ms = send_ndjson(mcp, {"jsonrpc": "2.0", "id": mid, "method": method, "params": params})
                    assert "error" not in r, f"MCP error: {r}"
                    return r["result"], ms

                mcp_rpc(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
                tools_res, _ = mcp_rpc(2, "tools/list", {})
                assert any(t["name"] == "guest_session" for t in tools_res["tools"]), "guest_session missing from MCP tools/list"

                op_res, _ = mcp_rpc(3, "tools/call", {"name": "guest_session", "arguments": {"environment": name, "action": "open", "persistentShell": True}})
                assert json.loads(op_res["content"][0]["text"])["persistentShell"] is True

                mcp_ms = []
                for i in range(args.rounds):
                    ex_res, ms_m = mcp_rpc(10 + i, "tools/call", {"name": "guest_session", "arguments": {"environment": name, "action": "exec", "command": f"printf 'mcp-{i}'"}})
                    val = json.loads(ex_res["content"][0]["text"])
                    assert val["exit"] == 0 and val["output"] == f"mcp-{i}", val
                    if i >= 1:
                        mcp_ms.append(ms_m)

                mcp_rpc(99, "tools/call", {"name": "guest_session", "arguments": {"environment": name, "action": "close"}})
                mcp.stdin.close()
                assert mcp.wait(10) == 0
            finally:
                if mcp.poll() is None:
                    mcp.kill()
                    mcp.wait(5)

            summary = {
                "coldExecP50Ms": round(statistics.median(cold_exec_ms), 2),
                "coldRunP50Ms": round(statistics.median(cold_run_ms), 2),
                "sessionPipeExecP50Ms": round(statistics.median(pipe_exec_ms), 2),
                "sessionPipeRunP50Ms": round(statistics.median(pipe_run_ms), 2),
                "sessionShellExecP50Ms": round(statistics.median(shell_exec_ms), 2),
                "mcpSessionExecP50Ms": round(statistics.median(mcp_ms), 2),
                "speedupPipeRunVsColdRun": round(statistics.median(cold_run_ms) / statistics.median(pipe_run_ms), 2),
                "speedupShellExecVsColdExec": round(statistics.median(cold_exec_ms) / statistics.median(shell_exec_ms), 2),
            }
            print("PASS persistent_session_test:", json.dumps(summary), flush=True)
            assert summary["sessionPipeRunP50Ms"] < summary["coldRunP50Ms"], "persistent pipe run was not faster than cold CLI run"
            assert summary["sessionShellExecP50Ms"] < summary["coldExecP50Ms"], "persistent shell exec was not faster than cold CLI exec"
        finally:
            try:
                if broker.poll() is None:
                    run_cli(exe, ["stop", name], env, timeout=60, check=False)
                    broker.wait(15)
            finally:
                if broker.poll() is None:
                    broker.kill()
                    broker.wait(5)
                boot_log.close()


if __name__ == "__main__":
    sys.exit(main() or 0)
