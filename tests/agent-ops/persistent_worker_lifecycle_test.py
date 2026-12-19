# SPDX-License-Identifier: GPL-2.0-or-later
"""Persistent worker lifecycle regression for the NDJSON `chrix session` worker.

Covers PDF 11.1-2 / phase 6 lifecycle requirements for the persistent worker:
- repeated lightweight commands reuse the same persistent shell/worker (no reopen)
- per-command timing split and failure classification are reported
- timeout, output-cap, shell crash/exit, explicit lease revocation and lease loss
  (authorized instance identity changed under the session) retire the persistent
  shell instead of reusing uncertain state
- a fresh shell can be opened after a bounded retirement; non-zero guest exit codes
  do not retire a healthy shell
- framed exec/run and read/write keep their original behavior
"""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def run_cli(exe, args, env, timeout=120, check=True):
    r = subprocess.run(
        [str(exe), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"CLI {args} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[-400:]}")
    return r


def send_ndjson(proc, obj):
    line = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
    proc.stdin.write(line)
    proc.stdin.flush()
    resp = proc.stdout.readline()
    if not resp:
        err = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
        raise RuntimeError(f"session EOF on {obj}: {err}")
    return json.loads(resp.decode("utf-8"))


def require(cond, message):
    if not cond:
        raise AssertionError(message)


def status_of(proc, mid):
    r = send_ndjson(proc, {"id": mid, "op": "status"})
    require(r.get("ok") is True and isinstance(r.get("status"), dict), f"bad status reply: {r}")
    return r["status"]


def require_timing(reply, shell, opened=None):
    t = reply.get("timing")
    require(isinstance(t, dict), f"missing timing: {reply}")
    for key in ("leaseCheckMs", "openShellMs", "dispatchMs", "decodeMs", "totalMs"):
        require(isinstance(t.get(key), (int, float)) and t[key] >= 0, f"bad timing.{key}: {t}")
    require(t["totalMs"] >= t["dispatchMs"] - 1e-6, f"totalMs below dispatchMs: {t}")
    require(t.get("persistentShell") is shell, f"timing.persistentShell mismatch: {t}")
    if opened is not None:
        require(t.get("shellOpened") is opened, f"timing.shellOpened mismatch: {t}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work" / "wave0-20261209" / "runtime")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work" / "tier1-20261210" / "amd64-assets" / "manifest.json")
    args = ap.parse_args()

    exe = (args.runtime / "chrix.exe").resolve(strict=True)
    worker_dir = (args.runtime / "worker").resolve(strict=True)
    assets_manifest = args.assets.resolve(strict=True)

    with tempfile.TemporaryDirectory(prefix="chrix-worker-lifecycle-") as td:
        td = Path(td)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("CHRIX_", "KW_", "UNKERNEL_"))}
        env["CHRIX_HOME"] = str(td / "home")
        env["CHRIX_RUNTIME"] = str(worker_dir)
        env["CHRIX_ASSETS"] = str(assets_manifest)

        name = "lifecycle"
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
        sess = None
        summary = {}
        try:
            deadline = time.monotonic() + 60
            ready = False
            while time.monotonic() < deadline and broker.poll() is None:
                r = run_cli(exe, ["exec", name, "printf READY", "--timeout", "4"], env, timeout=20, check=False)
                if r.returncode == 0 and r.stdout == b"READY":
                    ready = True
                    break
                time.sleep(0.3)
            if not ready:
                boot_log.flush()
                log_txt = (td / "boot.log").read_text(encoding="utf-8", errors="replace")[-1500:]
                raise RuntimeError(f"guest did not become ready (broker.rc={broker.poll()}):\n{log_txt}")

            sess = subprocess.Popen(
                [str(exe), "session", name, "--shell"],
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

            # 1. Initial lease/persistent shell state.
            ping = send_ndjson(sess, {"id": 1, "op": "ping"})
            require(ping.get("ok") is True and ping.get("persistentShell") is True, f"bad ping: {ping}")
            require(ping.get("leaseActive") is True and ping.get("retired") is False, f"bad lease ping: {ping}")
            st = status_of(sess, 2)
            require(st["environment"] == name and st["persistentShell"] is True, f"bad status: {st}")
            require(st["lease"]["revoked"] is False, f"lease should be active: {st}")
            opens0 = st["shellOpens"]
            cmds0 = st["commands"]

            # 2. Reuse: repeated lightweight commands must not reopen the shell.
            reuse = []
            for i in range(3):
                mid = 10 + i
                r = send_ndjson(sess, {"id": mid, "op": "exec", "command": f"printf 'reuse-{i}'", "shell": True})
                require(r.get("exit") == 0 and r.get("output") == f"reuse-{i}", f"bad reuse reply: {r}")
                require(r.get("kind") == "ok" and r.get("retired") is False, f"bad reuse classification: {r}")
                require(r.get("persistentShell") is True, f"shell should stay open: {r}")
                require_timing(r, shell=True, opened=False)
                reuse.append(r["elapsedMs"])
            st = status_of(sess, 13)
            require(st["persistentShell"] is True and st["shellOpens"] == opens0, f"shell reopened during reuse: {st}")
            require(st["commands"] >= cmds0 + 3 and st["kinds"].get("ok", 0) >= 3, f"command metrics missing: {st}")

            # cwd isolation and non-zero guest exit keep the shell healthy.
            cwd_r = send_ndjson(sess, {"id": 14, "op": "exec", "command": "pwd", "cwd": "/tmp", "shell": True})
            require(cwd_r.get("exit") == 0 and cwd_r.get("output") == "/tmp\n", f"bad cwd: {cwd_r}")
            nz = send_ndjson(sess, {"id": 15, "op": "exec", "command": "printf 'nz'; (exit 7)", "shell": True})
            require(nz.get("exit") == 7 and nz.get("output") == "nz", f"bad non-zero: {nz}")
            require(nz.get("kind") == "guest-exit" and nz.get("retired") is False, f"non-zero must not retire: {nz}")
            require(nz.get("persistentShell") is True, f"shell should survive non-zero: {nz}")

            # 3. Timeout retirement + fresh shell.
            timeout_r = send_ndjson(sess, {"id": 20, "op": "exec", "command": "sleep 5", "timeout": 1, "shell": True})
            require("error" in timeout_r and timeout_r.get("kind") == "timeout", f"bad timeout classification: {timeout_r}")
            require(timeout_r.get("retired") is True and timeout_r.get("retirementReason") == "timeout", f"timeout did not retire: {timeout_r}")
            require(timeout_r.get("persistentShell") is False, f"timeout left shell open: {timeout_r}")
            st = status_of(sess, 21)
            require(st["persistentShell"] is False and st["retirements"].get("timeout", 0) >= 1, f"timeout not recorded: {st}")
            require(st["lease"]["revoked"] is False, f"timeout must not revoke lease: {st}")
            after_to = send_ndjson(sess, {"id": 22, "op": "exec", "command": "printf 'after-timeout'", "shell": True})
            require(after_to.get("exit") == 0 and after_to.get("output") == "after-timeout", f"fresh shell failed after timeout: {after_to}")
            require(after_to.get("retired") is False, f"fresh shell command retired: {after_to}")
            require_timing(after_to, shell=True, opened=True)
            st = status_of(sess, 23)
            require(st["persistentShell"] is True and st["shellOpens"] == opens0 + 1, f"expected one fresh shell: {st}")

            # 4. Output cap retirement + fresh shell.
            cap_r = send_ndjson(sess, {"id": 30, "op": "exec", "command": "yes x | head -c 70000", "timeout": 20, "shell": True})
            require("error" in cap_r and cap_r.get("kind") == "output-limit", f"bad output cap classification: {cap_r}")
            require(cap_r.get("retired") is True and cap_r.get("retirementReason") == "output-limit", f"output cap did not retire: {cap_r}")
            require(cap_r.get("persistentShell") is False, f"output cap left shell open: {cap_r}")
            st = status_of(sess, 31)
            require(st["retirements"].get("output-limit", 0) >= 1 and st["persistentShell"] is False, f"output cap not recorded: {st}")
            after_cap = send_ndjson(sess, {"id": 32, "op": "exec", "command": "printf 'after-cap'", "shell": True})
            require(after_cap.get("exit") == 0 and after_cap.get("output") == "after-cap", f"fresh shell failed after cap: {after_cap}")
            require_timing(after_cap, shell=True, opened=True)

            # 5. Shell crash/exit retirement + fresh shell.
            crash_r = send_ndjson(sess, {"id": 40, "op": "exec", "command": "exit 7", "shell": True})
            require("error" in crash_r and crash_r.get("kind") == "shell-exited", f"bad crash classification: {crash_r}")
            require(crash_r.get("retired") is True and crash_r.get("retirementReason") == "shell-exited", f"crash did not retire: {crash_r}")
            require(crash_r.get("persistentShell") is False, f"crash left shell open: {crash_r}")
            st = status_of(sess, 41)
            require(st["retirements"].get("shell-exited", 0) >= 1 and st["persistentShell"] is False, f"crash not recorded: {st}")
            after_crash = send_ndjson(sess, {"id": 42, "op": "exec", "command": "printf 'after-crash'", "shell": True})
            require(after_crash.get("exit") == 0 and after_crash.get("output") == "after-crash", f"fresh shell failed after crash: {after_crash}")
            require_timing(after_crash, shell=True, opened=True)

            # 6. Framed exec/run fallback and read/write keep original behavior.
            framed = send_ndjson(sess, {"id": 50, "op": "exec", "command": "printf 'framed'", "shell": False})
            require(framed.get("exit") == 0 and framed.get("output") == "framed", f"bad framed exec: {framed}")
            require(framed.get("kind") == "ok" and framed.get("retired") is False, f"bad framed classification: {framed}")
            require_timing(framed, shell=False, opened=False)
            run_r = send_ndjson(sess, {"id": 51, "op": "run", "path": "/bin/echo", "args": ["hi"], "cwd": "/"})
            require(run_r.get("exit") == 0 and base64.b64decode(run_r["stdoutBase64"]) == b"hi\n", f"bad run: {run_r}")
            require(run_r.get("kind") == "ok", f"bad run classification: {run_r}")
            require_timing(run_r, shell=False)
            w_r = send_ndjson(sess, {"id": 52, "op": "write", "path": "/tmp/lifecycle.txt", "base64": base64.b64encode(b"hello").decode()})
            require(w_r.get("exit") == 0, f"bad write: {w_r}")
            rd_r = send_ndjson(sess, {"id": 53, "op": "read", "path": "/tmp/lifecycle.txt"})
            require(rd_r.get("exit") == 0 and base64.b64decode(rd_r["base64"]) == b"hello", f"bad read: {rd_r}")

            # 7. Explicit lease revocation retires the worker and fails closed.
            open_r = send_ndjson(sess, {"id": 60, "op": "exec", "command": "printf 'pre-revoke'", "shell": True})
            require(open_r.get("exit") == 0 and open_r.get("persistentShell") is True, f"shell not ready before revoke: {open_r}")
            rev = send_ndjson(sess, {"id": 61, "op": "revoke"})
            require(rev.get("ok") is True and rev.get("revoked") is True, f"bad revoke: {rev}")
            require(rev.get("persistentShell") is False, f"revoke left shell open: {rev}")
            st = status_of(sess, 62)
            require(st["retired"] is True and st["lease"]["revoked"] is True, f"revoke not reflected: {st}")
            require(st["retirements"].get("lease-revoked", 0) >= 1, f"revoke retirement missing: {st}")
            denied = send_ndjson(sess, {"id": 63, "op": "exec", "command": "printf 'denied'", "shell": True})
            require("error" in denied and denied.get("kind") == "lease-revoked", f"revoked command not refused: {denied}")
            require(denied.get("retired") is True and "revoked" in denied["error"], f"bad revoke error: {denied}")
            denied_framed = send_ndjson(sess, {"id": 64, "op": "exec", "command": "printf 'denied'", "shell": False})
            require("error" in denied_framed and denied_framed.get("kind") == "lease-revoked", f"framed revoked command not refused: {denied_framed}")

            close_r = send_ndjson(sess, {"id": 70, "op": "close"})
            require(close_r.get("ok") is True and close_r.get("closed") is True, f"bad close: {close_r}")
            require(sess.wait(10) == 0, "session did not exit cleanly")

            # 8. Lease loss: the authorized instance identity changes on disk under a live
            # session, so the next command must retire the worker and fail closed.
            env_json = td / "home" / name / "environment.json"
            original_env = env_json.read_bytes()
            sess2 = subprocess.Popen(
                [str(exe), "session", name, "--shell"],
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                ping2 = send_ndjson(sess2, {"id": 80, "op": "ping"})
                require(ping2.get("ok") is True and ping2.get("persistentShell") is True and ping2.get("leaseActive") is True, f"bad lease precheck: {ping2}")
                pre = send_ndjson(sess2, {"id": 81, "op": "exec", "command": "printf 'pre-lost'", "shell": True})
                require(pre.get("exit") == 0 and pre.get("output") == "pre-lost" and pre.get("retired") is False, f"bad lease precheck exec: {pre}")
                try:
                    doc = json.loads(original_env.decode("utf-8"))
                    doc["Id"] = "0" * 32
                    env_json.write_bytes(json.dumps(doc, indent=2).encode("utf-8"))
                    lost = send_ndjson(sess2, {"id": 82, "op": "exec", "command": "printf 'lost'", "shell": True})
                    require("error" in lost and lost.get("kind") == "lease-lost", f"bad lease-lost classification: {lost}")
                    require(lost.get("retired") is True and lost.get("retirementReason") == "lease-lost", f"lease-lost did not retire: {lost}")
                    require(lost.get("persistentShell") is False, f"lease-lost left shell open: {lost}")
                    st2 = status_of(sess2, 83)
                    require(st2["retired"] is True and st2["lease"]["revoked"] is True, f"lease-lost not reflected: {st2}")
                    require(st2["persistentShell"] is False and st2["retirements"].get("lease-lost", 0) >= 1, f"lease-lost retirement missing: {st2}")
                finally:
                    env_json.write_bytes(original_env)
                cl2 = send_ndjson(sess2, {"id": 84, "op": "close"})
                require(cl2.get("ok") is True and cl2.get("closed") is True, f"bad lease-lost close: {cl2}")
                require(sess2.wait(10) == 0, "lease-lost session did not exit cleanly")
            finally:
                if sess2.poll() is None:
                    sess2.kill()
                    sess2.wait(5)

            summary = {
                "reuseElapsedMs": reuse,
                "shellOpens": st["shellOpens"],
                "shellRetirements": st["shellRetirements"],
                "retirements": st["retirements"],
                "commands": st["commands"],
                "kinds": st["kinds"],
            }
            print("PASS persistent_worker_lifecycle_test:", json.dumps(summary), flush=True)
        finally:
            if sess is not None and sess.poll() is None:
                sess.kill()
                sess.wait(5)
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
