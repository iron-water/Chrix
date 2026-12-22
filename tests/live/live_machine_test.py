#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Black-box integration test for the chrix live-machine control surface.

The test uses the real chrix CLI with an isolated temporary CHRIX_HOME:

  * chrix create NAME restricted --arch {amd64,arm64} --offline --ram MIB
  * a long-lived foreground `chrix live start NAME` subprocess
  * `chrix live exec NAME --id ... -- /bin/sh -c ...` (stdout, stderr, exit code)
  * `chrix live cancel NAME --id ...` (kills the guest process group)
  * `chrix live fork ENV CHILD` (child is auto-started and ready)
  * `chrix live checkpoint ENV LABEL` (parent keeps running, same boot_id)
  * `chrix live restore ENV LABEL CHILD` after the parent was shut down
  * `chrix live drop CHILD`
  * cold-disk branch checkpoint/rollback (`chrix branch checkpoint` /
    `chrix branch rollback`) as the cold-branch fallback

Verified properties:
  * the parent keeps answering and is not rebooted (boot_id, uptime, a running
    background child process, a tmpfs marker, and the foreground live start process)
  * parent and live child modify the same file independently (CoW disk isolation)
  * a forked/restored child gets a different boot_id while keeping the parent's
    already-running child process and tmpfs marker (real live process-state restore)
  * after the parent is stopped, a child restored from the checkpoint resumes
    with the snapshot files/process/tmpfs state and can run commands
  * exec returns separate stdout/stderr and exit codes; cancel kills the whole
    guest process group
  * `uname` and `MemTotal` match the guest requested (use --arch arm64 --ram 4096
    with a matching package to exercise the 4 GiB acceptance case)
  * the intact checkpoint cannot restore with a different source ISA, and
    damaged state cannot restore or leave behind a child
  * the cold branch checkpoint + rollback path still works as fallback

The caller supplies --cli. Every subprocess is launched with an argv list (never
shell=True), and all files/processes created by this test live in one temporary
directory that only this test removes.
"""
import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

PARENT = "live-parent"
CHILD = "live-child"
RESTORED = "live-restored"

TMPFS_MARKER = "/dev/shm/chrix-live-marker"
BG_PID_FILE = "/dev/shm/chrix-live-bg.pid"
SHARED_FILE = "/root/chrix-live-shared.txt"
PARENT_ONLY = "/root/chrix-live-parent-only.txt"
CHILD_ONLY = "/root/chrix-live-child-only.txt"
SNAP_FILE = "/root/chrix-live-snap.txt"
CANCEL_SHELL = "/tmp/chrix-live-cancel-shell.pid"
CANCEL_CHILD = "/tmp/chrix-live-cancel-child.pid"


def _text(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def _tail(path: Path | None, limit: int = 4000) -> str:
    if path is None:
        return ""
    try:
        return _text(path.read_bytes())[-limit:]
    except OSError:
        return ""


def _fmt_cmd(args) -> str:
    return " ".join(str(a) for a in args)


def add_guest_options(parser):
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    parser.add_argument("--cpus", type=int, choices=range(1, 9), default=2)
    parser.add_argument("--ram", type=int, default=512, metavar="MIB", help="guest RAM in MiB")


@contextmanager
def corrupt_first_byte(path: Path):
    # Test only an owned fixture. Close the file before restore, so rejection
    # is not merely a Windows sharing violation.
    with path.open("r+b") as f:
        original = f.read(1)
        if not original:
            raise AssertionError(f"empty checkpoint file: {path}")
        f.seek(0)
        f.write(bytes([original[0] ^ 1]))
    try:
        yield
    finally:
        with path.open("r+b") as f:
            f.write(original)


def probe_script() -> str:
    return "\n".join([
        "printf 'BOOT=%s\\n' \"$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)\"",
        "u=$(cat /proc/uptime 2>/dev/null); printf 'UPTIME=%s\\n' \"${u%% *}\"",
        "printf 'MARKER=%s\\n' \"$(cat " + TMPFS_MARKER + " 2>/dev/null)\"",
        "printf 'BGPID=%s\\n' \"$(cat " + BG_PID_FILE + " 2>/dev/null)\"",
        "p=$(cat " + BG_PID_FILE + " 2>/dev/null); "
        "if [ -n \"$p\" ] && [ -d \"/proc/$p\" ]; then "
        "printf 'BG=alive:%s\\n' \"$(cat /proc/$p/comm 2>/dev/null)\"; "
        "else printf 'BG=missing\\n'; fi",
        "printf 'SHARED=%s\\n' \"$(cat " + SHARED_FILE + " 2>/dev/null)\"",
        "printf 'SNAP=%s\\n' \"$(cat " + SNAP_FILE + " 2>/dev/null)\"",
        "printf 'COLD=%s\\n' \"$(cat /root/chrix-live-cold.txt 2>/dev/null)\"",
        "if [ -e " + PARENT_ONLY + " ]; then echo PARENT_ONLY=yes; else echo PARENT_ONLY=no; fi",
        "if [ -e " + CHILD_ONLY + " ]; then echo CHILD_ONLY=yes; else echo CHILD_ONLY=no; fi",
    ])


class LiveTest:
    def __init__(self, cli: Path):
        self.cli = cli
        self.tmp = Path(tempfile.mkdtemp(prefix="chrix-live-test-"))
        self.home = self.tmp / "home"
        self.logs = self.tmp / "logs"
        self.logs.mkdir(parents=True)
        self.env = {**os.environ, "CHRIX_HOME": str(self.home)}
        self.procs: dict[str, tuple[subprocess.Popen, object, Path]] = {}
        self.envs: set[str] = set()
        self.children: set[str] = set()
        self.dropped: set[str] = set()

    # ---- CLI helpers --------------------------------------------------------------------

    def run(self, *args, timeout: float = 120, check: bool = True):
        cmd = [str(self.cli), *[str(a) for a in args]]
        try:
            r = subprocess.run(
                cmd,
                env=self.env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                creationflags=CREATE_NO_WINDOW,
            )
        except subprocess.TimeoutExpired as e:
            raise AssertionError(
                f"command timed out after {timeout}s: {_fmt_cmd(cmd)}\n"
                f"STDOUT:\n{_text(e.stdout or b'')}\nSTDERR:\n{_text(e.stderr or b'')}"
            ) from e
        if check and r.returncode != 0:
            raise AssertionError(
                f"command failed rc={r.returncode}: {_fmt_cmd(cmd)}\n"
                f"STDOUT:\n{_text(r.stdout)}\nSTDERR:\n{_text(r.stderr)}"
            )
        return r

    def run_json(self, *args, timeout: float = 120):
        r = self.run(*args, timeout=timeout)
        try:
            return json.loads(_text(r.stdout))
        except json.JSONDecodeError as e:
            raise AssertionError(
                f"expected JSON from: {_fmt_cmd([self.cli, *args])}\n"
                f"STDOUT:\n{_text(r.stdout)}\nSTDERR:\n{_text(r.stderr)}"
            ) from e

    def live_exec(self, name: str, script: str, *, exec_id: str | None = None,
                  timeout: float = 60, check: bool = True, cwd: str = "/"):
        if exec_id is None:
            exec_id = "exec-" + secrets.token_hex(4)
        cli_timeout = max(1, min(int(timeout), 120))
        r = self.run(
            "live", "exec", name,
            "--id", exec_id,
            "--cwd", cwd,
            "--timeout", str(cli_timeout),
            "--", "/bin/sh", "-c", script,
            timeout=timeout + 30,
            check=False,
        )
        if check and r.returncode != 0:
            raise AssertionError(
                f"live exec failed in {name} (id={exec_id}) rc={r.returncode}\n"
                f"script:\n{script}\nSTDOUT:\n{_text(r.stdout)}\nSTDERR:\n{_text(r.stderr)}"
            )
        return r

    def wait_ready(self, name: str, *, proc: subprocess.Popen | None = None,
                   log_path: Path | None = None, timeout: float = 180):
        deadline = time.monotonic() + timeout
        delay = 0.25
        attempt = 0
        while time.monotonic() < deadline:
            if proc is not None and proc.poll() is not None:
                raise AssertionError(
                    f"live start {name} exited early rc={proc.returncode}\n{_tail(log_path)}")
            attempt += 1
            try:
                r = self.run(
                    "live", "exec", name, "--id", f"ready-{attempt}", "--timeout", "5",
                    "--", "/bin/true", timeout=15, check=False)
            except AssertionError:
                r = None
            if r is not None and r.returncode == 0:
                return
            time.sleep(delay)
            delay = min(delay + 0.25, 1.0)
        raise AssertionError(
            f"live guest {name} did not become ready within {timeout}s\n{_tail(log_path)}")

    def start_foreground(self, name: str, timeout: float = 180) -> subprocess.Popen:
        log_path = self.logs / f"{name}.live-start.{int(time.time() * 1000)}.log"
        log = open(log_path, "wb")
        cmd = [str(self.cli), "live", "start", name]
        proc = subprocess.Popen(
            cmd,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=CREATE_NO_WINDOW,
        )
        self.procs[name] = (proc, log, log_path)
        self.envs.add(name)
        self.wait_ready(name, proc=proc, log_path=log_path, timeout=timeout)
        return proc

    def stop_foreground(self, name: str):
        r = self.run("stop", name, timeout=240, check=False)
        if r.returncode != 0:
            raise AssertionError(
                f"chrix stop {name} failed rc={r.returncode}\n"
                f"STDOUT:\n{_text(r.stdout)}\nSTDERR:\n{_text(r.stderr)}")
        entry = self.procs.get(name)
        if entry is None:
            return
        proc, log, log_path = entry
        try:
            rc = proc.wait(timeout=90)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
            raise AssertionError(f"live start {name} did not exit after stop\n{_tail(log_path)}")
        if rc != 0:
            raise AssertionError(f"live start {name} exited rc={rc} after stop\n{_tail(log_path)}")
        try:
            log.close()
        except OSError:
            pass
        self.procs.pop(name, None)

    def list_envs(self) -> dict:
        data = self.run_json("list", timeout=60)
        if not isinstance(data, list):
            raise AssertionError(f"chrix list did not return a JSON list: {data!r}")
        result = {}
        for item in data:
            if not isinstance(item, dict):
                continue
            name = item.get("Name") or item.get("name")
            if isinstance(name, str):
                result[name] = item
        return result

    def wait_absent(self, name: str, timeout: float = 30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if name not in self.list_envs():
                return
            time.sleep(0.25)
        raise AssertionError(f"environment {name} is still listed after live drop")

    def require_guest_shape(self, name: str, arch: str, ram: int):
        r = self.live_exec(name, "uname -m && awk '/^MemTotal:/ {print $2, $3}' /proc/meminfo")
        fields = _text(r.stdout).split()
        if len(fields) != 3 or not fields[1].isdigit():
            raise AssertionError(f"{name}: invalid uname/MemTotal probe output: {r.stdout!r}")
        machine, mem_kib, unit = fields
        expected_machine = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
        upper = ram * 1024
        lower = upper - min(upper // 5, 512 * 1024)  # Linux reserves part of configured RAM.
        if machine != expected_machine or unit != "kB" or not lower <= int(mem_kib) <= upper:
            raise AssertionError(f"{name}: expected {expected_machine} and {lower}..{upper} kB, got {r.stdout!r}")

    def require_restore_rejected(self, source: str, label: str, target: str, reason: bytes | None = None):
        self.envs.add(target)
        self.children.add(target)
        r = self.run("live", "restore", source, label, target, timeout=145, check=False)
        if r.returncode == 0 or (self.home / target).exists() or (reason and reason not in r.stderr):
            raise AssertionError(
                f"restore did not reject {source}/{label} cleanly (expected {reason!r}, rc={r.returncode})\n"
                f"STDOUT:\n{_text(r.stdout)}\nSTDERR:\n{_text(r.stderr)}")
        self.envs.discard(target)
        self.children.discard(target)

    def probe_guest(self, name: str, tag: str, timeout: float = 30) -> dict:
        r = self.live_exec(name, probe_script(), exec_id=f"probe-{tag}", timeout=timeout)
        values = {}
        for line in _text(r.stdout).splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value
        required = ("BOOT", "UPTIME", "MARKER", "BGPID", "BG", "SHARED", "SNAP",
                    "COLD", "PARENT_ONLY", "CHILD_ONLY")
        missing = [key for key in required if key not in values]
        if missing:
            raise AssertionError(
                f"probe {tag} in {name} missing {missing}\n"
                f"STDOUT:\n{_text(r.stdout)}\nSTDERR:\n{_text(r.stderr)}")
        return values

    # ---- cleanup ------------------------------------------------------------------------

    def cleanup(self):
        # Stop only the environments created by this test, then drop the children.
        for name in sorted(self.envs):
            try:
                self.run("stop", name, timeout=90, check=False)
            except Exception:
                pass
        for name in sorted(self.children):
            if name in self.dropped:
                continue
            try:
                self.run("live", "drop", name, timeout=120, check=False)
            except Exception:
                pass
        for name, (proc, log, _log_path) in list(self.procs.items()):
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=10)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=5)
                    except Exception:
                        pass
            try:
                log.close()
            except OSError:
                pass
        self.procs.clear()
        for _ in range(20):
            if not self.tmp.exists():
                break
            shutil.rmtree(self.tmp, ignore_errors=True)
            if not self.tmp.exists():
                break
            time.sleep(0.5)


def run_live_test(t: LiveTest, *, arch: str = "amd64", cpus: int = 2, ram: int = 512):
    token = "live-" + secrets.token_hex(6)
    base_text = "base-" + token
    parent_text = "parent-" + token
    child_text = "child-" + token
    snap_text = "snap-" + token
    tmpfs_text = "tmpfs-" + token

    t.envs.update({PARENT, CHILD, RESTORED})
    t.children.update({CHILD, RESTORED})

    created = t.run_json("create", PARENT, "restricted", "--arch", arch, "--offline",
                         "--cpus", cpus, "--ram", ram, timeout=180)
    if created.get("architecture") != arch:
        raise AssertionError(f"create did not produce a {arch} environment: {created!r}")
    if created.get("name") not in (None, PARENT):
        raise AssertionError(f"create returned an unexpected environment: {created!r}")

    parent = t.start_foreground(PARENT, timeout=180)
    t.require_guest_shape(PARENT, arch, ram)

    # ---- 1. live exec: separate stdout/stderr and exit code -----------------------------
    out_text = "OUT-" + token
    err_text = "ERR-" + token
    r = t.live_exec(
        PARENT,
        f"printf '%s' '{out_text}'; printf '%s' '{err_text}' >&2; exit 7",
        exec_id="exec-out-err",
        timeout=30, check=False,
    )
    if r.returncode != 7:
        raise AssertionError(f"live exec returned {r.returncode}, expected 7")
    if r.stdout != out_text.encode():
        raise AssertionError(f"live exec stdout mismatch: {r.stdout!r} != {out_text.encode()!r}")
    if r.stderr != err_text.encode():
        raise AssertionError(f"live exec stderr mismatch: {r.stderr!r} != {err_text.encode()!r}")

    # ---- 2. live cancel: kill the whole guest process group -----------------------------
    cancel_script = (
        "rm -f " + CANCEL_SHELL + " " + CANCEL_CHILD + "; "
        "echo $$ > " + CANCEL_SHELL + "; "
        "sleep 300 >/dev/null 2>&1 </dev/null & "
        "echo $! > " + CANCEL_CHILD + "; "
        "wait"
    )
    cancel_proc = subprocess.Popen(
        [str(t.cli), "live", "exec", PARENT, "--id", "cancel-pg", "--timeout", "60",
         "--", "/bin/sh", "-c", cancel_script],
        env=t.env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=CREATE_NO_WINDOW,
    )
    try:
        deadline = time.monotonic() + 30
        cancel_ready = False
        while time.monotonic() < deadline:
            if cancel_proc.poll() is not None:
                co, ce = cancel_proc.communicate()
                raise AssertionError(
                    f"cancel test exec exited before cancel rc={cancel_proc.returncode}\n"
                    f"STDOUT:\n{_text(co)}\nSTDERR:\n{_text(ce)}")
            chk = t.live_exec(
                PARENT,
                f"test -s {CANCEL_SHELL} && test -s {CANCEL_CHILD} && echo CANCEL-READY",
                exec_id="cancel-ready",
                timeout=10,
                check=False,
            )
            if chk.returncode == 0 and b"CANCEL-READY" in chk.stdout:
                cancel_ready = True
                break
            time.sleep(0.25)
        if not cancel_ready:
            raise AssertionError("cancel test exec never created its process-group pid files")
        cancel = t.run("live", "cancel", PARENT, "--id", "cancel-pg", timeout=30)
        cancel_json = json.loads(_text(cancel.stdout))
        if cancel_json.get("cancelled") is not True:
            raise AssertionError(f"live cancel did not report cancelled=true: {cancel_json!r}")
        try:
            co, ce = cancel_proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            cancel_proc.kill()
            co, ce = cancel_proc.communicate()
            raise AssertionError("live cancel did not stop the exec process")
        if cancel_proc.returncode != 130:
            raise AssertionError(
                f"cancelled exec returned {cancel_proc.returncode}, expected 130\n"
                f"STDOUT:\n{_text(co)}\nSTDERR:\n{_text(ce)}")
        if b"cancelled" not in ce:
            raise AssertionError(f"cancelled exec stderr lacks cancellation notice: {_text(ce)!r}")
        gone_script = "\n".join([
            "i=0",
            "while [ $i -lt 30 ]; do",
            "  alive=0",
            "  for f in " + CANCEL_SHELL + " " + CANCEL_CHILD + "; do",
            "    p=$(cat \"$f\" 2>/dev/null || true)",
            "    if [ -n \"$p\" ] && [ -d \"/proc/$p\" ]; then",
            "      state=''",
            "      while IFS= read -r line; do case \"$line\" in State:*) state=\"${line#State:}\"; break;; esac; done < \"/proc/$p/status\" 2>/dev/null",
            "      case \"$state\" in *Z*) ;; *) alive=1;; esac",
            "    fi",
            "  done",
            "  if [ $alive -eq 0 ]; then echo CANCEL-GROUP-GONE; exit 0; fi",
            "  i=$((i+1)); sleep 1",
            "done",
            "echo CANCEL-GROUP-ALIVE; exit 1",
        ])
        gone = t.live_exec(PARENT, gone_script, exec_id="cancel-gone", timeout=45, check=False)
        if gone.returncode != 0 or b"CANCEL-GROUP-GONE" not in gone.stdout:
            raise AssertionError(
                f"cancelled process group is still alive\n"
                f"STDOUT:\n{_text(gone.stdout)}\nSTDERR:\n{_text(gone.stderr)}")
        t.live_exec(PARENT, f"rm -f {CANCEL_SHELL} {CANCEL_CHILD}", exec_id="cancel-clean", timeout=15)
    finally:
        if cancel_proc.poll() is None:
            cancel_proc.kill()
            cancel_proc.communicate()

    # ---- 3. baseline parent state: boot_id, tmpfs marker, background child process ------
    baseline_script = "\n".join([
        "set -e",
        "found=0; while read -r dev mnt type rest; do "
        "if [ \"$mnt\" = \"/dev/shm\" ] && [ \"$type\" = \"tmpfs\" ]; then found=1; fi; "
        "done < /proc/mounts; [ \"$found\" = 1 ]",
        "printf '%s' '" + base_text + "' > " + SHARED_FILE,
        "printf '%s' '" + tmpfs_text + "' > " + TMPFS_MARKER,
        "sleep 900 >/dev/null 2>&1 </dev/null &",
        "echo $! > " + BG_PID_FILE,
    ])
    t.live_exec(PARENT, baseline_script, exec_id="baseline", timeout=30)
    p0 = t.probe_guest(PARENT, "parent-before-fork")
    if not p0["BOOT"]:
        raise AssertionError("parent probe returned an empty boot_id")
    parent_boot = p0["BOOT"]
    parent_uptime = float(p0["UPTIME"])
    if p0["MARKER"] != tmpfs_text:
        raise AssertionError(f"parent tmpfs marker mismatch: {p0['MARKER']!r}")
    bg_pid = p0["BGPID"]
    if not bg_pid.isdigit():
        raise AssertionError(f"parent background pid is not numeric: {bg_pid!r}")
    if not p0["BG"].startswith("alive"):
        raise AssertionError(f"parent background child process is not running: {p0['BG']!r}")
    if p0["SHARED"] != base_text:
        raise AssertionError(f"parent shared file mismatch: {p0['SHARED']!r}")
    if p0["PARENT_ONLY"] != "no" or p0["CHILD_ONLY"] != "no":
        raise AssertionError(f"parent unexpectedly has child-only files: {p0!r}")

    def assert_parent_alive(tag: str, expect_shared: str) -> dict:
        nonlocal parent_uptime
        p = t.probe_guest(PARENT, tag)
        if p["BOOT"] != parent_boot:
            raise AssertionError(f"{tag}: parent boot_id changed ({parent_boot!r} -> {p['BOOT']!r})")
        try:
            up = float(p["UPTIME"])
        except ValueError as e:
            raise AssertionError(f"{tag}: invalid parent uptime {p['UPTIME']!r}") from e
        if up + 0.05 < parent_uptime:
            raise AssertionError(f"{tag}: parent uptime went backwards ({parent_uptime} -> {up})")
        parent_uptime = max(parent_uptime, up)
        if p["MARKER"] != tmpfs_text:
            raise AssertionError(f"{tag}: parent tmpfs marker lost: {p['MARKER']!r}")
        if not p["BG"].startswith("alive"):
            raise AssertionError(f"{tag}: parent background child process missing: {p['BG']!r}")
        if p["BGPID"] != bg_pid:
            raise AssertionError(f"{tag}: parent background pid changed: {p['BGPID']!r}")
        if p["SHARED"] != expect_shared:
            raise AssertionError(f"{tag}: parent shared file changed: {p['SHARED']!r}")
        if parent.poll() is not None:
            raise AssertionError(f"{tag}: live start subprocess exited rc={parent.returncode}")
        return p

    assert_parent_alive("parent-after-exec", base_text)

    # ---- 4. live fork: parent stays live, child is a live clone with a new boot_id -------
    forked = t.run_json("live", "fork", PARENT, CHILD, timeout=600)
    if forked.get("environment") not in (None, CHILD):
        raise AssertionError(f"live fork returned an unexpected environment: {forked!r}")
    if forked.get("processState") is not True:
        raise AssertionError(f"live fork did not report processState=true: {forked!r}")
    t.wait_ready(CHILD, timeout=60)
    t.require_guest_shape(CHILD, arch, ram)

    assert_parent_alive("parent-after-fork", base_text)

    c0 = t.probe_guest(CHILD, "child-after-fork")
    if not c0["BOOT"] or c0["BOOT"] == parent_boot:
        raise AssertionError(
            f"forked child must have a different boot_id: parent={parent_boot!r} child={c0['BOOT']!r}")
    if c0["MARKER"] != tmpfs_text:
        raise AssertionError(f"forked child lost the parent tmpfs marker: {c0['MARKER']!r}")
    if not c0["BG"].startswith("alive"):
        raise AssertionError(f"forked child lost the running child process: {c0['BG']!r}")
    if c0["BGPID"] != bg_pid:
        raise AssertionError(f"forked child background pid mismatch: {c0['BGPID']!r}")
    if c0["SHARED"] != base_text:
        raise AssertionError(f"forked child disk did not start from the parent snapshot: {c0['SHARED']!r}")
    if c0["PARENT_ONLY"] != "no" or c0["CHILD_ONLY"] != "no":
        raise AssertionError(f"forked child has unexpected files before mutation: {c0!r}")

    # ---- 5. parent and child modify the same file independently -------------------------
    t.live_exec(
        PARENT,
        "printf '%s' '" + parent_text + "' > " + SHARED_FILE + "\n"
        "printf '%s' 'P-" + token + "' > " + PARENT_ONLY,
        exec_id="parent-write",
        timeout=30,
    )
    t.live_exec(
        CHILD,
        "printf '%s' '" + child_text + "' > " + SHARED_FILE + "\n"
        "printf '%s' 'C-" + token + "' > " + CHILD_ONLY,
        exec_id="child-write",
        timeout=30,
    )
    p1 = assert_parent_alive("parent-after-write", parent_text)
    if p1["PARENT_ONLY"] != "yes" or p1["CHILD_ONLY"] != "no":
        raise AssertionError(f"parent/child files leaked into the parent: {p1!r}")
    c1 = t.probe_guest(CHILD, "child-after-write")
    if c1["SHARED"] != child_text:
        raise AssertionError(f"child shared file mismatch: {c1['SHARED']!r}")
    if c1["PARENT_ONLY"] != "no" or c1["CHILD_ONLY"] != "yes":
        raise AssertionError(f"parent/child files leaked into the child: {c1!r}")
    if c1["BOOT"] != c0["BOOT"]:
        raise AssertionError(f"child boot_id changed while running: {c0['BOOT']!r} -> {c1['BOOT']!r}")
    if c1["MARKER"] != tmpfs_text or not c1["BG"].startswith("alive"):
        raise AssertionError(f"child lost its live state while running: {c1!r}")

    # ---- 6. live checkpoint while the parent keeps running ------------------------------
    t.live_exec(
        PARENT,
        "printf '%s' '" + snap_text + "' > " + SNAP_FILE,
        exec_id="snap-write",
        timeout=30,
    )
    label = "snap-1"
    ckpt = t.run_json("live", "checkpoint", PARENT, label, timeout=600)
    image = t.home / PARENT / "hot" / label
    manifest = json.loads((image / "machine.json").read_bytes())
    wanted = {"arch": arch, "cpus": cpus, "ramMiB": ram}
    if any(manifest.get(k) != v for k, v in wanted.items()):
        raise AssertionError(f"checkpoint does not bind the source guest shape {wanted!r}: {manifest!r}")
    if ckpt.get("environment") not in (None, PARENT):
        raise AssertionError(f"live checkpoint returned an unexpected environment: {ckpt!r}")
    if "processState" in ckpt and ckpt["processState"] is not True:
        raise AssertionError(f"live checkpoint did not report processState=true: {ckpt!r}")
    p2 = assert_parent_alive("parent-after-checkpoint", parent_text)
    if p2["SNAP"] != snap_text:
        raise AssertionError(f"parent snapshot marker mismatch: {p2['SNAP']!r}")

    # ---- 7. live drop CHILD -------------------------------------------------------------
    drop = t.run("live", "drop", CHILD, timeout=600, check=False)
    if drop.returncode != 0:
        raise AssertionError(
            f"live drop {CHILD} failed rc={drop.returncode}\n"
            f"STDOUT:\n{_text(drop.stdout)}\nSTDERR:\n{_text(drop.stderr)}")
    drop_json = json.loads(_text(drop.stdout))
    if drop_json.get("discarded") is not True:
        raise AssertionError(f"live drop {CHILD} did not report discarded=true: {drop_json!r}")
    t.dropped.add(CHILD)
    t.wait_absent(CHILD)
    dropped_exec = t.run("live", "exec", CHILD, "--id", "after-drop", "--timeout", "10",
                         "--", "/bin/true", timeout=20, check=False)
    if dropped_exec.returncode == 0:
        raise AssertionError(f"live exec still works in dropped child {CHILD}")
    assert_parent_alive("parent-after-drop", parent_text)

    # ---- 8. shut down the parent, then restore from the checkpoint ----------------------
    t.stop_foreground(PARENT)
    stopped_exec = t.run("live", "exec", PARENT, "--id", "after-stop", "--timeout", "10",
                         "--", "/bin/true", timeout=20, check=False)
    if stopped_exec.returncode == 0:
        raise AssertionError(f"live exec still works after stopping {PARENT}")

    # Leave the sealed image untouched and change only the stopped source's ISA.
    # The source retains the same name, ID and root, so an identity-only check is insufficient.
    env_file = t.home / PARENT / "environment.json"
    original = env_file.read_bytes()
    wrong_isa = {**json.loads(original), "Architecture": "arm64" if arch == "amd64" else "amd64"}
    try:
        env_file.write_text(json.dumps(wrong_isa), encoding="utf-8")
        t.require_restore_rejected(PARENT, label, "wrong-isa", b"live image architecture mismatch")
    finally:
        env_file.write_bytes(original)
    with corrupt_first_byte(image / "state.bin"):
        t.require_restore_rejected(PARENT, label, "damaged-state", b"worker state mismatch")

    # The same checkpoint still restores after the fixture is put back.
    restored = t.run_json("live", "restore", PARENT, label, RESTORED, timeout=600)
    if restored.get("environment") not in (None, RESTORED):
        raise AssertionError(f"live restore returned an unexpected environment: {restored!r}")
    if restored.get("processState") is not True:
        raise AssertionError(f"live restore did not report processState=true: {restored!r}")
    t.wait_ready(RESTORED, timeout=60)
    t.require_guest_shape(RESTORED, arch, ram)

    r0 = t.probe_guest(RESTORED, "restored-after-boot")
    if not r0["BOOT"] or r0["BOOT"] == parent_boot:
        raise AssertionError(
            f"restored child must have a different boot_id: parent={parent_boot!r} restored={r0['BOOT']!r}")
    if r0["SNAP"] != snap_text:
        raise AssertionError(f"restored disk is missing the checkpoint marker: {r0['SNAP']!r}")
    if r0["SHARED"] != parent_text:
        raise AssertionError(f"restored disk does not hold the parent state at checkpoint: {r0['SHARED']!r}")
    if r0["PARENT_ONLY"] != "yes" or r0["CHILD_ONLY"] != "no":
        raise AssertionError(f"restored disk has unexpected files: {r0!r}")
    if r0["MARKER"] != tmpfs_text:
        raise AssertionError(f"restored machine lost the tmpfs marker: {r0['MARKER']!r}")
    if not r0["BG"].startswith("alive"):
        raise AssertionError(f"restored machine lost the running child process: {r0['BG']!r}")
    if r0["BGPID"] != bg_pid:
        raise AssertionError(f"restored machine background pid mismatch: {r0['BGPID']!r}")

    t.live_exec(
        RESTORED,
        "printf '%s' 'restored-" + token + "' > /root/chrix-live-restored.txt",
        exec_id="restored-write",
        timeout=30,
    )
    rr = t.live_exec(RESTORED, "cat /root/chrix-live-restored.txt",
                     exec_id="restored-read", timeout=30)
    if rr.stdout != ("restored-" + token).encode():
        raise AssertionError(f"restored child cannot run commands: {rr.stdout!r}")

    drop2 = t.run("live", "drop", RESTORED, timeout=600, check=False)
    if drop2.returncode != 0:
        raise AssertionError(
            f"live drop {RESTORED} failed rc={drop2.returncode}\n"
            f"STDOUT:\n{_text(drop2.stdout)}\nSTDERR:\n{_text(drop2.stderr)}")
    drop2_json = json.loads(_text(drop2.stdout))
    if drop2_json.get("discarded") is not True:
        raise AssertionError(f"live drop {RESTORED} did not report discarded=true: {drop2_json!r}")
    t.dropped.add(RESTORED)
    t.wait_absent(RESTORED)
    dropped_exec2 = t.run("live", "exec", RESTORED, "--id", "after-drop", "--timeout", "10",
                          "--", "/bin/true", timeout=20, check=False)
    if dropped_exec2.returncode == 0:
        raise AssertionError(f"live exec still works in dropped child {RESTORED}")

    # ---- 9. cold branch fallback: branch checkpoint + rollback on the stopped parent ----
    if PARENT not in t.list_envs():
        raise AssertionError(f"base environment {PARENT} disappeared")
    cold_ckpt = t.run_json("branch", "checkpoint", PARENT, "cold-base", timeout=180)
    if cold_ckpt.get("kind") not in (None, "cold-disk"):
        raise AssertionError(f"cold branch checkpoint returned unexpected kind: {cold_ckpt!r}")
    if cold_ckpt.get("label") not in (None, "cold-base"):
        raise AssertionError(f"cold branch checkpoint returned unexpected label: {cold_ckpt!r}")
    cold_ckpts = t.run_json("branch", "checkpoints", PARENT, timeout=60)
    if not isinstance(cold_ckpts, list) or not any(
            isinstance(item, dict) and item.get("label") == "cold-base"
            and item.get("valid", True) is True for item in cold_ckpts):
        raise AssertionError(f"cold branch checkpoint is not listed as valid: {cold_ckpts!r}")

    t.start_foreground(PARENT, timeout=180)
    cbase = t.probe_guest(PARENT, "cold-before")
    if not cbase["BOOT"] or cbase["BOOT"] == parent_boot:
        raise AssertionError(
            f"cold boot after stop must have a new boot_id: {parent_boot!r} -> {cbase['BOOT']!r}")
    if cbase["SHARED"] != parent_text or cbase["SNAP"] != snap_text:
        raise AssertionError(f"cold boot disk state mismatch: {cbase!r}")
    t.live_exec(
        PARENT,
        "printf '%s' 'cold-mutated-" + token + "' > " + SHARED_FILE,
        exec_id="cold-mutate",
        timeout=30,
    )
    cmut = t.probe_guest(PARENT, "cold-mutated")
    if cmut["SHARED"] != "cold-mutated-" + token:
        raise AssertionError(f"cold mutation did not stick: {cmut['SHARED']!r}")
    t.stop_foreground(PARENT)

    rb = t.run_json("branch", "rollback", PARENT, "cold-base", timeout=180)
    if "rolledBack" in rb and rb["rolledBack"] is not True:
        raise AssertionError(f"cold branch rollback did not report rolledBack=true: {rb!r}")
    t.start_foreground(PARENT, timeout=180)
    rback = t.probe_guest(PARENT, "cold-rollback")
    if rback["SHARED"] != parent_text:
        raise AssertionError(
            f"cold branch rollback did not restore the pre-mutation file: {rback['SHARED']!r}")
    if rback["SNAP"] != snap_text:
        raise AssertionError(f"cold branch rollback lost the snapshot marker: {rback['SNAP']!r}")
    if rback["BOOT"] == cbase["BOOT"]:
        raise AssertionError(
            f"cold rollback reboot must have a new boot_id: {cbase['BOOT']!r} -> {rback['BOOT']!r}")
    t.stop_foreground(PARENT)

    # Cold branch creation remains available as the fallback fork path when no live
    # session is running.
    cold_branch = t.run_json("branch", "create", PARENT, "cold-fallback", timeout=180)
    if (cold_branch.get("Name") or cold_branch.get("name")) not in (None, "cold-fallback"):
        raise AssertionError(f"cold branch create returned an unexpected branch: {cold_branch!r}")
    if "cold-fallback" not in t.list_envs():
        raise AssertionError("cold branch fallback was not created")
    discarded = t.run_json("branch", "discard", "cold-fallback", timeout=180)
    if discarded.get("discarded") is not True:
        raise AssertionError(f"cold branch fallback was not discarded: {discarded!r}")
    t.wait_absent("cold-fallback")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cli", type=Path, required=True, help="chrix CLI executable")
    add_guest_options(ap)
    args = ap.parse_args()
    cli = args.cli.resolve()
    if not cli.is_file():
        print(f"missing --cli executable: {cli}", file=sys.stderr)
        return 2
    test = LiveTest(cli)
    try:
        run_live_test(test, arch=args.arch, cpus=args.cpus, ram=args.ram)
    finally:
        test.cleanup()
    print(f"PASS live machine {args.arch}, {args.cpus} vCPU, {args.ram} MiB "
          "(fork/checkpoint/restore/rejection/drop/exec/cancel/cold-rollback)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
