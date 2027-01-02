#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Acceptance tests for the Chrix guest command executor (guest/task/exec/).

The executor is a static C17 program packed as /task/exec.  task-init starts it
in the one-shot Linux guest; it reads /task/exec-argv, prepares /work, drops to
nobody, runs the command with merged stdout/stderr and prints exactly one
CHRIX_EXEC=<json> line.

The tests never touch the host /work or /task.  Each case builds a private
chroot fixture under a temporary directory, mounts /proc inside a private
mount + PID namespace (`sudo unshare -m -p -f`) and runs /task/exec there, so
absolute paths (/task/exec-argv, /work) are the real ones while the host
stays untouched.  Leftover processes die with the PID namespace.

Run from Windows (stages sources into WSL, writes nothing into the repo):
    python -B tests/guest-exec/run.py

Run inside WSL/Linux directly (re-execs itself through sudo+unshare):
    python3 -B tests/guest-exec/run.py

Options: --only SUBSTR (repeatable), --list, --keep, --distro NAME,
--no-task-init, --root DIR, --work DIR.

Delivered build commands (WSL Ubuntu-26.04):
    bash guest/task/exec/build.sh --out .work/guest-exec
    python3 guest/task/pack.py --agent .work/guest-task/task-init \\
        --exec .work/guest-exec/task-exec=/task/exec \\
        --file exec-argv=/task/exec-argv --file exec-limit=/task/exec-limit \\
        --timeout 30 --out .work/guest-exec/exec.cpio -- /task/exec
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent          # tests/guest-exec
REPO = HERE.parents[1]                          # repository root
DEFAULT_DISTRO = os.environ.get("CHRIX_WSL_DISTRO", "Ubuntu-26.04")

DEFAULT_LIMIT = 65536
NOBODY = 65534
PROBE = "/task/exec-probe"
EXEC_KEYS = ["exitCode", "output", "totalBytes", "lines", "truncated", "cpus"]
EXEC_LINE_RE = re.compile(rb"^CHRIX_EXEC=(\{.*\})$")

# Inherited environment handed to /task/exec on purpose: none of it may reach
# the command.  (No LD_* variables: they would also affect chroot itself.)
DEFAULT_EXEC_ENV = {
    "CHRIX_TOKEN": "tok-8h1v2i-secret",
    "AWS_SECRET_ACCESS_KEY": "aws-secret-9d2e",
    "API_PASSWORD": "pw-hunter2-7b",
    "MY_API_KEY": "key-g3uyaiqn-77aa",
    "FOO": "bar",
    "PATH": "/nonexistent:/evil",
    "HOME": "/root",
    "PYTHONPATH": "/evil",
    "BASH_ENV": "/evil.sh",
}

CHROOT = shutil.which("chroot") or "/usr/bin/chroot"
MOUNT = shutil.which("mount") or "/usr/bin/mount"
UMOUNT = shutil.which("umount") or "/usr/bin/umount"


class SkipTest(Exception):
    pass


def skip(reason):
    raise SkipTest(reason)


def need(cond, msg):
    if not cond:
        raise AssertionError(msg)


def run(cmd, *, timeout=120, cwd=None, env=None, input_data=b""):
    return subprocess.run([str(c) for c in cmd], input=input_data,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, cwd=cwd, env=env)


def encode_argv(argv):
    out = b""
    for item in argv:
        raw = item if isinstance(item, bytes) else str(item).encode("utf-8")
        need(b"\0" not in raw, "argv item must not contain NUL")
        out += raw + b"\0"
    return out


# ---------------------------------------------------------------------------
# Static ELF / newc checks (deliberately independent of build tools)

def assert_static_x86_64_elf(data: bytes, label: str) -> None:
    need(data[:4] == b"\x7fELF", f"{label}: not an ELF file")
    need(data[4] == 2 and data[5] == 1, f"{label}: not ELF64 little-endian")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    need(e_machine == 62, f"{label}: e_machine={e_machine}, expected x86-64")
    need(e_type == 2, f"{label}: e_type={e_type}, expected static ET_EXEC")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    need(e_phentsize >= 56 and e_phnum > 0, f"{label}: malformed program headers")
    types = [struct.unpack_from("<I", data, e_phoff + i * e_phentsize)[0]
             for i in range(e_phnum)]
    need(3 not in types, f"{label}: has PT_INTERP (not static)")
    need(1 in types, f"{label}: has no PT_LOAD segment")


def parse_newc(data: bytes) -> dict:
    pos = 0
    entries = {}
    while True:
        need(len(data) - pos >= 110, f"truncated newc header at {pos}")
        need(data[pos:pos + 6] == b"070701", f"bad newc magic at {pos}")
        fields = [int(data[pos + 6 + 8 * i: pos + 6 + 8 * (i + 1)].decode("ascii"), 16)
                  for i in range(13)]
        (ino, mode, uid, gid, nlink, mtime, size, devmaj, devmin,
         rdevmaj, rdevmin, namesize, check) = fields
        name_start = pos + 110
        name_raw = data[name_start:name_start + namesize]
        need(len(name_raw) == namesize and name_raw.endswith(b"\0"), "bad entry name")
        name = name_raw[:-1].decode("ascii")
        after_name = name_start + namesize
        pos = (after_name + 3) & ~3
        need(len(data) >= pos + size, f"{name}: truncated payload")
        payload = data[pos:pos + size]
        pos = (pos + size + 3) & ~3
        if name == "TRAILER!!!":
            break
        need(name not in entries, f"duplicate entry {name}")
        entries[name] = {"mode": mode, "data": payload, "size": size}
    return entries


# ---------------------------------------------------------------------------
# CHRIX_EXEC parsing

def parse_exec_line(line: bytes):
    """Validate one CHRIX_EXEC=<json> line and return (obj, decoded_output)."""
    m = EXEC_LINE_RE.fullmatch(line)
    need(m is not None, f"not a CHRIX_EXEC=<json> line: {line[:120]!r}")
    try:
        text = m.group(1).decode("ascii")
    except UnicodeDecodeError as exc:
        raise AssertionError("CHRIX_EXEC json is not ASCII") from exc
    pairs = json.loads(text, object_pairs_hook=lambda kv: kv)
    need(isinstance(pairs, list), "CHRIX_EXEC json must be an object")
    keys = [k for k, _ in pairs]
    need(keys == EXEC_KEYS, f"CHRIX_EXEC keys/order {keys} != {EXEC_KEYS}")
    obj = dict(pairs)
    need(type(obj["exitCode"]) is int and 0 <= obj["exitCode"] <= 255,
         f"exitCode={obj['exitCode']!r}")
    need(type(obj["totalBytes"]) is int and obj["totalBytes"] >= 0,
         f"totalBytes={obj['totalBytes']!r}")
    need(type(obj["lines"]) is int and obj["lines"] >= 0, f"lines={obj['lines']!r}")
    need(type(obj["truncated"]) is bool, f"truncated={obj['truncated']!r}")
    need(type(obj["cpus"]) is int and obj["cpus"] >= 1, f"cpus={obj['cpus']!r}")
    b64 = obj["output"]
    need(type(b64) is str, "output must be a string")
    need(len(b64) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", b64) is not None,
         f"output is not padded standard base64: {b64[:40]!r}")
    data = base64.b64decode(b64.encode("ascii"), validate=True)
    need(base64.b64encode(data).decode("ascii") == b64, "output base64 is not canonical")
    need(len(data) <= DEFAULT_LIMIT, f"kept {len(data)} bytes, above the 65536 hard cap")
    need(obj["truncated"] == (obj["totalBytes"] > len(data)),
         f"truncated={obj['truncated']} inconsistent with totalBytes={obj['totalBytes']} "
         f"and kept={len(data)}")
    if not obj["truncated"]:
        need(obj["totalBytes"] == len(data), "totalBytes != decoded length when not truncated")
        expect = data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
        need(obj["lines"] == expect, f"lines={obj['lines']}, expected {expect} for {data[:60]!r}")
    return obj, data


def parse_exec(p, label=""):
    """Validate the raw stdout of one /task/exec run (executor exit must be 0)."""
    need(p.returncode == 0, f"{label}: executor exited {p.returncode}, stderr={p.stderr[:300]!r}")
    need(p.stderr == b"", f"{label}: executor wrote to stderr: {p.stderr[:300]!r}")
    raw = p.stdout
    need(raw.startswith(b"\nCHRIX_EXEC="),
         f"{label}: stdout must start with \\nCHRIX_EXEC=: {raw[:80]!r}")
    need(raw.endswith(b"\n"), f"{label}: stdout must end with a newline")
    need(raw.count(b"\n") == 2, f"{label}: stdout must be exactly one line (leading \\n + line)")
    line = raw[1:-1]
    need(raw.count(b"CHRIX_EXEC=") == 1, f"{label}: more than one CHRIX_EXEC= marker in stdout")
    return parse_exec_line(line)


def parse_task_output(raw: bytes) -> dict:
    """Parse the task-init serial protocol (stdio mode, no CR translation)."""
    lines = [ln.rstrip(b"\r") for ln in raw.split(b"\n")]
    info = {"lines": lines, "ready": None, "exit": None, "exit_idx": None,
            "timeout": None, "errors": [], "warns": [], "exec": []}
    for idx, ln in enumerate(lines):
        if ln == b"CHRIX_READY" and info["ready"] is None:
            info["ready"] = idx
        m = re.fullmatch(rb"CHRIX_EXIT=(\d{1,3})", ln)
        if m:
            info["exit"] = int(m.group(1))
            info["exit_idx"] = idx
        m = re.fullmatch(rb"CHRIX_TIMEOUT=(\d+)", ln)
        if m:
            info["timeout"] = int(m.group(1))
        if ln.startswith(b"CHRIX_ERROR="):
            info["errors"].append(ln)
        if ln.startswith(b"CHRIX_WARN="):
            info["warns"].append(ln)
        if ln.startswith(b"CHRIX_EXEC="):
            info["exec"].append((idx, ln))
    return info


# ---------------------------------------------------------------------------
# Fixture: private chroot + /proc mount inside the runner's namespace

def write_tree(root: Path, rel: str, content: bytes, mode: int) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    os.chmod(path, mode)
    return path


def procs_in_root(root: Path):
    """PIDs whose chroot root is `root` (empty unless something leaked)."""
    target = os.path.realpath(str(root))
    found = []
    try:
        names = os.listdir("/proc")
    except OSError:
        return found
    for name in names:
        if not name.isdigit():
            continue
        try:
            link = os.readlink(f"/proc/{name}/root")
        except OSError:
            continue
        if link == target or link.startswith(target + "/"):
            found.append(int(name))
    return sorted(found)


def kill_procs_in_root(root: Path) -> None:
    for _ in range(20):
        pids = procs_in_root(root)
        if not pids:
            return
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.05)


class Fixture:
    def __init__(self, ctx, name):
        self.ctx = ctx
        self.name = name
        self.dir = ctx.fixtures / name
        self.root = self.dir / "root"
        self.mounts = []
        self.ready = False

    # -- construction ------------------------------------------------------
    def make(self, *, userland=False, etc="host", argv=None, argv_raw=None, limit=None,
             task_argv=None, work_dir=True, work_files=None, task_files=None,
             probe=True, task_init=False, exec_bin=True):
        if self.dir.exists():
            shutil.rmtree(self.dir)
        self.dir.mkdir(parents=True)
        root = self.root
        for sub in ("task", "dev", "proc", "tmp"):
            (root / sub).mkdir(parents=True)
        if work_dir:
            (root / "work").mkdir()
        os.chmod(root / "tmp", 0o1777)

        # /dev: a private tmpfs (the host /tmp is nodev, so device nodes made
        # on the plain fixture directory could not be opened).  Real nodes
        # only where the command needs them; the console-like names are
        # root-only regular files so a leaked write can never reach the host
        # console.
        r = run([MOUNT, "-t", "tmpfs", "-o", "mode=755", "tmpfs", str(root / "dev")],
                timeout=30)
        need(r.returncode == 0, f"mount dev tmpfs failed: {r.stderr.decode(errors='replace')}")
        self.mounts.append(root / "dev")
        for name, major, minor in (("null", 1, 3), ("zero", 1, 5), ("urandom", 1, 9)):
            p = root / "dev" / name
            os.mknod(p, stat.S_IFCHR | 0o666, os.makedev(major, minor))
            os.chmod(p, 0o666)
        for name in ("console", "ttyS0", "tty", "kmsg"):
            p = root / "dev" / name
            p.write_bytes(b"")
            os.chmod(p, 0o600)

        r = run([MOUNT, "-t", "proc", "proc", str(root / "proc")], timeout=30)
        need(r.returncode == 0, f"mount proc failed: {r.stderr.decode(errors='replace')}")
        self.mounts.append(root / "proc")

        if userland:
            (root / "usr").mkdir()
            r = run([MOUNT, "--bind", "/usr", str(root / "usr")], timeout=30)
            need(r.returncode == 0, f"bind /usr failed: {r.stderr.decode(errors='replace')}")
            self.mounts.append(root / "usr")
            r = run([MOUNT, "-o", "remount,bind,ro", str(root / "usr")], timeout=30)
            need(r.returncode == 0, f"remount /usr ro failed: {r.stderr.decode(errors='replace')}")
            for link, target in (("bin", "usr/bin"), ("sbin", "usr/sbin"),
                                 ("lib", "usr/lib"), ("lib64", "usr/lib64")):
                os.symlink(target, root / link)
            (root / "etc").mkdir()
            if etc == "host":
                r = run([MOUNT, "--bind", "/etc", str(root / "etc")], timeout=30)
                need(r.returncode == 0, f"bind /etc failed: {r.stderr.decode(errors='replace')}")
                self.mounts.append(root / "etc")
                r = run([MOUNT, "-o", "remount,bind,ro", str(root / "etc")], timeout=30)
                need(r.returncode == 0, f"remount /etc ro failed: {r.stderr.decode(errors='replace')}")
            elif etc == "empty":
                pass  # no /etc/passwd: dynamic binaries still start from default dirs
            else:
                raise AssertionError(f"unknown etc mode {etc!r}")

        task = root / "task"
        if exec_bin:
            shutil.copyfile(self.ctx.exec_bin, task / "exec")
            os.chmod(task / "exec", 0o755)
        if probe:
            shutil.copyfile(self.ctx.probe_bin, task / "exec-probe")
            os.chmod(task / "exec-probe", 0o755)
        if task_init:
            need(self.ctx.task_init_bin is not None, "task-init binary unavailable")
            shutil.copyfile(self.ctx.task_init_bin, task / "task-init")
            os.chmod(task / "task-init", 0o755)
        if task_argv is not None:
            (task / "argv").write_bytes(encode_argv(task_argv))
        if argv_raw is not None:
            (task / "exec-argv").write_bytes(argv_raw)
        elif argv is not None:
            (task / "exec-argv").write_bytes(encode_argv(argv))
        if limit is not None:
            (task / "exec-limit").write_bytes(
                limit if isinstance(limit, bytes) else str(limit).encode("ascii"))
        for rel, content, mode in task_files or []:
            write_tree(task, rel, content, mode)
        for rel, content, mode in work_files or []:
            write_tree(root / "work", rel, content, mode)
        self.ready = True
        return self

    # -- mutators ----------------------------------------------------------
    def set_argv(self, argv=None, raw=None):
        p = self.root / "task" / "exec-argv"
        if raw is not None:
            p.write_bytes(raw)
        else:
            p.write_bytes(encode_argv(argv))

    def remove_argv(self):
        p = self.root / "task" / "exec-argv"
        if p.exists():
            p.unlink()

    def set_limit(self, value):
        p = self.root / "task" / "exec-limit"
        if value is None:
            if p.exists():
                p.unlink()
        else:
            p.write_bytes(value if isinstance(value, bytes) else str(value).encode("ascii"))

    # -- running -----------------------------------------------------------
    def run_exec(self, *, env=None, stdin_data=b"", args=(), timeout=60):
        cmd = [CHROOT, str(self.root), "/task/exec", *args]
        e = dict(DEFAULT_EXEC_ENV if env is None else env)
        return subprocess.run(cmd, input=stdin_data, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=e, timeout=timeout)

    def run_exec_ok(self, **kw):
        return parse_exec(self.run_exec(**kw), label=self.name)

    def run_argv(self, argv, **kw):
        self.set_argv(argv)
        return self.run_exec(**kw)

    def run_argv_ok(self, argv, **kw):
        self.set_argv(argv)
        return self.run_exec_ok(**kw)

    def run_task_init(self, extra_args=(), timeout=30):
        cmd = [CHROOT, str(self.root), "/task/task-init", "--stdio", "--task", "/task",
               *extra_args]
        return subprocess.run(cmd, input=b"", stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env={}, timeout=timeout)

    # -- teardown ----------------------------------------------------------
    def cleanup(self):
        for m in reversed(self.mounts):
            run([UMOUNT, str(m)], timeout=30)
        self.mounts.clear()
        if self.root.exists():
            kill_procs_in_root(self.root)
        if self.dir.exists():
            shutil.rmtree(self.dir, ignore_errors=True)


class fixture:
    """with fixture(ctx, "name", **make_kwargs) as fx: ..."""

    def __init__(self, ctx, name, **kw):
        self.fx = Fixture(ctx, name)
        self.kw = kw

    def __enter__(self):
        return self.fx.make(**self.kw)

    def __exit__(self, exc_type, exc, tb):
        self.fx.cleanup()
        return False


# ---------------------------------------------------------------------------
# Build

class Ctx:
    def __init__(self, root: Path, work: Path, kernel=None, qemu=None):
        self.root = root
        self.work = work
        self.build = work / "build"
        self.fixtures = work / "fixtures"
        self.exec_bin = self.build / "task-exec"
        self.probe_bin = self.build / "exec-probe"
        self.task_init_bin = None
        self.kernel = Path(kernel) if kernel else None
        self.qemu = qemu


def build_all(ctx: Ctx, no_task_init: bool) -> None:
    ctx.work.mkdir(parents=True, exist_ok=True)
    ctx.fixtures.mkdir(parents=True, exist_ok=True)

    r = run(["bash", str(ctx.root / "guest/task/exec/build.sh"), "--out", str(ctx.build)],
            cwd=str(ctx.root), timeout=300)
    need(r.returncode == 0,
         f"guest/task/exec/build.sh failed rc={r.returncode}:\n"
         f"{r.stdout.decode(errors='replace')[-800:]}\n{r.stderr.decode(errors='replace')[-1500:]}")
    need(ctx.exec_bin.is_file() and ctx.exec_bin.stat().st_size > 0, "task-exec missing")
    assert_static_x86_64_elf(ctx.exec_bin.read_bytes(), "task-exec")

    cc = os.environ.get("CC", "gcc")
    cflags = ["-std=c17", "-Os", "-static", "-fno-pie", "-no-pie", "-Wl,--build-id=none"]
    r = run([cc, *cflags, "-Wall", "-Wextra", "-Werror",
             "-o", str(ctx.probe_bin), str(ctx.root / "tests/guest-exec/probe.c")],
            timeout=300)
    need(r.returncode == 0,
         f"probe build failed:\n{r.stderr.decode(errors='replace')[-1500:]}")
    assert_static_x86_64_elf(ctx.probe_bin.read_bytes(), "exec-probe")

    ti_src = ctx.root / "guest/task/task-init.c"
    if no_task_init or not ti_src.is_file():
        return
    out = ctx.build / "task-init"
    r = run([cc, *cflags, "-o", str(out), str(ti_src)], timeout=300)
    if r.returncode != 0:
        print(f"note: task-init.c did not build, integration tests skip: "
              f"{r.stderr.decode(errors='replace')[-400:]}")
        return
    assert_static_x86_64_elf(out.read_bytes(), "task-init")
    ctx.task_init_bin = out


# ---------------------------------------------------------------------------
# Tests

TESTS = []


def test(name):
    def deco(fn):
        TESTS.append((name, fn))
        return fn
    return deco


@test("build-reproducible")
def t_build_reproducible(ctx):
    out2 = ctx.work / "build-elsewhere"
    r = run(["bash", str(ctx.root / "guest/task/exec/build.sh"), "--out", str(out2)],
            cwd="/", timeout=300)
    need(r.returncode == 0, f"second build failed: {r.stderr.decode(errors='replace')[-800:]}")
    a = ctx.exec_bin.read_bytes()
    b = (out2 / "task-exec").read_bytes()
    need(a == b, "two independent builds differ (not reproducible)")
    assert_static_x86_64_elf(a, "task-exec")
    need(b"reproducible" in r.stdout, "build.sh summary missing")
    m = re.search(rb"^([0-9a-f]{64})  .*task-exec$", r.stdout, re.M)
    need(m is not None, f"sha256 line missing: {r.stdout[-300:]!r}")
    need(m.group(1).decode() == hashlib.sha256(a).hexdigest(), "sha256 line mismatch")


@test("build-args")
def t_build_args(ctx):
    script = ctx.root / "guest/task/exec/build.sh"
    r = run(["bash", str(script), "--bogus"], timeout=60)
    need(r.returncode == 2, f"unknown option rc={r.returncode}, expected 2")
    r = run(["bash", str(script), "--help"], timeout=60)
    need(r.returncode == 0 and b"--out" in r.stdout, "help text missing --out")
    r = run(["bash", str(script), "--out"], timeout=60)
    need(r.returncode == 2, f"--out without value rc={r.returncode}")


@test("exec-cli")
def t_exec_cli(ctx):
    with fixture(ctx, "exec-cli", argv=[PROBE, "cwd"]) as fx:
        p = subprocess.run([CHROOT, str(fx.root), "/task/exec", "--help"], input=b"",
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={}, timeout=30)
        need(p.returncode == 0 and p.stderr == b"" and b"usage: /task/exec" in p.stdout,
             f"--help: rc={p.returncode} out={p.stdout[:120]!r} err={p.stderr[:120]!r}")
        p = subprocess.run([CHROOT, str(fx.root), "/task/exec", "--bogus"], input=b"",
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={}, timeout=30)
        need(p.returncode == 2 and p.stdout == b"" and b"usage: /task/exec" in p.stderr,
             f"unknown arg: rc={p.returncode} out={p.stdout[:120]!r} err={p.stderr[:120]!r}")


@test("argv-bytes")
def t_argv_bytes(ctx):
    with fixture(ctx, "argv-bytes") as fx:
        args = ["a b", "", "line1\nline2", "中文-utf8", "--flag", "quote'\"$x",
                "tab\tsep", "cr\rhere", "x" * 300]
        argv = [PROBE, "argv", *args]
        obj, data = fx.run_argv_ok(argv)
        need(obj["exitCode"] == 0, f"exitCode={obj['exitCode']}")
        lines = data.decode("ascii").splitlines()
        need(lines[0] == f"argc={len(argv)}", lines[0])
        for i, a in enumerate(argv):
            want = f"arg{i}={a.encode('utf-8').hex()}"
            need(lines[1 + i] == want, f"argv[{i}] {lines[1 + i]!r} != {want!r}")
        need(len(lines) == 1 + len(argv), "extra probe output")
        need(not obj["truncated"] and obj["totalBytes"] == len(data), "size accounting")


@test("argv-non-utf8")
def t_argv_non_utf8(ctx):
    with fixture(ctx, "argv-non-utf8") as fx:
        argv = [PROBE.encode(), b"argv", b"\xff\xfe", b"\x80\x81", b"ok"]
        obj, data = fx.run_argv_ok(argv)
        need(obj["exitCode"] == 0, f"exitCode={obj['exitCode']}")
        lines = data.decode("ascii").splitlines()
        need(lines[0] == "argc=5", lines[0])
        need(lines[1] == "arg0=" + PROBE.encode().hex(), lines[1])
        need(lines[2] == "arg1=61726776", lines[2])
        need(lines[3] == "arg2=fffe", lines[3])
        need(lines[4] == "arg3=8081", lines[4])
        need(lines[5] == "arg4=6f6b", lines[5])


@test("exit-codes")
def t_exit_codes(ctx):
    with fixture(ctx, "exit-codes") as fx:
        for code in (0, 1, 19, 125, 127, 255):
            obj, data = fx.run_argv_ok([PROBE, "exit", str(code)])
            need(obj["exitCode"] == code, f"exit {code} -> exitCode {obj['exitCode']}")
            need(data == b"" and obj["totalBytes"] == 0 and obj["lines"] == 0,
                 f"exit {code}: unexpected output {data!r}")
            need(obj["truncated"] is False, "truncated")


@test("signal-exit")
def t_signal_exit(ctx):
    with fixture(ctx, "signal-exit") as fx:
        for sig in (6, 9, 11, 15):
            obj, _ = fx.run_argv_ok([PROBE, "signal", str(sig)])
            need(obj["exitCode"] == 128 + sig,
                 f"signal {sig} -> exitCode {obj['exitCode']} (expected {128 + sig})")


@test("cwd-and-umask")
def t_cwd_umask(ctx):
    with fixture(ctx, "cwd-umask") as fx:
        obj, data = fx.run_argv_ok([PROBE, "cwd"])
        need(data == b"/work\n", f"cwd={data!r}")
        obj, data = fx.run_argv_ok([PROBE, "umask"])
        need(data == b"0022\n", f"umask={data!r}")
        obj, data = fx.run_argv_ok([PROBE, "write", "/work/umask.txt", b"hi".hex()])
        need(obj["exitCode"] == 0 and data == b"wrote=2\n", (obj, data))
        st = (fx.root / "work" / "umask.txt").stat()
        need(stat.S_IMODE(st.st_mode) == 0o644, f"file mode {oct(st.st_mode)}")
        need((st.st_uid, st.st_gid) == (NOBODY, NOBODY), f"owner {st.st_uid}:{st.st_gid}")


@test("ids-and-groups")
def t_ids(ctx):
    with fixture(ctx, "ids-groups") as fx:
        obj, data = fx.run_argv_ok([PROBE, "ids"])
        need(obj["exitCode"] == 0, obj)
        kv = dict(item.split("=", 1) for item in data.decode("ascii").split())
        for key in ("uid", "euid", "suid", "gid", "egid", "sgid"):
            need(kv[key] == str(NOBODY), f"{key}={kv[key]}")
        need(kv["ngroups"] == "0" and kv["groups"] == "", f"groups={kv['groups']!r}")
        need(kv["pgrp"] == kv["pid"], f"command must lead its own process group: {kv}")
        need(kv["sid"] != kv["pid"], "command must not create a new session")
        need(kv["sid"] == kv["ppid_sid"],
             f"command session {kv['sid']} must be the executor session {kv['ppid_sid']}")


@test("env-cleared")
def t_env(ctx):
    with fixture(ctx, "env-cleared") as fx:
        obj, data = fx.run_argv_ok([PROBE, "env"])
        need(obj["exitCode"] == 0, obj)
        lines = data.decode("utf-8").splitlines()
        got = set(lines)
        expected = {
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME=/work", "PWD=/work", "TMPDIR=/tmp", "LANG=C.UTF-8",
            "TERM=dumb", "USER=nobody", "LOGNAME=nobody",
        }
        need(got == expected,
             f"environment mismatch: extra={sorted(got - expected)} missing={sorted(expected - got)}")
        need(len(lines) == len(expected), f"duplicate env entries: {lines}")
        for leaked in (b"tok-8h1v2i-secret", b"aws-secret-9d2e", b"pw-hunter2-7b",
                       b"key-g3uyaiqn-77aa", b"bar", b"/evil", b"/root"):
            need(leaked not in data, f"inherited environment leaked: {leaked!r}")


@test("stdin-devnull")
def t_stdin(ctx):
    with fixture(ctx, "stdin-devnull") as fx:
        obj, data = fx.run_argv_ok([PROBE, "stdin"], stdin_data=b"SECRET-INPUT\n")
        need(obj["exitCode"] == 0 and data == b"read=0\n", f"stdin was not /dev/null: {data!r}")


@test("merged-stream")
def t_merged(ctx):
    with fixture(ctx, "merged") as fx:
        obj, data = fx.run_argv_ok([PROBE, "both"])
        need(data == b"out1\nerr1\nout2\nerr2\n", f"merged output={data!r}")
        need(obj["lines"] == 4 and obj["totalBytes"] == len(data), obj)


@test("binary-and-lines")
def t_binary_lines(ctx):
    with fixture(ctx, "binary-lines") as fx:
        payload = bytes(range(256)) * 2 + b"\n\x00\n" + b"tail"
        obj, data = fx.run_argv_ok([PROBE, "raw", payload.hex()])
        need(data == payload, "binary payload changed")
        need(obj["totalBytes"] == len(payload), obj["totalBytes"])
        need(obj["lines"] == payload.count(b"\n") + 1, f"lines={obj['lines']}")
        need(obj["truncated"] is False, "truncated")
        for raw, exp in ((b"", 0), (b"a", 1), (b"a\n", 1), (b"a\nb", 2), (b"\n", 1),
                         (b"\n\n", 2), (b"a\nb\n", 2), (b"a\n\nb", 3)):
            obj, data = fx.run_argv_ok([PROBE, "raw", raw.hex()])
            need(data == raw, f"raw {raw!r} changed to {data!r}")
            need(obj["lines"] == exp, f"lines({raw!r})={obj['lines']} expected {exp}")
            need(obj["totalBytes"] == len(raw), f"totalBytes({raw!r})={obj['totalBytes']}")


@test("no-fd-leak")
def t_fds(ctx):
    with fixture(ctx, "fds") as fx:
        obj, data = fx.run_argv_ok([PROBE, "fds"])
        m = re.fullmatch(r"dirfd=(\d+) fds=([\d,]+)\n", data.decode("ascii"))
        need(m is not None, f"probe fds output: {data!r}")
        dirfd = int(m.group(1))
        fds = sorted(int(x) for x in m.group(2).split(","))
        need(fds == sorted([0, 1, 2, dirfd]),
             f"unexpected inherited fds {fds} (dirfd={dirfd})")


@test("truncate-and-drain")
def t_truncate(ctx):
    with fixture(ctx, "truncate-drain") as fx:
        n = 300000
        obj, data = fx.run_argv_ok([PROBE, "bytes", str(n)])
        need(obj["exitCode"] == 0, "probe did not finish: exec must keep draining the pipe")
        need(obj["totalBytes"] == n, f"totalBytes={obj['totalBytes']}, expected {n}")
        need(obj["truncated"] is True, "truncated must be true")
        need(len(data) == DEFAULT_LIMIT, f"kept {len(data)} bytes, expected {DEFAULT_LIMIT}")
        pattern = bytes(i & 0xff for i in range(n))
        need(data == pattern[:DEFAULT_LIMIT], "kept bytes are not the first 65536 output bytes")
        expect_lines = pattern.count(b"\n") + (1 if not pattern.endswith(b"\n") else 0)
        need(obj["lines"] == expect_lines, f"lines={obj['lines']} expected {expect_lines}")


@test("limit-file")
def t_limit(ctx):
    with fixture(ctx, "limit-file") as fx:
        payload = bytes(65 + (i % 26) for i in range(200))  # no newline bytes
        cases = [(b"100", 100), (b"1", 1), (b"65536", 200), (b"200", 200), (b" 64 \n", 64),
                 (b"0000123", 123), (b"0", 200), (b"65537", 200), (b"abc", 200),
                 (b"-5", 200), (b"100x", 200), (b"", 200), (b"0x40", 200),
                 (b"999999999999999999999999", 200), (b"100\n\n", 100), (b"100 100", 200)]
        for spec, exp_keep in cases:
            fx.set_limit(spec)
            obj, data = fx.run_argv_ok([PROBE, "raw", payload.hex()])
            need(data == payload[:exp_keep],
                 f"limit {spec!r}: kept {len(data)} bytes, expected {exp_keep}")
            need(obj["totalBytes"] == len(payload), f"limit {spec!r}: totalBytes={obj['totalBytes']}")
            need(obj["truncated"] is (exp_keep < len(payload)),
                 f"limit {spec!r}: truncated={obj['truncated']}")
            need(obj["lines"] == 1, f"limit {spec!r}: lines={obj['lines']}")
        fx.set_limit(None)
        obj, data = fx.run_argv_ok([PROBE, "raw", payload.hex()])
        need(data == payload and obj["truncated"] is False, "missing limit file must mean 65536")


@test("spawn-errors")
def t_spawn_errors(ctx):
    with fixture(ctx, "spawn-errors") as fx:
        task = fx.root / "task"
        (task / "not-exec").write_bytes(b"echo hi\n")
        os.chmod(task / "not-exec", 0o644)
        (task / "noexec-format").write_bytes(b"hello world\n")
        os.chmod(task / "noexec-format", 0o755)
        os.makedirs(task / "sub", exist_ok=True)
        cases = [
            (["/task/does-not-exist"], 127, b"chrix-exec: spawn:ENOENT\n"),
            (["/task/sub/missing"], 127, b"chrix-exec: spawn:ENOENT\n"),
            (["/task/not-exec"], 126, b"chrix-exec: spawn:EACCES\n"),
            (["/task/sub/../not-exec"], 126, b"chrix-exec: spawn:EACCES\n"),
            (["/task"], 126, b"chrix-exec: spawn:EACCES\n"),
            (["/task/noexec-format"], 126, b"chrix-exec: spawn:ENOEXEC\n"),
            (["no-such-command-xyz"], 127, b"chrix-exec: spawn:ENOENT\n"),
            (["/task/not-exec/child"], 127, b"chrix-exec: spawn:ENOTDIR\n"),
        ]
        for argv, code, diag in cases:
            obj, data = fx.run_argv_ok(argv)
            need(obj["exitCode"] == code,
                 f"{argv}: exitCode={obj['exitCode']} expected {code}")
            need(data == diag, f"{argv}: output={data!r} expected {diag!r}")
            need(obj["truncated"] is False and obj["totalBytes"] == len(diag) and obj["lines"] == 1,
                 f"{argv}: {obj}")


@test("relative-and-shebang")
def t_relative(ctx):
    with fixture(ctx, "relative", userland=True) as fx:
        shutil.copyfile(ctx.probe_bin, fx.root / "work" / "relprobe")
        os.chmod(fx.root / "work" / "relprobe", 0o755)
        obj, data = fx.run_argv_ok(["./relprobe", "raw", b"hi\n".hex()])
        need(obj["exitCode"] == 0 and data == b"hi\n", f"relative path: {obj} {data!r}")
        obj, data = fx.run_argv_ok(["relprobe"])
        need(obj["exitCode"] == 127 and data == b"chrix-exec: spawn:ENOENT\n",
             f"/work is not on PATH: {obj} {data!r}")
        script = fx.root / "work" / "script.sh"
        script.write_bytes(b"#!/bin/sh\necho script-ok\n")
        os.chmod(script, 0o755)
        obj, data = fx.run_argv_ok(["./script.sh"])
        need(obj["exitCode"] == 0 and data == b"script-ok\n", f"shebang script: {obj} {data!r}")


@test("path-lookup")
def t_path_lookup(ctx):
    with fixture(ctx, "path-lookup", userland=True) as fx:
        obj, data = fx.run_argv_ok(["sh", "-c", "echo hi; echo err >&2; exit 3"])
        need(obj["exitCode"] == 3 and data == b"hi\nerr\n", f"sh: {obj} {data!r}")
        obj, data = fx.run_argv_ok(["bash", "-c", "echo bash-ok"])
        need(obj["exitCode"] == 0 and data == b"bash-ok\n", f"bash: {obj} {data!r}")
        obj, data = fx.run_argv_ok(["python3", "-c",
                                    "import os,sys;print(os.getuid(),os.getcwd(),sys.argv[1])",
                                    "a b"])
        need(obj["exitCode"] == 0 and data == b"65534 /work a b\n", f"python3: {obj} {data!r}")
        if shutil.which("node"):
            obj, data = fx.run_argv_ok(["node", "-e",
                                        "console.log(process.getuid(), process.cwd())"])
            need(obj["exitCode"] == 0 and data == b"65534 /work\n", f"node: {obj} {data!r}")


@test("work-created-and-owned")
def t_work_created(ctx):
    with fixture(ctx, "work-missing", work_dir=False) as fx:
        obj, data = fx.run_argv_ok([PROBE, "cwd"])
        need(data == b"/work\n", f"cwd={data!r}")
        w = fx.root / "work"
        need(w.is_dir(), "/work was not created")
        st = w.stat()
        need((st.st_uid, st.st_gid) == (NOBODY, NOBODY), f"/work owner {st.st_uid}:{st.st_gid}")
        need(stat.S_IMODE(st.st_mode) & 0o700 == 0o700, f"/work mode {oct(st.st_mode)}")
        obj, data = fx.run_argv_ok([PROBE, "write", "/work/new.txt", b"abc".hex()])
        need(obj["exitCode"] == 0 and data == b"wrote=3\n", (obj, data))


@test("work-tree-writable")
def t_work_tree(ctx):
    work_files = [
        ("src/app.py", b"print('old')\n", 0o644),
        ("src/sub/deep.txt", b"deep\n", 0o600),
        ("locked/only.txt", b"x\n", 0o444),
    ]
    with fixture(ctx, "work-tree", work_files=work_files) as fx:
        need((fx.root / "work" / "src" / "app.py").stat().st_uid == 0,
             "fixture files must start root-owned")
        add = b"print('new')\n"
        obj, data = fx.run_argv_ok([PROBE, "append", "/work/src/app.py", add.hex()])
        need(obj["exitCode"] == 0 and data == f"wrote={len(add)}\n".encode(), (obj, data))
        obj, data = fx.run_argv_ok([PROBE, "write", "/work/src/sub/deep.txt", b"new\n".hex()])
        need(obj["exitCode"] == 0 and data == b"wrote=4\n", (obj, data))
        obj, data = fx.run_argv_ok([PROBE, "write", "/work/src/sub/created.txt", b"c\n".hex()])
        need(obj["exitCode"] == 0 and data == b"wrote=2\n", (obj, data))
        obj, data = fx.run_argv_ok([PROBE, "write", "/work/locked/only.txt", b"y\n".hex()])
        need(obj["exitCode"] == 1 and data == b"err=EACCES\n",
             f"mode 0444 must stay read-only for its new owner: {obj} {data!r}")
        need((fx.root / "work" / "src" / "app.py").read_bytes() == b"print('old')\n" + add,
             "append did not land")
        for rel in ("src/app.py", "src/sub/deep.txt", "src/sub/created.txt",
                    "locked/only.txt"):
            st = (fx.root / "work" / rel).stat()
            need((st.st_uid, st.st_gid) == (NOBODY, NOBODY), f"{rel}: owner {st.st_uid}:{st.st_gid}")
        st = (fx.root / "work" / "locked" / "only.txt").stat()
        need(stat.S_IMODE(st.st_mode) == 0o444, f"mode changed to {oct(st.st_mode)}")


@test("work-preowned")
def t_work_preowned(ctx):
    """The operator's cpio layout: dirs 0755, files 0644, uid=gid=65534."""
    with fixture(ctx, "work-preowned", work_dir=False, probe=True) as fx:
        work = fx.root / "work"
        os.mkdir(work, 0o755)
        os.chmod(work, 0o755)
        files = {
            "hello.txt": b"hello\n",
            "src/app.py": b"print('old')\n",
            "src/sub/deep.txt": b"deep\n",
        }
        for rel, content in files.items():
            path = work / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            os.chmod(path, 0o644)
        for path in [work, *sorted(work.rglob("*"))]:
            if path.is_dir():
                os.chmod(path, 0o755)
            os.chown(path, NOBODY, NOBODY)
        before = {str(p.relative_to(fx.root)): (stat.S_IMODE(p.stat().st_mode),
                                               p.stat().st_uid, p.stat().st_gid)
                  for p in [work, *work.rglob("*")]}
        need(all(v[0] in (0o755, 0o644) for v in before.values()), f"fixture modes: {before}")

        obj, data = fx.run_argv_ok([PROBE, "cwd"])
        need(data == b"/work\n", f"cwd={data!r}")
        add = b"more\n"
        obj, data = fx.run_argv_ok([PROBE, "append", "/work/hello.txt", add.hex()])
        need(obj["exitCode"] == 0 and data == b"wrote=5\n", (obj, data))
        new_app = b"print('new')\n"
        obj, data = fx.run_argv_ok([PROBE, "write", "/work/src/app.py", new_app.hex()])
        need(obj["exitCode"] == 0 and data == f"wrote={len(new_app)}\n".encode(), (obj, data))
        obj, data = fx.run_argv_ok([PROBE, "write", "/work/src/sub/created.txt", b"c\n".hex()])
        need(obj["exitCode"] == 0 and data == b"wrote=2\n", (obj, data))
        obj, data = fx.run_argv_ok([PROBE, "read", "/work/src/sub/deep.txt"])
        need(obj["exitCode"] == 0 and data == b"deep\n", (obj, data))

        need((work / "hello.txt").read_bytes() == b"hello\n" + add, "append did not land")
        need((work / "src" / "app.py").read_bytes() == new_app, "rewrite did not land")
        # the pre-owned 0755/0644 tree is left exactly as it was
        for rel, (mode, uid, gid) in before.items():
            st = (fx.root / rel).stat()
            need((stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) == (mode, uid, gid),
                 f"{rel}: ({oct(st.st_mode)},{st.st_uid},{st.st_gid}) != "
                 f"({oct(mode)},{uid},{gid})")
        for rel in ("src/sub/created.txt",):
            st = (work / rel).stat()
            need(stat.S_IMODE(st.st_mode) == 0o644, f"{rel}: new file mode {oct(st.st_mode)}")
            need((st.st_uid, st.st_gid) == (NOBODY, NOBODY), f"{rel}: owner {st.st_uid}:{st.st_gid}")


@test("tmp-writable")
def t_tmp_writable(ctx):
    with fixture(ctx, "tmp-writable") as fx:
        # task-init mkdir("/tmp", 01777) under the kernel's 0022 umask -> 01755,
        # or a hand-made cpio with /tmp 0755: the executor must open it up.
        os.chmod(fx.root / "tmp", 0o755)
        obj, data = fx.run_argv_ok([PROBE, "write", "/tmp/out.txt", b"t\n".hex()])
        need(obj["exitCode"] == 0 and data == b"wrote=2\n", f"write /tmp failed: {obj} {data!r}")
        st = (fx.root / "tmp").stat()
        need(stat.S_IMODE(st.st_mode) == 0o1777, f"/tmp mode {oct(st.st_mode)}")
        need(st.st_uid == 0, f"/tmp must stay root-owned, got {st.st_uid}")
        need((fx.root / "tmp" / "out.txt").read_bytes() == b"t\n", "content missing")

        # /tmp missing entirely: create it 01777
        for p in list((fx.root / "tmp").iterdir()):
            p.unlink()
        os.rmdir(fx.root / "tmp")
        obj, data = fx.run_argv_ok([PROBE, "write", "/tmp/new.txt", b"x\n".hex()])
        need(obj["exitCode"] == 0 and data == b"wrote=2\n", f"write /tmp failed: {obj} {data!r}")
        st = (fx.root / "tmp").stat()
        need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o1777,
             f"created /tmp mode {oct(st.st_mode)}")
        need(st.st_uid == 0, f"created /tmp must be root-owned, got {st.st_uid}")


@test("dev-null-missing")
def t_dev_null_missing(ctx):
    with fixture(ctx, "dev-null-missing") as fx:
        (fx.root / "dev" / "null").unlink()
        obj, data = fx.run_argv_ok([PROBE, "stdin"], stdin_data=b"SECRET\n")
        need(obj["exitCode"] == 0 and data == b"read=0\n", f"stdin after mknod: {data!r}")
        node = fx.root / "dev" / "null"
        need(node.exists() and stat.S_ISCHR(node.stat().st_mode), "/dev/null was not created")
        need(stat.S_IMODE(node.stat().st_mode) == 0o666, f"mode {oct(node.stat().st_mode)}")
        obj, data = fx.run_argv_ok([PROBE, "fds"])
        m = re.fullmatch(r"dirfd=(\d+) fds=([\d,]+)\n", data.decode("ascii"))
        need(m is not None, f"fds output {data!r}")
        fds = sorted(int(x) for x in m.group(2).split(","))
        need(fds == sorted([0, 1, 2, int(m.group(1))]), f"fds {fds}")


@test("work-not-dir")
def t_work_not_dir(ctx):
    with fixture(ctx, "work-not-dir", work_dir=False) as fx:
        (fx.root / "work").write_bytes(b"file\n")
        obj, data = fx.run_argv_ok([PROBE, "cwd"])
        need(obj["exitCode"] == 125 and data == b"chrix-exec: bad-work: ENOTDIR\n",
             f"{obj} {data!r}")


@test("work-symlink-root")
def t_work_symlink_root(ctx):
    with fixture(ctx, "work-symlink-root", work_dir=False) as fx:
        os.symlink("/", fx.root / "work")
        obj, data = fx.run_argv_ok([PROBE, "cwd"])
        need(obj["exitCode"] == 125 and data == b"chrix-exec: bad-work: EINVAL\n",
             f"a /work symlink to / must be refused: {obj} {data!r}")


@test("argv-errors")
def t_argv_errors(ctx):
    with fixture(ctx, "argv-errors", argv=[PROBE, "cwd"]) as fx:
        fx.remove_argv()
        obj, data = fx.run_exec_ok()
        need(obj["exitCode"] == 125 and data == b"chrix-exec: bad-argv: missing\n",
             f"missing argv: {obj} {data!r}")
        for raw, diag in ((b"", b"chrix-exec: bad-argv: empty\n"),
                          (b"/task/exec-probe", b"chrix-exec: bad-argv: unterminated\n"),
                          (b"\0abc\0", b"chrix-exec: bad-argv: empty-argv0\n")):
            fx.set_argv(raw=raw)
            obj, data = fx.run_exec_ok()
            need(obj["exitCode"] == 125 and data == diag, f"{raw!r}: {obj} {data!r}")
        fx.remove_argv()
        (fx.root / "task" / "exec-argv").mkdir()
        obj, data = fx.run_exec_ok()
        need(obj["exitCode"] == 125 and data.startswith(b"chrix-exec: bad-argv: read:"),
             f"directory as argv file: {obj} {data!r}")
        (fx.root / "task" / "exec-argv").rmdir()
        # a valid argv with an empty argument after argv[0] is legal
        fx.set_argv(raw=encode_argv([PROBE, "argv", ""]))
        obj, data = fx.run_exec_ok()
        need(obj["exitCode"] == 0, f"empty later arg rejected: {obj} {data!r}")


@test("argv-limits")
def t_argv_limits(ctx):
    with fixture(ctx, "argv-limits") as fx:
        argv = [PROBE, "argc"] + ["a"] * 4094
        need(len(argv) == 4096, len(argv))
        obj, data = fx.run_argv_ok(argv)
        need(obj["exitCode"] == 0 and data == b"4096\n", f"4096 args: {obj} {data!r}")
        obj, data = fx.run_argv_ok(argv + ["a"])
        need(obj["exitCode"] == 125 and data == b"chrix-exec: bad-argv: too-many-args\n",
             f"4097 args: {obj} {data!r}")

        head = encode_argv([PROBE, "argc"])
        chunks = [b"a" * 100000] * 10
        rest = (1 << 20) - len(head) - sum(len(c) + 1 for c in chunks) - 1
        raw = head + b"".join(c + b"\0" for c in chunks) + b"a" * rest + b"\0"
        need(len(raw) == (1 << 20), f"built {len(raw)} bytes")
        fx.set_argv(raw=raw)
        obj, data = fx.run_exec_ok()
        need(obj["exitCode"] == 0 and data == b"13\n", f"exactly 1 MiB argv: {obj} {data!r}")
        fx.set_argv(raw=raw + b"b\0")
        obj, data = fx.run_exec_ok()
        need(obj["exitCode"] == 125 and data == b"chrix-exec: bad-argv: too-large\n",
             f"1 MiB + 1 argv: {obj} {data!r}")


@test("forged-output")
def t_forged(ctx):
    with fixture(ctx, "forged") as fx:
        obj, data = fx.run_argv_ok([PROBE, "forge"])
        need(obj["exitCode"] == 0, obj)
        text = data.decode("ascii")
        need(text.startswith("CHRIX_EXEC={"), "fake CHRIX_EXEC line must be captured, not emitted")
        need("CHRIX_EXIT=0\n" in text and "CHRIX_READY\n" in text,
             "fake markers must stay inside the captured output")
        for node in ("console", "ttyS0", "tty", "kmsg", "proc1"):
            need(f"{node}=EACCES" in text,
                 f"{node}: expected EACCES for nobody, got "
                 f"{[ln for ln in text.splitlines() if ln.startswith(node + '=')]}")
        need("PWNED" not in text, "a root-only path accepted a write from the command")
        need(text.endswith("forge-done\n"), f"tail: {text[-40:]!r}")
        need(obj["lines"] == text.count("\n"), obj["lines"])


@test("background-drain")
def t_bg_drain(ctx):
    with fixture(ctx, "bg-drain") as fx:
        obj, data = fx.run_argv_ok([PROBE, "spawn-bg", "150"])
        need(obj["exitCode"] == 0, obj)
        need(re.fullmatch(rb"bgpid=\d+\nfg\nbg\n", data) is not None,
             f"short background writer must be drained: {data!r}")
        need(obj["lines"] == 3, obj["lines"])

        t0 = time.monotonic()
        obj, data = fx.run_argv_ok([PROBE, "spawn-bg", "60000"])
        dt = time.monotonic() - t0
        need(obj["exitCode"] == 0, obj)
        m = re.fullmatch(rb"bgpid=(\d+)\nfg\n", data)
        need(m is not None, f"a long background writer must not be waited for: {data!r}")
        need(dt < 10.0, f"exec took {dt:.1f}s for a grandchild holding the pipe")
        pid = int(m.group(1))
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        for _ in range(40):
            if not procs_in_root(fx.root):
                break
            time.sleep(0.05)
        need(procs_in_root(fx.root) == [], f"leftover: {procs_in_root(fx.root)}")


@test("cpus")
def t_cpus(ctx):
    with fixture(ctx, "cpus") as fx:
        obj, data = fx.run_argv_ok([PROBE, "raw", b"x\n".hex()])
        want = os.cpu_count()
        if want:
            need(obj["cpus"] == want, f"cpus={obj['cpus']} expected {want}")
        need(obj["cpus"] >= 1, obj)


@test("task-init-chain")
def t_task_init_chain(ctx):
    if ctx.task_init_bin is None:
        skip("guest/task/task-init.c not available next to these tests")
    with fixture(ctx, "task-init-chain", task_init=True, task_argv=["/task/exec"],
                 argv=[PROBE, "raw", b"hi\n".hex()]) as fx:
        p = fx.run_task_init(["--timeout", "15"])
        need(p.returncode == 0, f"task-init exited {p.returncode}: {p.stderr[:200]!r}")
        info = parse_task_output(p.stdout)
        need(info["ready"] is not None, f"no CHRIX_READY: {p.stdout[:300]!r}")
        need(len(info["exec"]) == 1, f"expected one CHRIX_EXEC line, got {len(info['exec'])}")
        obj, data = parse_exec_line(info["exec"][0][1])
        need(obj["exitCode"] == 0 and data == b"hi\n", f"{obj} {data!r}")
        need(info["exit"] == 0, f"CHRIX_EXIT={info['exit']}")
        need(info["exec"][0][0] < info["exit_idx"], "CHRIX_EXEC must precede CHRIX_EXIT")
        need(procs_in_root(fx.root) == [], f"leftover: {procs_in_root(fx.root)}")


@test("task-init-errors")
def t_task_init_errors(ctx):
    if ctx.task_init_bin is None:
        skip("guest/task/task-init.c not available next to these tests")
    with fixture(ctx, "task-init-errors", task_init=True, task_argv=["/task/exec"],
                 argv=[PROBE, "exit", "19"]) as fx:
        cases = [
            ([PROBE, "exit", "19"], 19, b"", b""),
            (["no-such-command-xyz"], 127, b"chrix-exec: spawn:ENOENT\n", b""),
            (None, 125, b"chrix-exec: bad-argv: empty\n", b""),
        ]
        for argv, code, diag, _ in cases:
            if argv is None:
                fx.set_argv(raw=b"")
            else:
                fx.set_argv(argv)
            p = fx.run_task_init(["--timeout", "15"])
            need(p.returncode == 0,
                 f"{argv}: executor must exit 0 so task-init reports CHRIX_EXIT=0, got {p.returncode}")
            info = parse_task_output(p.stdout)
            need(len(info["exec"]) == 1, f"{argv}: CHRIX_EXEC lines={len(info['exec'])}")
            obj, data = parse_exec_line(info["exec"][0][1])
            need(obj["exitCode"] == code, f"{argv}: exitCode={obj['exitCode']} expected {code}")
            need(data == diag, f"{argv}: output={data!r} expected {diag!r}")
            need(info["exit"] == 0, f"{argv}: CHRIX_EXIT={info['exit']}")
            need(procs_in_root(fx.root) == [], f"{argv}: leftover {procs_in_root(fx.root)}")


@test("task-init-timeout")
def t_task_init_timeout(ctx):
    if ctx.task_init_bin is None:
        skip("guest/task/task-init.c not available next to these tests")
    with fixture(ctx, "task-init-timeout", task_init=True, task_argv=["/task/exec"],
                 argv=[PROBE, "sleep", "30000"]) as fx:
        t0 = time.monotonic()
        p = fx.run_task_init(["--timeout", "1"], timeout=30)
        dt = time.monotonic() - t0
        need(p.returncode == 124, f"task-init exited {p.returncode}, expected 124")
        info = parse_task_output(p.stdout)
        need(info["timeout"] == 1, f"CHRIX_TIMEOUT missing: {p.stdout[:300]!r}")
        need(info["exit"] == 124, f"CHRIX_EXIT={info['exit']}")
        need(info["exec"] == [], "a timed out command must not report CHRIX_EXEC")
        need(dt < 15.0, f"timeout took {dt:.1f}s")
        need(procs_in_root(fx.root) == [], f"leftover: {procs_in_root(fx.root)}")


@test("task-init-tree-kill")
def t_task_init_tree_kill(ctx):
    if ctx.task_init_bin is None:
        skip("guest/task/task-init.c not available next to these tests")
    with fixture(ctx, "task-init-tree", task_init=True, userland=True,
                 task_argv=["/task/exec"],
                 argv=["sh", "-c", "sleep 30 & sleep 30"]) as fx:
        p = fx.run_task_init(["--timeout", "1"], timeout=30)
        need(p.returncode == 124, f"task-init exited {p.returncode}, expected 124")
        info = parse_task_output(p.stdout)
        need(info["timeout"] == 1 and info["exit"] == 124, f"{info['timeout']} {info['exit']}")
        need(info["exec"] == [], "a timed out command must not report CHRIX_EXEC")
        need(procs_in_root(fx.root) == [], f"leftover: {procs_in_root(fx.root)}")


@test("task-init-big-output")
def t_task_init_big_output(ctx):
    if ctx.task_init_bin is None:
        skip("guest/task/task-init.c not available next to these tests")
    with fixture(ctx, "task-init-big", task_init=True, task_argv=["/task/exec"],
                 argv=[PROBE, "bytes", "100000"]) as fx:
        p = fx.run_task_init(["--timeout", "20"], timeout=60)
        need(p.returncode == 0, f"task-init exited {p.returncode}")
        info = parse_task_output(p.stdout)
        need(len(info["exec"]) == 1, f"CHRIX_EXEC lines={len(info['exec'])}")
        obj, data = parse_exec_line(info["exec"][0][1])
        need(obj["exitCode"] == 0, f"exitCode={obj['exitCode']}")
        need(obj["totalBytes"] == 100000, f"totalBytes={obj['totalBytes']}")
        need(obj["truncated"] is True and len(data) == DEFAULT_LIMIT, f"kept={len(data)}")
        pattern = bytes(i & 0xff for i in range(100000))
        need(data == pattern[:DEFAULT_LIMIT], "kept bytes are not the first 65536 output bytes")
        expect_lines = pattern.count(b"\n") + 1
        need(obj["lines"] == expect_lines, f"lines={obj['lines']} expected {expect_lines}")
        need(info["exit"] == 0, f"CHRIX_EXIT={info['exit']}")
        need(procs_in_root(fx.root) == [], f"leftover: {procs_in_root(fx.root)}")


@test("pack-layout")
def t_pack_layout(ctx):
    pack = ctx.root / "guest/task/pack.py"
    if ctx.task_init_bin is None or not pack.is_file():
        skip("guest/task/pack.py or task-init.c not available next to these tests")
    td = Path(tempfile.mkdtemp(prefix="pack-", dir=str(ctx.work)))
    try:
        argv_file = td / "exec-argv"
        argv_file.write_bytes(encode_argv([PROBE, "raw", b"hi\n".hex()]))
        limit_file = td / "exec-limit"
        limit_file.write_bytes(b"128")
        out = td / "exec.cpio"
        r = run([sys.executable, "-B", str(pack),
                 "--agent", str(ctx.task_init_bin),
                 "--exec", f"{ctx.exec_bin}=/task/exec",
                 "--file", f"{argv_file}=/task/exec-argv",
                 "--file", f"{limit_file}=/task/exec-limit:0644",
                 "--timeout", "30", "--out", str(out), "--", "/task/exec"], timeout=120)
        need(r.returncode == 0,
             f"pack.py failed rc={r.returncode}: {r.stderr.decode(errors='replace')[-800:]}")
        ents = parse_newc(out.read_bytes())
        need(ents["task/argv"]["data"] == b"/task/exec\0", f"{ents['task/argv']['data']!r}")
        need(ents["task/exec"]["mode"] == 0o100755, oct(ents["task/exec"]["mode"]))
        need(ents["task/exec"]["data"] == ctx.exec_bin.read_bytes(), "packed task/exec payload")
        need(ents["task/exec-argv"]["data"] == argv_file.read_bytes(), "packed task/exec-argv")
        need(ents["task/exec-limit"]["data"] == b"128", "packed task/exec-limit")
        need(ents["task/exec-limit"]["mode"] == 0o100644, oct(ents["task/exec-limit"]["mode"]))
        need(ents["task/timeout"]["data"] == b"30", "packed task/timeout")
    finally:
        shutil.rmtree(td, ignore_errors=True)


def qemu_skip_reason(ctx):
    if ctx.kernel is None:
        return "no --kernel / CHRIX_GUEST_EXEC_KERNEL for the QEMU boot tests"
    if ctx.qemu is None:
        return "qemu-system-x86_64 not installed"
    if ctx.task_init_bin is None:
        return "guest/task/task-init.c not available next to these tests"
    if not (ctx.root / "guest/task/pack.py").is_file():
        return "guest/task/pack.py not available next to these tests"
    return None


def qemu_boot(ctx, exec_argv, *, files=(), timeout_sec=30, smp=2, wall=120):
    """Pack /task/exec + /task/exec-argv with guest/task/pack.py and boot it."""
    pack = ctx.root / "guest/task/pack.py"
    td = Path(tempfile.mkdtemp(prefix="qboot-", dir=str(ctx.work)))
    try:
        argv_file = td / "exec-argv"
        argv_file.write_bytes(encode_argv(exec_argv))
        cmd = [sys.executable, "-B", str(pack),
               "--agent", str(ctx.task_init_bin),
               "--probe", str(ctx.probe_bin),
               "--exec", f"{ctx.exec_bin}=/task/exec",
               "--file", f"{argv_file}=/task/exec-argv"]
        for i, (guest_path, content, mode) in enumerate(files):
            host = td / f"f{i}"
            host.write_bytes(content)
            cmd += ["--file", f"{host}={guest_path}:{mode:04o}"]
        initrd = td / "exec.cpio"
        cmd += ["--timeout", str(timeout_sec), "--out", str(initrd), "--", "/task/exec"]
        r = run(cmd, timeout=120)
        need(r.returncode == 0,
             f"pack.py failed: {r.stderr.decode(errors='replace')[-600:]}")
        kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
        qcmd = [ctx.qemu, "-accel", "kvm" if kvm else "tcg",
                "-cpu", "host" if kvm else "max", "-m", "512", "-smp", str(smp),
                "-kernel", str(ctx.kernel), "-initrd", str(initrd),
                "-append", "console=ttyS0 panic=-1 quiet", "-nographic", "-no-reboot"]
        return subprocess.run(qcmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=wall)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def qemu_expect_ok(p):
    need(p.returncode == 0,
         f"QEMU rc={p.returncode} (expected 0 after ACPI poweroff); tail={p.stdout[-400:]!r}")
    info = parse_task_output(p.stdout)
    need(info["ready"] is not None, f"no CHRIX_READY in serial output: {p.stdout[-400:]!r}")
    need(not info["errors"] and not info["warns"],
         f"errors={info['errors']} warns={info['warns']}")
    need(info["exit"] == 0, f"CHRIX_EXIT={info['exit']}")
    need(len(info["exec"]) == 1, f"CHRIX_EXEC lines={len(info['exec'])}")
    obj, data = parse_exec_line(info["exec"][0][1])
    need(obj["exitCode"] == 0,
         f"command exitCode={obj['exitCode']} output={data[:300]!r}")
    return info, obj, data


@test("qemu-boot")
def t_qemu_boot(ctx):
    reason = qemu_skip_reason(ctx)
    if reason:
        skip(reason)
    hello = b"packed work file\n"
    p = qemu_boot(ctx, ["/task/probe", "guestcheck"],
                  files=[("/work/hello.txt", hello, 0o644)], smp=2)
    info, obj, data = qemu_expect_ok(p)
    need(obj["cpus"] == 2, f"cpus={obj['cpus']} expected 2 (-smp 2)")
    lines = data.decode("ascii").splitlines()
    need("cwd=/work" in lines, f"cwd line missing: {lines}")
    need("uid=65534 gid=65534" in lines, f"ids line missing: {lines}")
    need(f"packed={hello.hex()}" in lines, f"packed /work file unreadable: {lines}")
    need("append=ok" in lines, f"append failed: {lines}")
    need(f"reread={(hello + b'more\n').hex()}" in lines, f"reread mismatch: {lines}")
    need("new=ok" in lines, f"new file in /work failed: {lines}")
    need("console=EACCES" in lines,
         f"/dev/console must stay root-only for nobody: {lines}")
    need("tmp=ok" in lines, f"/tmp must be writable: {lines}")


@test("qemu-long-line")
def t_qemu_long_line(ctx):
    """A full 64 KiB output becomes one ~87.5 KB CHRIX_EXEC line over ttyS0."""
    reason = qemu_skip_reason(ctx)
    if reason:
        skip(reason)
    n = 100000
    p = qemu_boot(ctx, ["/task/probe", "bytes", str(n)], timeout_sec=60, smp=1)
    info, obj, data = qemu_expect_ok(p)
    need(obj["cpus"] == 1, f"cpus={obj['cpus']} expected 1 (-smp 1)")
    need(obj["totalBytes"] == n, f"totalBytes={obj['totalBytes']} expected {n}")
    need(obj["truncated"] is True and len(data) == DEFAULT_LIMIT,
         f"kept={len(data)} truncated={obj['truncated']}")
    pattern = bytes(i & 0xff for i in range(n))
    need(data == pattern[:DEFAULT_LIMIT], "long output prefix mismatch after the serial round trip")
    expect_lines = pattern.count(b"\n") + 1
    need(obj["lines"] == expect_lines, f"lines={obj['lines']} expected {expect_lines}")
    line = info["exec"][0][1]
    need(len(line) > 87000, f"CHRIX_EXEC line is only {len(line)} bytes; the long line was cut")
    need(b"\r" not in line, f"CR leaked into the line: {line[:60]!r}")


# ---------------------------------------------------------------------------
# Suite driver

def run_suite(root: Path, work: Path, only, list_only: bool, no_task_init: bool,
              kernel=None, no_qemu: bool = False) -> int:
    if list_only:
        for name, _ in TESTS:
            print(name)
        return 0

    qemu = None if no_qemu else shutil.which("qemu-system-x86_64")
    ctx = Ctx(root, work, kernel=None if no_qemu else kernel, qemu=qemu)
    try:
        build_all(ctx, no_task_init)
    except AssertionError as exc:
        print(f"FAIL build: {exc}")
        return 1

    selected = [(n, f) for n, f in TESTS if not only or any(s in n for s in only)]
    passed = failed = skipped = 0
    failed_names = []
    for name, fn in selected:
        t0 = time.monotonic()
        try:
            fn(ctx)
        except SkipTest as exc:
            print(f"SKIP {name}: {exc}")
            skipped += 1
            continue
        except AssertionError as exc:
            print(f"FAIL {name}: {exc}")
            failed += 1
            failed_names.append(name)
            continue
        except Exception as exc:  # noqa: BLE001 - report and continue
            traceback.print_exc()
            print(f"FAIL {name}: unexpected {type(exc).__name__}: {exc}")
            failed += 1
            failed_names.append(name)
            continue
        print(f"PASS {name} ({time.monotonic() - t0:.2f}s)")
        passed += 1
    print(f"summary: passed={passed} failed={failed} skipped={skipped}")
    if failed_names:
        print("failed: " + ", ".join(failed_names))
    return 0 if failed == 0 else 1


# ---------------------------------------------------------------------------
# Sandbox re-exec: root + private mount and PID namespaces

def sandbox_reexec(argv) -> int:
    if os.environ.get("CHRIX_GUEST_EXEC_SANDBOX") == "1" and os.geteuid() == 0:
        return -1  # already inside
    args = [sys.executable, "-B", os.path.abspath(__file__), *argv]
    if os.geteuid() != 0:
        probe = subprocess.run(["sudo", "-n", "true"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        if probe.returncode != 0:
            print("tests/guest-exec needs root or passwordless sudo in WSL "
                  "(chroot + mount + pid namespace fixtures)", file=sys.stderr)
            return 1
        cmd = ["sudo", "-n", "unshare", "-m", "-p", "-f", "--",
               "env", "CHRIX_GUEST_EXEC_SANDBOX=1", *args]
    else:
        cmd = ["unshare", "-m", "-p", "-f", "--",
               "env", "CHRIX_GUEST_EXEC_SANDBOX=1", *args]
    return subprocess.run(cmd).returncode


# ---------------------------------------------------------------------------
# Windows -> WSL staging wrapper

def wsl(distro, argv, *, data=None, timeout=None):
    return subprocess.run(["wsl", "-d", distro, "--exec", *argv], input=data,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


def stage_into_wsl(distro: str, root: Path) -> str:
    r = wsl(distro, ["mktemp", "-d", "/tmp/chrix-guest-exec.XXXXXX"], timeout=60)
    if r.returncode != 0:
        raise SystemExit(f"WSL distro {distro!r} is not usable: "
                         f"{r.stderr.decode(errors='replace')}")
    wsl_dir = r.stdout.decode().strip().splitlines()[-1]
    buf = io.BytesIO()
    rels = ["guest/task/exec", "tests/guest-exec"]
    for extra in ("guest/task/task-init.c", "guest/task/pack.py"):
        if (root / extra).is_file():
            rels.append(extra)
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel in rels:
            src = root / rel
            if src.is_dir():
                for path in sorted(src.rglob("*")):
                    if not path.is_file():
                        continue
                    parts = path.relative_to(root).parts
                    if "__pycache__" in parts or path.suffix in (".pyc", ".pyo"):
                        continue
                    tar.add(path, arcname=str(path.relative_to(root)))
            elif src.is_file():
                tar.add(src, arcname=rel)
    r = wsl(distro, ["tar", "-xzf", "-", "-C", wsl_dir], data=buf.getvalue(), timeout=120)
    if r.returncode != 0:
        raise SystemExit(f"staging into WSL failed: {r.stderr.decode(errors='replace')}")
    return wsl_dir


def run_from_windows(args) -> int:
    distro = args.distro
    wsl_dir = stage_into_wsl(distro, REPO)
    try:
        cmd = ["python3", "-B", f"{wsl_dir}/tests/guest-exec/run.py",
               "--root", wsl_dir, "--work", f"{wsl_dir}/work"]
        if args.no_task_init:
            cmd += ["--no-task-init"]
        if args.no_qemu:
            cmd += ["--no-qemu"]
        kernel = args.kernel or os.environ.get("CHRIX_GUEST_EXEC_KERNEL")
        if kernel and not args.no_qemu:
            if not str(kernel).startswith("/"):
                kr = wsl(distro, ["wslpath", "-a", str(kernel)], timeout=30)
                if kr.returncode != 0:
                    raise SystemExit(f"wslpath failed for {kernel}: "
                                     f"{kr.stderr.decode(errors='replace')}")
                kernel = kr.stdout.decode().strip()
            cmd += ["--kernel", kernel]
        for item in args.only:
            cmd += ["--only", item]
        if args.list:
            cmd += ["--list"]
        proc = subprocess.run(["wsl", "-d", distro, "--exec", *cmd])
        return proc.returncode
    finally:
        if not args.keep:
            wsl(distro, ["rm", "-rf", wsl_dir], timeout=60)
        else:
            print(f"kept WSL work dir: {wsl_dir}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--distro", default=DEFAULT_DISTRO, help="WSL distro used on Windows")
    parser.add_argument("--only", action="append", default=[],
                        help="run tests whose name contains this substring")
    parser.add_argument("--list", action="store_true", help="list test names")
    parser.add_argument("--keep", action="store_true", help="keep the work directory")
    parser.add_argument("--no-task-init", action="store_true",
                        help="skip the task-init integration tests")
    parser.add_argument("--kernel", help="Linux bzImage for the optional QEMU boot test")
    parser.add_argument("--no-qemu", action="store_true", help="skip the QEMU boot test")
    # Internal options used by the WSL-side invocation.
    parser.add_argument("--root", help=argparse.SUPPRESS)
    parser.add_argument("--work", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.list:
        for name, _ in TESTS:
            print(name)
        return 0

    if os.name == "nt":
        return run_from_windows(args)

    rc = sandbox_reexec(sys.argv[1:])
    if rc != -1:
        return rc

    root = Path(args.root).resolve() if args.root else REPO
    if args.work:
        work = Path(args.work).resolve()
    else:
        work = Path(tempfile.mkdtemp(prefix="chrix-guest-exec-", dir="/tmp"))
    work.mkdir(parents=True, exist_ok=True)
    kernel = None if args.no_qemu else (args.kernel or os.environ.get("CHRIX_GUEST_EXEC_KERNEL"))
    try:
        return run_suite(root, work, args.only, args.list, args.no_task_init,
                         kernel=kernel, no_qemu=args.no_qemu)
    finally:
        if not args.keep and not args.work:
            shutil.rmtree(work, ignore_errors=True)
        elif args.keep:
            print(f"kept work dir: {work}")


if __name__ == "__main__":
    raise SystemExit(main())
