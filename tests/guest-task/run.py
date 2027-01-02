#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Acceptance tests for the Chrix guest task init (guest/task/).

Covers the P1-01/P1-03 guest entry contract:
  * reproducible static C17 build (WSL gcc) and the self-contained newc packer
  * the serial protocol (CHRIX_READY / CHRIX_EXIT=<code>) in stdio mode on a
    non-PID 1 Linux host (WSL), never mounting, rebooting or killing unrelated
    processes
  * timeout, process tree cleanup, exit codes, binary/large output, stdin EOF,
    optional vsock mirror
  * a real upstream Linux boot: QEMU + provided bzImage, our initramfs as
    /init, real PID 1 process execution and ACPI poweroff

Run from Windows (stages the sources into WSL, no repo assets written):
    python -B tests/guest-task/run.py --kernel C:\\path\\to\\bzImage

Run inside WSL/Linux directly:
    python3 -B tests/guest-task/run.py --kernel /path/to/bzImage

Without --kernel (or CHRIX_GUEST_TASK_KERNEL) the QEMU boot tests are skipped
with an explicit SKIP line.  Build outputs live in a temporary directory and
are never written into the repository.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent          # tests/guest-task
REPO = HERE.parents[1]                          # repository root
DEFAULT_DISTRO = os.environ.get("CHRIX_WSL_DISTRO", "Ubuntu-26.04")


def need(cond, msg):
    if not cond:
        raise AssertionError(msg)


def fsbytes(s: str) -> bytes:
    return s.encode("utf-8", "surrogateescape")


# ---------------------------------------------------------------------------
# Independent newc reader (deliberately not sharing code with pack.py)

def parse_newc(data: bytes) -> dict:
    pos = 0
    entries: dict = {}
    order: list[str] = []
    while True:
        need(len(data) - pos >= 110, f"truncated newc header at {pos}")
        need(data[pos:pos + 6] == b"070701", f"bad newc magic at {pos}")
        try:
            fields = [int(data[pos + 6 + 8 * i: pos + 6 + 8 * (i + 1)].decode("ascii"), 16)
                      for i in range(13)]
        except ValueError as exc:
            raise AssertionError(f"bad newc header fields at {pos}") from exc
        (ino, mode, uid, gid, nlink, mtime, size, devmaj, devmin,
         rdevmaj, rdevmin, namesize, check) = fields
        name_start = pos + 110
        name_raw = data[name_start:name_start + namesize]
        need(len(name_raw) == namesize and name_raw.endswith(b"\0"), "bad entry name")
        need(b"\0" not in name_raw[:-1], "NUL inside entry name")
        name = name_raw[:-1].decode("ascii")
        after_name = name_start + namesize
        pos = (after_name + 3) & ~3
        need(data[after_name:pos] == b"\0" * (pos - after_name), f"{name}: non-zero name padding")
        need(len(data) >= pos + size, f"{name}: truncated payload")
        payload = data[pos:pos + size]
        end = pos + size
        pos = (end + 3) & ~3
        need(data[end:pos] == b"\0" * (pos - end), f"{name}: non-zero data padding")
        if name == "TRAILER!!!":
            need(size == 0, "trailer carries data")
            need(len(data) % 512 == 0, "archive length is not a multiple of 512")
            need(data[pos:] == b"\0" * (len(data) - pos), "non-zero padding after trailer")
            break
        need(name not in entries, f"duplicate entry {name}")
        entries[name] = {
            "ino": ino, "mode": mode, "uid": uid, "gid": gid, "nlink": nlink,
            "mtime": mtime, "size": size, "rdev": (rdevmaj, rdevmin),
            "dev": (devmaj, devmin), "data": payload, "check": check,
        }
        order.append(name)
        need(pos <= len(data), "archive truncated after entry")
    entries["__order__"] = order
    return entries


def assert_static_x86_64_elf(data: bytes, label: str) -> None:
    need(data[:4] == b"\x7fELF", f"{label}: not an ELF file")
    need(data[4] == 2 and data[5] == 1, f"{label}: not ELF64 little-endian")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    need(e_machine == 62, f"{label}: e_machine={e_machine}, expected x86-64")
    need(e_type == 2, f"{label}: e_type={e_type}, expected static ET_EXEC")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    need(e_phentsize >= 56 and e_phnum > 0, f"{label}: malformed program headers")
    types = [struct.unpack_from("<I", data, e_phoff + i * e_phentsize)[0] for i in range(e_phnum)]
    need(3 not in types, f"{label}: has PT_INTERP (not static)")
    need(1 in types, f"{label}: has no PT_LOAD segment")


# ---------------------------------------------------------------------------
# Protocol parsing

EXIT_RE = re.compile(rb"CHRIX_EXIT=(\d{1,3})")


def parse_protocol(raw: bytes) -> dict:
    lines = raw.split(b"\n")
    lines = [ln[:-1] if ln.endswith(b"\r") else ln for ln in lines]
    info = {
        "lines": lines, "ready": 0, "ready_idx": None, "exit": None, "exit_count": 0,
        "exit_idx": None, "timeouts": [], "errors": [], "warns": [],
    }
    for idx, ln in enumerate(lines):
        if ln == b"CHRIX_READY":
            info["ready"] += 1
            if info["ready_idx"] is None:
                info["ready_idx"] = idx
        m = EXIT_RE.fullmatch(ln)
        if m:
            code = int(m.group(1))
            if code <= 255:
                info["exit"] = code
                info["exit_count"] += 1
                info["exit_idx"] = idx
        if ln.startswith(b"CHRIX_TIMEOUT="):
            rest = ln.split(b"=", 1)[1]
            need(rest.isdigit(), f"malformed CHRIX_TIMEOUT line: {ln!r}")
            info["timeouts"].append(int(rest))
        if ln.startswith(b"CHRIX_ERROR="):
            info["errors"].append(ln.split(b"=", 1)[1].decode("ascii", "replace"))
        if ln.startswith(b"CHRIX_WARN="):
            info["warns"].append(ln.split(b"=", 1)[1].decode("ascii", "replace"))
    return info


def child_bytes(raw: bytes) -> bytes:
    """Bytes between the CHRIX_READY line and the final CHRIX_EXIT line.

    Two stream shapes are supported:
      * stdio mode (pipes): the stream starts with the READY line and child
        bytes are returned verbatim (binary safe, LF preserved).
      * QEMU serial console: firmware/kernel messages precede READY and the
        tty converts LF to CRLF; payload is rebuilt from complete lines.
    """
    prefix = b"\nCHRIX_READY\n"
    if raw.startswith(prefix):
        rest = raw[len(prefix):]
        cut = rest.rfind(b"\nCHRIX_EXIT=")
        need(cut >= 0, "stream has no final CHRIX_EXIT line")
        need(rest.endswith(b"\n"), "stream does not end with newline")
        return rest[:cut]

    lines = raw.split(b"\n")
    lines = [ln[:-1] if ln.endswith(b"\r") else ln for ln in lines]
    ri = next((i for i, ln in enumerate(lines) if ln == b"CHRIX_READY"), None)
    need(ri is not None, f"serial log has no READY line: {raw[-200:]!r}")
    ei = None
    for i, ln in enumerate(lines):
        if EXIT_RE.fullmatch(ln):
            ei = i
    need(ei is not None and ei > ri, "serial log has no final CHRIX_EXIT line")
    payload = lines[ri + 1:ei]
    if payload and payload[-1] == b"":
        payload.pop()  # leading newline of the final marker (CRLF form)
    if not payload:
        return b""
    return b"\n".join(payload) + b"\n"


def parse_echo(data: bytes) -> list[bytes]:
    need(data.endswith(b"\n"), "echo output must end with newline")
    lines = data[:-1].split(b"\n")
    need(lines and lines[0].startswith(b"argc="), f"missing argc line: {lines[:1]}")
    n = int(lines[0][5:])
    need(len(lines) == n + 1, f"echo reported argc={n} but emitted {len(lines) - 1} args")
    args = []
    for ln in lines[1:]:
        need(ln.startswith(b"arg="), f"missing arg= line: {ln!r}")
        args.append(bytes.fromhex(ln[4:].decode("ascii")))
    return args


def kv_lines(data: bytes) -> dict:
    out = {}
    for ln in data.split(b"\n"):
        if b"=" in ln:
            k, _, v = ln.partition(b"=")
            out[k.decode("ascii", "replace")] = v.decode("utf-8", "replace")
    return out


# ---------------------------------------------------------------------------
# Process inspection (read-only; never signals anything outside the agent)

def find_procs_with_token(token: bytes) -> list[int]:
    found = []
    me = os.getpid()
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == me:
            continue
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        if token in cmdline:
            found.append(pid)
    return found


def proc_exists(pid: int) -> bool:
    return Path(f"/proc/{pid}").exists()


# ---------------------------------------------------------------------------
# Agent runners

@dataclass
class AgentRun:
    rc: int
    raw: bytes
    stderr: bytes
    elapsed: float
    proto: dict


@dataclass
class BootRun:
    rc: int
    raw: bytes
    elapsed: float
    proto: dict


def write_task(task_dir: Path, argv: list[bytes], timeout=None, vsock_port=None) -> None:
    task_dir.mkdir(parents=True, exist_ok=True)
    (task_dir / "argv").write_bytes(b"\0".join(argv) + b"\0")
    if timeout is not None:
        (task_dir / "timeout").write_bytes(str(timeout).encode("ascii"))
    if vsock_port is not None:
        (task_dir / "vsock_port").write_bytes(str(vsock_port).encode("ascii"))


def run_agent(ctx, argv, *, timeout=None, wall=60.0, extra=(), raw_argv_file=None,
              timeout_file=None, task_dir=None, vsock_port=None) -> AgentRun:
    base = Path(tempfile.mkdtemp(prefix="run-", dir=str(ctx.work)))
    if task_dir is None:
        task_dir = base / "task"
        task_dir.mkdir()
        if raw_argv_file is not None:
            (task_dir / "argv").write_bytes(raw_argv_file)
        else:
            write_task(task_dir, argv, timeout=timeout, vsock_port=vsock_port)
        if timeout_file is not None:
            (task_dir / "timeout").write_bytes(timeout_file)
    cmd = [str(ctx.agent), "--stdio", "--task", str(task_dir), *extra]
    t0 = time.monotonic()
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=wall, cwd=str(base))
    elapsed = time.monotonic() - t0
    return AgentRun(p.returncode, p.stdout, p.stderr, elapsed, parse_protocol(p.stdout))


def probe_argv(ctx, *args: bytes) -> list[bytes]:
    return [fsbytes(str(ctx.probe)), *args]


def expect_clean(run: AgentRun, code: int, *, label: str = "") -> bytes:
    p = run.proto
    need(p["ready"] == 1, f"{label}: READY count {p['ready']} != 1")
    need(p["exit_count"] == 1 and p["exit"] == code,
         f"{label}: exit marker {p['exit']} (count {p['exit_count']}) != {code}")
    need(run.rc == code, f"{label}: agent rc {run.rc} != {code}")
    need(not p["errors"], f"{label}: unexpected errors {p['errors']}")
    need(not p["warns"], f"{label}: unexpected warns {p['warns']}")
    need(not p["timeouts"], f"{label}: unexpected timeouts {p['timeouts']}")
    need(run.stderr == b"", f"{label}: agent stderr not empty: {run.stderr[:200]!r}")
    # CHRIX_EXIT must be the last non-empty line of the stream.
    nonempty = [ln for ln in p["lines"] if ln != b""]
    need(nonempty and nonempty[-1].startswith(b"CHRIX_EXIT="),
         f"{label}: last non-empty line is {nonempty[-1:]!r}")
    return child_bytes(run.raw)


# ---------------------------------------------------------------------------
# Test registry

TESTS: list[tuple[str, object]] = []


def test(name):
    def deco(fn):
        TESTS.append((name, fn))
        return fn
    return deco


class Ctx:
    def __init__(self, root: Path, work: Path, kernel=None, qemu=None, pack=None):
        self.root = root
        self.work = work
        self.kernel = Path(kernel) if kernel else None
        self.qemu = qemu
        self.pack = pack
        self.build = work / "build"
        self.agent = self.build / "task-init"
        self.probe = self.build / "task-probe"
        self.cpio = self.build / "task.cpio"


def load_pack_module(ctx):
    spec = importlib.util.spec_from_file_location("guest_task_pack", ctx.root / "guest/task/pack.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_all(ctx) -> None:
    ctx.work.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["bash", str(ctx.root / "guest/task/build.sh"), "--out", str(ctx.build)],
                       cwd=str(ctx.root), capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        raise SystemExit(f"guest/task/build.sh failed with rc={r.returncode}")
    for path in (ctx.agent, ctx.probe, ctx.cpio):
        need(path.is_file() and path.stat().st_size > 0, f"build output missing: {path}")


# ---------------------------------------------------------------------------
# Build / packer tests

@test("build-reproducible")
def t_build_reproducible(ctx):
    out2 = ctx.work / "build-elsewhere"
    r = subprocess.run(["bash", str(ctx.root / "guest/task/build.sh"), "--out", str(out2)],
                       cwd="/", capture_output=True, text=True, timeout=300)
    need(r.returncode == 0, f"second build failed: {r.stderr[-800:]}")
    for name in ("task-init", "task-probe", "task.cpio"):
        a = (ctx.build / name).read_bytes()
        b = (out2 / name).read_bytes()
        need(a == b, f"{name}: two independent builds differ (sha {hashlib.sha256(a).hexdigest()[:12]} vs {hashlib.sha256(b).hexdigest()[:12]})")
    for name in ("task-init", "task-probe"):
        assert_static_x86_64_elf((ctx.build / name).read_bytes(), name)
    ents = parse_newc((ctx.build / "task.cpio").read_bytes())
    need(ents["task/argv"]["data"] == b"/task/probe\0echo\0chrix-smoke\0", "default smoke argv mismatch")
    need(ents["task/timeout"]["data"] == b"30", "default smoke timeout mismatch")
    need(ents["task/probe"]["data"] == ctx.probe.read_bytes(), "task/probe payload mismatch")
    need(ents["init"]["data"] == ctx.agent.read_bytes(), "init payload mismatch")


@test("packer-layout")
def t_packer_layout(ctx):
    pack = ctx.pack
    agent = ctx.agent.read_bytes()
    probe = ctx.probe.read_bytes()
    argv = [b"/task/probe", b"echo", b"a b", b"", b"caf\xc3\xa9"]
    img = pack.build_initramfs(agent=agent, argv=argv, probe=probe, timeout=30, vsock_port=1024,
                               files=[("/task/data/note.txt", b"hello\n", 0o640)])
    ents = parse_newc(img)
    order = ents["__order__"]
    expected_names = {
        "dev", "dev/console", "dev/null", "dev/ttyS0", "init", "proc", "sys", "tmp", "task",
        "task/argv", "task/probe", "task/timeout", "task/vsock_port",
        "task/data", "task/data/note.txt",
    }
    need(set(order) == expected_names, f"entries differ: {sorted(set(order) ^ expected_names)}")
    need(ents["init"]["data"] == agent and ents["init"]["mode"] == 0o100755, "init entry")
    need(ents["task/probe"]["data"] == probe and ents["task/probe"]["mode"] == 0o100755, "probe entry")
    need(ents["task/argv"]["data"] == b"/task/probe\0echo\0a b\0\0caf\xc3\xa9\0", "argv encoding")
    need(ents["task/timeout"]["data"] == b"30", "timeout encoding")
    need(ents["task/vsock_port"]["data"] == b"1024", "vsock port encoding")
    need(ents["task/data/note.txt"]["data"] == b"hello\n", "injected file payload")
    need(ents["task/data/note.txt"]["mode"] == 0o100640, "injected file mode")
    need(ents["task/data"]["mode"] == 0o040755, "injected parent directory entry")
    need(ents["dev"]["mode"] == 0o040755 and ents["proc"]["mode"] == 0o040555, "dir modes")
    need(ents["sys"]["mode"] == 0o040555 and ents["tmp"]["mode"] == 0o041777, "dir modes")
    need(ents["task"]["mode"] == 0o040755, "task dir mode")
    need(ents["dev/console"]["mode"] == 0o020600 and ents["dev/console"]["rdev"] == (5, 1), "console node")
    need(ents["dev/null"]["mode"] == 0o020666 and ents["dev/null"]["rdev"] == (1, 3), "null node")
    need(ents["dev/ttyS0"]["mode"] == 0o020600 and ents["dev/ttyS0"]["rdev"] == (4, 64), "ttyS0 node")
    for name in order:
        e = ents[name]
        need(e["uid"] == 0 and e["gid"] == 0 and e["mtime"] == 0 and e["nlink"] == 1,
             f"{name}: non-deterministic metadata")
        need(e["check"] == 0 and e["dev"] == (0, 0), f"{name}: header fields")
        if "/" in name:
            parent = name.rsplit("/", 1)[0]
            need(parent in order and order.index(parent) < order.index(name),
                 f"{name}: parent directory {parent} must precede it")
    inos = [ents[n]["ino"] for n in order]
    need(len(set(inos)) == len(inos) and all(i > 0 for i in inos), "inode numbers")
    # Determinism and sensitivity to the command.
    img2 = pack.build_initramfs(agent=agent, argv=argv, probe=probe, timeout=30, vsock_port=1024,
                                files=[("/task/data/note.txt", b"hello\n", 0o640)])
    need(img == img2, "packing twice produced different bytes")
    img3 = pack.build_initramfs(agent=agent, argv=argv, probe=probe, timeout=31)
    need(img != img3, "different timeout produced identical image")
    need(len(img) % 512 == 0, "image not 512-byte padded")


@test("packer-cli")
def t_packer_cli(ctx):
    out = Path(tempfile.mkdtemp(prefix="pack-", dir=str(ctx.work))) / "task.cpio"
    data = ctx.work / "note.txt"
    data.write_bytes(b"cli-data\n")
    cmd = [sys.executable, "-B", str(ctx.root / "guest/task/pack.py"),
           "--agent", str(ctx.agent), "--probe", str(ctx.probe),
           "--exec", f"{ctx.probe}=/bin/tool",
           "--file", f"{data}=/task/data/note.txt:0600",
           "--timeout", "12", "--vsock-port", "2048",
           "--out", str(out), "--", "/task/probe", "echo", "a b", ""]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    need(r.returncode == 0, f"pack.py failed: {r.stderr}")
    need("sha256=" in r.stdout and str(out) in r.stdout, f"pack.py summary: {r.stdout!r}")
    ents = parse_newc(out.read_bytes())
    need(ents["task/argv"]["data"] == b"/task/probe\0echo\0a b\0\0", "cli argv encoding")
    need(ents["task/timeout"]["data"] == b"12", "cli timeout")
    need(ents["task/vsock_port"]["data"] == b"2048", "cli vsock port")
    need(ents["bin/tool"]["data"] == ctx.probe.read_bytes() and ents["bin/tool"]["mode"] == 0o100755, "exec entry")
    need(ents["bin"]["mode"] == 0o040755, "exec parent dir")
    need(ents["task/data/note.txt"]["data"] == b"cli-data\n", "file entry")
    need(ents["task/data/note.txt"]["mode"] == 0o100600, "file mode")
    # same inputs -> same sha256, output line is honest about the digest
    out2 = out.with_name("task2.cpio")
    cmd2 = [c if c != str(out) else str(out2) for c in cmd]
    r2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=60)
    need(r2.returncode == 0, r2.stderr)
    need(out.read_bytes() == out2.read_bytes(), "pack.py is not deterministic across runs")
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    need(digest in r.stdout and digest in r2.stdout, "pack.py summary digest mismatch")


@test("packer-rejects")
def t_packer_rejects(ctx):
    pack = ctx.pack
    agent = ctx.agent.read_bytes()
    bad_calls = [
        ("empty argv", lambda: pack.encode_argv([])),
        ("relative program", lambda: pack.encode_argv([b"task/probe"])),
        ("NUL in arg", lambda: pack.encode_argv([b"/task/probe", b"a\0b"])),
        ("too many args", lambda: pack.encode_argv([b"/x"] + [b"a"] * 4096)),
        ("argv too large", lambda: pack.encode_argv([b"/x", b"a" * (1 << 20)])),
        ("relative guest path", lambda: pack.normalize_guest_path("task/x")),
        ("traversal", lambda: pack.normalize_guest_path("/task/../x")),
        ("double slash", lambda: pack.normalize_guest_path("/task//x")),
        ("trailing slash", lambda: pack.normalize_guest_path("/task/")),
        ("root path", lambda: pack.normalize_guest_path("/")),
        ("non-ascii path", lambda: pack.normalize_guest_path("/task/\u00e9")),
        ("negative timeout", lambda: pack.build_initramfs(agent=agent, argv=[b"/x"], timeout=-1)),
        ("huge timeout", lambda: pack.build_initramfs(agent=agent, argv=[b"/x"], timeout=10 ** 9)),
        ("zero vsock port", lambda: pack.build_initramfs(agent=agent, argv=[b"/x"], vsock_port=0)),
        ("reserved path", lambda: pack.build_initramfs(
            agent=agent, argv=[b"/x"], files=[("/init", b"x", 0o755)])),
        ("duplicate path", lambda: pack.build_initramfs(
            agent=agent, argv=[b"/x"], files=[("/task/a", b"1", 0o644), ("/task/a", b"2", 0o644)])),
        ("path over file", lambda: pack.build_initramfs(
            agent=agent, argv=[b"/x"], files=[("/task/a", b"1", 0o644), ("/task/a/b", b"2", 0o644)])),
        ("not an ELF", lambda: pack.build_initramfs(agent=b"plain text", argv=[b"/x"])),
    ]
    for label, fn in bad_calls:
        try:
            fn()
        except pack.PackError:
            continue
        raise AssertionError(f"packer accepted {label}")

    def cli(*extra, argv=("/task/probe",)):
        out = Path(tempfile.mkdtemp(prefix="badpack-", dir=str(ctx.work))) / "out.cpio"
        return subprocess.run(
            [sys.executable, "-B", str(ctx.root / "guest/task/pack.py"), *extra, "--out", str(out), "--", *argv],
            capture_output=True, text=True, timeout=60)

    r = cli("--agent", str(ctx.agent), "--probe", str(ctx.probe), argv=("relative/prog",))
    need(r.returncode != 0 and "absolute" in r.stderr, f"relative program accepted: {r.stdout} {r.stderr}")
    r = cli("--agent", str(ctx.agent), "--probe", str(ctx.probe), argv=())
    need(r.returncode != 0, "missing argv accepted")
    r = cli("--agent", str(ctx.agent), "--probe", str(ctx.probe), "--timeout", "-1")
    need(r.returncode != 0, "negative timeout accepted")
    r = cli("--agent", str(ctx.work / "missing-agent"), "--probe", str(ctx.probe))
    need(r.returncode != 0 and "agent" in r.stderr, "missing agent accepted")
    r = cli("--agent", str(ctx.agent), "--probe", str(ctx.probe), "--file", "bad-spec")
    need(r.returncode != 0, "malformed --file accepted")
    r = cli("--agent", str(ctx.agent), "--probe", str(ctx.probe), "--file", f"{ctx.work/'nope'}=/task/x")
    need(r.returncode != 0, "missing --file host accepted")
    r = cli("--agent", str(ctx.agent), "--probe", str(ctx.probe), "--exec", "bad")
    need(r.returncode != 0, "malformed --exec accepted")
    r = cli("--agent", str(ctx.agent), "--probe", str(ctx.probe), "--file", f"{ctx.agent}=/task/../x")
    need(r.returncode != 0, "traversal guest path accepted")
    txt = ctx.work / "not-elf.bin"
    txt.write_bytes(b"not an elf")
    r = cli("--agent", str(txt), "--probe", str(ctx.probe))
    need(r.returncode != 0 and "ELF" in r.stderr, "non-ELF agent accepted")
    gcc = shutil.which("gcc")
    if gcc:
        dyn = ctx.work / "dynamic-elf"
        c = subprocess.run([gcc, "-x", "c", "-", "-o", str(dyn)], input="int main(void){return 0;}\n",
                           capture_output=True, text=True, timeout=60)
        need(c.returncode == 0, f"gcc dynamic probe failed: {c.stderr}")
        r = cli("--agent", str(dyn), "--probe", str(ctx.probe))
        need(r.returncode != 0 and "PT_INTERP" in r.stderr, "dynamic agent accepted")
        r = cli("--agent", str(ctx.agent), "--probe", str(ctx.probe), "--exec", f"{dyn}=/bin/dyn")
        need(r.returncode != 0 and "PT_INTERP" in r.stderr, "dynamic --exec accepted")
    return None


# ---------------------------------------------------------------------------
# stdio-mode (non-PID 1) tests

@test("stdio-echo-args")
def t_stdio_echo(ctx):
    args = ["a b", "", 'q"uote', "tab\there", "line\nbreak", "utf8-\u00e9", "--dash", "-x", "trailing "]
    argv = probe_argv(ctx, b"echo", *[fsbytes(a) for a in args])
    run = run_agent(ctx, argv, timeout=10)
    out = expect_clean(run, 0, label="echo")
    got = parse_echo(out)
    need(got == [fsbytes(a) for a in args], f"args mismatch: {got!r}")


@test("stdio-exit-codes")
def t_stdio_exit_codes(ctx):
    for code in (0, 1, 19, 125, 255):
        run = run_agent(ctx, probe_argv(ctx, b"exit", str(code).encode()), timeout=10)
        expect_clean(run, code, label=f"exit {code}")


@test("stdio-signals")
def t_stdio_signals(ctx):
    for sig in (15, 9, 6):
        run = run_agent(ctx, probe_argv(ctx, b"signal", str(sig).encode()), timeout=10)
        expect_clean(run, 128 + sig, label=f"signal {sig}")


@test("stdio-timeout")
def t_stdio_timeout(ctx):
    run = run_agent(ctx, probe_argv(ctx, b"sleep", b"30"), timeout=1, wall=20)
    p = run.proto
    need(p["ready"] == 1, "READY missing")
    need(p["timeouts"] == [1], f"timeout markers {p['timeouts']}")
    need(p["exit"] == 124 and run.rc == 124, f"timeout exit {p['exit']} rc {run.rc}")
    need(not p["errors"], f"unexpected errors {p['errors']}")
    need(run.elapsed < 10, f"timeout took too long: {run.elapsed:.2f}s")
    need(child_bytes(run.raw) == b"\nCHRIX_TIMEOUT=1\n",
         f"unexpected payload before exit: {child_bytes(run.raw)!r}")
    need(p["ready_idx"] < p["lines"].index(b"CHRIX_TIMEOUT=1") < p["exit_idx"],
         "CHRIX_TIMEOUT must sit between READY and EXIT")


@test("stdio-tree-after-exit")
def t_stdio_tree_after_exit(ctx):
    token = f"gt-tok-{os.getpid()}-{time.time_ns()}".encode()
    run = run_agent(ctx, probe_argv(ctx, b"tree", token), timeout=10, wall=30)
    out = expect_clean(run, 0, label="tree")
    kv = kv_lines(out)
    for key in ("main", "child", "bg"):
        need(key in kv and kv[key].isdigit(), f"probe tree did not report {key}: {out!r}")
    pids = [int(kv[k]) for k in ("main", "child", "bg")]
    need(len(set(pids)) == 3, f"expected three distinct pids, got {pids}")
    need(not find_procs_with_token(token), f"processes survived after main exit: {find_procs_with_token(token)}")
    for pid in pids:
        need(not proc_exists(pid), f"pid {pid} still present after agent exit")


@test("stdio-tree-timeout")
def t_stdio_tree_timeout(ctx):
    token = f"gt-tok-{os.getpid()}-{time.time_ns()}".encode()
    run = run_agent(ctx, probe_argv(ctx, b"daemon", token), timeout=1, wall=20)
    p = run.proto
    need(p["ready"] == 1, "READY missing")
    need(p["timeouts"] == [1], f"timeout markers {p['timeouts']}")
    need(p["exit"] == 124 and run.rc == 124, f"exit {p['exit']} rc {run.rc}")
    out = child_bytes(run.raw)
    kv = kv_lines(out)
    need("main" in kv and "bg" in kv, f"probe daemon output: {out!r}")
    need(not find_procs_with_token(token), f"timeout left processes: {find_procs_with_token(token)}")
    for key in ("main", "bg"):
        need(not proc_exists(int(kv[key])), f"{key} pid {kv[key]} still present")


@test("stdio-exec-failures")
def t_stdio_exec_failures(ctx):
    run = run_agent(ctx, [b"/nonexistent/chrix-probe", b"x"], timeout=10)
    p = run.proto
    need(p["ready"] == 1 and p["exit"] == 127 and run.rc == 127, f"missing program: {p}")
    need(p["errors"] == ["exec:ENOENT"], f"missing program errors: {p['errors']}")
    need(child_bytes(run.raw) == b"\nCHRIX_ERROR=exec:ENOENT\n",
         f"missing program payload: {child_bytes(run.raw)!r}")

    base = Path(tempfile.mkdtemp(prefix="noexec-", dir=str(ctx.work)))
    plain = base / "plain.txt"
    plain.write_bytes(b"not executable\n")
    plain.chmod(0o644)
    for target, label in ((str(plain), "non-exec file"), (str(base), "directory")):
        run = run_agent(ctx, [fsbytes(target)], timeout=10)
        p = run.proto
        need(p["ready"] == 1 and p["exit"] == 126 and run.rc == 126,
             f"{label}: exit {p['exit']} rc {run.rc} errors {p['errors']}")
        need(p["errors"] and p["errors"][0].startswith("exec:"), f"{label}: errors {p['errors']}")


@test("stdio-invalid-task")
def t_stdio_invalid_task(ctx):
    cases = [
        ("missing argv", dict(raw_argv_file=None), "missing-argv"),
        ("empty argv", dict(raw_argv_file=b""), "bad-task"),
        ("unterminated argv", dict(raw_argv_file=b"/task/probe"), "bad-task"),
        ("relative program", dict(raw_argv_file=b"task/probe\0"), "bad-task"),
        ("empty program", dict(raw_argv_file=b"\0echo\0"), "bad-task"),
        ("bad timeout", dict(raw_argv_file=b"/task/probe\0", timeout_file=b"abc"), "bad-task"),
        ("negative timeout", dict(raw_argv_file=b"/task/probe\0", timeout_file=b"-1"), "bad-task"),
        ("huge timeout", dict(raw_argv_file=b"/task/probe\0", timeout_file=b"99999999"), "bad-task"),
    ]
    for label, kw, reason in cases:
        base = Path(tempfile.mkdtemp(prefix="invalid-", dir=str(ctx.work)))
        task_dir = base / "task"
        task_dir.mkdir()
        if kw.get("raw_argv_file") is not None:
            (task_dir / "argv").write_bytes(kw["raw_argv_file"])
        if kw.get("timeout_file") is not None:
            (task_dir / "timeout").write_bytes(kw["timeout_file"])
        run = run_agent(ctx, None, task_dir=task_dir, wall=20)
        p = run.proto
        need(p["ready"] == 0, f"{label}: READY must not be emitted for an invalid task")
        need(p["exit"] == 125 and run.rc == 125, f"{label}: exit {p['exit']} rc {run.rc}")
        need(p["errors"] == [reason], f"{label}: errors {p['errors']} != [{reason}]")
        need(child_bytes_absent(run.raw), f"{label}: unexpected child output")

    # Bad CLI option: usage error, exit 125, no READY.
    run = run_agent(ctx, probe_argv(ctx, b"exit", b"0"), extra=("--no-such-option",), wall=20)
    need(run.proto["ready"] == 0 and run.proto["exit"] == 125 and run.rc == 125,
         f"usage error: {run.proto}")
    need(run.proto["errors"] == ["usage"], f"usage errors: {run.proto['errors']}")

    # --help is a plain usage text, not the task protocol.
    h = subprocess.run([str(ctx.agent), "--help"], capture_output=True, timeout=20)
    need(h.returncode == 0 and b"usage:" in h.stdout, "--help did not print usage")
    need(b"CHRIX_EXIT" not in h.stdout, "--help must not emit protocol markers")


def child_bytes_absent(raw: bytes) -> bool:
    """True when the stream is exactly CHRIX_ERROR/CHRIX_EXIT lines (no READY)."""
    lines = [ln for ln in raw.split(b"\n") if ln]
    need(lines and lines[-1].startswith(b"CHRIX_EXIT="), f"no exit line: {raw!r}")
    return all(ln.startswith(b"CHRIX_ERROR=") or ln.startswith(b"CHRIX_EXIT=") for ln in lines)


@test("stdio-large-output")
def t_stdio_large_output(ctx):
    n = 1 << 20
    run = run_agent(ctx, probe_argv(ctx, b"write", str(n).encode()), timeout=30, wall=90)
    out = expect_clean(run, 0, label="write")
    p1 = bytes(((i * 31 + 0xA7) & 0xFF) for i in range(n))
    p2 = bytes(((i * 17 + 0x3C) & 0xFF) for i in range(n))
    need(len(out) == 2 * n, f"relayed {len(out)} bytes, expected {2 * n}")
    need(out == p1 + p2, "large output bytes corrupted or reordered")


@test("stdio-binary-output")
def t_stdio_binary_output(ctx):
    n = 65536
    run = run_agent(ctx, probe_argv(ctx, b"bytes", str(n).encode()), timeout=20, wall=60)
    out = expect_clean(run, 0, label="bytes")
    expected = bytes(i & 0xFF for i in range(n))
    need(out == expected, "binary output corrupted (NUL/newline handling)")


@test("stdio-stdin-eof")
def t_stdio_stdin_eof(ctx):
    run = run_agent(ctx, probe_argv(ctx, b"read"), timeout=10)
    out = expect_clean(run, 0, label="read")
    need(out == b"stdin=0\n", f"stdin was not /dev/null: {out!r}")


@test("stdio-fake-exit-line")
def t_stdio_fake_exit_line(ctx):
    run = run_agent(ctx, probe_argv(ctx, b"fakeexit"), timeout=10)
    p = run.proto
    need(p["ready"] == 1, "READY missing")
    need(p["exit_count"] == 2, f"expected forged + real exit lines, got {p['exit_count']}")
    need(p["exit"] == 7 and run.rc == 7, f"last exit line must win: {p['exit']} rc {run.rc}")
    need(child_bytes(run.raw) == b"\nCHRIX_EXIT=0\n", "forged child output altered")


@test("stdio-syncfs")
def t_stdio_syncfs(ctx):
    run = run_agent(ctx, probe_argv(ctx, b"exit", b"7"), timeout=10, extra=("--sync",), wall=30)
    out = expect_clean(run, 7, label="sync")
    need(out == b"", "unexpected output")
    need(run.elapsed < 20, f"--sync took too long: {run.elapsed:.2f}s")


@test("stdio-info")
def t_stdio_info(ctx):
    run = run_agent(ctx, probe_argv(ctx, b"info"), timeout=10)
    out = expect_clean(run, 0, label="info")
    kv = kv_lines(out)
    need(kv.get("cwd") == "/", f"cwd: {kv.get('cwd')}")
    need(kv.get("proc") == "yes", f"/proc not readable: {kv}")
    need(kv.get("uid") == str(os.getuid()), f"uid: {kv.get('uid')}")
    need(kv.get("pid") != "1" and kv.get("ppid") != "1", f"stdio mode must not be PID 1: {kv}")
    need(int(kv.get("ppid", "0")) != os.getpid(), "probe parent must be the agent, not the test")


@test("stdio-vsock-mirror")
def t_stdio_vsock_mirror(ctx):
    if not hasattr(socket, "AF_VSOCK"):
        return "skip: socket.AF_VSOCK unavailable"
    srv = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    port = None
    try:
        base_port = 40000 + (os.getpid() % 10000)
        for candidate in range(base_port, base_port + 50):
            try:
                srv.bind((1, candidate))  # VMADDR_CID_LOCAL
                port = candidate
                break
            except OSError:
                continue
        if port is None:
            srv.close()
            return "skip: vsock loopback unavailable"
        srv.listen(1)
        srv.settimeout(20)
        base = Path(tempfile.mkdtemp(prefix="vsock-", dir=str(ctx.work)))
        task_dir = base / "task"
        write_task(task_dir, probe_argv(ctx, b"echo", b"vsock", b"mirror"), timeout=10)
        cmd = [str(ctx.agent), "--stdio", "--task", str(task_dir),
               "--vsock-port", str(port), "--vsock-cid", "1", "--vsock-wait-ms", "3000"]
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, cwd=str(base))
        try:
            conn, _ = srv.accept()
            conn.settimeout(20)
            mirrored = bytearray()
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                mirrored += chunk
            conn.close()
            out, err = proc.communicate(timeout=30)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
        need(proc.returncode == 0, f"agent rc {proc.returncode}: {err[:200]!r}")
        need(bytes(mirrored) == out, "vsock mirror bytes differ from the serial stream")
        p = parse_protocol(bytes(mirrored))
        need(p["ready"] == 1 and p["exit"] == 0, f"mirrored protocol: {p}")
        need(parse_echo(child_bytes(bytes(mirrored))) == [b"vsock", b"mirror"], "mirrored echo args")
        return None
    finally:
        try:
            srv.close()
        except OSError:
            pass


@test("stdio-vsock-unavailable")
def t_stdio_vsock_unavailable(ctx):
    port = 30000 + (os.getpid() % 20000)
    run = run_agent(ctx, probe_argv(ctx, b"exit", b"3"), timeout=10, wall=30,
                    extra=("--vsock-port", str(port), "--vsock-cid", "1", "--vsock-wait-ms", "300"))
    p = run.proto
    need(p["ready"] == 1 and p["exit"] == 3 and run.rc == 3, f"task failed: {p}")
    need(any(w.startswith("vsock:") for w in p["warns"]), f"missing vsock warning: {p['warns']}")
    need(not p["errors"], f"unexpected errors {p['errors']}")
    payload = child_bytes(run.raw)
    need(payload.startswith(b"\nCHRIX_WARN=vsock:") and payload.count(b"\n") == 2,
         f"unexpected payload around vsock warning: {payload!r}")


@test("stdio-unrelated-process-safe")
def t_stdio_unrelated_safe(ctx):
    bystander = subprocess.Popen(["sleep", "300"])
    try:
        token = f"gt-tok-{os.getpid()}-{time.time_ns()}".encode()
        run = run_agent(ctx, probe_argv(ctx, b"daemon", token), timeout=1, wall=20)
        need(run.proto["exit"] == 124, f"expected timeout, got {run.proto['exit']}")
        need(not find_procs_with_token(token), "task descendants survived")
        time.sleep(0.2)
        need(bystander.poll() is None, "agent killed an unrelated process")
    finally:
        bystander.kill()
        bystander.wait(timeout=10)


@test("stdio-sequential-runs")
def t_stdio_sequential(ctx):
    for i, code in enumerate((0, 3, 0, 19, 0)):
        run = run_agent(ctx, probe_argv(ctx, b"exit", str(code).encode()), timeout=10)
        expect_clean(run, code, label=f"sequential {i}")


# ---------------------------------------------------------------------------
# QEMU real Linux boot tests

def qemu_boot(ctx, argv, *, timeout=None, cmdline_extra="", files=(), wall=90.0) -> BootRun:
    img = ctx.pack.build_initramfs(
        agent=ctx.agent.read_bytes(),
        argv=[a if isinstance(a, bytes) else fsbytes(a) for a in argv],
        probe=ctx.probe.read_bytes(), timeout=timeout, files=list(files))
    boot_dir = Path(tempfile.mkdtemp(prefix="boot-", dir=str(ctx.work)))
    initrd = boot_dir / "task.cpio"
    initrd.write_bytes(img)
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm else "tcg"
    cpu = "host" if kvm else "max"
    append = "console=ttyS0 panic=-1 quiet"
    if cmdline_extra:
        append += " " + cmdline_extra
    cmd = [ctx.qemu, "-accel", accel, "-cpu", cpu, "-m", "512", "-smp", "1",
           "-kernel", str(ctx.kernel), "-initrd", str(initrd),
           "-append", append, "-nographic", "-no-reboot"]
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=wall)
    except subprocess.TimeoutExpired as exc:
        tail = (exc.stdout or b"")[-600:]
        raise AssertionError(f"QEMU did not exit within {wall}s; serial tail: {tail!r}") from exc
    elapsed = time.monotonic() - t0
    return BootRun(p.returncode, p.stdout, elapsed, parse_protocol(p.stdout))


def qemu_ready(ctx):
    return ctx.kernel is not None and ctx.qemu is not None and ctx.pack is not None


def expect_boot_clean(boot: BootRun, code: int, *, label: str) -> bytes:
    p = boot.proto
    need(boot.rc == 0, f"{label}: QEMU rc {boot.rc} (expected 0 after ACPI poweroff); tail={boot.raw[-300:]!r}")
    need(p["ready"] == 1, f"{label}: READY count {p['ready']}")
    need(p["exit"] == code and p["exit_count"] == 1, f"{label}: exit marker {p['exit']} count {p['exit_count']}")
    need(not p["errors"], f"{label}: errors {p['errors']}")
    need(not p["warns"], f"{label}: warns {p['warns']}")
    return child_bytes(boot.raw)


@test("qemu-boot-info")
def t_qemu_boot_info(ctx):
    if not qemu_ready(ctx):
        return "skip: no kernel/qemu provided (use --kernel)"
    boot = qemu_boot(ctx, ["/task/probe", "info"], timeout=30)
    out = expect_boot_clean(boot, 0, label="boot-info")
    kv = kv_lines(out)
    need(kv.get("ppid") == "1", f"probe parent must be PID 1 agent: {kv}")
    need(kv.get("uid") == "0" and kv.get("gid") == "0", f"probe must run as root: {kv}")
    need(kv.get("cwd") == "/", f"cwd: {kv.get('cwd')}")
    need(kv.get("proc") == "yes", f"/proc must be mounted by PID 1 agent: {kv}")
    need(kv.get("pid") != "1", "probe must not be PID 1 itself")
    need(not boot.proto["timeouts"], "unexpected timeout marker")


@test("qemu-boot-echo-args")
def t_qemu_boot_echo(ctx):
    if not qemu_ready(ctx):
        return "skip: no kernel/qemu provided (use --kernel)"
    args = ["a b", "", 'q"uote', "line\nbreak", "utf8-\u00e9", "--flag"]
    boot = qemu_boot(ctx, ["/task/probe", "echo", *args], timeout=30)
    out = expect_boot_clean(boot, 0, label="boot-echo")
    need(parse_echo(out) == [fsbytes(a) for a in args], "argv bytes changed across initramfs exec")


@test("qemu-boot-exit-code")
def t_qemu_boot_exit(ctx):
    if not qemu_ready(ctx):
        return "skip: no kernel/qemu provided (use --kernel)"
    boot = qemu_boot(ctx, ["/task/probe", "exit", "19"], timeout=30)
    out = expect_boot_clean(boot, 19, label="boot-exit")
    need(out == b"", "unexpected output")


@test("qemu-boot-kernel-args-ignored")
def t_qemu_boot_kernel_args(ctx):
    if not qemu_ready(ctx):
        return "skip: no kernel/qemu provided (use --kernel)"
    # Arguments after `--` on the kernel cmdline are passed to /init as argv;
    # the PID 1 agent must ignore them instead of failing option parsing.
    boot = qemu_boot(ctx, ["/task/probe", "exit", "5"], timeout=30,
                     cmdline_extra="-- ignored-init-arg --another")
    out = expect_boot_clean(boot, 5, label="boot-kernel-args")
    need(out == b"", "unexpected output")


@test("qemu-boot-injected-file")
def t_qemu_boot_file(ctx):
    if not qemu_ready(ctx):
        return "skip: no kernel/qemu provided (use --kernel)"
    boot = qemu_boot(ctx, ["/task/probe", "cat", "/task/data/hello.txt"], timeout=30,
                     files=[("/task/data/hello.txt", b"hello-from-pack\n", 0o644)])
    out = expect_boot_clean(boot, 0, label="boot-file")
    need(out == b"hello-from-pack\n", f"injected file content: {out!r}")


@test("qemu-boot-timeout")
def t_qemu_boot_timeout(ctx):
    if not qemu_ready(ctx):
        return "skip: no kernel/qemu provided (use --kernel)"
    boot = qemu_boot(ctx, ["/task/probe", "daemon", "tok-qemu-timeout"], timeout=2, wall=120)
    p = boot.proto
    need(boot.rc == 0, f"QEMU rc {boot.rc}; tail={boot.raw[-300:]!r}")
    need(p["ready"] == 1, "READY missing")
    need(p["timeouts"] == [2], f"timeout markers {p['timeouts']}")
    need(p["exit"] == 124 and p["exit_count"] == 1, f"exit {p['exit']}")
    need(not p["errors"], f"errors {p['errors']}")
    out = child_bytes(boot.raw)
    kv = kv_lines(out)
    need("main" in kv and "bg" in kv, f"daemon output: {out!r}")


@test("qemu-boot-cmdline-timeout")
def t_qemu_boot_cmdline_timeout(ctx):
    if not qemu_ready(ctx):
        return "skip: no kernel/qemu provided (use --kernel)"
    boot = qemu_boot(ctx, ["/task/probe", "daemon", "tok-qemu-cmdline"], timeout=None,
                     cmdline_extra="chrix.timeout=1", wall=120)
    p = boot.proto
    need(boot.rc == 0, f"QEMU rc {boot.rc}; tail={boot.raw[-300:]!r}")
    need(p["timeouts"] == [1], f"cmdline timeout not applied: {p['timeouts']}")
    need(p["exit"] == 124, f"exit {p['exit']}")
    need(not p["errors"], f"errors {p['errors']}")


@test("qemu-boot-tree-cleanup")
def t_qemu_boot_tree(ctx):
    if not qemu_ready(ctx):
        return "skip: no kernel/qemu provided (use --kernel)"
    boot = qemu_boot(ctx, ["/task/probe", "tree", "tok-qemu-tree"], timeout=10, wall=120)
    out = expect_boot_clean(boot, 0, label="boot-tree")
    kv = kv_lines(out)
    need("main" in kv and "child" in kv and "bg" in kv, f"tree output: {out!r}")


# ---------------------------------------------------------------------------
# Suite runner

def run_suite(root: Path, work: Path, kernel, qemu, only, list_only) -> int:
    work.mkdir(parents=True, exist_ok=True)
    if list_only:
        for name, _ in TESTS:
            print(name)
        return 0
    ctx = Ctx(root, work, kernel=kernel, qemu=qemu)
    ctx.pack = load_pack_module(ctx)
    print(f"guest-task suite: root={root} work={work}")
    print(f"kernel={kernel or 'none (QEMU boot tests skip)'} qemu={qemu or 'none'}")
    build_all(ctx)
    passed = failed = skipped = 0
    failed_names = []
    for name, fn in TESTS:
        if only and not any(o in name for o in only):
            continue
        t0 = time.monotonic()
        try:
            res = fn(ctx)
            dt = time.monotonic() - t0
            if res == "skip" or (isinstance(res, str) and res.startswith("skip")):
                print(f"SKIP {name} ({res})")
                skipped += 1
            else:
                print(f"PASS {name} ({dt:.2f}s)")
                passed += 1
        except Exception as exc:  # noqa: BLE001 - report every failure and continue
            dt = time.monotonic() - t0
            print(f"FAIL {name} ({dt:.2f}s): {exc}")
            traceback.print_exc()
            failed += 1
            failed_names.append(name)
    print(f"summary: passed={passed} failed={failed} skipped={skipped}")
    if failed_names:
        print("failed: " + ", ".join(failed_names))
    return 0 if failed == 0 else 1


# ---------------------------------------------------------------------------
# Windows -> WSL staging wrapper

def wsl(distro, argv, *, data=None, capture=True, timeout=None):
    cmd = ["wsl", "-d", distro, "--exec", *argv]
    return subprocess.run(cmd, input=data, capture_output=capture, timeout=timeout)


def stage_into_wsl(distro: str, root: Path) -> str:
    r = wsl(distro, ["mktemp", "-d", "/tmp/chrix-guest-task.XXXXXX"], timeout=60)
    if r.returncode != 0:
        raise SystemExit(f"WSL distro {distro!r} is not usable: {r.stderr.decode(errors='replace')}")
    wsl_dir = r.stdout.decode().strip().splitlines()[-1]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel in ("guest/task", "tests/guest-task"):
            src = root / rel
            for path in sorted(src.rglob("*")):
                if not path.is_file():
                    continue
                parts = path.relative_to(root).parts
                if "__pycache__" in parts or path.suffix in (".pyc", ".pyo", ".cpio"):
                    continue
                tar.add(path, arcname=str(path.relative_to(root)))
    r = wsl(distro, ["tar", "-xzf", "-", "-C", wsl_dir], data=buf.getvalue(), timeout=120)
    if r.returncode != 0:
        raise SystemExit(f"staging into WSL failed: {r.stderr.decode(errors='replace')}")
    return wsl_dir


def run_from_windows(args) -> int:
    distro = args.distro
    root = REPO
    wsl_dir = stage_into_wsl(distro, root)
    try:
        cmd = ["python3", "-B", f"{wsl_dir}/tests/guest-task/run.py",
               "--root", wsl_dir, "--work", f"{wsl_dir}/work"]
        kernel = args.kernel or os.environ.get("CHRIX_GUEST_TASK_KERNEL")
        if kernel and not args.no_qemu:
            if not str(kernel).startswith("/"):
                kr = wsl(distro, ["wslpath", "-a", str(kernel)], timeout=30)
                if kr.returncode != 0:
                    raise SystemExit(f"wslpath failed for {kernel}: {kr.stderr.decode(errors='replace')}")
                kernel = kr.stdout.decode().strip()
            cmd += ["--kernel", kernel]
        if args.no_qemu:
            cmd += ["--no-qemu"]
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
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--distro", default=DEFAULT_DISTRO, help="WSL distro used on Windows")
    parser.add_argument("--kernel", help="Linux bzImage for the QEMU boot tests")
    parser.add_argument("--no-qemu", action="store_true", help="skip QEMU boot tests")
    parser.add_argument("--only", action="append", default=[], help="run tests whose name contains this")
    parser.add_argument("--list", action="store_true", help="list test names")
    parser.add_argument("--keep", action="store_true", help="keep the WSL staging/work directory")
    # Internal options used by the WSL-side invocation.
    parser.add_argument("--root", help=argparse.SUPPRESS)
    parser.add_argument("--work", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if os.name == "nt":
        return run_from_windows(args)

    root = Path(args.root).resolve() if args.root else REPO
    if args.work:
        work = Path(args.work).resolve()
    else:
        work = Path(tempfile.mkdtemp(prefix="chrix-guest-task-", dir="/tmp"))
    kernel = None if args.no_qemu else (args.kernel or os.environ.get("CHRIX_GUEST_TASK_KERNEL"))
    qemu = None if args.no_qemu else shutil.which("qemu-system-x86_64")
    try:
        return run_suite(root, work, kernel, qemu, args.only, args.list)
    finally:
        if not args.keep and not args.work:
            shutil.rmtree(work, ignore_errors=True)
        elif args.keep:
            print(f"kept work dir: {work}")


if __name__ == "__main__":
    raise SystemExit(main())
