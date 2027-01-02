#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Self-contained newc initramfs packer for the Chrix guest task agent.

Builds a deterministic, dependency-free initramfs (no cpio binary needed;
Python 3 standard library only, runs on Windows and Linux) containing:

  /init              the static C17 PID 1 agent (guest/task/task-init.c)
  /task/argv         NUL separated task argv, trailing NUL, absolute program
  /task/timeout      optional ASCII decimal timeout in seconds
  /task/vsock_port   optional ASCII decimal vsock mirror port
  /task/probe        optional static test probe (--probe)
  /dev/console /dev/null /dev/ttyS0   character devices for PID 1 stdio
  /proc /sys /tmp /task              directories

Usage:
  pack.py --agent PATH --out PATH [--probe PATH] [--exec HOST=GUEST]...
          [--file HOST=GUEST[:MODE]]... [--timeout SEC] [--vsock-port PORT]
          [--no-elf-check] -- PROGRAM [ARGS...]

The task argv starts after the first standalone `--`; PROGRAM must be an
absolute guest path.  Every packed ELF is verified to be a static x86-64
executable (no PT_INTERP) so a dynamic binary cannot fail silently in the
initramfs.  Output bytes are a pure function of the inputs: timestamps, uid,
gid, inode order and alignment are fixed.
"""
from __future__ import annotations

import argparse
import hashlib
import stat
import struct
import sys
from pathlib import Path

NEWC_MAGIC = b"070701"
ARGV_MAX_BYTES = 1 << 20
ARGV_MAX_COUNT = 4096
TIMEOUT_MAX = 2592000  # 30 days, matches task-init.c
DIRS = {
    "dev": 0o040755,
    "proc": 0o040555,
    "sys": 0o040555,
    "tmp": 0o041777,
    "task": 0o040755,
}
CHARS = {
    "dev/console": (0o020600, (5, 1)),
    "dev/null": (0o020666, (1, 3)),
    "dev/ttyS0": (0o020600, (4, 64)),
}
RESERVED = set(DIRS) | set(CHARS) | {"init", "task/argv", "task/timeout", "task/vsock_port"}


class PackError(ValueError):
    pass


def encode_argv(argv: list[bytes]) -> bytes:
    """Encode the task argv as NUL separated bytes with a trailing NUL."""
    if not argv:
        raise PackError("task argv is empty; give PROGRAM after --")
    if len(argv) > ARGV_MAX_COUNT:
        raise PackError(f"task argv has {len(argv)} entries (limit {ARGV_MAX_COUNT})")
    if not argv[0].startswith(b"/"):
        raise PackError(f"task program must be an absolute path: {argv[0]!r}")
    total = 0
    for item in argv:
        if b"\0" in item:
            raise PackError("task argv must not contain NUL bytes")
        total += len(item) + 1
    if total > ARGV_MAX_BYTES:
        raise PackError(f"task argv is {total} bytes (limit {ARGV_MAX_BYTES})")
    return b"\0".join(argv) + b"\0"


def normalize_guest_path(path: str) -> str:
    """Validate a guest path and return the cpio name (no leading slash)."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise PackError(f"guest path must be absolute: {path!r}")
    if path == "/" or path.endswith("/") or "//" in path:
        raise PackError(f"malformed guest path: {path!r}")
    for part in path[1:].split("/"):
        if part in ("", ".", ".."):
            raise PackError(f"guest path must not contain {part!r}: {path!r}")
    try:
        raw = path.encode("ascii")
    except UnicodeEncodeError as exc:
        raise PackError(f"guest path must be ASCII: {path!r}") from exc
    if any(b < 0x20 or b == 0x7F for b in raw):
        raise PackError(f"guest path contains control characters: {path!r}")
    if len(raw) + 1 > 255:
        raise PackError(f"guest path is too long: {path!r}")
    return path[1:]


def elf_check(data: bytes, what: str) -> None:
    """Reject anything that is not a static x86-64 ELF executable."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise PackError(f"{what}: not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise PackError(f"{what}: not a 64-bit little-endian ELF")
    e_type = struct.unpack_from("<H", data, 16)[0]
    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize = struct.unpack_from("<H", data, 54)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    if e_machine != 62:
        raise PackError(f"{what}: not an x86-64 ELF (e_machine={e_machine})")
    if e_type not in (2, 3):
        raise PackError(f"{what}: not an executable ELF (e_type={e_type})")
    if e_phentsize < 56 or e_phnum == 0 or e_phoff + e_phentsize * e_phnum > len(data):
        raise PackError(f"{what}: malformed ELF program headers")
    has_load = False
    for i in range(e_phnum):
        p_type = struct.unpack_from("<I", data, e_phoff + i * e_phentsize)[0]
        if p_type == 3:
            raise PackError(f"{what}: dynamic ELF (has PT_INTERP); build a static binary")
        if p_type == 1:
            has_load = True
    if not has_load:
        raise PackError(f"{what}: ELF has no PT_LOAD segment")


def _check_u32(value: int, what: str) -> int:
    if not 0 <= value <= 0xFFFFFFFF:
        raise PackError(f"{what} out of range: {value}")
    return value


def newc_image(entries: list[tuple[str, int, bytes, tuple[int, int]]]) -> bytes:
    """Serialize (name, mode, data, rdev) entries as a newc cpio archive."""
    out = bytearray()
    ino = 0
    for name, mode, data, rdev in entries:
        ino = _check_u32(ino + 1, "inode")
        raw = name.encode("ascii") + b"\0"
        fields = (
            ino, mode, 0, 0, 1, 0, _check_u32(len(data), f"{name} size"),
            0, 0, rdev[0], rdev[1], len(raw), 0,
        )
        out += NEWC_MAGIC
        out += b"".join(f"{v:08x}".encode("ascii") for v in fields)
        out += raw
        out += b"\0" * (-len(out) % 4)
        out += data
        out += b"\0" * (-len(out) % 4)
    ino += 1
    raw = b"TRAILER!!!\0"
    fields = (ino, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(raw), 0)
    out += NEWC_MAGIC
    out += b"".join(f"{v:08x}".encode("ascii") for v in fields)
    out += raw
    out += b"\0" * (-len(out) % 512)
    return bytes(out)


def build_initramfs(
    *,
    agent: bytes,
    argv: list[bytes],
    probe: bytes | None = None,
    timeout: int | None = None,
    vsock_port: int | None = None,
    files: list[tuple[str, bytes, int]] | None = None,
    check_elf: bool = True,
) -> bytes:
    """Return the initramfs image bytes.  Pure function of the arguments."""
    argv_bytes = encode_argv(argv)
    if timeout is not None and not 0 <= timeout <= TIMEOUT_MAX:
        raise PackError(f"timeout must be 0..{TIMEOUT_MAX} seconds, got {timeout}")
    if vsock_port is not None and not 1 <= vsock_port <= 0xFFFFFFFF:
        raise PackError(f"vsock port must be 1..4294967295, got {vsock_port}")
    if check_elf:
        elf_check(agent, "agent")
        if probe is not None:
            elf_check(probe, "probe")

    names: dict[str, tuple[int, bytes, tuple[int, int]]] = {}
    for name, mode in DIRS.items():
        names[name] = (mode, b"", (0, 0))
    for name, (mode, rdev) in CHARS.items():
        names[name] = (mode, b"", rdev)
    names["init"] = (0o100755, agent, (0, 0))
    names["task/argv"] = (0o100644, argv_bytes, (0, 0))
    if probe is not None:
        names["task/probe"] = (0o100755, probe, (0, 0))
    if timeout is not None:
        names["task/timeout"] = (0o100644, str(timeout).encode("ascii"), (0, 0))
    if vsock_port is not None:
        names["task/vsock_port"] = (0o100644, str(vsock_port).encode("ascii"), (0, 0))
    def ensure_parents(name: str) -> None:
        parts = name.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            parent = "/".join(parts[:i])
            if parent in names:
                if not stat.S_ISDIR(names[parent][0]):
                    raise PackError(f"guest path parent is not a directory: /{parent}")
                continue
            names[parent] = (0o040755, b"", (0, 0))

    for guest, data, mode in files or []:
        name = normalize_guest_path(guest)
        if name in RESERVED or name in DIRS or name in CHARS:
            raise PackError(f"guest path collides with a reserved entry: {guest!r}")
        if name in names:
            raise PackError(f"duplicate guest path: {guest!r}")
        if not 0 <= mode <= 0o777:
            raise PackError(f"file mode must be 0..0777 octal: {guest!r}")
        ensure_parents(name)
        names[name] = (0o100000 | mode, data, (0, 0))

    ordered: list[tuple[str, int, bytes, tuple[int, int]]] = []
    for name in sorted(names):
        mode, data, rdev = names[name]
        ordered.append((name, mode, data, rdev))
    return newc_image(ordered)


def _read(path: str, what: str) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise PackError(f"{what}: cannot read {path}: {exc}") from exc


def _parse_exec(spec: str) -> tuple[str, str]:
    host, sep, guest = spec.partition("=")
    if not sep or not host or not guest:
        raise PackError(f"--exec expects HOST=GUEST, got {spec!r}")
    return host, guest


def _parse_file(spec: str) -> tuple[str, str, int]:
    host, sep, rest = spec.partition("=")
    if not sep or not host or not rest:
        raise PackError(f"--file expects HOST=GUEST[:MODE], got {spec!r}")
    guest, colon, mode_text = rest.rpartition(":")
    if colon:
        try:
            mode = int(mode_text, 8)
        except ValueError as exc:
            raise PackError(f"--file mode is not octal: {spec!r}") from exc
        if not 0 <= mode <= 0o777:
            raise PackError(f"--file mode out of range: {spec!r}")
    else:
        guest, mode = rest, 0o644
    return host, guest, mode


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if "--" in raw:
        cut = raw.index("--")
        opts, task_argv = raw[:cut], raw[cut + 1:]
    else:
        opts, task_argv = raw, []

    parser = argparse.ArgumentParser(
        prog="pack.py", description="Pack a deterministic Chrix guest task initramfs (newc).")
    parser.add_argument("--agent", required=True, help="static x86-64 PID 1 agent (task-init)")
    parser.add_argument("--out", required=True, help="output initramfs path")
    parser.add_argument("--probe", help="static test probe placed at /task/probe")
    parser.add_argument("--exec", dest="execs", action="append", default=[], metavar="HOST=GUEST",
                        help="inject an executable (mode 0755) at an absolute guest path")
    parser.add_argument("--file", dest="files", action="append", default=[], metavar="HOST=GUEST[:MODE]",
                        help="inject a regular file (default mode 0644)")
    parser.add_argument("--timeout", type=int, help="task timeout in seconds (0 = no timeout)")
    parser.add_argument("--vsock-port", type=int, help="optional vsock mirror port (host CID 2)")
    parser.add_argument("--no-elf-check", action="store_true", help="skip static x86-64 ELF checks")
    args = parser.parse_args(opts)

    try:
        if not task_argv:
            raise PackError("missing task argv; pass `-- PROGRAM [ARGS...]`")
        argv_bytes = [s.encode("utf-8", "surrogateescape") for s in task_argv]
        agent = _read(args.agent, "agent")
        probe = _read(args.probe, "probe") if args.probe else None
        files: list[tuple[str, bytes, int]] = []
        for spec in args.execs:
            host, guest = _parse_exec(spec)
            data = _read(host, "--exec")
            if not args.no_elf_check:
                elf_check(data, f"--exec {guest}")
            files.append((guest, data, 0o755))
        for spec in args.files:
            host, guest, mode = _parse_file(spec)
            files.append((guest, _read(host, "--file"), mode))
        image = build_initramfs(
            agent=agent, argv=argv_bytes, probe=probe, timeout=args.timeout,
            vsock_port=args.vsock_port, files=files, check_elf=not args.no_elf_check)
    except PackError as exc:
        print(f"pack.py: error: {exc}", file=sys.stderr)
        return 1

    out = Path(args.out)
    try:
        if out.parent and not out.parent.exists():
            out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(image)
    except OSError as exc:
        print(f"pack.py: error: cannot write {out}: {exc}", file=sys.stderr)
        return 1
    digest = hashlib.sha256(image).hexdigest()
    print(f"pack.py: wrote {out} bytes={len(image)} sha256={digest} "
          f"argv0={task_argv[0]} timeout={args.timeout if args.timeout is not None else 'default'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
