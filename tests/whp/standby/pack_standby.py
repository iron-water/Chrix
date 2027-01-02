#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic initramfs packer for the Chrix WHP standby pool prototype.

Standard library only; runs on Windows and Linux.  It packs the static
trusted guest init (native/whp/standby/guest/standby-init.c), the basic static
C probe (guest/task/task-probe.c) and a real POSIX shell (dash + its ldd
closure) into a minimal newc cpio archive.  Nothing else is included: no
project files, no user accounts, no /home, no /etc/passwd, no credentials.

Guest layout (every byte is derived from the inputs):

    /init                       trusted static PID 1 standby agent
    /task/probe                 static C probe (basic C program leases)
    /bin/sh -> ../usr/bin/dash  POSIX shell for real shell task leases
    /usr/bin/dash               real dash binary
    /usr/lib/x86_64-linux-gnu/* dash shared-library closure (libc.so.6)
    /usr/lib64/ld-linux-x86-64.so.2
    /lib -> usr/lib, /lib64 -> usr/lib64
    /dev/{console,null,ttyS0,urandom,zero,port}
    /proc /sys /tmp /work /task /bin /usr ... directories

Usage:
    python pack_standby.py --init <standby-init> --probe <task-probe> \
        --sh <dash> --lib /usr/lib/x86_64-linux-gnu/libc.so.6=<host libc> \
        --lib /usr/lib64/ld-linux-x86-64.so.2=<host ld-linux> \
        --out <standby.cpio.gz> [--manifest <standby.manifest.json>]

The archive is packed twice and compared byte-for-byte; gzip output uses
mtime=0; entries are sorted; timestamps/uids/gids/inodes are fixed.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import stat as statmod
import struct
import sys
from pathlib import Path

NEWC_MAGIC = b"070701"
SHELL_GUEST = "usr/bin/dash"
SHELL_LINK = "bin/sh"
INIT_GUEST = "init"
PROBE_GUEST = "task/probe"

DIRS = {
    "dev": 0o040755,
    "proc": 0o040555,
    "sys": 0o040555,
    "tmp": 0o041777,
    "work": 0o040755,
    "task": 0o040755,
    "bin": 0o040755,
    "usr": 0o040755,
    "usr/bin": 0o040755,
    "usr/lib": 0o040755,
    "usr/lib/x86_64-linux-gnu": 0o040755,
    "usr/lib64": 0o040755,
}
DEVICES = {
    "dev/console": (0o020600, (5, 1)),
    "dev/null": (0o020666, (1, 3)),
    "dev/ttyS0": (0o020600, (4, 64)),
    "dev/urandom": (0o020666, (1, 9)),
    "dev/zero": (0o020666, (1, 5)),
    # Polled COM1 TX used by the standby agent (root-only, like on a real host).
    "dev/port": (0o020600, (1, 4)),
}
SYMLINKS = {SHELL_LINK: "../usr/bin/dash", "lib": "usr/lib", "lib64": "usr/lib64"}

# Forbidden content: the standby guest must not carry project data or accounts.
FORBIDDEN_PARTS = ("home", "root", "etc", "var", "orders", "pricing", "passwd",
                   "group", "shadow", "ssh", "credentials", "credential", "secret",
                   "task/argv", "task/timeout", "task/exec", "chrix-exec")


class PackError(RuntimeError):
    pass


def fail(message: str) -> "NoReturn":
    raise PackError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def check_elf(data: bytes, what: str, *, static_required: bool) -> None:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        fail("%s: not an ELF file" % what)
    if data[4] != 2 or data[5] != 1:
        fail("%s: not a 64-bit little-endian ELF" % what)
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_machine != 62:
        fail("%s: not an x86-64 ELF" % what)
    if e_type not in (2, 3):
        fail("%s: not an executable ELF (e_type=%d)" % (what, e_type))
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phentsize < 56 or e_phnum == 0 or e_phoff + e_phentsize * e_phnum > len(data):
        fail("%s: malformed ELF program headers" % what)
    has_load = False
    for i in range(e_phnum):
        p_type = struct.unpack_from("<I", data, e_phoff + i * e_phentsize)[0]
        if p_type == 3 and static_required:
            fail("%s: dynamic ELF (PT_INTERP); must be static" % what)
        if p_type == 1:
            has_load = True
    if not has_load:
        fail("%s: ELF has no PT_LOAD segment" % what)


def normalize_guest_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        fail("guest path must be absolute: %r" % (path,))
    if path == "/" or path.endswith("/") or "//" in path:
        fail("malformed guest path: %r" % (path,))
    for part in path[1:].split("/"):
        if part in ("", ".", ".."):
            fail("guest path must not contain %r: %r" % (part, path))
    try:
        raw = path.encode("ascii")
    except UnicodeEncodeError as exc:
        raise PackError("guest path must be ASCII: %r" % (path,)) from exc
    if any(b < 0x20 or b == 0x7F for b in raw):
        fail("guest path contains control characters: %r" % (path,))
    return path[1:]


def forbidden(name: str) -> str | None:
    low = name.lower()
    parts = low.split("/")
    for bad in FORBIDDEN_PARTS:
        if "/" in bad:
            if low == bad or low.startswith(bad + "/") or ("/" + bad) in ("/" + low):
                return bad
        elif bad in parts:
            return bad
    if low.startswith("work/") or low == "work":
        # /work itself is allowed as an empty directory, work/<x> is not.
        if low != "work":
            return "work-content"
    return None


def newc_image(entries: list[tuple[str, int, bytes, tuple[int, int]]]) -> bytes:
    out = bytearray()
    ino = 0
    for name, mode, data, rdev in entries:
        ino += 1
        raw = name.encode("ascii") + b"\0"
        fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, rdev[0], rdev[1], len(raw), 0)
        for value in fields:
            if value > 0xFFFFFFFF:
                fail("newc field out of range for %s: %d" % (name, value))
        out += NEWC_MAGIC
        out += b"".join(b"%08x" % value for value in fields)
        out += raw
        out += b"\0" * (-len(out) % 4)
        out += data
        out += b"\0" * (-len(out) % 4)
    ino += 1
    raw = b"TRAILER!!!\0"
    fields = (ino, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(raw), 0)
    out += NEWC_MAGIC
    out += b"".join(b"%08x" % value for value in fields)
    out += raw
    out += b"\0" * (-len(out) % 512)
    return bytes(out)


def verify_cpio(cpio: bytes, required: set[str]) -> list[str]:
    names: list[str] = []
    off = 0
    while True:
        if off + 110 > len(cpio) or cpio[off:off + 6] != NEWC_MAGIC:
            fail("cpio parse failed at offset %d" % off)
        fields = [int(cpio[off + 6 + i * 8: off + 14 + i * 8], 16) for i in range(13)]
        size, name_len = fields[6], fields[11]
        name = cpio[off + 110: off + 110 + name_len - 1].decode("ascii")
        off += 110 + name_len
        off += -off % 4
        if name == "TRAILER!!!":
            break
        off += size
        off += -off % 4
        names.append(name)
        if len(names) > 100000:
            fail("cpio parse ran away")
    if names != sorted(names):
        fail("cpio entries are not sorted")
    missing = sorted(required - set(names))
    if missing:
        fail("cpio is missing required paths: %s" % ", ".join(missing))
    return names


def build_entries(init_bytes: bytes, probe_bytes: bytes, sh_bytes: bytes,
                  libs: dict[str, bytes]) -> list[tuple[str, int, bytes, tuple[int, int]]]:
    check_elf(init_bytes, "standby-init", static_required=True)
    check_elf(probe_bytes, "task-probe", static_required=True)
    check_elf(sh_bytes, "dash", static_required=False)
    normalized: dict[str, bytes] = {}
    for guest, data in libs.items():
        normalized[normalize_guest_path(guest)] = data
    if "usr/lib64/ld-linux-x86-64.so.2" not in normalized:
        fail("the shell closure must include /usr/lib64/ld-linux-x86-64.so.2")
    entries: dict[str, tuple[int, bytes, tuple[int, int]]] = {}
    for name, mode in DIRS.items():
        entries[name] = (mode, b"", (0, 0))
    for name, (mode, rdev) in DEVICES.items():
        entries[name] = (mode, b"", rdev)
    for name, target in SYMLINKS.items():
        entries[name] = (0o120777, target.encode("ascii"), (0, 0))
    entries[INIT_GUEST] = (0o100755, init_bytes, (0, 0))
    entries[PROBE_GUEST] = (0o100755, probe_bytes, (0, 0))
    entries[SHELL_GUEST] = (0o100755, sh_bytes, (0, 0))
    for name, data in sorted(normalized.items()):
        if name in entries:
            fail("duplicate guest path: /%s" % name)
        check_elf(data, "/" + name, static_required=False)
        # The ELF interpreter (/usr/lib64/ld-linux-x86-64.so.2) must stay
        # executable; shared libraries are staged 0755 as on a real rootfs.
        entries[name] = (0o100755, data, (0, 0))
        # make sure every parent directory exists as a directory entry
        parts = name.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            parent = "/".join(parts[:i])
            if parent in entries:
                if not statmod.S_ISDIR(entries[parent][0]):
                    fail("parent is not a directory: /%s" % parent)
            else:
                entries[parent] = (0o040755, b"", (0, 0))

    for name in entries:
        why = forbidden(name)
        if why:
            fail("forbidden entry in standby image: /%s (%s)" % (name, why))

    ordered: list[tuple[str, int, bytes, tuple[int, int]]] = []
    for name in sorted(entries):
        mode, data, rdev = entries[name]
        ordered.append((name, mode, data, rdev))
    return ordered


def required_paths() -> set[str]:
    return {"init", "task/probe", "bin/sh", "usr/bin/dash",
            "usr/lib64/ld-linux-x86-64.so.2", "dev/console", "dev/null",
            "dev/ttyS0", "dev/urandom", "dev/port", "work", "tmp", "proc", "sys"}


def pack(init_bytes: bytes, probe_bytes: bytes, sh_bytes: bytes,
         libs: dict[str, bytes], out_path: Path) -> dict:
    required = required_paths()
    entries = build_entries(init_bytes, probe_bytes, sh_bytes, libs)

    def once():
        cpio = newc_image(entries)
        names = verify_cpio(cpio, required)
        if out_path.name.endswith(".gz"):
            blob = gzip.compress(cpio, compresslevel=9, mtime=0)
        else:
            blob = cpio
        return {
            "entries": len(names),
            "cpioBytes": len(cpio),
            "cpioSha256": sha256_bytes(cpio),
            "bytes": len(blob),
            "sha256": sha256_bytes(blob),
            "names": names,
        }, blob

    info_a, blob_a = once()
    info_b, blob_b = once()
    if info_a != info_b or blob_a != blob_b:
        fail("packing twice produced different archives")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob_a)
    info = dict(info_a)
    info["path"] = str(out_path)
    return info


def parse_lib(spec: str) -> tuple[str, str]:
    guest, sep, host = spec.partition("=")
    if not sep or not guest.startswith("/") or not host:
        fail("--lib expects /guest/path=HOSTPATH, got %r" % (spec,))
    return guest, host


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pack_standby.py", description=__doc__.splitlines()[0])
    parser.add_argument("--init", required=True, help="static standby-init binary")
    parser.add_argument("--probe", required=True, help="static task-probe binary")
    parser.add_argument("--sh", required=True, help="POSIX shell binary staged as /usr/bin/dash")
    parser.add_argument("--lib", action="append", default=[],
                        metavar="/guest/path=HOSTPATH", help="shared library closure file")
    parser.add_argument("--out", required=True, help="output .cpio or .cpio.gz")
    parser.add_argument("--manifest", help="optional JSON manifest output")
    args = parser.parse_args(argv)
    try:
        libs: dict[str, bytes] = {}
        for spec in args.lib:
            guest, host = parse_lib(spec)
            libs[guest] = Path(host).read_bytes()
        image = pack(Path(args.init).read_bytes(), Path(args.probe).read_bytes(),
                     Path(args.sh).read_bytes(), libs, Path(args.out))
    except (PackError, OSError) as exc:
        print("pack_standby: error: %s" % exc, file=sys.stderr)
        return 1

    manifest = {
        "schema": "chrix.whp-standby.image.v1",
        "image": {k: image[k] for k in ("path", "bytes", "sha256", "entries",
                                        "cpioBytes", "cpioSha256")},
        "inputs": {
            "init": {"path": str(Path(args.init).resolve()), "sha256": sha256_file(Path(args.init))},
            "probe": {"path": str(Path(args.probe).resolve()), "sha256": sha256_file(Path(args.probe))},
            "sh": {"path": str(Path(args.sh).resolve()), "sha256": sha256_file(Path(args.sh))},
            "libs": [{"guest": "/" + normalize_guest_path(g), "sha256": sha256_bytes(d)}
                     for g, d in sorted(libs.items())],
        },
        "entries": image["names"],
        "containsProjectOrAccountData": False,
    }
    if args.manifest:
        Path(args.manifest).parent.mkdir(parents=True, exist_ok=True)
        Path(args.manifest).write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    print("pack_standby: wrote %s bytes=%d sha256=%s entries=%d" % (
        args.out, image["bytes"], image["sha256"], image["entries"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
