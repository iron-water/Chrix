#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Cross-build the guest-side host_roundtrip probe (tests/live/host_roundtrip/guest_probe.c).

Runs Zig 0.16.0 inside WSL (Ubuntu-26.04 by default) and writes the statically linked musl
guest binaries to .work/product-v1/g3/probes/ (override with --out):

    probe-arm64   ELF64 AArch64  aarch64-linux-musl
    probe-amd64   ELF64 x86-64   x86_64-linux-musl
    probes.json   sha256 / size / ELF shape / zig version manifest

Only those three files are written. The script never executes the probe and never opens a
network listener on the host: the binaries are Linux ELF files that run only inside the
guest. Guest_probe.c is compiled with -Wall -Wextra -Werror; the build fails on any warning.

Usage:
    python -B -u tests/live/host_roundtrip/build_probe.py [--zig PATH] [--distro NAME]
                                                          [--out DIR] [--source FILE]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shlex
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
DEFAULT_SOURCE = HERE / "guest_probe.c"
DEFAULT_OUT = ROOT / ".work" / "product-v1" / "g3" / "probes"
EXPECTED_ZIG = "0.16.0"
TARGETS = (
    # (output name, arch, zig target triple, ELF e_machine)
    ("probe-arm64", "arm64", "aarch64-linux-musl", 183),  # EM_AARCH64
    ("probe-amd64", "amd64", "x86_64-linux-musl", 62),    # EM_X86_64
)


class BuildError(RuntimeError):
    pass


def need(condition: bool, message: str) -> None:
    if not condition:
        raise BuildError(message)


def text(data: bytes | None) -> str:
    return (data or b"").decode("utf-8", "replace")


def run_wsl_script(distro: str, script: str, timeout: float = 180.0) -> subprocess.CompletedProcess:
    """Run a POSIX sh script in the WSL distro, shipped as base64 so no quoting leaks."""
    payload = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return subprocess.run(
        ["wsl.exe", "-d", distro, "--", "sh", "-c", f"echo {payload} | base64 -d | sh -s"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
    )


def wsl_path(distro: str, path: Path) -> str:
    """Translate a Windows path for WSL: wslpath when available, else the /mnt/<drive> rule."""
    absolute = os.path.abspath(str(path))
    try:
        result = subprocess.run(
            ["wsl.exe", "-d", distro, "--", "wslpath", "-a", absolute],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
        )
        candidate = text(result.stdout).strip().splitlines()
        if result.returncode == 0 and candidate and candidate[0].startswith("/"):
            return candidate[0]
    except (OSError, subprocess.TimeoutExpired):
        pass
    drive, rest = os.path.splitdrive(absolute)
    need(len(drive) == 2 and drive[1] == ":", f"cannot translate path to WSL: {absolute}")
    return f"/mnt/{drive[0].lower()}" + rest.replace("\\", "/")


def find_zig(distro: str, override: str | None) -> str:
    """Locate Zig in WSL and require exactly 0.16.0."""
    prelude = f"PROBE_ZIG={shlex.quote(override)}\n" if override else "PROBE_ZIG=\n"
    script = prelude + (
        "set -u\n"
        "zig=\"\"\n"
        "for candidate in $PROBE_ZIG /opt/zig016/*/zig /opt/zig*/zig /usr/local/bin/zig \"$HOME\"/zig*/zig; do\n"
        "  if [ -n \"$candidate\" ] && [ -x \"$candidate\" ]; then zig=\"$candidate\"; break; fi\n"
        "done\n"
        "if [ -z \"$zig\" ] && command -v zig >/dev/null 2>&1; then zig=$(command -v zig); fi\n"
        "if [ -z \"$zig\" ]; then echo 'NOZIG' >&2; exit 3; fi\n"
        "printf 'ZIG=%s\\n' \"$zig\"\n"
        "\"$zig\" version\n"
    )
    result = run_wsl_script(distro, script, timeout=90)
    need(result.returncode == 0,
         f"could not find zig in WSL {distro} (rc={result.returncode}): {text(result.stderr).strip()}")
    lines = [line.strip() for line in text(result.stdout).splitlines() if line.strip()]
    need(len(lines) >= 2 and lines[0].startswith("ZIG=") and lines[1] == EXPECTED_ZIG,
         f"WSL {distro} zig must be {EXPECTED_ZIG}, got {lines!r}")
    return lines[0][4:]


def elf_shape(blob: bytes) -> dict:
    """Parse the ELF64 header/program headers: verify arch and that nothing needs an interpreter."""
    need(len(blob) >= 64 and blob[:4] == b"\x7fELF", "not an ELF file")
    need(blob[4] == 2 and blob[5] == 1, "expected a 64-bit little-endian ELF")
    e_type = struct.unpack_from("<H", blob, 16)[0]
    e_machine = struct.unpack_from("<H", blob, 18)[0]
    e_phoff = struct.unpack_from("<Q", blob, 32)[0]
    e_phentsize = struct.unpack_from("<H", blob, 54)[0]
    e_phnum = struct.unpack_from("<H", blob, 56)[0]
    need(e_phentsize == 56 and e_phnum > 0, f"unexpected program header table ({e_phentsize}/{e_phnum})")
    loads = 0
    interpreter = False
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        need(offset + 56 <= len(blob), "truncated program header table")
        p_type = struct.unpack_from("<I", blob, offset)[0]
        if p_type == 1:  # PT_LOAD
            loads += 1
        elif p_type == 3:  # PT_INTERP: dynamically linked, not a standalone musl binary
            interpreter = True
    return {"class": 64, "type": e_type, "machine": e_machine, "loads": loads, "interpreter": interpreter}


def build(args: argparse.Namespace) -> int:
    source = Path(args.source).resolve()
    out_dir = Path(args.out).resolve()
    need(source.is_file(), f"source not found: {source}")
    need(os.name == "nt", "build_probe.py expects Windows with WSL (wsl.exe)")
    zig = find_zig(args.distro, args.zig)
    out_dir.mkdir(parents=True, exist_ok=True)
    src_wsl = wsl_path(args.distro, source)
    out_wsl = wsl_path(args.distro, out_dir)
    lines = ["set -eu", f"zig={shlex.quote(zig)}", f"src={shlex.quote(src_wsl)}", f"out={shlex.quote(out_wsl)}"]
    for name, _arch, triple, _machine in TARGETS:
        target = out_dir / name
        if target.exists():
            target.unlink()  # never leave a stale binary behind if the build fails
        lines.append(
            f'"$zig" cc -target {triple} -O2 -s -Wall -Wextra -Werror -o "$out/{name}" "$src"')
    lines.append('echo ZIG_DONE')
    result = run_wsl_script(args.distro, "\n".join(lines) + "\n", timeout=300)
    need(result.returncode == 0,
         f"zig cc failed (rc={result.returncode}):\n{text(result.stdout)[-2000:]}\n{text(result.stderr)[-2000:]}")

    source_sha = hashlib.sha256(source.read_bytes()).hexdigest()
    probes = []
    for name, arch, triple, machine in TARGETS:
        path = out_dir / name
        need(path.is_file(), f"expected output missing: {path}")
        blob = path.read_bytes()
        shape = elf_shape(blob)
        need(shape["machine"] == machine,
             f"{name}: ELF machine {shape['machine']} != {machine} ({triple})")
        need(not shape["interpreter"], f"{name}: binary is dynamically linked (PT_INTERP present)")
        need(shape["loads"] >= 1, f"{name}: no PT_LOAD segments")
        probes.append({
            "name": name, "arch": arch, "target": triple, "file": name,
            "bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest(),
            "elf": {"class": 64, "type": shape["type"], "machine": shape["machine"],
                    "static": True, "loads": shape["loads"]},
        })
        print(f"[probe] {name}: {len(blob)} bytes sha256={probes[-1]['sha256']} target={triple} static=yes", flush=True)

    manifest = {
        "kind": "guest-probe",
        "source": "tests/live/host_roundtrip/guest_probe.c",
        "sourceSha256": source_sha,
        "zigVersion": EXPECTED_ZIG,
        "zigPath": zig,
        "wslDistro": args.distro,
        "createdUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "runOnHost": False,
        "probes": probes,
    }
    manifest_path = out_dir / "probes.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[manifest] {manifest_path}", flush=True)
    print("[note] guest-only ELF binaries; nothing was executed and no host listener was opened", flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--distro", default="Ubuntu-26.04", help="WSL distribution that carries Zig 0.16.0")
    parser.add_argument("--zig", default=None, help="explicit zig executable path inside WSL")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="artifact directory (default .work/product-v1/g3/probes)")
    parser.add_argument("--source", default=str(DEFAULT_SOURCE), help="guest_probe.c to compile")
    args = parser.parse_args(argv)
    try:
        return build(args)
    except BuildError as exc:
        print(f"build_probe: {exc}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired as exc:
        print(f"build_probe: timed out: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
