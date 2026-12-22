#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Add the optional P7 hook RVA to the existing reserved PE descriptor area."""
from pathlib import Path
import struct
import subprocess
import sys


def stamp(elf, dll):
    p = Path(dll)
    b = bytearray(p.read_bytes())
    desc = b"CHRXG1\0\0"
    if b.count(desc) != 1:
        raise ValueError("P7 ambiguous kernel descriptor")
    at = b.index(desc) + 192  # P8 ARM64 owns offset 160 through 175; leave a reserved gap.
    if b[at:at + 24] != bytes(24):
        raise ValueError("P7 descriptor slots already in use")
    syms = {}
    for line in subprocess.check_output(["llvm-nm", "--defined-only", "-P", elf], text=True).splitlines():
        cols = line.split()
        if len(cols) >= 3 and cols[0] in ("chrix_event_hook", "chrix_image_start", "chrix_control_allowed"):
            syms[cols[0]] = int(cols[2], 16)
    rva = syms["chrix_event_hook"] - syms["chrix_image_start"] + 65536
    if not 65536 <= rva <= 0xffffffff or rva % 8:
        raise ValueError("P7 hook is not an aligned kernel data RVA")
    if "chrix_control_allowed" not in syms:
        raise ValueError("P7 trusted EXE1 control gate is missing from the linked kernel")
    struct.pack_into("<8sQ8s", b, at, b"CHRXEVP1", rva, b"CHRXACT1")
    p.write_bytes(b)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: event-stamp.py G3_ELF KERNEL_DLL")
    stamp(*sys.argv[1:])
