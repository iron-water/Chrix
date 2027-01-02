#!/usr/bin/env python3
"""Build a minimal busybox initramfs (newc cpio) for whp-linux smoke tests.

Usage:
  python tests/whp/linux/make_initramfs.py --busybox <path> --out <initramfs.cpio>
                                           [--init-script <file>] [--extra name=hostpath ...]
"""
import argparse
import os
import stat
import sys

DEFAULT_INIT = """#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mkdir -p /dev/pts /dev/shm /tmp
echo "CHRIS-INIT: userspace up"
echo "CHRIS-MARKER: uname=$(uname -a)"
echo "CHRIS-MARKER: cmdline=$(cat /proc/cmdline)"
if [ -r /proc/cpuinfo ]; then echo "CHRIS-MARKER: cpus=$(grep -c ^processor /proc/cpuinfo)"; fi
if [ -d /sys/firmware/acpi/tables ]; then
    echo "CHRIS-MARKER: acpi_tables=$(ls /sys/firmware/acpi/tables | tr '\\n' ' ')"
fi
if [ -r /proc/sys/kernel/random/boot_id ]; then echo "CHRIS-MARKER: boot_id=$(cat /proc/sys/kernel/random/boot_id)"; fi
if [ -r /proc/kallsyms ]; then
    sym=$(awk '$1 <= "ffffffff812bfe26" { s=$0 } END { print s }' /proc/kallsyms)
    echo "CHRIS-MARKER: sym_812bfe26=$sym"
fi
if [ -d /sys/bus/platform/drivers/vmgenid ]; then echo "CHRIS-MARKER: vmgenid=$(ls /sys/bus/platform/drivers/vmgenid | tr '\\n' ' ')"; fi
if [ -r /proc/interrupts ]; then echo "CHRIS-MARKER: interrupts=[$(grep -E 'IO-APIC|timer|local' /proc/interrupts | tr '\\n' ';')]"; fi
dmesg | grep -i -E 'vmgenid|smpboot|Brought up|ACPI: MADT|ACPI: FACP' | head -30
echo "CHRIS-READY: initramfs complete"
sync
poweroff -f
echo "CHRIS-POWEROFF-FAILED"
sleep 2
reboot -f
"""

SYMLINKS = [
    "sh", "ash", "mount", "umount", "cat", "echo", "ls", "dmesg", "grep", "tr", "head",
    "sleep", "poweroff", "reboot", "halt", "uname", "mkdir", "sync", "devmem", "dd", "hexdump",
]


def pad4(data: bytes) -> bytes:
    r = len(data) % 4
    return data + (b"\0" * ((4 - r) % 4))


class Cpio:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.ino = 1

    def add(self, name: str, mode: int, data: bytes = b"") -> None:
        nb = name.encode() + b"\0"
        fields = [self.ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0]
        self.ino += 1
        hdr = b"070701" + b"".join(f"{f:08x}".encode() for f in fields)
        assert len(hdr) == 110
        namepad = (4 - ((len(hdr) + len(nb)) % 4)) % 4
        self.buf += hdr + nb + (b"\0" * namepad) + pad4(data)

    def dir(self, name: str) -> None:
        self.add(name, stat.S_IFDIR | 0o755)

    def file(self, name: str, data: bytes, mode: int = 0o644) -> None:
        self.add(name, stat.S_IFREG | mode, data)

    def symlink(self, name: str, target: str) -> None:
        self.add(name, stat.S_IFLNK | 0o777, target.encode())

    def finish(self) -> bytes:
        self.add("TRAILER!!!", 0, b"")
        return bytes(self.buf)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--busybox", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--init-script")
    ap.add_argument("--extra", action="append", default=[], help="name=hostpath")
    args = ap.parse_args()

    with open(args.busybox, "rb") as f:
        busybox = f.read()
    if args.init_script:
        with open(args.init_script, "r", encoding="utf-8") as f:
            init_text = f.read()
    else:
        init_text = DEFAULT_INIT

    c = Cpio()
    for d in ["", "bin", "proc", "sys", "dev", "tmp", "root", "etc"]:
        c.dir(d)
    c.file("bin/busybox", busybox, 0o755)
    for s in SYMLINKS:
        c.symlink(f"bin/{s}", "busybox")
    c.file("init", init_text.encode(), 0o755)
    c.file("etc/hostname", b"whp-linux\n")
    for spec in args.extra:
        if "=" not in spec:
            continue
        name, host = spec.split("=", 1)
        with open(host, "rb") as f:
            c.file(name.lstrip("/"), f.read(), 0o644)
    data = c.finish()
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "wb") as f:
        f.write(data)
    print(f"wrote {args.out} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
