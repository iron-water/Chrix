#!/usr/bin/env python3
"""Smoke tests for the standalone WHP Linux VMM (native/whp/linux).

Expects the test assets under tests/whp/linux/.work by default:
  assets/bzImage            (any x86_64 Linux bzImage with 8250 console + ACPI + SMP)
  assets/busybox            (static busybox)
  initramfs.cpio            (built by make_initramfs.py, default init)
  initramfs-input.cpio      (init reads one line from the serial console)
  initramfs-timeout.cpio    (init sleeps without powering off)
  tools/whp-linux.exe       (built by native/whp/linux/build.ps1 -Out <dir>)

Usage: python tests/whp/linux/smoke_test.py [--work <dir>]
"""
import argparse
import os
import subprocess
import sys
import threading
import time

CMDLINE = "console=ttyS0 earlycon=uart,io,0x3F8,115200 rdinit=/init panic=-1 nokaslr"


def base_args(exe, work, initrd, cpus, timeout_ms, debug=1):
    return [
        exe, "--kernel", os.path.join(work, "assets", "bzImage"),
        "--initrd", os.path.join(work, initrd),
        "--cmdline", CMDLINE, "--memory-mib", "512", "--cpus", str(cpus),
        "--timeout-ms", str(timeout_ms), "--debug", str(debug),
    ]


def run_capture(args, timeout=40):
    t0 = time.time()
    p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"), time.time() - t0


def test_boot(exe, work, cpus):
    rc, out, err, dt = run_capture(base_args(exe, work, "initramfs.cpio", cpus, 20000))
    ok = rc == 0 and "CHRIS-READY: initramfs complete" in out and "reboot: Power down" in out
    if cpus > 1:
        ok = ok and f"Total of {cpus} processors activated" in out and f"CHRIS-MARKER: cpus={cpus}" in out
    else:
        ok = ok and "Linux version" in out and "CHRIS-MARKER: cpus=1" in out
    ok = ok and "vmgenid=" in out and "VMGENCTR:00" in out
    print(f"[{'PASS' if ok else 'FAIL'}] boot cpus={cpus} exit={rc} {dt:.2f}s out={len(out)}B")
    if not ok:
        print("--- stderr tail ---")
        print("\n".join(err.splitlines()[-8:]))
        print("--- stdout tail ---")
        print("\n".join(out.splitlines()[-15:]))
    return ok


def test_timeout(exe, work):
    rc, out, err, dt = run_capture(base_args(exe, work, "initramfs-timeout.cpio", 1, 2500))
    ok = rc == 2 and "timeout after 2500 ms" in err and dt < 12 and "CHRIS-SLEEP" in out
    print(f"[{'PASS' if ok else 'FAIL'}] timeout exit={rc} {dt:.2f}s")
    if not ok:
        print(err[-800:])
    return ok


def test_serial_input(exe, work):
    args = base_args(exe, work, "initramfs-input.cpio", 1, 10000)
    p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL)
    buf = bytearray()
    sent = False
    done = threading.Event()

    def reader():
        nonlocal sent
        while True:
            ch = p.stdout.read(1)
            if not ch:
                break
            buf.extend(ch)
            if not sent and b"CHRIS-INPUT: waiting" in buf:
                sent = True
                try:
                    p.stdin.write(b"ping-from-stdin\n")
                    p.stdin.flush()
                except OSError:
                    pass
            if b"Power down" in buf:
                break
        done.set()

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    try:
        p.wait(timeout=20)
    except subprocess.TimeoutExpired:
        p.kill()
    done.wait(timeout=3)
    out = bytes(buf).decode("utf-8", "replace")
    ok = p.returncode == 0 and "CHRIS-INPUT-GOT: [ping-from-stdin]" in out
    print(f"[{'PASS' if ok else 'FAIL'}] serial-input exit={p.returncode} sent={sent}")
    return ok


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.path.join(here, ".work"))
    args = ap.parse_args()
    work = os.path.abspath(args.work)
    exe = os.path.join(work, "tools", "whp-linux.exe")
    if not os.path.exists(exe):
        print(f"missing {exe}; build with: native/whp/linux/build.ps1 -Out {os.path.join(work, 'tools')}")
        return 2
    results = [
        test_boot(exe, work, 1),
        test_boot(exe, work, 2),
        test_timeout(exe, work),
        test_serial_input(exe, work),
    ]
    print("ALL PASS" if all(results) else "SOME FAILED")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
