#!/usr/bin/env python3
"""Minimal real-WHP smoke for the --devices attachment (tests/whp/attached).

Builds, inside an independent output directory (default .work/attached-smoke):

  <out>/linux/whp-linux.exe      native/whp/linux + native/whp/devices
  <out>/guest/attached_probe     static guest probe (WSL gcc)
  <out>/guest-task/task-*        guest/task PID 1 agent + probe (WSL gcc)
  <out>/attached.cpio            initramfs: task-init + attached_probe + vsock modules
  <out>/logs/*.out|err           raw serial / diagnostics of every run

Scenarios (WHP on this machine, Ubuntu 7.0.0-56 bzImage 2 vCPU capable):

  devices-1cpu   --devices  : probe all (sysfs, /dev/mem mmio, /dev/vda
                              block roundtrip, eth0 offline loopback,
                              AF_VSOCK echo 5555 + sink 5556) + stats line
  devices-2cpu   --devices  : same probe on 2 vCPUs (SMP path stays healthy)
  default-off    no --devices: probe off (no virtio devices, no cmdline tokens)
                              and no stats line / no virtio_mmio.device cmdline

Usage:
  python tests/whp/attached/smoke.py --assets .work/whp-assets
  python tests/whp/attached/smoke.py --exe <whp-linux.exe> --guest-task <guest/task>
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def run(cmd, **kw):
    print("+", " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, **kw)


def wsl_path(win_path: Path) -> str:
    p = subprocess.run(["wsl", "-e", "wslpath", "-u", str(win_path)],
                       capture_output=True, text=True, check=True)
    return p.stdout.strip()


def find_vsock_modules(assets: Path):
    roots = sorted(assets.glob("drivers/rootfs/usr/lib/modules/*/kernel/net/vmw_vsock"))
    names = ["vsock.ko.zst", "vmw_vsock_virtio_transport_common.ko.zst",
             "vmw_vsock_virtio_transport.ko.zst"]
    for root in roots:
        files = [root / n for n in names]
        if all(f.is_file() for f in files):
            return files
    return None


def decompress_modules(out: Path, modules):
    """Decompress .ko.zst to <out>/modules/<name>.ko via WSL python3 compression.zstd.

    The guest probe prefers plain .ko; when decompression is unavailable the
    .ko.zst files are packed and loaded by the kernel with
    MODULE_INIT_COMPRESSED_FILE (CONFIG_MODULE_DECOMPRESS=y).
    """
    if not modules:
        return []
    mod_dir = out / "modules"
    mod_dir.mkdir(parents=True, exist_ok=True)
    pairs = []
    for f in modules:
        name = f.name[:-4] if f.name.endswith(".ko.zst") else f.name
        pairs.append((f, mod_dir / name))
    script = (
        "import sys\n"
        "from compression import zstd\n"
        "a = sys.argv[1:]\n"
        "for i in range(0, len(a), 2):\n"
        "    open(a[i + 1], 'wb').write(zstd.decompress(open(a[i], 'rb').read()))\n"
    )
    args = ["wsl", "-e", "python3", "-c", script]
    for src, dst in pairs:
        args += [wsl_path(src), wsl_path(dst)]
    r = run(args)
    if r.returncode == 0 and all(dst.is_file() for _, dst in pairs):
        return [dst for _, dst in pairs]
    print("WSL python3 compression.zstd unavailable; packing .ko.zst as-is")
    return list(modules)


def build_whp_linux(out: Path):
    exe = out / "linux" / "whp-linux.exe"
    r = run(["pwsh", "-NoProfile", "-File", str(REPO / "native/whp/linux/build.ps1"),
             "-Out", str(out / "linux")], cwd=str(REPO))
    if r.returncode != 0 or not exe.is_file():
        raise SystemExit("building whp-linux.exe failed")
    return exe


def build_guest_probe(out: Path):
    probe = out / "guest" / "attached_probe"
    probe.parent.mkdir(parents=True, exist_ok=True)
    wprobe = wsl_path(probe)
    wsrc = wsl_path(HERE / "guest" / "attached_probe.c")
    r = run(["wsl", "-e", "sh", "-lc",
             f"mkdir -p '{os.path.dirname(wprobe)}' && gcc -static -O2 -Wall -o '{wprobe}' '{wsrc}'"])
    if r.returncode != 0 or not probe.is_file():
        raise SystemExit("building guest attached_probe failed")
    return probe


def build_guest_task(out: Path, guest_task: Path):
    gdir = out / "guest-task"
    gdir.mkdir(parents=True, exist_ok=True)
    wtask = wsl_path(guest_task)
    wout = wsl_path(gdir)
    r = run(["wsl", "-e", "bash", "-lc",
             f"cd '{wtask}' && bash build.sh --no-pack --out '{wout}'"])
    if r.returncode != 0:
        raise SystemExit("building guest/task agent failed")
    init = gdir / "task-init"
    probe = gdir / "task-probe"
    if not init.is_file() or not probe.is_file():
        raise SystemExit("guest/task outputs missing")
    return init, probe


def pack_initramfs(out: Path, guest_task: Path, init: Path, probe: Path, guest_probe: Path,
                   modules, mode: str) -> Path:
    cpio = out / f"attached-{mode}.cpio"
    cmd = [sys.executable, str(guest_task / "pack.py"), "--agent", str(init), "--probe", str(probe),
           "--file", f"{guest_probe}=/task/attached_probe:0755"]
    if modules:
        for f in modules:
            cmd += ["--file", f"{f}=/modules/{f.name}"]
    cmd += ["--timeout", "90", "--out", str(cpio), "--", "/task/attached_probe", mode]
    r = run(cmd, cwd=str(REPO))
    if r.returncode != 0 or not cpio.is_file():
        raise SystemExit("packing initramfs failed")
    return cpio


def run_vm(exe: Path, kernel: Path, cpio: Path, cpus: int, devices: bool, timeout_ms: int,
           log_base: Path):
    cmd = [str(exe), "--kernel", str(kernel), "--initrd", str(cpio),
           "--cmdline", "console=ttyS0 earlycon=uart,io,0x3f8 nokaslr panic=1 rdinit=/init",
           "--memory-mib", "512", "--cpus", str(cpus), "--timeout-ms", str(timeout_ms),
           "--debug", "1", "--no-stdin"]
    if devices:
        cmd.append("--devices")
    t0 = time.monotonic()
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=timeout_ms / 1000 + 30)
    dt = time.monotonic() - t0
    out = p.stdout.decode("utf-8", "replace")
    err = p.stderr.decode("utf-8", "replace")
    log_base.with_suffix(".out").write_text(out, encoding="utf-8")
    log_base.with_suffix(".err").write_text(err, encoding="utf-8")
    return p.returncode, out, err, dt


def parse_stats(err: str):
    for line in err.splitlines():
        if "devices: attached=" in line:
            kv = {}
            for tok in line.split("devices: ", 1)[1].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    kv[k] = v
            return kv
    return None


def parse_result(out: str):
    passed = failed = None
    for line in out.splitlines():
        m = re.match(r"ATTACHED_RESULT passed=(\d+) failed=(\d+)", line.strip())
        if m:
            passed, failed = int(m.group(1)), int(m.group(2))
    return passed, failed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(REPO / ".work/attached-smoke"))
    ap.add_argument("--assets", default=os.environ.get("CHRIX_WHP_ASSETS",
                                                        str(REPO / ".work/whp-assets")))
    ap.add_argument("--guest-task", default=str(REPO / "guest/task"))
    ap.add_argument("--exe", default="", help="reuse a built whp-linux.exe instead of building")
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--timeout-ms", type=int, default=90000)
    args = ap.parse_args()

    out = Path(args.out).resolve()
    assets = Path(args.assets).resolve()
    guest_task = Path(args.guest_task).resolve()
    kernel = assets / "bzImage"
    logs = out / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    if not kernel.is_file():
        raise SystemExit(f"missing kernel image: {kernel} (pass --assets)")
    if not (guest_task / "pack.py").is_file() or not (guest_task / "build.sh").is_file():
        raise SystemExit(f"missing guest/task sources: {guest_task} (pass --guest-task)")

    exe = Path(args.exe).resolve() if args.exe else out / "linux" / "whp-linux.exe"
    if not args.skip_build and not args.exe:
        exe = build_whp_linux(out)
    if not exe.is_file():
        raise SystemExit(f"missing whp-linux.exe: {exe}")

    guest_probe = build_guest_probe(out)
    init, probe = build_guest_task(out, guest_task)
    modules = find_vsock_modules(assets)
    print("vsock modules:", ", ".join(m.name for m in modules) if modules else "NOT FOUND")
    modules = decompress_modules(out, modules)
    print("packing modules:", ", ".join(m.name for m in modules) if modules else "none")
    cpio = pack_initramfs(out, guest_task, init, probe, guest_probe, modules, "all")
    cpio_off = pack_initramfs(out, guest_task, init, probe, guest_probe, modules, "off")

    results = []

    def check(name, ok, detail):
        results.append((name, ok, detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    # --- scenario 1: --devices, 1 vCPU --------------------------------------
    rc, so, se, dt = run_vm(exe, kernel, cpio, 1, True, args.timeout_ms, logs / "devices-1cpu")
    st = parse_stats(se)
    passed, failed = parse_result(so)
    probe_ok = (failed == 0 and passed is not None and passed >= 10)

    def has_ok(text, prefix):
        return any(line.startswith("ATTACHED ok " + prefix) for line in text.splitlines())

    guest_ok = (has_ok(so, "sysfs virtio=") and has_ok(so, "block sector1")
                and has_ok(so, "net loopback") and has_ok(so, "vsock echo")
                and has_ok(so, "vsock sink") and has_ok(so, "mmio "))
    check("devices-1cpu run", rc == 0 and "CHRIX_READY" in so,
          f"rc={rc} {dt:.1f}s ready={'CHRIX_READY' in so}")
    check("devices-1cpu guest probe", probe_ok and guest_ok, f"passed={passed} failed={failed}")
    for line in so.splitlines():
        if line.startswith("ATTACHED "):
            print("   ", line)
    if st is None:
        check("devices-1cpu stats", False, "no devices stats line on stderr")
    else:
        def n(k):
            return int(st.get(k, "0"))
        ok = (n("attached") == 3 and n("block") == 1 and n("vsock") == 1 and n("net") == 1
              and n("block_bytes") == 16 * 1024 * 1024 and n("mmio_rejected") == 0
              and n("mmio_reads") > 0 and n("irq_asserts") > 0 and n("dma_writes") > 0
              and n("blk_reads") >= 4 and n("blk_writes") >= 1 and n("blk_flushes") >= 1
              and n("net_tx_frames") >= 1 and n("net_rx_frames") >= 1
              and n("net_loopback_accepted") >= 1 and n("net_loopback_delivered") >= 1
              and n("vsock_echo_connects") >= 1 and n("vsock_echo_packets") >= 1
              and n("vsock_echo_bytes") >= 11 and n("vsock_echo_failures") == 0
              and n("vsock_sink_connects") >= 1 and n("vsock_sink_packets") >= 1
              and n("vsock_sink_bytes") >= 12)
        keys = ["attached", "block_bytes", "mmio_reads", "mmio_writes", "irq_asserts", "irq_deasserts",
                "dma_writes", "blk_reads", "blk_writes", "blk_flushes", "net_tx_frames",
                "net_rx_frames", "net_loopback_accepted", "net_loopback_delivered",
                "vsock_echo_packets", "vsock_echo_bytes", "vsock_sink_packets", "vsock_sink_bytes"]
        check("devices-1cpu stats", ok, " ".join(f"{k}={st.get(k, '?')}" for k in keys))

    # --- scenario 2: --devices, 2 vCPUs (SMP path) --------------------------
    rc, so, se, dt = run_vm(exe, kernel, cpio, 2, True, args.timeout_ms, logs / "devices-2cpu")
    st2 = parse_stats(se)
    p2, f2 = parse_result(so)
    cpu2 = "ATTACHED info cpu=2" in so
    # With 2 vCPUs the kernel console line can interleave inside CHRIX_READY, so
    # the SMP run is judged by the guest probe result and its exit marker.
    check("devices-2cpu run", rc == 0 and "CHRIX_EXIT=0" in so and cpu2,
          f"rc={rc} {dt:.1f}s cpu2={cpu2}")
    check("devices-2cpu guest probe", f2 == 0 and p2 is not None and p2 >= 10,
          f"passed={p2} failed={f2}")
    if st2 is not None:
        def n2(k):
            return int(st2.get(k, "0"))
        check("devices-2cpu stats",
              n2("attached") == 3 and n2("mmio_rejected") == 0 and n2("blk_reads") >= 4
              and n2("blk_writes") >= 1 and n2("net_tx_frames") >= 1 and n2("net_rx_frames") >= 1
              and n2("vsock_echo_packets") >= 1 and n2("vsock_sink_packets") >= 1,
              f"attached={st2.get('attached')} mmio_reads={st2.get('mmio_reads')} "
              f"blk_reads={st2.get('blk_reads')} net_tx={st2.get('net_tx_frames')} "
              f"vsock_echo={st2.get('vsock_echo_packets')}")
    else:
        check("devices-2cpu stats", False, "no devices stats line on stderr")

    # --- scenario 3: default off --------------------------------------------
    rc, so, se, dt = run_vm(exe, kernel, cpio_off, 1, False, args.timeout_ms, logs / "default-off")
    p3, f3 = parse_result(so)
    check("default-off run", rc == 0 and "CHRIX_READY" in so, f"rc={rc} {dt:.1f}s")
    check("default-off guest probe", f3 == 0 and p3 == 4, f"passed={p3} failed={f3}")
    check("default-off no device stats", "devices:" not in se, "stats line absent")
    check("default-off cmdline clean",
          "virtio_mmio.device=" not in se and "Registering device virtio-mmio" not in so,
          "no virtio_mmio.device token, no virtio-mmio registration")

    failed_n = sum(1 for _, ok, _ in results if not ok)
    print(f"\nattached smoke: {len(results) - failed_n}/{len(results)} passed; logs in {logs}")
    return 0 if failed_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
