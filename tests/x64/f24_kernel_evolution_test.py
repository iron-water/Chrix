#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""F2.4 Automated Verification Suite:
x86-64 Virtual Linux Kernel Evolution — Containers + cgroup v2, Kernel Micro-jail
(Landlock ABI v11 FS+TCP+UDP+scope, seccomp-BPF/strict/user_notif, observable eBPF),
and Controlled io_uring (425/426/427 + soft-MMU boundary rejects + disable policy),
verified through A/B dual-slot trial boot and rollback in an isolated CHRIX_HOME.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
PROBE_C = REPO / "tests" / "x64" / "f24_guest_probe.c"


def win_to_wsl(p: pathlib.Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def audit_kernel_pe(kernel_dll: pathlib.Path, config_path: pathlib.Path | None = None) -> dict:
    b = kernel_dll.read_bytes()
    if b[:2] != b"MZ":
        raise AssertionError(f"{kernel_dll}: missing MZ header")
    pe_off = struct.unpack_from("<I", b, 0x3C)[0]
    if b[pe_off : pe_off + 4] != b"PE\0\0":
        raise AssertionError(f"{kernel_dll}: invalid PE signature")
    nsec = struct.unpack_from("<H", b, pe_off + 6)[0]
    opt = struct.unpack_from("<H", b, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt
    wx_sections = []
    machine = None
    sections = []
    for i in range(nsec):
        s = b[sec_off + i * 40 : sec_off + (i + 1) * 40]
        name = s[:8].rstrip(b"\0").decode("ascii", "replace")
        vsz, va, rsz, roff = struct.unpack_from("<IIII", s, 8)
        ch = struct.unpack_from("<I", s, 36)[0]
        is_w = bool(ch & 0x80000000)
        is_x = bool(ch & 0x20000000)
        sections.append({"name": name, "va": hex(va), "vsz": vsz, "w": is_w, "x": is_x})
        if is_w and is_x:
            wx_sections.append(name)
        if va == 0x1000:
            tag = b[roff : roff + 8]
            if tag != b"CHRXG1\x00\x00":
                raise AssertionError(f"missing CHRXG1 descriptor tag: {tag!r}")
            magic, _hook, mach, ver = struct.unpack_from("<QQII", b, roff + 112)
            if magic != 0x334D4D494F435258:
                raise AssertionError(f"unexpected CHRXG1 magic: 0x{magic:x}")
            machine = mach
    if wx_sections:
        raise AssertionError(f"W+X PE sections forbidden: {wx_sections}")
    if machine != 62:
        raise AssertionError(f"expected x86-64 machine=62, got {machine}")
    unk_hits = len(re.findall(rb"unkernel", b, re.IGNORECASE))
    if unk_hits != 0:
        raise AssertionError(f"brand hygiene failure: found {unk_hits} 'unkernel' string(s) in {kernel_dll}")
    banners = [
        m.group(0).decode("ascii", "replace")
        for m in re.finditer(rb"Linux version [^\x00\n]{10,180}", b)
    ]
    cfg_checks = {}
    if config_path and config_path.exists():
        cfg = config_path.read_text(encoding="utf-8", errors="replace")
        if 'CONFIG_DEFAULT_HOSTNAME="NaiLoong"' not in cfg:
            raise AssertionError("kernel.config missing CONFIG_DEFAULT_HOSTNAME=\"NaiLoong\"")
        if not re.search(r'^CONFIG_LSM="[^"]*landlock', cfg, re.M):
            raise AssertionError("kernel.config missing landlock in CONFIG_LSM")
        for req in [
            "CONFIG_CGROUP_PIDS=y",
            "CONFIG_MEMCG=y",
            "CONFIG_CGROUP_SCHED=y",
            "CONFIG_FAIR_GROUP_SCHED=y",
            "CONFIG_CFS_BANDWIDTH=y",
            "CONFIG_OVERLAY_FS=y",
            "CONFIG_FUSE_FS=y",
            "CONFIG_SECCOMP_FILTER=y",
            "CONFIG_SECURITY_LANDLOCK=y",
            "CONFIG_BPF_SYSCALL=y",
            "CONFIG_BPF_UNPRIV_DEFAULT_OFF=y",
            "CONFIG_CGROUP_BPF=y",
            "CONFIG_IO_URING=y",
        ]:
            if req not in cfg.splitlines():
                raise AssertionError(f"kernel.config missing {req}")
        for forb in ["CONFIG_PCI=y", "CONFIG_DRM=y", "CONFIG_SOUND=y", "CONFIG_USB=y", "CONFIG_ACPI=y", "CONFIG_IO_URING_ZCRX=y"]:
            if forb in cfg.splitlines():
                raise AssertionError(f"forbidden driver/feature enabled in kernel.config: {forb}")
        cfg_checks["verified"] = True
    return {
        "bytes": len(b),
        "sections": len(sections),
        "wxSections": len(wx_sections),
        "machine": machine,
        "unkernelHits": unk_hits,
        "banner": banners[0] if banners else "",
        "config": cfg_checks,
    }


def compile_probe(out_bin: pathlib.Path) -> pathlib.Path:
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    if out_bin.exists() and out_bin.stat().st_mtime >= PROBE_C.stat().st_mtime:
        return out_bin
    cmd = [
        "wsl.exe", "-d", "Ubuntu-26.04", "--", "bash", "-lc",
        f"gcc -O2 -Wall -Wextra -static '{win_to_wsl(PROBE_C)}' -o '{win_to_wsl(out_bin)}'",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"failed compiling probe:\n{r.stdout}\n{r.stderr}")
    return out_bin


def run_chrix(chrix_exe: pathlib.Path, env: dict, args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(chrix_exe), *args],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def wait_guest_ready(chrix_exe: pathlib.Path, env: dict, name: str, proc: subprocess.Popen, timeout_s: int = 60) -> str:
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"guest {name} exited early rc={proc.returncode}")
        r = run_chrix(chrix_exe, env, ["exec", name, "uname -a", "--timeout", "15"], timeout=25)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
        last_err = (r.stderr or r.stdout).strip()
        time.sleep(0.5)
    raise RuntimeError(f"guest {name} did not become ready within {timeout_s}s: {last_err}")


def guest_exec(chrix_exe: pathlib.Path, env: dict, name: str, script: str, timeout: int = 90) -> str:
    r = run_chrix(chrix_exe, env, ["exec", name, script, "--timeout", str(timeout)], timeout=timeout + 20)
    if r.returncode != 0:
        raise AssertionError(
            f"guest command failed (rc={r.returncode}):\nCMD: {script}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        )
    return r.stdout.strip()


def stop_guest(chrix_exe: pathlib.Path, env: dict, name: str, proc: subprocess.Popen) -> None:
    try:
        run_chrix(chrix_exe, env, ["stop", name], timeout=30)
    except Exception:
        pass
    try:
        proc.wait(timeout=25)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", default=str(REPO / ".work" / "f24-work" / "rt"))
    ap.add_argument("--assets", default=str(REPO / ".work" / "f12-assets" / "manifest.json"))
    ap.add_argument("--candidate-kernel", default=str(REPO / ".work" / "f24-work" / "kernel-containers" / "chrix-kernel.dll"))
    ap.add_argument("--candidate-config", default=str(REPO / ".work" / "f24-work" / "kernel-containers" / "kernel.config"))
    ap.add_argument("--nouring-kernel", default=str(REPO / ".work" / "f24-work" / "kernel-containers-nouring" / "chrix-kernel.dll"))
    ap.add_argument("--cpus", type=int, default=2)
    ap.add_argument("--ram", type=int, default=768)
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    rt = pathlib.Path(args.runtime).resolve()
    chrix_exe = rt / "chrix.exe"
    assets = pathlib.Path(args.assets).resolve()
    cand_kernel = pathlib.Path(args.candidate_kernel).resolve()
    cand_config = pathlib.Path(args.candidate_config).resolve()
    nouring_kernel = pathlib.Path(args.nouring_kernel).resolve()

    if not chrix_exe.exists():
        raise FileNotFoundError(f"missing {chrix_exe}")
    if not assets.exists():
        raise FileNotFoundError(f"missing {assets}")
    if not cand_kernel.exists():
        raise FileNotFoundError(f"missing {cand_kernel}")

    report: dict = {"ok": False, "phases": {}}

    print("[1/7] Auditing candidate x64 kernel PE & kernel.config...")
    report["phases"]["pe_audit"] = audit_kernel_pe(cand_kernel, cand_config if cand_config.exists() else None)
    print("  PASS:", json.dumps(report["phases"]["pe_audit"]))

    probe_bin = compile_probe(REPO / ".work" / "f24-work" / "f24_guest_probe")
    print(f"  Compiled static probe: {probe_bin} ({probe_bin.stat().st_size} bytes)")

    work_home = pathlib.Path(tempfile.mkdtemp(prefix="f24-home-", dir=str(REPO / ".work" / "f24-work")))
    env = os.environ.copy()
    env["CHRIX_HOME"] = str(work_home)
    env["CHRIX_RUNTIME"] = str(rt / "worker")
    env["CHRIX_ASSETS"] = str(assets)
    env["CHRIX_NO_WARM_POOL"] = "1"

    env_name = "f24trial"
    vm_proc: subprocess.Popen | None = None
    try:
        print("[2/7] Creating isolated x64 environment & running A/B dual-slot trial swap + rollback...")
        r = run_chrix(chrix_exe, env, ["create", env_name, "restricted", "--arch", "amd64", "--offline", "--cpus", str(args.cpus), "--ram", str(args.ram)])
        if r.returncode != 0:
            raise RuntimeError(f"create failed: {r.stderr}\n{r.stdout}")

        # 2a. Negative A/B rollback: deliberately broken kernel PE MUST fail & roll back to slot a
        bad_pe = work_home / "broken-kernel.dll"
        bad_pe.write_bytes(b"NOT_A_VALID_PE_KERNEL" * 256)
        r_bad = run_chrix(
            chrix_exe, env,
            ["kernel", "swap", env_name, str(bad_pe), "--cpus", str(args.cpus), "--mode", "jit", "--timeout", "25", "--label", "f24-bad-pe"],
            timeout=60,
        )
        if r_bad.returncode == 0:
            raise AssertionError("broken kernel PE unexpectedly passed kernel swap!")
        st_after_bad = json.loads(run_chrix(chrix_exe, env, ["kernel", "status", env_name]).stdout)
        if st_after_bad.get("activeSlot") != "a" or st_after_bad.get("pendingSlot") is not None:
            raise AssertionError(f"rollback state invalid after bad PE: {st_after_bad}")
        print(f"  PASS bad-PE auto-rollback: activeSlot={st_after_bad['activeSlot']} reason={st_after_bad.get('lastRollbackReason')}")

        # 2b. Positive A/B swap with F2.4 trial kernel -> commits slot b
        r_swap = run_chrix(
            chrix_exe, env,
            [
                "kernel", "swap", env_name, str(cand_kernel),
                "--cpus", str(args.cpus), "--mode", "jit",
                "--verify-cmd", "uname -s -n -r -m && nproc",
                "--timeout", "60", "--label", "f24-containers-trial",
            ],
            timeout=120,
        )
        if r_swap.returncode != 0:
            raise AssertionError(f"F2.4 kernel swap failed:\n{r_swap.stdout}\n{r_swap.stderr}")
        swap_json = json.loads(r_swap.stdout)
        if not swap_json.get("swapped") or not swap_json.get("committed"):
            raise AssertionError(f"unexpected swap result: {swap_json}")
        report["phases"]["ab_swap"] = {
            "badPeRolledBack": True,
            "swappedSlot": swap_json["commit"]["activeSlot"],
            "verifyOutput": swap_json.get("verifyOutput"),
            "trialSec": swap_json.get("trialSec"),
        }
        print(f"  PASS A/B swap committed slot={swap_json['commit']['activeSlot']} verify={swap_json.get('verifyOutput')!r}")

        # Boot committed F2.4 trial kernel for full functional matrix
        print("[3/7] Booting committed F2.4 trial kernel & uploading guest probe...")
        log_out = open(work_home / "vm-main.log", "wb")
        vm_proc = subprocess.Popen(
            [str(chrix_exe), "start", env_name, "jit", "--init", "chrix", "--cpus", str(args.cpus), "--ram", str(args.ram)],
            env=env,
            stdin=subprocess.PIPE,
            stdout=log_out,
            stderr=subprocess.STDOUT,
        )
        uname_out = wait_guest_ready(chrix_exe, env, env_name, vm_proc, timeout_s=60)
        print("  Guest ready:", uname_out)

        # Verify hostname & brand hygiene inside live guest
        hygiene = guest_exec(
            chrix_exe, env, env_name,
            "hn=$(uname -n); m=$(uname -m); v=$(cat /proc/version); "
            "echo \"HOST=$hn ARCH=$m\"; "
            "[ \"$hn\" = \"NaiLoong\" ] || exit 11; "
            "[ \"$m\" = \"x86_64\" ] || exit 12; "
            "echo \"$v\" | grep -qi unkernel && exit 13 || true; "
            "echo PASS_HYGIENE"
        )
        assert "PASS_HYGIENE" in hygiene, hygiene
        report["phases"]["guest_hygiene"] = hygiene

        r_up = run_chrix(chrix_exe, env, ["upload", env_name, str(probe_bin), "/usr/local/bin/f24-probe"], timeout=60)
        if r_up.returncode != 0:
            raise RuntimeError(f"upload probe failed: {r_up.stderr}\n{r_up.stdout}")
        guest_exec(chrix_exe, env, env_name, "chmod 0755 /usr/local/bin/f24-probe")

        print("[4/7] Verifying x86-64 containers, namespaces, overlayfs, veth netns, and cgroup v2 limits...")
        cg_out = guest_exec(
            chrix_exe, env, env_name,
            r"""set -eu
mkdir -p /sys/fs/cgroup
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
CTRL=$(cat /sys/fs/cgroup/cgroup.controllers)
echo "CONTROLLERS=$CTRL"
echo "$CTRL" | grep -qw cpu
echo "$CTRL" | grep -qw memory
echo "$CTRL" | grep -qw pids
echo "+cpu +memory +pids" > /sys/fs/cgroup/cgroup.subtree_control

mkdir -p /sys/fs/cgroup/f24_pids
echo 3 > /sys/fs/cgroup/f24_pids/pids.max
python3 -c '
import errno, os, time
open("/sys/fs/cgroup/f24_pids/cgroup.procs", "w").write(str(os.getpid()))
kids, eagain = [], False
for _ in range(6):
    try: pid = os.fork()
    except OSError as e:
        if e.errno == errno.EAGAIN: eagain = True; break
        raise
    if pid == 0: time.sleep(2); os._exit(0)
    kids.append(pid)
for c in kids:
    try: os.kill(c, 9)
    except OSError: pass
for c in kids: os.waitpid(c, 0)
print(f"PIDS_SPAWNED={len(kids)} PIDS_EAGAIN={int(eagain)}")
assert eagain and len(kids) == 2
'
PIDS_MAX_EVT=$(awk '$1=="max"{print $2}' /sys/fs/cgroup/f24_pids/pids.events)
echo "PIDS_EVENTS_MAX=$PIDS_MAX_EVT"
[ "${PIDS_MAX_EVT:-0}" -ge 1 ]
rmdir /sys/fs/cgroup/f24_pids

mkdir -p /sys/fs/cgroup/f24_mem
echo 16777216 > /sys/fs/cgroup/f24_mem/memory.max
set +e
python3 -c '
import os
open("/sys/fs/cgroup/f24_mem/cgroup.procs", "w").write(str(os.getpid()))
bufs = [bytearray(1024 * 1024) for _ in range(64)]
'
MEM_RC=$?
set -e
OOM_KILL=$(awk '$1=="oom_kill"{print $2}' /sys/fs/cgroup/f24_mem/memory.events)
echo "MEM_RC=$MEM_RC OOM_KILL=$OOM_KILL"
[ "$MEM_RC" -ne 0 ] && [ "${OOM_KILL:-0}" -ge 1 ]
rmdir /sys/fs/cgroup/f24_mem

mkdir -p /sys/fs/cgroup/f24_cpu
echo "20000 100000" > /sys/fs/cgroup/f24_cpu/cpu.max
python3 -c '
import os, time
open("/sys/fs/cgroup/f24_cpu/cgroup.procs", "w").write(str(os.getpid()))
t0 = time.monotonic(); x = 0
while time.monotonic() - t0 < 0.7:
    for i in range(20000): x = (x + i) & 0xffffffff
'
NR_THR=$(awk '$1=="nr_throttled"{print $2}' /sys/fs/cgroup/f24_cpu/cpu.stat)
THR_US=$(awk '$1=="throttled_usec"{print $2}' /sys/fs/cgroup/f24_cpu/cpu.stat)
echo "CPU_NR_THROTTLED=$NR_THR CPU_THROTTLED_USEC=$THR_US"
[ "${NR_THR:-0}" -ge 1 ] && [ "${THR_US:-0}" -gt 0 ]
rmdir /sys/fs/cgroup/f24_cpu
echo PASS_CGROUPV2
""",
            timeout=90,
        )
        assert "PASS_CGROUPV2" in cg_out, cg_out

        ns_out = guest_exec(
            chrix_exe, env, env_name,
            r"""set -eu
UNPRIV=$(su -s /bin/sh mio -c 'unshare -Ur -m -p -u -i -n --fork sh -c "hostname f24box; echo uid=\$(id -u) pid=\$\$ host=\$(hostname)"')
echo "UNPRIV_NS=$UNPRIV"
echo "$UNPRIV" | grep -q "uid=0 pid=1 host=f24box"

rm -rf /run/f24-oci
mkdir -p /run/f24-oci/lower /run/f24-oci/upper /run/f24-oci/work /run/f24-oci/merged
echo base-ok > /run/f24-oci/lower/base.txt
echo del-me > /run/f24-oci/lower/old.txt
mount -t overlay overlay -o lowerdir=/run/f24-oci/lower,upperdir=/run/f24-oci/upper,workdir=/run/f24-oci/work /run/f24-oci/merged
[ "$(cat /run/f24-oci/merged/base.txt)" = "base-ok" ]
echo upper-ok > /run/f24-oci/merged/new.txt
rm /run/f24-oci/merged/old.txt
[ ! -e /run/f24-oci/merged/old.txt ] && [ -e /run/f24-oci/lower/old.txt ]
umount /run/f24-oci/merged
rm -rf /run/f24-oci

ip netns delete f24ns 2>/dev/null || true
ip netns add f24ns
ip link add veth-f24a type veth peer name veth-f24b
ip link set veth-f24b netns f24ns
ip addr add 10.204.0.1/24 dev veth-f24a
ip link set veth-f24a up
ip netns exec f24ns ip link set lo up
ip netns exec f24ns ip addr add 10.204.0.2/24 dev veth-f24b
ip netns exec f24ns ip link set veth-f24b up
python3 -c '
import socket, subprocess
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.settimeout(5)
srv.bind(("10.204.0.1", 49123))
p = subprocess.Popen(["ip", "netns", "exec", "f24ns", "python3", "-c",
    "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b\"VETH_OK\",(\"10.204.0.1\",49123))"])
data, addr = srv.recvfrom(64)
p.wait(timeout=5); srv.close()
assert data == b"VETH_OK" and addr[0] == "10.204.0.2", (data, addr)
print(f"VETH_NETNS_UDP={data.decode()} from={addr[0]}")
'
ip netns delete f24ns
/usr/local/bin/f24-probe unshare-neg
echo PASS_CONTAINERS
""",
            timeout=90,
        )
        assert "PASS_CONTAINERS" in ns_out, ns_out
        cg_out = cg_out + "\n" + ns_out
        report["phases"]["containers_cgroupv2"] = cg_out
        print("  PASS containers + cgroup v2:\n   ", "\n    ".join(cg_out.splitlines()))

        print("[5/7] Verifying kernel micro-jail (unprivileged Landlock FS+TCP+UDP+scope, seccomp-BPF/strict/unotify, eBPF)...")
        ll_out = guest_exec(chrix_exe, env, env_name, "su -s /bin/sh mio -c '/usr/local/bin/f24-probe landlock'")
        sc_out = guest_exec(chrix_exe, env, env_name, "su -s /bin/sh mio -c '/usr/local/bin/f24-probe seccomp'")
        bpf_u = guest_exec(chrix_exe, env, env_name, "cat /proc/sys/kernel/unprivileged_bpf_disabled && su -s /bin/sh mio -c '/usr/local/bin/f24-probe bpf-unpriv'")
        bpf_r = guest_exec(chrix_exe, env, env_name, "/usr/local/bin/f24-probe bpf-root")
        assert "PASS landlock" in ll_out and "PASS seccomp" in sc_out and "PASS bpf-unpriv" in bpf_u and "PASS bpf-root" in bpf_r
        report["phases"]["microjail"] = {
            "landlock": ll_out,
            "seccomp": sc_out,
            "bpf_unpriv": bpf_u,
            "bpf_root": bpf_r,
        }
        print("  ", ll_out)
        print("  ", sc_out)
        print("  ", bpf_u.replace("\n", " | "))
        print("  ", bpf_r)

        print("[6/7] Verifying controlled io_uring (ring I/O, O_* translation, boundary rejects, runtime sysctl disable)...")
        ur_root = guest_exec(chrix_exe, env, env_name, "/usr/local/bin/f24-probe iouring")
        ur_unpriv = guest_exec(chrix_exe, env, env_name, "su -s /bin/sh mio -c '/usr/local/bin/f24-probe iouring'")
        # Runtime sysctl switch: 1 disables unprivileged only; 2 disables all
        ur_ctl1 = guest_exec(
            chrix_exe, env, env_name,
            "echo 1 > /proc/sys/kernel/io_uring_disabled && "
            "su -s /bin/sh mio -c '/usr/local/bin/f24-probe iouring-disabled' && "
            "/usr/local/bin/f24-probe iouring"
        )
        ur_ctl2 = guest_exec(
            chrix_exe, env, env_name,
            "echo 2 > /proc/sys/kernel/io_uring_disabled && "
            "/usr/local/bin/f24-probe iouring-disabled && "
            "su -s /bin/sh mio -c '/usr/local/bin/f24-probe iouring-disabled'"
        )
        assert "PASS iouring" in ur_root and "PASS iouring" in ur_unpriv
        assert "PASS iouring-disabled" in ur_ctl1 and "PASS iouring " in ur_ctl1
        assert ur_ctl2.count("PASS iouring-disabled") == 2
        report["phases"]["io_uring_runtime"] = {
            "root": ur_root,
            "unpriv": ur_unpriv,
            "sysctl_1": ur_ctl1,
            "sysctl_2": ur_ctl2,
        }
        print("  ", ur_root)
        print("  ", "sysctl=1 unpriv denied + root ok; sysctl=2 all denied")

        stop_guest(chrix_exe, env, env_name, vm_proc)
        vm_proc = None
        log_out.close()

        print("[7/7] Verifying boot-time chrix.io_uring=off switch & compile-time CHRIX_IO_URING=0 (-ENOSYS)...")
        # Stage same kernel with chrix.io_uring=off on cmdline (slot flips b -> a trial)
        r_st = run_chrix(
            chrix_exe, env,
            ["kernel", "stage", env_name, str(cand_kernel), "--label", "f24-iouring-off", "--cpus", str(args.cpus), "--cmdline", "chrix.io_uring=off"],
        )
        if r_st.returncode != 0:
            raise RuntimeError(f"stage chrix.io_uring=off failed: {r_st.stderr}\n{r_st.stdout}")
        log_off = open(work_home / "vm-iouring-off.log", "wb")
        vm_proc = subprocess.Popen(
            [str(chrix_exe), "start", env_name, "jit", "--init", "chrix", "--cpus", str(args.cpus), "--ram", str(args.ram)],
            env=env,
            stdin=subprocess.PIPE,
            stdout=log_off,
            stderr=subprocess.STDOUT,
        )
        wait_guest_ready(chrix_exe, env, env_name, vm_proc, timeout_s=60)
        off_out = guest_exec(
            chrix_exe, env, env_name,
            "val=$(cat /proc/sys/kernel/io_uring_disabled); echo \"SYSCTL=$val\"; [ \"$val\" = \"2\" ] && /usr/local/bin/f24-probe iouring-disabled"
        )
        assert "SYSCTL=2" in off_out and "PASS iouring-disabled" in off_out, off_out
        stop_guest(chrix_exe, env, env_name, vm_proc)
        vm_proc = None
        log_off.close()
        # Roll back unconfirmed trial slot so slot b remains active
        r_rb = run_chrix(chrix_exe, env, ["kernel", "rollback", env_name, "--reason", "end of chrix.io_uring=off trial"])
        if r_rb.returncode != 0:
            raise RuntimeError(f"rollback failed: {r_rb.stderr}")

        # Optional compile-time CHRIX_IO_URING=0 kernel verification (returns -ENOSYS)
        nouring_res = None
        if nouring_kernel.exists():
            audit_nu = audit_kernel_pe(nouring_kernel)
            r_nu = run_chrix(
                chrix_exe, env,
                ["kernel", "stage", env_name, str(nouring_kernel), "--label", "f24-nouring", "--cpus", str(args.cpus)],
            )
            if r_nu.returncode != 0:
                raise RuntimeError(f"stage nouring failed: {r_nu.stderr}")
            log_nu = open(work_home / "vm-nouring.log", "wb")
            vm_proc = subprocess.Popen(
                [str(chrix_exe), "start", env_name, "jit", "--init", "chrix", "--cpus", str(args.cpus), "--ram", str(args.ram)],
                env=env,
                stdin=subprocess.PIPE,
                stdout=log_nu,
                stderr=subprocess.STDOUT,
            )
            wait_guest_ready(chrix_exe, env, env_name, vm_proc, timeout_s=60)
            nu_out = guest_exec(
                chrix_exe, env, env_name,
                "python3 -c 'import ctypes, errno; libc=ctypes.CDLL(\"libc.so.6\", use_errno=True); "
                "buf=ctypes.create_string_buffer(120); rc=libc.syscall(425, 16, buf); e=ctypes.get_errno(); "
                "print(f\"rc={rc} errno={e}\"); assert rc == -1 and e == errno.ENOSYS; print(\"PASS_NOURING_ENOSYS\")'"
            )
            assert "PASS_NOURING_ENOSYS" in nu_out, nu_out
            stop_guest(chrix_exe, env, env_name, vm_proc)
            vm_proc = None
            log_nu.close()
            run_chrix(chrix_exe, env, ["kernel", "rollback", env_name, "--reason", "end of CHRIX_IO_URING=0 trial"])
            nouring_res = {"pe": audit_nu, "guest": nu_out}
            print("  PASS compile-time CHRIX_IO_URING=0 -> -ENOSYS")

        report["phases"]["io_uring_disable_switches"] = {
            "cmdline_off": off_out,
            "compile_time_off": nouring_res,
        }
        report["ok"] = True
        print("\n=== ALL F2.4 VERIFICATION GATES PASSED ===")
        out_json = REPO / ".work" / "f24-work" / "f24-report.json"
        out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Report written to {out_json}")
        return 0
    finally:
        if vm_proc is not None:
            stop_guest(chrix_exe, env, env_name, vm_proc)
        if not args.keep:
            shutil.rmtree(work_home, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
