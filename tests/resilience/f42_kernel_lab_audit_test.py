#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""F4.2 Automated Verification Suite: AI Autonomous Kernel Lab & Isolated ELF/Image Audit Sandbox.

SECURITY BOUNDARY: Pending full O1 independent security review sign-off, all malformed image and
faulting ELF samples in this suite are locally generated artificial test fixtures.

Covers:
1. Kernel Lab Positive: controlled config tweak (`CONFIG_SCHEDSTATS=y`) + real WSL PE rebuild ->
   strict CHRXG1/W^X/brand PE verification -> bounded A/B trial boot with `--observe` and
   `--verify-cmd` -> commit to slot `b` and live `/proc/schedstat` confirmation.
2. Kernel Lab Negative & Auto-Rollback:
   - Forbidden config (`CONFIG_PCI=y`, `CONFIG_DEFAULT_HOSTNAME="bad"`, `CONFIG_MODULES=y`) &
     forbidden patch (`chrix_platform.c`, `../`, `"unkernel"`) blocked pre-flight.
   - Mutated W+X PE, `"unkernel"` brand violation, and corrupt `CHRXG1` PE blocked pre-flight with
     diagnostic bundle preserved and active slot untouched.
   - Failing `--verify-cmd` assertion AND bad `rdinit=` boot failure trigger automatic rollback to
     healthy active slot with full diagnostic bundles (`summary.json`, `console.log`, `stderr.log`).
   - MCP `guest_kernel` (`status`, `verify`, `diagnostics`, `rollback`, unscoped denied, unbound=1).
3. Isolated Offline Audit Sandbox (`chrix audit elf` & `chrix audit image`, MCP `guest_audit`, SDKs):
   - Clean static ELF -> ordered syscall sequence (`uname`/`getpid`/`write`/`exit_group`), zero net,
     read-only share enforcement, AppContainer `capabilities=0`, ephemeral cleanup.
   - Faulting ELFs: `SIGSEGV` (NULL write fault at `0x0`), `SIGILL` (`ud2` `0f0b` trap captured),
     infinite loop (both guest soft-timeout with trace flush AND raw Windows Job hard-kill!).
   - Disk Images: valid ext4 read-only loop mount + enumeration, artificially corrupted ext4 &
     corrupted squashfs caught safely inside offline Linux kernel with `dmesg` diagnostics,
     zero host image mutation, zero pollution of healthy environment/active kernel slot.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python"))


def sha256_file(p: Path) -> str:
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
    r = subprocess.run(
        [str(cli), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def mcp_roundtrip(cli: Path, env: dict, target_env: str | None, requests: list[dict]) -> dict[int, dict]:
    args = [str(cli), "mcp"] + ([target_env] if target_env else [])
    payload = "".join(json.dumps({"jsonrpc": "2.0", **req}) + "\n" for req in requests)
    r = subprocess.run(
        args,
        env=env,
        input=payload,
        capture_output=True,
        text=True,
        timeout=120,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if r.returncode != 0:
        raise RuntimeError(f"chrix mcp failed rc={r.returncode}\nSTDERR:\n{r.stderr}")
    return {m["id"]: m for m in (json.loads(line) for line in r.stdout.splitlines() if line.strip()) if "id" in m}


def build_artificial_fixtures(work_dir: Path) -> dict[str, Path]:
    """Compile local static x86-64 ELF probes & build artificial ext4/squashfs images in WSL."""
    work_dir.mkdir(parents=True, exist_ok=True)
    wsl_dir = win_to_wsl(work_dir)
    script = f"""set -euo pipefail
d='{wsl_dir}'
mkdir -p "$d"

cat > "$d/clean_probe.c" <<'EOF'
#include <fcntl.h>
#include <stdio.h>
#include <sys/utsname.h>
#include <unistd.h>
int main(int argc, char **argv) {{
    struct utsname u;
    uname(&u);
    char host[64] = {{0}};
    int fd = open("/etc/hostname", O_RDONLY);
    if (fd >= 0) {{ ssize_t n = read(fd, host, sizeof(host) - 1); if (n > 0) host[n] = 0; close(fd); }}
    printf("F42-CLEAN-ELF-OK pid=%d sys=%s mach=%s arg=%s\\n", (int)getpid(), u.sysname, u.machine, argc > 1 ? argv[1] : "none");
    return 0;
}}
EOF

cat > "$d/sigsegv_probe.c" <<'EOF'
#include <unistd.h>
int main(void) {{
    const char msg[] = "F42-ABOUT-TO-SEGV\\n";
    if (write(1, msg, sizeof(msg) - 1) < 0) return 1;
    volatile int *p = (volatile int *)0;
    *p = 0x42;
    return 0;
}}
EOF

cat > "$d/sigill_probe.c" <<'EOF'
#include <unistd.h>
int main(void) {{
    const char msg[] = "F42-ABOUT-TO-UD2\\n";
    if (write(1, msg, sizeof(msg) - 1) < 0) return 1;
    __asm__ volatile("ud2");
    return 0;
}}
EOF

cat > "$d/infloop_probe.c" <<'EOF'
#include <unistd.h>
int main(void) {{
    const char msg[] = "F42-INFLOOP-START\\n";
    if (write(1, msg, sizeof(msg) - 1) < 0) return 1;
    volatile unsigned long x = 0;
    for (;;) {{ x++; __asm__ volatile("" : "+r"(x) :: "memory"); }}
    return 0;
}}
EOF

for name in clean_probe sigsegv_probe sigill_probe infloop_probe; do
    gcc -static -O1 -Wall -Werror "$d/$name.c" -o "$d/$name.elf"
done

mkdir -p "$d/ext4_src/sub"
printf 'F42-VALID-EXT4-FILE\\n' > "$d/ext4_src/hello.txt"
printf 'NESTED-OK\\n' > "$d/ext4_src/sub/nested.txt"
rm -f "$d/valid_min.ext4"
truncate -s 2M "$d/valid_min.ext4"
mke2fs -q -t ext4 -d "$d/ext4_src" -L f42-audit-ro "$d/valid_min.ext4"
"""
    r = subprocess.run(["wsl.exe", "--", "bash", "-s"], input=script.replace("\r\n", "\n").encode("utf-8"), capture_output=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"WSL fixture build failed:\nSTDOUT:\n{r.stdout.decode(errors='replace')}\nSTDERR:\n{r.stderr.decode(errors='replace')}")

    valid_ext4 = work_dir / "valid_min.ext4"
    # Construct artificially corrupted ext4: keep ext4 magic 0xEF53, corrupt block size & inode count & group desc
    corrupt_ext4 = work_dir / "corrupt_ext4.img"
    raw = bytearray(valid_ext4.read_bytes())
    struct.pack_into("<I", raw, 1024 + 0, 0)         # s_inodes_count = 0 (invalid)
    struct.pack_into("<I", raw, 1024 + 24, 99)       # s_log_block_size = 99 (invalid)
    for off in range(2048, 4096):
        raw[off] ^= 0xA5
    corrupt_ext4.write_bytes(raw)

    # Construct artificially corrupted squashfs: valid 'hsqs' magic + bogus metadata
    corrupt_sq = work_dir / "corrupt_squashfs.img"
    sq = bytearray(65536)
    sq[0:4] = b"hsqs"
    struct.pack_into("<IIII", sq, 4, 0xFFFFFFFF, 0x12345678, 999999, 0xDEADBEEF)
    struct.pack_into("<H", sq, 28, 4)  # major=4
    corrupt_sq.write_bytes(sq)

    return {
        "clean_elf": work_dir / "clean_probe.elf",
        "sigsegv_elf": work_dir / "sigsegv_probe.elf",
        "sigill_elf": work_dir / "sigill_probe.elf",
        "infloop_elf": work_dir / "infloop_probe.elf",
        "valid_ext4": valid_ext4,
        "corrupt_ext4": corrupt_ext4,
        "corrupt_squashfs": corrupt_sq,
    }


def make_wx_mutated_pe(src_kernel: Path, dst_kernel: Path) -> None:
    b = bytearray(src_kernel.read_bytes())
    pe_off = struct.unpack_from("<I", b, 0x3C)[0]
    opt_sz = struct.unpack_from("<H", b, pe_off + 20)[0]
    sec0 = pe_off + 24 + opt_sz
    ch = struct.unpack_from("<I", b, sec0 + 36)[0]
    struct.pack_into("<I", b, sec0 + 36, ch | 0x80000000 | 0x20000000)
    dst_kernel.write_bytes(b)


def make_brand_mutated_pe(src_kernel: Path, dst_kernel: Path) -> None:
    b = bytearray(src_kernel.read_bytes())
    idx = b.find(b"Linux version ")
    assert idx > 0
    b[idx : idx + 8] = b"unkernel"
    dst_kernel.write_bytes(b)


def make_bad_chrxg1_pe(src_kernel: Path, dst_kernel: Path) -> None:
    b = bytearray(src_kernel.read_bytes())
    idx = b.find(b"CHRXG1\x00\x00")
    assert idx > 0
    b[idx : idx + 6] = b"BADHDR"
    dst_kernel.write_bytes(b)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, required=True)
    ap.add_argument("--assets", type=Path, required=True)
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args()

    rt = args.runtime.resolve()
    cli = rt / "chrix.exe"
    worker = rt / "worker"
    assets = args.assets.resolve()
    base_kernel = rt / "x64" / "chrix-kernel.dll"
    assert cli.is_file() and base_kernel.is_file() and assets.is_file()

    report: dict = {"o1GateStatus": "pending-o1-signoff-local-trusted-samples-only"}

    with tempfile.TemporaryDirectory(prefix="chrix-f42-") as tmp:
        td = Path(tmp)
        home = td / "home"
        fixtures = build_artificial_fixtures(td / "fixtures")
        env = {
            **os.environ,
            "CHRIX_HOME": str(home),
            "CHRIX_RUNTIME": str(worker),
            "CHRIX_ASSETS": str(assets),
            "CHRIX_REPO": str(ROOT),
        }

        # =====================================================================
        # PART 1: AI Autonomous Kernel Lab (Positive + Negative + Auto-Rollback)
        # =====================================================================
        run_cli(cli, env, "create", "labenv", "restricted", "--arch", "amd64", "--offline", "--ram", "256", "--cpus", "2")
        st0 = json.loads(run_cli(cli, env, "kernel", "status", "labenv").stdout)
        assert st0["activeSlot"] == "a" and st0["pendingSlot"] is None

        # 1a. Verify baseline kernel PE passes strict CHRXG1/W^X/brand gate
        ver_base = json.loads(run_cli(cli, env, "kernel", "verify", str(base_kernel), "--arch", "amd64").stdout)
        assert ver_base["Ok"] is True and ver_base["WxSections"] == 0 and ver_base["BrandUnkernelHits"] == 0 and ver_base["Machine"] == 62
        print(f"PASS kernel verify baseline: sections={ver_base['Sections']}, W+X=0, unkernelHits=0, sha256={ver_base['Sha256'][:12]}")

        # 1b. Pre-flight config & patch boundary rejections (zero WSL calls, zero slot mutation)
        for bad_cfg in ["CONFIG_PCI=y", 'CONFIG_DEFAULT_HOSTNAME="evil"', "CONFIG_MODULES=y", "CONFIG_VIRTIO_BLK=n"]:
            r_bad_cfg = run_cli(cli, env, "kernel", "rebuild", "--config", bad_cfg, check=False, timeout=30)
            assert r_bad_cfg.returncode != 0, f"forbidden config {bad_cfg} was not rejected!"

        bad_patch_prot = td / "bad-protected.patch"
        bad_patch_prot.write_text(
            "--- a/arch/wasm/kernel/chrix_platform.c\n"
            "+++ b/arch/wasm/kernel/chrix_platform.c\n"
            "@@ -1,1 +1,2 @@\n"
            " /* x */\n"
            "+/* forbidden */\n",
            encoding="utf-8",
        )
        r_bp1 = run_cli(cli, env, "kernel", "rebuild", "--patch", str(bad_patch_prot), check=False, timeout=30)
        assert r_bp1.returncode != 0 and "protected boundary" in r_bp1.stderr

        bad_patch_brand = td / "bad-brand.patch"
        bad_patch_brand.write_text(
            "--- a/init/version.c\n"
            "+++ b/init/version.c\n"
            "@@ -1,1 +1,2 @@\n"
            " /* x */\n"
            "+/* unkernel */\n",
            encoding="utf-8",
        )
        r_bp2 = run_cli(cli, env, "kernel", "rebuild", "--patch", str(bad_patch_brand), check=False, timeout=30)
        assert r_bp2.returncode != 0 and "forbidden" in r_bp2.stderr
        print("PASS kernel pre-flight config & patch boundary rejections (PCI/HOSTNAME/MODULES/VIRTIO/protected-path/brand)")

        # 1c. Mutated W+X, brand-polluted, and corrupt-CHRXG1 PE rejections
        wx_pe = td / "wx-kernel.dll"
        brand_pe = td / "brand-kernel.dll"
        bad_hdr_pe = td / "badhdr-kernel.dll"
        make_wx_mutated_pe(base_kernel, wx_pe)
        make_brand_mutated_pe(base_kernel, brand_pe)
        make_bad_chrxg1_pe(base_kernel, bad_hdr_pe)

        assert run_cli(cli, env, "kernel", "verify", str(wx_pe), "--arch", "amd64", check=False).returncode != 0
        assert run_cli(cli, env, "kernel", "verify", str(brand_pe), "--arch", "amd64", check=False).returncode != 0
        assert run_cli(cli, env, "kernel", "verify", str(bad_hdr_pe), "--arch", "amd64", check=False).returncode != 0

        r_wx_exp = run_cli(cli, env, "kernel", "experiment", "labenv", str(wx_pe), "--label", "wx-reject", "--commit", check=False)
        assert r_wx_exp.returncode != 0
        wx_json = json.loads(r_wx_exp.stdout)
        assert wx_json["verdict"] == "rejected-preflight" and wx_json["rolledBack"] is True and wx_json["diagnosticBundle"]
        assert Path(wx_json["diagnosticPath"], "summary.json").is_file()
        st_after_wx = json.loads(run_cli(cli, env, "kernel", "status", "labenv").stdout)
        assert st_after_wx["activeSlot"] == "a"
        print(f"PASS kernel PE gate rejected W+X/brand/CHRXG1 mutations pre-flight (bundle={wx_json['diagnosticBundle']}, activeSlot=a)")

        # 1d. POSITIVE EXPERIMENT: Controlled config tweak (`CONFIG_SCHEDSTATS=y`) -> real WSL rebuild ->
        # bounded trial boot with --observe + --verify-cmd -> auto-commit to slot b!
        r_pos = run_cli(
            cli, env, "kernel", "experiment", "labenv",
            "--rebuild", "--slot", "f42-schedstat",
            "--config", "CONFIG_SCHEDSTATS=y",
            "--cpus", "2",
            "--verify-cmd", "test -r /proc/schedstat && head -n 1 /proc/schedstat && uname -n && nproc",
            "--label", "f42-schedstat-exp",
            "--timeout", "60",
            "--commit",
            timeout=360,
        )
        pos_json = json.loads(r_pos.stdout)
        assert pos_json["verified"] is True and pos_json["committed"] is True and pos_json["rolledBack"] is False
        assert pos_json["peAudit"]["WxSections"] == 0 and pos_json["peAudit"]["BrandUnkernelHits"] == 0 and pos_json["peAudit"]["ConfigAudited"] is True
        vout = pos_json["verifyOutput"]
        assert "version " in vout and "NaiLoong" in vout and "2" in vout.splitlines(), f"unexpected verifyOutput: {vout!r}"
        assert pos_json["trace"]["observe"] is not None and pos_json["trace"]["observe"]["syscalls"] > 0
        assert Path(pos_json["diagnosticPath"], "summary.json").is_file()

        st_b = json.loads(run_cli(cli, env, "kernel", "status", "labenv").stdout)
        assert st_b["activeSlot"] == "b" and st_b["activeKernelSha256"] == pos_json["peAudit"]["Sha256"]
        assert st_b["activeKernelSha256"] != st0["activeKernelSha256"], "config tweak did not produce a distinct kernel PE"
        print(
            f"PASS kernel positive experiment (CONFIG_SCHEDSTATS=y): buildSec={pos_json['rebuild']['buildSec']}s, "
            f"bootToReadyMs={pos_json['bootToReadyMs']}, activeSlot=b, sha={st_b['activeKernelSha256'][:12]}, "
            f"observeSyscalls={pos_json['trace']['observe']['syscalls']}"
        )

        # 1e. NEGATIVE EXPERIMENT 1: Valid candidate PE with failing --verify-cmd assertion -> auto-rollback to slot b!
        r_pfail = run_cli(
            cli, env, "kernel", "experiment", "labenv", str(base_kernel),
            "--cpus", "2",
            "--verify-cmd", "echo F42-PROBE-ASSERT-FAIL && test -f /nonexistent-f42-sentinel",
            "--label", "f42-probe-fail",
            "--timeout", "35",
            "--commit",
            check=False, timeout=90,
        )
        assert r_pfail.returncode != 0
        pfail_json = json.loads(r_pfail.stdout)
        assert pfail_json["verdict"] == "failed-rolled-back" and pfail_json["rolledBack"] is True and pfail_json["committed"] is False
        assert "F42-PROBE-ASSERT-FAIL" in (pfail_json.get("verifyOutput") or "")
        assert Path(pfail_json["diagnosticPath"], "console.log").is_file()
        assert Path(pfail_json["diagnosticPath"], "stderr.log").is_file()
        st_after_pfail = json.loads(run_cli(cli, env, "kernel", "status", "labenv").stdout)
        assert st_after_pfail["activeSlot"] == "b" and st_after_pfail["activeKernelSha256"] == st_b["activeKernelSha256"]
        print(f"PASS kernel verify-cmd failure auto-rollback: reason='{pfail_json['reason']}', activeSlot=b preserved, bundle={pfail_json['diagnosticBundle']}")

        # 1f. NEGATIVE EXPERIMENT 2: Boot failure injection (`rdinit=/nonexistent-f42-init`) -> auto-rollback to slot b!
        r_bfail = run_cli(
            cli, env, "kernel", "experiment", "labenv", str(base_kernel),
            "--cmdline", "rdinit=/nonexistent-f42-init",
            "--label", "f42-boot-fail",
            "--timeout", "18",
            "--commit",
            check=False, timeout=60,
        )
        assert r_bfail.returncode != 0
        bfail_json = json.loads(r_bfail.stdout)
        assert bfail_json["verdict"] == "failed-rolled-back" and bfail_json["rolledBack"] is True
        st_after_bfail = json.loads(run_cli(cli, env, "kernel", "status", "labenv").stdout)
        assert st_after_bfail["activeSlot"] == "b" and st_after_bfail["activeKernelSha256"] == st_b["activeKernelSha256"]
        print(f"PASS kernel boot-failure auto-rollback: reason='{bfail_json['reason']}', trialSec={bfail_json['trialSec']}s, activeSlot=b preserved")

        # 1g. Diagnostics CLI + MCP `guest_kernel` (unbound=1 compatibility, unscoped denied, scoped status/verify/diagnostics)
        diags = json.loads(run_cli(cli, env, "kernel", "diagnostics", "labenv").stdout)
        assert len(diags) >= 4
        diag_detail = json.loads(run_cli(cli, env, "kernel", "diagnostics", "labenv", pfail_json["diagnosticBundle"]).stdout)
        assert diag_detail["summary"]["verdict"] == "failed-rolled-back"

        unbound = mcp_roundtrip(cli, env, None, [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "f42", "version": "1"}}},
            {"id": 2, "method": "tools/list", "params": {}},
            {"id": 3, "method": "tools/call", "params": {"name": "guest_kernel", "arguments": {"environment": "labenv", "action": "status"}}},
        ])
        assert len(unbound[2]["result"]["tools"]) == 1 and unbound[2]["result"]["tools"][0]["name"] == "environments_list"
        assert "error" in unbound[3] and "not granted" in unbound[3]["error"]["message"]

        bound_k = mcp_roundtrip(cli, env, "labenv", [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "f42", "version": "1"}}},
            {"id": 2, "method": "tools/list", "params": {}},
            {"id": 3, "method": "tools/call", "params": {"name": "guest_kernel", "arguments": {"environment": "labenv", "action": "status"}}},
            {"id": 4, "method": "tools/call", "params": {"name": "guest_kernel", "arguments": {"environment": "labenv", "action": "verify", "kernelPath": str(base_kernel)}}},
            {"id": 5, "method": "tools/call", "params": {"name": "guest_kernel", "arguments": {"environment": "labenv", "action": "diagnostics"}}},
        ])
        b_tools = [t["name"] for t in bound_k[2]["result"]["tools"]]
        assert "guest_kernel" in b_tools and "guest_audit" in b_tools
        assert json.loads(bound_k[3]["result"]["content"][0]["text"])["activeSlot"] == "b"
        assert json.loads(bound_k[4]["result"]["content"][0]["text"])["Ok"] is True
        assert len(json.loads(bound_k[5]["result"]["content"][0]["text"])) >= 4

        # Also exercise MCP guest_kernel experiment (no-commit trial -> verified pending -> rollback keeps slot b active)
        bound_exp = mcp_roundtrip(cli, env, "labenv", [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "f42", "version": "1"}}},
            {"id": 2, "method": "tools/call", "params": {"name": "guest_kernel", "arguments": {"environment": "labenv", "action": "experiment", "kernelPath": str(base_kernel), "verifyCmd": "uname -m", "label": "mcp-exp-pending", "commit": False, "timeout": 35}}},
        ])
        exp_mcp_res = json.loads(bound_exp[2]["result"]["content"][0]["text"])
        assert exp_mcp_res["verified"] is True and exp_mcp_res["committed"] is False and exp_mcp_res["verdict"] == "passed-pending-commit"
        bound_rb = mcp_roundtrip(cli, env, "labenv", [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "f42", "version": "1"}}},
            {"id": 2, "method": "tools/call", "params": {"name": "guest_kernel", "arguments": {"environment": "labenv", "action": "rollback", "reason": "discard-pending-mcp-exp"}}},
        ])
        assert json.loads(bound_rb[2]["result"]["content"][0]["text"])["activeSlot"] == "b"
        print("PASS MCP guest_kernel (unbound=1 preserved, verify/status/diagnostics/experiment/rollback verified)")

        report["kernelLab"] = {
            "baselineVerify": ver_base,
            "preflightRejections": "PASS",
            "positiveExperiment": {
                "buildSec": pos_json["rebuild"]["buildSec"],
                "bootToReadyMs": pos_json["bootToReadyMs"],
                "sha256": st_b["activeKernelSha256"],
                "activeSlot": st_b["activeSlot"],
                "observe": pos_json["trace"]["observe"],
            },
            "probeFailRollback": {"reason": pfail_json["reason"], "trialSec": pfail_json["trialSec"], "bundle": pfail_json["diagnosticBundle"]},
            "bootFailRollback": {"reason": bfail_json["reason"], "trialSec": bfail_json["trialSec"], "bundle": bfail_json["diagnosticBundle"]},
            "diagnosticBundlesCount": len(diags),
        }

        # =====================================================================
        # PART 2: Isolated Offline ELF & Disk Image Audit Sandbox
        # =====================================================================
        # 2a. Clean static ELF audit
        r_clean = json.loads(run_cli(cli, env, "audit", "elf", str(fixtures["clean_elf"]), "--arg", "hello-f42", "--timeout", "25").stdout)
        assert r_clean["ok"] is True and r_clean["termination"] == "completed"
        assert r_clean["o1GateStatus"] == "pending-o1-signoff-local-trusted-samples-only"
        assert r_clean["isolation"]["offline"] is True and r_clean["isolation"]["networkEnabled"] is False
        assert r_clean["isolation"]["appContainer"] is True and r_clean["isolation"]["capabilitiesZero"] is True
        assert r_clean["isolation"]["ephemeralEnvCleaned"] is True and r_clean["isolation"]["hostTargetUnchanged"] is True
        assert r_clean["guest"]["exitCode"] == 0 and r_clean["guest"]["roShareWriteDenied"] is True
        assert "F42-CLEAN-ELF-OK" in r_clean["guest"]["stdout"] and "arg=hello-f42" in r_clean["guest"]["stdout"]
        wa_clean = r_clean["workerAudit"]
        assert wa_clean["windowSawBegin"] is True and wa_clean["windowSawEnd"] is True
        assert wa_clean["target"]["syscalls"] >= 10
        seq_names = {ev["name"] for ev in wa_clean["target"]["syscallSequence"]}
        assert {"execve", "uname", "write", "exit_group"}.issubset(seq_names), f"missing expected syscalls in {seq_names}"
        print(f"PASS audit elf (clean static): syscalls={wa_clean['target']['syscalls']}, faults={wa_clean['target']['faults']}, elapsed={r_clean['elapsedMs']} ms")

        # 2b. SIGSEGV ELF audit (NULL write fault)
        r_segv = json.loads(run_cli(cli, env, "audit", "elf", str(fixtures["sigsegv_elf"]), "--timeout", "25").stdout)
        assert r_segv["ok"] is True and r_segv["termination"] == "signal:SIGSEGV"
        assert r_segv["guest"]["signal"] == 11 and r_segv["guest"]["signalName"] == "SIGSEGV"
        assert r_segv["workerAudit"]["target"]["faultsWrite"] >= 1
        assert any(f["addr"] == "0x0" and f["access"] == "write" for f in r_segv["workerAudit"]["target"]["faultSamples"]), f"missing 0x0 write fault in {r_segv['workerAudit']['target']['faultSamples']}"
        assert r_segv["isolation"]["ephemeralEnvCleaned"] is True and r_segv["isolation"]["hostTargetUnchanged"] is True
        print(f"PASS audit elf (SIGSEGV): signal=11, nullWriteFault=0x0 captured, elapsed={r_segv['elapsedMs']} ms")

        # 2c. SIGILL ELF audit (`ud2` 0f0b illegal instruction trap)
        r_ill = json.loads(run_cli(cli, env, "audit", "elf", str(fixtures["sigill_elf"]), "--timeout", "25").stdout)
        assert r_ill["ok"] is True and r_ill["termination"] == "signal:SIGILL"
        assert r_ill["guest"]["signal"] == 4 and r_ill["guest"]["signalName"] == "SIGILL"
        assert r_ill["workerAudit"]["target"]["illegal"] >= 1
        assert any(t["kind"] == "illegal" and t["bytes"].startswith("0f0b") for t in r_ill["workerAudit"]["trapEvents"]), f"missing 0f0b trap in {r_ill['workerAudit']['trapEvents']}"
        assert r_ill["isolation"]["ephemeralEnvCleaned"] is True
        print(f"PASS audit elf (SIGILL ud2): signal=4, illegalTrap=0f0b captured, elapsed={r_ill['elapsedMs']} ms")

        # 2d. Infinite-loop ELF: Mode A (guest soft timeout with full trace flush)
        r_loop_soft = json.loads(run_cli(cli, env, "audit", "elf", str(fixtures["infloop_elf"]), "--timeout", "25", "--guest-timeout", "2").stdout)
        assert r_loop_soft["ok"] is True and r_loop_soft["timedOut"] is True and r_loop_soft["termination"] == "guest-timeout"
        assert r_loop_soft["guest"]["signal"] == 9 and r_loop_soft["workerAudit"]["target"]["syscalls"] >= 1
        assert r_loop_soft["isolation"]["ephemeralEnvCleaned"] is True
        print(f"PASS audit elf (infloop guest-timeout): signal=SIGKILL, syscalls={r_loop_soft['workerAudit']['target']['syscalls']}, elapsed={r_loop_soft['elapsedMs']} ms")

        # 2e. Infinite-loop ELF: Mode B (raw Windows Job hard timeout kill, --guest-timeout 0)
        r_loop_job = json.loads(run_cli(cli, env, "audit", "elf", str(fixtures["infloop_elf"]), "--timeout", "8", "--guest-timeout", "0").stdout)
        assert r_loop_job["ok"] is True and r_loop_job["timedOut"] is True and r_loop_job["killedByJob"] is True
        assert r_loop_job["termination"] == "host-job-timeout"
        assert r_loop_job["isolation"]["ephemeralEnvCleaned"] is True and r_loop_job["isolation"]["stageDirCleaned"] is True
        print(f"PASS audit elf (infloop Windows Job hard-kill): killedByJob=true, elapsed={r_loop_job['elapsedMs']} ms")

        # 2f. Disk Image Audit: Valid ext4 (read-only loop mount inside offline kernel)
        r_img_ok = json.loads(run_cli(cli, env, "audit", "image", str(fixtures["valid_ext4"]), "--timeout", "30").stdout)
        assert r_img_ok["ok"] is True and r_img_ok["staticTarget"]["ext4Magic"] is True
        assert r_img_ok["guest"]["roShareWriteDenied"] is True and r_img_ok["guest"]["mounted"] is True and r_img_ok["guest"]["mountedFs"] == "ext4"
        assert "hello.txt" in r_img_ok["guest"]["entries"]
        assert r_img_ok["isolation"]["hostTargetUnchanged"] is True and r_img_ok["isolation"]["ephemeralEnvCleaned"] is True
        print(f"PASS audit image (valid ext4 RO mount): entries={r_img_ok['guest']['entries']}, elapsed={r_img_ok['elapsedMs']} ms")

        # 2g. Disk Image Audit: Artificially corrupted ext4
        r_img_bad_ext4 = json.loads(run_cli(cli, env, "audit", "image", str(fixtures["corrupt_ext4"]), "--fstype", "ext4", "--timeout", "30").stdout)
        assert r_img_bad_ext4["ok"] is True
        assert r_img_bad_ext4["staticTarget"]["chrixUpperGateAccepted"] is False
        assert r_img_bad_ext4["guest"]["mounted"] is False
        assert any("EXT4-fs" in ln or "ext4" in ln.lower() for ln in r_img_bad_ext4["guest"]["dmesgDelta"]), f"expected EXT4-fs dmesg in {r_img_bad_ext4['guest']['dmesgDelta']}"
        assert r_img_bad_ext4["isolation"]["hostTargetUnchanged"] is True and r_img_bad_ext4["isolation"]["ephemeralEnvCleaned"] is True
        print(f"PASS audit image (corrupt ext4): mounted=false, dmesg={len(r_img_bad_ext4['guest']['dmesgDelta'])} lines, upperGateRejected=true")

        # 2h. Disk Image Audit: Artificially corrupted squashfs
        r_img_bad_sq = json.loads(run_cli(cli, env, "audit", "image", str(fixtures["corrupt_squashfs"]), "--fstype", "squashfs", "--timeout", "30").stdout)
        assert r_img_bad_sq["ok"] is True and r_img_bad_sq["guest"]["mounted"] is False
        assert r_img_bad_sq["isolation"]["hostTargetUnchanged"] is True and r_img_bad_sq["isolation"]["ephemeralEnvCleaned"] is True
        print(f"PASS audit image (corrupt squashfs): mounted=false, dmesg={len(r_img_bad_sq['guest']['dmesgDelta'])} lines")

        # 2i. MCP `guest_audit` + Python SDK + Node/JS SDK verification
        bound_a = mcp_roundtrip(cli, env, "labenv", [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "f42", "version": "1"}}},
            {"id": 2, "method": "tools/call", "params": {"name": "guest_audit", "arguments": {"environment": "labenv", "action": "elf", "path": str(fixtures["clean_elf"]), "timeout": 25}}},
        ])
        mcp_audit_res = json.loads(bound_a[2]["result"]["content"][0]["text"])
        assert mcp_audit_res["ok"] is True and mcp_audit_res["termination"] == "completed"

        import chrix as py_chrix
        old_assets = os.environ.get("CHRIX_ASSETS")
        os.environ["CHRIX_ASSETS"] = str(assets)
        try:
            py_rt = py_chrix.Runtime(rt, home, verify=False, arch="amd64")
            assert py_rt.kernel_verify(base_kernel, arch="amd64")["Ok"] is True
            assert len(py_rt.kernel_diagnostics("labenv")) >= 4
            py_aud = py_rt.audit_elf(fixtures["sigill_elf"], timeout=25)
            assert py_aud["code"] == 0 and py_aud["termination"] == "signal:SIGILL"
        finally:
            if old_assets is None:
                os.environ.pop("CHRIX_ASSETS", None)
            else:
                os.environ["CHRIX_ASSETS"] = old_assets

        js_mod = (ROOT / "sdk" / "js" / "chrix.mjs").as_uri()
        js_code = f"""
import assert from 'node:assert/strict';
import {{ Runtime }} from {json.dumps(js_mod)};
const rt = await Runtime.discover({{ bundle: {json.dumps(str(rt))}, home: {json.dumps(str(home))}, verifyBundle: false, arch: 'amd64' }});
const kv = await rt.kernelVerify({json.dumps(str(base_kernel))}, {{ arch: 'amd64' }});
assert.equal(kv.Ok, true);
const diags = await rt.kernelDiagnostics('labenv');
assert(diags.length >= 4);
const aud = await rt.auditElf({json.dumps(str(fixtures['clean_elf']))}, {{ timeout: 25 }});
assert.equal(aud.code, 0);
assert.equal(aud.termination, 'completed');
console.log('F42-JS-SDK-PASS');
"""
        js_r = subprocess.run(["node", "--input-type=module", "-e", js_code], env=env, capture_output=True, text=True, timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
        assert js_r.returncode == 0 and "F42-JS-SDK-PASS" in js_r.stdout, f"JS SDK failed:\n{js_r.stdout}\n{js_r.stderr}"
        print("PASS MCP guest_audit + Python SDK + Node/JS SDK verification")

        # 2j. Final containment check: zero leftover audit-* dirs & labenv slot b still 100% healthy!
        leftover = [p.name for p in home.iterdir() if p.name.startswith("audit-") or p.name.startswith(".deleting-")]
        assert leftover == [], f"leftover audit directories in CHRIX_HOME: {leftover}"
        st_final = json.loads(run_cli(cli, env, "kernel", "status", "labenv").stdout)
        assert st_final["activeSlot"] == "b" and st_final["activeKernelSha256"] == st_b["activeKernelSha256"]

        report["auditSandbox"] = {
            "cleanElf": {"syscalls": wa_clean["target"]["syscalls"], "faults": wa_clean["target"]["faults"], "elapsedMs": r_clean["elapsedMs"]},
            "sigsegvElf": {"signal": r_segv["guest"]["signalName"], "faultsWrite": r_segv["workerAudit"]["target"]["faultsWrite"], "elapsedMs": r_segv["elapsedMs"]},
            "sigillElf": {"signal": r_ill["guest"]["signalName"], "illegalCount": r_ill["workerAudit"]["target"]["illegal"], "elapsedMs": r_ill["elapsedMs"]},
            "infloopSoftTimeout": {"termination": r_loop_soft["termination"], "signal": r_loop_soft["guest"]["signalName"], "elapsedMs": r_loop_soft["elapsedMs"]},
            "infloopJobHardKill": {"termination": r_loop_job["termination"], "killedByJob": r_loop_job["killedByJob"], "elapsedMs": r_loop_job["elapsedMs"]},
            "validExt4Image": {"mounted": r_img_ok["guest"]["mounted"], "entries": r_img_ok["guest"]["entries"], "elapsedMs": r_img_ok["elapsedMs"]},
            "corruptExt4Image": {"mounted": r_img_bad_ext4["guest"]["mounted"], "upperGateAccepted": r_img_bad_ext4["staticTarget"]["chrixUpperGateAccepted"], "dmesgCount": len(r_img_bad_ext4["guest"]["dmesgDelta"])},
            "corruptSquashfsImage": {"mounted": r_img_bad_sq["guest"]["mounted"], "dmesgCount": len(r_img_bad_sq["guest"]["dmesgDelta"])},
            "mcpAndSdks": "PASS",
            "leftoverAuditDirs": leftover,
        }

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    print("PASS F4.2 AI autonomous kernel lab & isolated ELF/image audit sandbox suite!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
