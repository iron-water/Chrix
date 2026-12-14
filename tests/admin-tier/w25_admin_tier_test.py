#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W2.5 Administrator Opt-In Tier (P0 + Path 1A + Path 1B) & Optional ReFS End-to-End Verification Gate."""
import argparse
import base64
import ctypes
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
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
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}\nSTDOUT:{r.stdout}\nSTDERR:{r.stderr}")
    return r


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pipe_rpc(pipe_name: str, payload: dict) -> dict:
    raw = json.dumps(payload).encode("utf-8")
    frame = struct.pack("<I", len(raw)) + raw
    full = r"\\.\pipe\\" + pipe_name
    with open(full, "r+b", buffering=0) as f:
        f.write(frame)
        hdr = f.read(4)
        assert len(hdr) == 4, "short pipe reply header"
        n = struct.unpack("<I", hdr)[0]
        body = f.read(n)
        return json.loads(body.decode("utf-8"))


class GuestRunner:
    def __init__(self, cli: Path, env: dict, name: str, extra_args: list[str] | None = None):
        self.cli = cli
        self.env = env
        self.name = name
        self.extra_args = extra_args or []
        self.proc = None
        self.log_path = None
        self.log_f = None
        self.stderr_text = ""

    def __enter__(self):
        self.log_path = Path(self.env["CHRIX_HOME"]) / f"{self.name}-{int(time.time()*1000)}.boot.log"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_f = self.log_path.open("wb")
        args = [str(self.cli), "start", self.name, "jit", "--init", "chrix", *self.extra_args]
        if ctypes.windll.shell32.IsUserAnAdmin() and "--admin-opt-in" not in args:
            args.append("--admin-opt-in")
        self.proc = subprocess.Popen(
            args,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=self.log_f,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline and self.proc.poll() is None:
            try:
                r = run_cli(self.cli, self.env, "exec", self.name, "printf READY", "--timeout", "5", check=False, timeout=22)
                if r.returncode == 0 and r.stdout == "READY":
                    return self
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.25)
        self._close()
        raise RuntimeError(f"guest {self.name} did not become ready:\n{self.stderr_text[-2000:]}")

    def exec(self, cmd: str, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess:
        return run_cli(self.cli, self.env, "exec", self.name, cmd, "--timeout", str(timeout), check=check, timeout=timeout + 20)

    def _close(self):
        try:
            run_cli(self.cli, self.env, "stop", self.name, check=False, timeout=60)
            if self.proc is not None:
                try:
                    self.proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    self.proc.terminate()
                    self.proc.wait(timeout=10)
        finally:
            if self.log_f is not None:
                self.log_f.close()
                self.log_f = None
            if self.log_path is not None and self.log_path.exists():
                self.stderr_text = self.log_path.read_text(encoding="utf-8", errors="replace")

    def __exit__(self, *exc):
        self._close()


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]


class _WinTrustFileInfo(ctypes.Structure):
    _fields_ = [("cbStruct", ctypes.c_uint32), ("pcwszFilePath", ctypes.c_wchar_p),
                ("hFile", ctypes.c_void_p), ("pgKnownSubject", ctypes.c_void_p)]


class _WinTrustData(ctypes.Structure):
    _fields_ = [
        ("cbStruct", ctypes.c_uint32),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSipClientData", ctypes.c_void_p),
        ("dwUIChoice", ctypes.c_uint32),
        ("fdwRevocationChecks", ctypes.c_uint32),
        ("dwUnionChoice", ctypes.c_uint32),
        ("pFile", ctypes.POINTER(_WinTrustFileInfo)),
        ("dwStateAction", ctypes.c_uint32),
        ("hWVTStateData", ctypes.c_void_p),
        ("pwszURLReference", ctypes.c_wchar_p),
        ("dwProvFlags", ctypes.c_uint32),
        ("dwUIContext", ctypes.c_uint32),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


WINTRUST_ACTION_GENERIC_VERIFY_V2 = _GUID(
    0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
)


def authenticode_valid(path: Path) -> bool:
    """Offline WinVerifyTrust check, mirroring product/HostCapabilities.VerifyAuthenticodeSignature.

    Done through ctypes instead of Get-AuthenticodeSignature because Windows PowerShell 5.1 fails
    to autoload Microsoft.PowerShell.Security whenever a PowerShell 7 PSModulePath is inherited.
    """
    wintrust = ctypes.WinDLL("wintrust.dll")
    wintrust.WinVerifyTrust.restype = ctypes.c_long
    wintrust.WinVerifyTrust.argtypes = [ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.POINTER(_WinTrustData)]
    file_info = _WinTrustFileInfo(cbStruct=ctypes.sizeof(_WinTrustFileInfo), pcwszFilePath=str(path))
    data = _WinTrustData(
        cbStruct=ctypes.sizeof(_WinTrustData),
        dwUIChoice=2,               # WTD_UI_NONE
        fdwRevocationChecks=0,      # WTD_REVOKE_NONE (offline-safe)
        dwUnionChoice=1,            # WTD_CHOICE_FILE
        pFile=ctypes.pointer(file_info),
        dwStateAction=1,            # WTD_STATEACTION_VERIFY
        dwProvFlags=0x00000010 | 0x00000080,  # WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL
    )
    action = WINTRUST_ACTION_GENERIC_VERIFY_V2
    try:
        return wintrust.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data)) == 0
    finally:
        data.dwStateAction = 2      # WTD_STATEACTION_CLOSE
        wintrust.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data))


def test_p0_capabilities(cli: Path, env: dict, report: dict) -> dict:
    info = json.loads(run_cli(cli, env, "host-info").stdout)
    assert info["Version"] == 1
    assert info["Tier"] in ("userspace-baseline", "userspace-with-1a-prep", "admin-accelerated")
    assert info["LargePageMinimumBytes"] >= 2 * 1024 * 1024
    # P3.2: a WHQL/Authenticode-signed wintun.dll may legitimately sit next to the worker, so the gate
    # must not demand its absence. It only has to prove host-info never reports an unverified path.
    signed_wintun_path = info.get("SignedWinTunPath")
    if info["HasSignedWinTun"]:
        assert signed_wintun_path and Path(signed_wintun_path).is_file(), (
            f"HasSignedWinTun=True but SignedWinTunPath is not a file: {signed_wintun_path!r}"
        )
        status = authenticode_valid(Path(signed_wintun_path))
        assert status, f"wintun.dll at {signed_wintun_path} failed offline WinVerifyTrust re-verification"
    else:
        assert not signed_wintun_path, f"HasSignedWinTun=False but SignedWinTunPath={signed_wintun_path!r}"
    topo = info["CpuTopology"]
    assert topo["LogicalProcessors"] >= 1 and topo["AllCoresMask"] > 0
    if topo["IsHybrid"]:
        assert topo["PerformanceCores"] > 0 and topo["EfficiencyCores"] > 0
        assert (topo["PerformanceCoreMask"] & topo["EfficiencyCoreMask"]) == 0

    # Verify MCP host_capabilities in a scoped session via quick init + tools/call
    # (Also test Python & Node SDK host_info wrappers via CLI consistency.)
    report["p0_hostInfo"] = {
        "tier": info["Tier"],
        "tierReasons": info["TierReasons"],
        "isElevated": info["IsElevated"],
        "isProjFsRunning": info["IsProjFsRunning"],
        "isCloudFilesAvailable": info["IsCloudFilesAvailable"],
        "preferredExplorerBackend": info["PreferredExplorerBackend"],
        "hasLargePagePrivilege": info["HasLargePagePrivilege"],
        "hasSignedWinTun": info["HasSignedWinTun"],
        "signedWinTunPath": signed_wintun_path,
        "homeFileSystem": info["HomeFileSystem"],
        "hasReFsVolume": info["HasReFsVolume"],
        "cpuTopology": topo,
        "ok": True,
    }
    print(f"[PASS] P0 HostCapabilities: tier={info['Tier']} projfs={info['IsProjFsRunning']} hybrid={topo['IsHybrid']} P={topo['PerformanceCores']} E={topo['EfficiencyCores']} largePages={info['HasLargePagePrivilege']} signedWinTun={info['HasSignedWinTun']}")
    return info


def test_1a_setup_dryrun_and_refusal(cli: Path, env: dict, host_info: dict, report: dict):
    st = json.loads(run_cli(cli, env, "setup-admin", "--status").stdout)
    assert st["mode"] == "status" and "zero-capability AppContainer" in st["securityRule"]

    plan = json.loads(run_cli(cli, env, "setup-admin", "--dry-run", "--all").stdout)
    assert plan["mode"] == "dry-run"
    steps = {a["step"]: a for a in plan["plannedActions"]}
    for expected in ("devdrive-create-refs-vhdx", "enable-client-projfs", "defender-add-scoped-exclusions", "grant-large-pages", "grant-symlink"):
        assert expected in steps, f"missing 1A dry-run step: {expected}"
    assert steps["defender-add-scoped-exclusions"]["realTimeProtectionTouched"] is False
    assert "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" in steps["devdrive-create-refs-vhdx"]["aclSddl"]

    refused_non_elevated = None
    if not host_info["IsElevated"]:
        r = run_cli(cli, env, "setup-admin", "--apply", "--grant-large-pages", check=False)
        assert r.returncode != 0 and "Administrator" in r.stderr, f"expected elevation refusal, got rc={r.returncode} err={r.stderr}"
        refused_non_elevated = True

    report["path1a_setupWizard"] = {
        "plannedSteps": sorted(steps.keys()),
        "nonElevatedApplyRefused": refused_non_elevated,
        "ok": True,
    }
    print(f"[PASS] Path 1A setup-admin dry-run ({len(steps)} steps) & non-elevated refusal={refused_non_elevated}")


def test_1a_projfs_live_mount(cli: Path, env: dict, host_info: dict, work_dir: Path, report: dict):
    if not host_info["IsProjFsRunning"]:
        report["path1a_projfsMount"] = {"skipped": True, "reason": "PrjFlt not running"}
        print("[SKIP] Path 1A ProjFS live mount (PrjFlt not running)")
        return

    env_name = "w25-projfs"
    run_cli(cli, env, "create", env_name, "restricted", "--arch", "amd64", "--offline", "--ram", "256")
    mount_dir = work_dir / "projfs-root"
    mount_dir.mkdir(parents=True, exist_ok=True)
    mnt_proc = None

    with GuestRunner(cli, env, env_name) as g:
        g.exec(
            "mkdir -p /root/projfs-demo/sub && "
            "printf 'hello-from-chrix-projfs\n' > /root/projfs-demo/hello.txt && "
            "printf 'deep-nested-content-42' > /root/projfs-demo/sub/deep.txt && "
            "ln -sf /etc/passwd /root/projfs-demo/evil_link && sync"
        )
        mnt_proc = subprocess.Popen(
            [str(cli), "projfs-mount", env_name, "--backend", "projfs", "--guest-root", "/root/projfs-demo", "--mount-dir", str(mount_dir), "--verbose"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        try:
            # Read mount-ready JSON line(s)
            buf = ""
            t0 = time.perf_counter()
            mounted_json = None
            while time.perf_counter() - t0 < 20:
                ln = mnt_proc.stdout.readline()
                if not ln:
                    break
                buf += ln
                try:
                    mounted_json = json.loads(buf)
                    break
                except json.JSONDecodeError:
                    continue
            if mounted_json is None:
                try:
                    mnt_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    mnt_proc.terminate()
            assert mounted_json is not None and mounted_json.get("mounted") is True and mounted_json.get("backend") == "projfs", (
                f"projfs mount failed: rc={mnt_proc.poll()} out={buf!r} err={mnt_proc.stderr.read()!r}"
            )

            # 1. Directory enumeration + symlink filtering
            t_enum = time.perf_counter()
            entries = sorted(os.listdir(mount_dir))
            enum_ms = round((time.perf_counter() - t_enum) * 1000.0, 2)
            assert entries == ["hello.txt", "sub"], f"unexpected ProjFS entries (symlink leaked?): {entries}"
            assert not (mount_dir / "evil_link").exists(), "Linux symlink leaked through ProjFS!"

            # 2. Shell.Application COM (real Windows Explorer shell namespace) enumeration
            t_com = time.perf_counter()
            ps_enum = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-Command",
                    f"$s = New-Object -ComObject Shell.Application; $ns = $s.NameSpace('{mount_dir}'); ($ns.Items() | ForEach-Object {{ $_.Name }} | Sort-Object) -join ','"
                ],
                capture_output=True, text=True, timeout=20, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            com_ms = round((time.perf_counter() - t_com) * 1000.0, 2)
            assert ps_enum.returncode == 0 and ps_enum.stdout.strip() == "hello.txt,sub", f"Explorer COM failed: {ps_enum.stdout} {ps_enum.stderr}"

            # 3. On-demand file hydration read (top-level + nested)
            t_read = time.perf_counter()
            hello_txt = (mount_dir / "hello.txt").read_text(encoding="utf-8")
            deep_txt = (mount_dir / "sub" / "deep.txt").read_text(encoding="utf-8")
            hydrate_ms = round((time.perf_counter() - t_read) * 1000.0, 2)
            assert hello_txt == "hello-from-chrix-projfs\n", f"bad hello.txt: {hello_txt!r}"
            assert deep_txt == "deep-nested-content-42", f"bad deep.txt: {deep_txt!r}"

            # 4. Edit existing file + create new file from Windows -> atomic sync back to Linux guest
            (mount_dir / "hello.txt").write_text("edited-via-projfs-tier1a\n", encoding="utf-8")
            (mount_dir / "new-from-win.txt").write_text("created-in-projfs", encoding="utf-8")

            synced_ok = False
            for _ in range(30):
                chk = g.exec("cat /root/projfs-demo/hello.txt && echo --- && cat /root/projfs-demo/new-from-win.txt 2>/dev/null || true")
                if "edited-via-projfs-tier1a" in chk.stdout and "created-in-projfs" in chk.stdout:
                    synced_ok = True
                    break
                time.sleep(0.25)
            assert synced_ok, "ProjFS write-back did not reach Linux guest"

            # 5. Delete file from Windows -> synced delete in Linux guest
            (mount_dir / "new-from-win.txt").unlink()
            del_ok = False
            for _ in range(30):
                chk = g.exec("test ! -e /root/projfs-demo/new-from-win.txt && echo GONE || echo STILL")
                if "GONE" in chk.stdout:
                    del_ok = True
                    break
                time.sleep(0.25)
            assert del_ok, "ProjFS delete did not propagate to Linux guest"

            report["path1a_projfsMount"] = {
                "backend": "projfs",
                "enumMs": enum_ms,
                "explorerComMs": com_ms,
                "hydrateReadMs": hydrate_ms,
                "explorerComItems": ps_enum.stdout.strip(),
                "symlinkBlocked": True,
                "writeBackSynced": True,
                "deleteSynced": True,
                "ok": True,
            }
            print(f"[PASS] Path 1A ProjFS live Explorer mount: enum={enum_ms}ms com={com_ms}ms hydrate={hydrate_ms}ms symlinkBlocked=True writeBack=True delete=True")
        finally:
            if mnt_proc is not None and mnt_proc.poll() is None:
                mnt_proc.terminate()
                try:
                    mnt_proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    mnt_proc.kill()


def test_1b_shared_cache_multi_agent(cli: Path, base_env: dict, work_dir: Path, report: dict):
    cache_root = work_dir / "shared-cache"
    pipe_name = f"chrix-w25-cache-{os.getpid()}-{int(time.time())}"
    init_res = json.loads(run_cli(cli, base_env, "admin-cache", "init", "--root", str(cache_root)).stdout)
    assert init_res["initialized"] is True and init_res["readOnlyDistribution"] is True

    # Build a stopped base environment in admin home and publish its overlay.ext4 as a shared read-only template!
    admin_home = work_dir / "admin-pub-home"
    env_admin = {**base_env, "CHRIX_HOME": str(admin_home)}
    run_cli(cli, env_admin, "create", "tplsrc", "restricted", "--arch", "amd64", "--offline", "--ram", "256")
    with GuestRunner(cli, env_admin, "tplsrc") as g:
        g.exec("printf 'SHARED-CACHE-TEMPLATE-V1' > /root/shared-sentinel.txt && sync")
    tpl_src_disk = admin_home / "tplsrc/overlay.ext4"
    tpl_sha = sha256_file(tpl_src_disk)

    pub_tpl = json.loads(run_cli(cli, env_admin, "admin-cache", "publish", "template", "ubuntu-shared", str(tpl_src_disk), "--arch", "amd64", "--root", str(cache_root)).stdout)
    assert pub_tpl["published"] is True and pub_tpl["artifact"]["Sha256"] == tpl_sha
    shared_tpl_path = Path(pub_tpl["fullPath"])

    # Also publish chrix-aot.dll if available (prefer sibling, then verified w13-aot, then wave0 fallback)
    aot_candidates = [
        Path(base_env["CHRIX_RUNTIME"]).parent / "x64/chrix-aot.dll",
        ROOT / ".work/w13-aot/build-libc2/chrix-aot.dll",
        ROOT / ".work/w13-aot/chrix-aot-v5.dll",
        ROOT / ".work/wave0-20261209/runtime/x64/chrix-aot.dll",
    ]
    aot_src = next((p for p in aot_candidates if p.is_file()), aot_candidates[-1])
    pub_aot_ok = False
    if aot_src.is_file():
        pub_aot = json.loads(run_cli(cli, env_admin, "admin-cache", "publish", "aot", "default", str(aot_src), "--arch", "amd64", "--root", str(cache_root)).stdout)
        pub_aot_ok = pub_aot["published"] is True

    # Start read-only cache daemon on private test pipe
    srv = subprocess.Popen(
        [str(cli), "admin-cache", "serve", "--root", str(cache_root), "--pipe", pipe_name],
        env=base_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    try:
        ready_buf = ""
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < 10:
            ln = srv.stdout.readline()
            if not ln:
                break
            ready_buf += ln
            try:
                if json.loads(ready_buf).get("serving") is True:
                    break
            except json.JSONDecodeError:
                continue

        # Probe HostCapabilities detects the running cache pipe
        hi = json.loads(run_cli(cli, base_env, "host-info", "--pipe", pipe_name, "--shared-cache", str(cache_root)).stdout)
        assert hi["IsAdminServicePresent"] is True and hi["SharedCacheAvailable"] is True

        # Negative security test: attempt mutating op over pipe MUST be rejected
        denied = pipe_rpc(pipe_name, {"op": "delete", "kind": "template", "query": "ubuntu-shared"})
        assert denied["ok"] is False and "read-only" in denied["error"]

        # Resolve over pipe succeeds & matches SHA-256
        resolved = json.loads(run_cli(cli, base_env, "admin-cache", "resolve", "template", "ubuntu-shared", "--pipe", pipe_name).stdout)
        assert resolved["ok"] is True and resolved["artifact"]["Sha256"] == tpl_sha

        # Multi-agent isolation: two distinct non-elevated agent homes fork from the same shared read-only template
        env_a = {**base_env, "CHRIX_HOME": str(work_dir / "agent-a-home"), "CHRIX_CACHE_PIPE": pipe_name, "CHRIX_SHARED_CACHE": str(cache_root)}
        env_b = {**base_env, "CHRIX_HOME": str(work_dir / "agent-b-home"), "CHRIX_CACHE_PIPE": pipe_name, "CHRIX_SHARED_CACHE": str(cache_root)}
        fa = json.loads(run_cli(cli, env_a, "template", "fork", "ubuntu-shared", "work-a", "--from-shared-cache").stdout)
        fb = json.loads(run_cli(cli, env_b, "template", "fork", "ubuntu-shared", "work-b", "--from-shared-cache").stdout)
        assert fa["fromSharedCache"] is True and fb["fromSharedCache"] is True

        disk_a = work_dir / "agent-a-home/work-a/overlay.ext4"
        disk_b = work_dir / "agent-b-home/work-b/overlay.ext4"
        assert sha256_file(disk_a) == tpl_sha and sha256_file(disk_b) == tpl_sha

        # Boot Agent A (optionally consuming shared AOT!) and mutate Agent A's private overlay
        extra = ["--shared-aot", "default"] if pub_aot_ok else []
        with GuestRunner(cli, env_a, "work-a", extra_args=extra) as ga:
            r = ga.exec("cat /root/shared-sentinel.txt && printf AGENT-A-WRITE > /root/agent-a.txt && sync")
            assert "SHARED-CACHE-TEMPLATE-V1" in r.stdout
        if pub_aot_ok:
            assert "sharedAot=True" in ga.stderr_text, f"sharedAot not active: {ga.stderr_text[-800:]}"

        # Shared template AND Agent B disk remain byte-identical!
        assert sha256_file(disk_a) != tpl_sha
        assert sha256_file(shared_tpl_path) == tpl_sha, "shared read-only template mutated!"
        assert sha256_file(disk_b) == tpl_sha, "sibling agent B disk mutated!"

        report["path1b_sharedCacheService"] = {
            "pipeDetected": True,
            "writeOpRejected": True,
            "sharedAotPublishedAndConsumed": pub_aot_ok,
            "multiAgentIsolation": True,
            "agentAForkMs": fa["forkMs"],
            "agentBForkMs": fb["forkMs"],
            "ok": True,
        }
        print(f"[PASS] Path 1B SharedCacheService: multi-agent RO template fork + writeOpRejected + sharedAot={pub_aot_ok}")
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=8)
        except subprocess.TimeoutExpired:
            srv.kill()


def test_1b_smp_scheduling_and_large_pages(cli: Path, env: dict, host_info: dict, report: dict):
    env_name = "w25-smp-sched"
    run_cli(cli, env, "create", env_name, "restricted", "--arch", "amd64", "--offline", "--ram", "256", "--cpus", "2")
    extra = ["--cpus", "2", "--cpu-affinity", "pcores", "--priority", "high", "--cpu-cap-pct", "85", "--large-pages"]
    if host_info["IsElevated"]:
        extra.append("--admin-opt-in")
    with GuestRunner(cli, env, env_name, extra_args=extra) as g:
        r = g.exec("nproc && uname -m")
        assert "2" in r.stdout and "x86_64" in r.stdout, f"unexpected SMP guest output: {r.stdout}"

    log = g.stderr_text
    m = re.search(
        r"\[broker\] appContainer=true capabilities=0 workerElevated=(\w+) jobLimit=1 tier=([^\s]+) largePages=(\w+) affinity=0x([0-9a-f]+) priority=0x([0-9a-f]+) cpuCapPct=(\d+)",
        log,
    )
    assert m is not None, f"missing expected [broker] W2.5 telemetry line:\n{log[-1200:]}"
    worker_elev = m.group(1) == "True"
    tier = m.group(2)
    lp_active = m.group(3) == "True"
    applied_aff = int(m.group(4), 16)
    applied_prio = int(m.group(5), 16)
    cpu_cap = int(m.group(6))

    # HARD SECURITY INVARIANT: worker is NEVER elevated even if broker is!
    assert worker_elev is False, "SECURITY VIOLATION: worker became elevated!"
    assert cpu_cap == 85, f"expected anti-starvation cpuCapPct=85, got {cpu_cap}"
    expected_pcores = host_info["CpuTopology"]["PerformanceCoreMask"]
    if expected_pcores:
        assert (applied_aff & ~expected_pcores) == 0 and applied_aff != 0, f"affinity 0x{applied_aff:x} outside P-cores 0x{expected_pcores:x}"
    if host_info["IsElevated"]:
        assert applied_prio == 0x80, f"expected HIGH_PRIORITY_CLASS (0x80) when elevated, got 0x{applied_prio:x}"
    else:
        assert applied_prio == 0x8000, f"expected degraded ABOVE_NORMAL_PRIORITY_CLASS (0x8000) when non-elevated, got 0x{applied_prio:x}"
        assert "[scheduler] degraded" in log

    # P3.1: once the host token really holds SeLockMemoryPrivilege, --large-pages MUST back the guest
    # RAM with 2 MiB pages; a silent 4 KiB fallback is a regression, not an acceptable degradation.
    if host_info["HasLargePagePrivilege"]:
        assert lp_active, f"SeLockMemoryPrivilege present but largePages=False:\n{log[-800:]}"
        assert "[memory] large-pages requested but" not in log, "unexpected 4 KiB fallback with the privilege present"

    report["path1b_schedulerAndLargePages"] = {
        "workerAppContainer": True,
        "workerCapabilities": 0,
        "workerElevated": worker_elev,
        "tier": tier,
        "hostHasLargePagePrivilege": host_info["HasLargePagePrivilege"],
        "largePagesActive": lp_active,
        "appliedAffinityHex": hex(applied_aff),
        "pCoreMaskHex": hex(expected_pcores),
        "appliedPriorityHex": hex(applied_prio),
        "cpuRateCapPct": cpu_cap,
        "ok": True,
    }
    print(f"[PASS] Path 1B SMP Scheduler & LargePages: workerElevated={worker_elev} affinity=0x{applied_aff:x} prio=0x{applied_prio:x} cap={cpu_cap}% lp={lp_active}")


def test_1b_network_policy_and_fast_throughput(cli: Path, env: dict, host_info: dict, report: dict):
    insp = json.loads(run_cli(cli, env, "admin-net", "inspect", "--forward", "127.0.0.1:80=8080", "--admin-firewall", "--net-fast").stdout)
    assert insp["needsElevation"] is True and insp["fastMode"] is True
    if not host_info["IsElevated"]:
        assert insp["permitted"] is False

    # Verify non-elevated --admin-firewall is cleanly refused before launching VM
    env_refuse = "w25-net-refuse"
    port_ref = free_tcp_port()
    run_cli(cli, env, "create", env_refuse, "trusted", "--arch", "amd64", "--forward", f"127.0.0.1:{port_ref}=18888", "--ram", "256")
    fw_refused = None
    if not host_info["IsElevated"]:
        r = run_cli(cli, env, "start", env_refuse, "jit", "--admin-firewall", check=False, timeout=20)
        assert r.returncode != 0 and "--admin-opt-in" in r.stderr, f"expected admin-firewall refusal: rc={r.returncode} err={r.stderr}"
        fw_refused = True

    # Real 2 MiB upload + download throughput benchmark over --net-fast vs baseline 150 KB/s!
    port = free_tcp_port()
    env_net = "w25-net-fast"
    run_cli(cli, env, "create", env_net, "trusted", "--arch", "amd64", "--forward", f"127.0.0.1:{port}=18888", "--ram", "256")
    payload = os.urandom(2 * 1024 * 1024)
    want_sha = hashlib.sha256(payload).hexdigest()

    extra = ["--net-fast"]
    if host_info["IsElevated"]:
        extra.extend(["--admin-opt-in", "--admin-firewall"])

    with GuestRunner(cli, env, env_net, extra_args=extra) as g:
        # Start a tiny Python TCP SHA-256 echo server inside guest and wait until it is actually listening!
        srv_code = (
            "import hashlib, socket, struct\n"
            "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "s.bind(('0.0.0.0', 18888)); s.listen(2)\n"
            "open('/tmp/netbench.ready', 'w').write('OK')\n"
            "c, _ = s.accept()\n"
            "hdr = b''\n"
            "while len(hdr) < 4:\n"
            "    ch = c.recv(4 - len(hdr))\n"
            "    if not ch: break\n"
            "    hdr += ch\n"
            "n = struct.unpack('<I', hdr)[0]\n"
            "h = hashlib.sha256(); got = 0; buf = bytearray()\n"
            "while got < n:\n"
            "    chunk = c.recv(min(65536, n - got))\n"
            "    if not chunk: break\n"
            "    h.update(chunk); buf.extend(chunk); got += len(chunk)\n"
            "c.sendall(h.hexdigest().encode('ascii'))\n"
            "c.sendall(buf)\n"
            "c.close(); s.close()\n"
        )
        srv_b64 = base64.b64encode(srv_code.encode("utf-8")).decode("ascii")
        lr = g.exec(
            f"rm -f /tmp/netbench.ready /tmp/netbench.py && printf '%s' '{srv_b64}' | base64 -d > /tmp/netbench.py && "
            "nohup /usr/bin/python3 /tmp/netbench.py >/tmp/netbench.log 2>&1 </dev/null & "
            "for i in $(seq 1 60); do [ -f /tmp/netbench.ready ] && echo LISTENING && break; sleep 0.25; done"
        )
        assert "LISTENING" in lr.stdout, f"guest netbench server failed to listen: out={lr.stdout} log={g.exec('cat /tmp/netbench.log', check=False).stdout}"

        # Connect from Windows host through chrix-net.exe --fast!
        sock = socket.create_connection(("127.0.0.1", port), timeout=15)
        try:
            sock.settimeout(90)
            t0 = time.perf_counter()
            sock.sendall(struct.pack("<I", len(payload)))
            sock.sendall(payload)
            digest_bytes = b""
            while len(digest_bytes) < 64:
                chunk = sock.recv(64 - len(digest_bytes))
                assert chunk, "EOF waiting for guest upload digest"
                digest_bytes += chunk
            up_sec = time.perf_counter() - t0
            assert digest_bytes.decode("ascii") == want_sha, "upload digest mismatch"

            t1 = time.perf_counter()
            h_down = hashlib.sha256()
            got = 0
            while got < len(payload):
                chunk = sock.recv(min(65536, len(payload) - got))
                assert chunk, f"EOF during download at {got}/{len(payload)}"
                h_down.update(chunk)
                got += len(chunk)
            down_sec = time.perf_counter() - t1
            assert h_down.hexdigest() == want_sha, "download digest mismatch"
        finally:
            sock.close()

    up_kbs = round((len(payload) / 1024.0) / max(up_sec, 0.001), 1)
    down_kbs = round((len(payload) / 1024.0) / max(down_sec, 0.001), 1)
    assert "netFast=True" in g.stderr_text
    if host_info["IsElevated"]:
        assert "firewallRulesAdded=1" in g.stderr_text and "firewallRulesRemoved=1/1" in g.stderr_text

    net_mode_m = re.search(r"netMode=([^\s]+)", g.stderr_text)
    net_mode = net_mode_m.group(1) if net_mode_m else "unknown"
    report["path1b_network"] = {
        "adminFirewallRefusedWhenNonElevated": fw_refused,
        "firewallLifecycleTested": host_info["IsElevated"],
        "netMode": net_mode,
        "payloadBytes": len(payload),
        "uploadKBps": up_kbs,
        "downloadKBps": down_kbs,
        "uploadSec": round(up_sec, 3),
        "downloadSec": round(down_sec, 3),
        "ok": True,
    }
    print(f"[PASS] Path 1B Network (--net-fast, {net_mode}): 2 MiB up={up_kbs} KB/s ({up_sec:.2f}s), down={down_kbs} KB/s ({down_sec:.2f}s)")


def test_1b_etw(cli: Path, env: dict, host_info: dict, work_dir: Path, report: dict):
    st = json.loads(run_cli(cli, env, "etw", "status").stdout)
    assert st["defaultEnabled"] is False and st["localOnlyStorage"] is True and st["autoUploadAllowed"] is False

    etw_dir = work_dir / "etw-out"
    if not host_info["IsElevated"] and not host_info["HasSystemProfilePrivilege"]:
        r = run_cli(cli, env, "etw", "capture", "--seconds", "1", "--out", str(etw_dir), check=False)
        assert r.returncode != 0 and "SeSystemProfilePrivilege" in r.stderr
        fb = json.loads(run_cli(cli, env, "etw", "capture", "--seconds", "1", "--out", str(etw_dir), "--fallback-observe").stdout)
        assert fb["mode"] == "fallback-userspace" and fb["authorizedForKernelEtw"] is False
        report["path1b_etw"] = {"defaultOff": True, "nonElevatedRefused": True, "fallbackOk": True, "liveCapture": False, "ok": True}
        print("[PASS] Path 1B ETW: defaultOff=True, non-elevated refused cleanly, --fallback-observe OK")
    else:
        cap = json.loads(run_cli(cli, env, "etw", "capture", "--seconds", "1", "--out", str(etw_dir)).stdout)
        assert cap["redacted"] is True and cap["localOnlyNeverUpload"] is True and cap["etlBytes"] > 0 and len(cap["etlSha256"]) == 64
        report["path1b_etw"] = {"defaultOff": True, "liveCapture": True, "etlBytes": cap["etlBytes"], "buffersWritten": cap["buffersWritten"], "ok": True}
        print(f"[PASS] Path 1B ETW live capture: {cap['etlBytes']} B redacted .etl")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work/w25-runtime")
    default_assets = next(
        (p for p in (
            ROOT / ".work/w13-aot/amd64-assets-git/manifest.json",
            ROOT / ".work/w13-aot/bundle-v7/assets/amd64/manifest.json",
            ROOT / ".work/w24-bundle-live/assets/amd64/manifest.json",
            ROOT / ".work/native-amd64-20261208/locked-workbench/manifest.json",
        ) if p.is_file()),
        ROOT / ".work/w13-aot/amd64-assets-git/manifest.json",
    )
    ap.add_argument("--assets", type=Path, default=default_assets)
    ap.add_argument("--refs-dir", type=Path, help="Optional existing mounted ReFS directory to run real ReFS block-clone gate")
    ap.add_argument("--out", type=Path, help="Optional JSON report path")
    args = ap.parse_args()

    rt = args.runtime.resolve()
    cli = rt / "chrix.exe"
    worker = rt / "worker"
    assets = args.assets.resolve()
    if not cli.is_file() or not assets.is_file():
        raise SystemExit(f"missing runtime or assets: cli={cli} assets={assets}")

    work_dir = Path(tempfile.mkdtemp(prefix="w25-test-", dir=str(ROOT / ".work")))
    env = {
        **os.environ,
        "CHRIX_HOME": str(work_dir / "home"),
        "CHRIX_RUNTIME": str(worker),
        "CHRIX_ASSETS": str(assets),
    }

    report: dict = {"ok": False, "runtime": str(rt)}
    try:
        host_info = test_p0_capabilities(cli, env, report)
        test_1a_setup_dryrun_and_refusal(cli, env, host_info, report)
        test_1a_projfs_live_mount(cli, env, host_info, work_dir, report)
        test_1b_shared_cache_multi_agent(cli, env, work_dir, report)
        test_1b_smp_scheduling_and_large_pages(cli, env, host_info, report)
        test_1b_network_policy_and_fast_throughput(cli, env, host_info, report)
        test_1b_etw(cli, env, host_info, work_dir, report)

        # Optional real ReFS volume supplemental test!
        refs_target = args.refs_dir
        if refs_target is None and host_info.get("ReFsVolumes"):
            for v in host_info["ReFsVolumes"]:
                mp = v.get("MountPath")
                if mp and Path(mp).is_dir():
                    refs_target = Path(mp) / "chrix-w25-refs-test"
                    break
        if refs_target is not None:
            refs_target.mkdir(parents=True, exist_ok=True)
            refs_out = work_dir / "refs-bench.json"
            r = subprocess.run(
                [sys.executable, "-B", "-u", str(ROOT / "tests/storage-refs/template_fork_bench.py"),
                 "--runtime", str(rt), "--assets", str(assets), "--refs-dir", str(refs_target), "--rounds", "5", "--out", str(refs_out)],
                capture_output=True, text=True, timeout=300, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            assert r.returncode == 0, f"ReFS template_fork_bench failed:\n{r.stdout}\n{r.stderr}"
            refs_data = json.loads(refs_out.read_text(encoding="utf-8"))
            assert refs_data["refsClone"] == "pass" and refs_data["templateForkBench"]["backends"] == ["block-clone"]
            report["realRefsVolumeGate"] = refs_data
            print(f"[PASS] REAL ReFS Volume Gate: medianDiskForkMs={refs_data['templateForkBench']['medianDiskForkMs']} ms backend=block-clone")
        else:
            report["realRefsVolumeGate"] = {"status": "awaiting-mounted-refs-volume", "note": "Run tests/admin-tier/w25_elevated_refs_verify.ps1 from an Administrator PowerShell to mount a ReFS VHDX and execute the real ReFS block-clone + elevated 1A/1B gate."}

        report["ok"] = True
    finally:
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        shutil.rmtree(work_dir, ignore_errors=True)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
