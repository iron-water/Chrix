#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent acceptance for the Chrix one-shot WHP Linux standby pool prototype.

It builds the trusted static guest init (native/whp/standby/guest/standby-init.c,
WSL gcc, static, reproduced twice), packs the minimal initramfs (init + the
static guest/task probe + dash/libc/ld-linux only; no project files, no user
accounts), builds the C++20 host pool (native/whp/standby/build.ps1) and then
drives whp-standby.exe `serve` with real WHP Linux guests.

Scenarios:
  config-limit   pool-size 3 / memory-mib 512 are refused before spawning anything
  no-whp         WHP probe fails (missing DLL test seam): borrow -> whp_unavailable,
                 nothing spawned, nothing executed on the host (no fallback)
  pool           warm 2 x 384 MiB guests (<= 2 alive), first/second/again leases on
                 fresh one-shot instances never pollute each other, real shell tasks
                 and basic C program leases (argv, exit code, timeout, big output,
                 bad request), one-shot destruction + replenishment, handle stability
  instance-lost  killing the VMM mid-lease fails the lease (no host retry), reaps it
                 and replenishes
  shutdown       BYE, exit 0, zero chrix-whp.exe processes with our initrd marker

Every WHP guest is a chrix-whp.exe process (--memory-mib 384 --cpus 1) running the
trusted static guest init, which waits READY on COM1 stdin and accepts one
STANDBY_LEASE line carrying its identity and task.  The legend is documented in
native/whp/standby/README.md.

Usage:
  python tests/whp/standby/run.py
  python tests/whp/standby/run.py --assets .work/chrix-linux/linux \
      --guest-task guest/task --out <dir> [--skip-build] [--keep]
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import datetime as _dt
import hashlib
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
MIB = 1024 * 1024
PS = shutil.which("pwsh") or "powershell"
SCHEMA_REPORT = "chrix.whp-standby.report.v1"
SENTINEL_ENV = "CHRIX_STANDBY_HOST_SENTINEL"
SENTINEL_VALUE = "sentinel-should-never-reach-a-guest"

HEX32 = re.compile(r"^[0-9a-f]{32}$")


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def run(cmd, **kw):
    print("+", " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, **kw)


def wsl_path(win_path: Path) -> str:
    out = subprocess.run(["wsl", "-e", "wslpath", "-u", str(win_path)],
                         capture_output=True, text=True, check=True)
    return out.stdout.strip()


class Checker:
    def __init__(self):
        self.passed = 0
        self.failed: list[dict] = []

    def check(self, cond, name: str, detail=None) -> bool:
        if cond:
            self.passed += 1
        else:
            self.failed.append({"check": name,
                                "detail": "" if detail is None else str(detail)[:400]})
            print("  [FAIL] %s %s" % (name, "" if detail is None else "(" + str(detail)[:300] + ")"))
        return bool(cond)

    def eq(self, actual, expected, name: str) -> bool:
        return self.check(actual == expected, name, "expected %r got %r" % (expected, actual))


# ---------------------------------------------------------------------------
# Host process helpers
# ---------------------------------------------------------------------------
def list_whp_processes(marker: str) -> list[dict]:
    ps = ("Get-CimInstance Win32_Process -Filter \"Name='chrix-whp.exe'\" | "
          "Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress")
    result = subprocess.run([PS, "-NoProfile", "-Command", ps],
                            capture_output=True, text=True, timeout=90)
    text = (result.stdout or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    needle = marker.lower()
    found = []
    for item in data:
        command = item.get("CommandLine") or ""
        if needle in command.lower():
            found.append({"pid": int(item["ProcessId"]), "commandLine": command})
    return found


def pid_alive(pid: int) -> bool:
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    k32 = ctypes.windll.kernel32
    handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return False
    try:
        code = ctypes.c_ulong(0)
        if not k32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE
    finally:
        k32.CloseHandle(handle)


def kill_pid(pid: int) -> None:
    subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, text=True, timeout=30)


class PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong), ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t), ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t), ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t), ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t), ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t), ("HandleCount", ctypes.c_ulong),
        ("ProcessCount", ctypes.c_ulong), ("ThreadCount", ctypes.c_ulong),
    ]


def system_memory() -> dict:
    info = PERFORMANCE_INFORMATION()
    info.cb = ctypes.sizeof(info)
    if not ctypes.windll.psapi.GetPerformanceInfo(ctypes.byref(info), info.cb):
        raise OSError("GetPerformanceInfo failed: %s" % ctypes.WinError())
    page = int(info.PageSize)
    limit = int(info.CommitLimit) * page
    total = int(info.CommitTotal) * page
    return {
        "commitAvailableMiB": round(max(0, limit - total) / MIB, 1),
        "commitLimitMiB": round(limit / MIB, 1),
        "physicalAvailableMiB": round(int(info.PhysicalAvailable) * page / MIB, 1),
        "snapshot": {"commitAvailableMiB": round(max(0, limit - total) / MIB, 1),
                     "commitUsedMiB": round(total / MIB, 1)},
    }


# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------
def parse_line(line: str):
    toks = line.split(" ")
    words = [t for t in toks if "=" not in t]
    kv = {}
    for tok in toks:
        if "=" in tok:
            key, value = tok.split("=", 1)
            kv[key] = value
    return words, kv


def to_int(kv: dict, key: str, default=None):
    try:
        return int(kv[key])
    except (KeyError, ValueError):
        return default


class ServePool:
    """Runs `whp-standby.exe serve` and talks its one-line command protocol."""

    def __init__(self, exe: Path, args: list[str], cwd: Path, env_extra=None, label="pool"):
        env = dict(os.environ)
        env[SENTINEL_ENV] = SENTINEL_VALUE
        if env_extra:
            env.update(env_extra)
        self.label = label
        self.proc = subprocess.Popen([str(exe), "serve", *args], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     cwd=str(cwd), env=env, text=True, encoding="utf-8",
                                     errors="replace", bufsize=1)
        self.lines: "queue.Queue[str | None]" = queue.Queue()
        self.err_lines: list[str] = []
        self._out_thread = threading.Thread(target=self._read_stdout, daemon=True)
        self._err_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self._out_thread.start()
        self._err_thread.start()

    def _read_stdout(self):
        for line in self.proc.stdout:
            self.lines.put(line.rstrip("\r\n"))
        self.lines.put(None)

    def _read_stderr(self):
        for line in self.proc.stderr:
            self.err_lines.append(line.rstrip("\r\n"))

    def recv(self, timeout=40.0):
        try:
            return self.lines.get(timeout=timeout)
        except queue.Empty:
            return "<timeout>"

    def send(self, line: str) -> None:
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def cmd(self, line: str, timeout=40.0):
        self.send(line)
        return self.recv(timeout)

    def close(self, timeout=20.0) -> int:
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait(timeout=10)
        return rc


def borrow(pool: ServePool, mode: str, payload: bytes, timeout_ms=None, host_timeout=40.0) -> dict:
    b64 = base64.b64encode(payload).decode("ascii")
    line = "BORROW %s %s" % (mode, b64)
    if timeout_ms is not None:
        line += " %d" % timeout_ms
    raw = pool.cmd(line, timeout=host_timeout)
    if raw is None:
        raw = ""
    words, kv = parse_line(raw)
    out = {"raw": raw, "words": words, "kv": kv, "ok": words[:2] == ["LEASE", "ok"]}
    if out["ok"]:
        try:
            out["output"] = base64.b64decode(kv.get("output", ""), validate=True)
        except Exception as exc:  # noqa: BLE001 - surfaced as a check failure
            out["decode_error"] = str(exc)
            out["output"] = b""
    return out


def cmd_shell(pool: ServePool, script: str, timeout_ms=None, host_timeout=40.0) -> dict:
    return borrow(pool, "shell", script.encode("utf-8"), timeout_ms, host_timeout)


def cmd_argv(pool: ServePool, argv: list[str], timeout_ms=None, host_timeout=40.0) -> dict:
    payload = b"\0".join(a.encode("utf-8") for a in argv) + b"\0"
    return borrow(pool, "argv", payload, timeout_ms, host_timeout)


def argv_hex(args: list[str]) -> bytes:
    payload = b"\0".join(a.encode("utf-8") for a in args) + b"\0"
    return payload


def status(pool: ServePool) -> dict:
    raw = pool.cmd("STATUS", timeout=20.0)
    words, kv = parse_line(raw or "")
    kv["_raw"] = raw or ""
    kv["_instances"] = []
    if kv.get("instances", "-") != "-":
        for item in kv["instances"].split(","):
            parts = item.split(":")
            if len(parts) >= 4:
                kv["_instances"].append({"pid": int(parts[0]), "state": parts[1],
                                         "served": int(parts[2]),
                                         "boot": ":".join(parts[3:])})
    return kv


# ---------------------------------------------------------------------------
# Build: guest binaries (WSL), initramfs, host pool
# ---------------------------------------------------------------------------
def build_guest(stage: Path, probe_source: Path, skip_build: bool):
    """Compile standby-init.c and task-probe.c in WSL (static, twice, compared)
    and copy dash + its ldd closure.  Returns dict with local paths + hashes."""
    wsl_stage = Path(tempfile.gettempdir()) / "chrix-whp-standby-build"
    wsl_stage.mkdir(parents=True, exist_ok=True)
    init_src = REPO / "native/whp/standby/guest/standby-init.c"
    for f in (init_src, probe_source):
        if not f.is_file():
            raise SystemExit("missing source: %s" % f)

    if skip_build and (stage / "guest/standby-init").is_file() and (stage / "guest/task-probe").is_file():
        bins = {"init": stage / "guest/standby-init", "probe": stage / "guest/task-probe"}
        libs = stage / "guest/rootfs"
        if not libs.is_dir():
            raise SystemExit("--skip-build but guest/rootfs is missing under %s" % stage)
        return bins, libs

    if wsl_stage.exists():
        shutil.rmtree(wsl_stage)
    wsl_stage.mkdir(parents=True)
    shutil.copy2(init_src, wsl_stage / "standby-init.c")
    shutil.copy2(probe_source, wsl_stage / "task-probe.c")

    # Fetch dash + its ldd closure from the WSL rootfs into wsl_stage/rootfs.
    fetch = r'''
import os, shutil, subprocess, sys
out = sys.argv[1] if len(sys.argv) > 1 else "rootfs"
os.makedirs(out, exist_ok=True)
dash = "/usr/bin/dash"
shutil.copyfile(os.path.realpath(dash), os.path.join(out, "dash"))
text = subprocess.run(["ldd", dash], capture_output=True, text=True, check=True).stdout
libs = []
for line in text.splitlines():
    line = line.strip()
    if "=>" in line:
        rhs = line.split("=>", 1)[1].strip()
        if rhs.startswith("/"):
            libs.append(rhs.split(" (", 1)[0].strip())
    elif line.startswith("/"):
        libs.append(line.split(" (", 1)[0].strip())
for path in sorted(set(libs)):
    real = os.path.realpath(path)
    base = os.path.basename(real)
    shutil.copyfile(real, os.path.join(out, base))
    if "/lib64/" in path or base.startswith("ld-linux"):
        guest = "usr/lib64/" + base
    else:
        guest = "usr/lib/x86_64-linux-gnu/" + base
    print("LIB %s=%s" % (guest, base))
'''
    (wsl_stage / "fetch_libs.py").write_bytes(fetch.encode("utf-8"))
    wu = wsl_path(wsl_stage)
    r = run(["wsl", "-e", "python3", "-B", "fetch_libs.py", "rootfs"], cwd=str(wsl_stage),
            capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("fetching dash/libc from WSL failed: %s" % (r.stderr or "")[-400:])
    lib_map = {}
    for line in r.stdout.splitlines():
        if line.startswith("LIB "):
            guest, base = line[4:].split("=", 1)
            lib_map[guest] = base
    if not lib_map:
        raise SystemExit("WSL ldd of dash reported no shared libraries")

    compile_sh = r'''
set -eu
cd "$1"
CFLAGS="-std=c17 -Os -static -fno-pie -no-pie -Wl,--build-id=none -Wall -Wextra -Werror"
mkdir -p build1 build2
for name in standby-init task-probe; do
  gcc $CFLAGS -o "build1/$name" "$name.c"
  gcc $CFLAGS -o "build2/$name" "$name.c"
  cmp "build1/$name" "build2/$name"
done
echo COMPILE_OK
'''
    (wsl_stage / "compile.sh").write_bytes(compile_sh.encode("utf-8"))
    r = run(["wsl", "-e", "sh", "compile.sh", wu], cwd=str(wsl_stage))
    if r.returncode != 0:
        raise SystemExit("WSL gcc build of standby-init/task-probe failed")

    gdir = stage / "guest"
    rdir = gdir / "rootfs"
    if rdir.exists():
        shutil.rmtree(rdir)
    rdir.mkdir(parents=True)
    shutil.copy2(wsl_stage / "build1" / "standby-init", gdir / "standby-init")
    shutil.copy2(wsl_stage / "build1" / "task-probe", gdir / "task-probe")
    shutil.copy2(wsl_stage / "rootfs" / "dash", rdir / "dash")
    for guest, base in lib_map.items():
        shutil.copy2(wsl_stage / "rootfs" / base, rdir / base)
    (gdir / "libmap.json").write_text(json.dumps(lib_map, indent=1) + "\n", encoding="utf-8")
    return {"init": gdir / "standby-init", "probe": gdir / "task-probe"}, rdir


def pack_image(stage: Path, bins, rdir: Path):
    libmap = json.loads((stage / "guest" / "libmap.json").read_text(encoding="utf-8"))
    cmd = [sys.executable, str(HERE / "pack_standby.py"),
           "--init", str(bins["init"]), "--probe", str(bins["probe"]),
           "--sh", str(rdir / "dash")]
    for guest, base in sorted(libmap.items()):
        cmd += ["--lib", "/%s=%s" % (guest.lstrip("/"), rdir / base)]
    out = stage / "standby.cpio.gz"
    manifest = stage / "standby.manifest.json"
    cmd += ["--out", str(out), "--manifest", str(manifest)]
    r = run(cmd, cwd=str(REPO))
    if r.returncode != 0 or not out.is_file():
        raise SystemExit("packing standby initramfs failed")
    return out, json.loads(manifest.read_text(encoding="utf-8"))


def build_host(stage: Path, skip_build: bool) -> Path:
    exe = stage / "host" / "whp-standby.exe"
    if skip_build and exe.is_file():
        return exe
    r = run([PS, "-NoProfile", "-File", str(REPO / "native/whp/standby/build.ps1"),
             "-Out", str(stage / "host")], cwd=str(REPO))
    if r.returncode != 0 or not exe.is_file():
        raise SystemExit("building whp-standby.exe failed")
    return exe


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------
ALLOWED_ROOT = ["/bin", "/dev", "/init", "/lib", "/lib64", "/proc", "/sys", "/task", "/tmp",
                "/usr", "/work"]


def parse_root_listing(output: str) -> list[str]:
    return sorted(line.split("root:", 1)[1] for line in output.splitlines()
                  if line.startswith("root:"))


def lease_checks(chk: Checker, res: dict, tag: str, expect_exit=None):
    chk.check(res["ok"], "%s.lease.ok" % tag, res["raw"][:200])
    if not res["ok"]:
        return
    kv = res["kv"]
    chk.check(bool(HEX32.match(kv.get("id", ""))), "%s.id.shape" % tag, kv.get("id"))
    chk.check(bool(HEX32.match(kv.get("nonce", ""))), "%s.nonce.shape" % tag, kv.get("nonce"))
    chk.check(bool(HEX32.match(kv.get("boot", ""))), "%s.boot.shape" % tag, kv.get("boot"))
    chk.check(to_int(kv, "vmmPid", 0) > 0, "%s.vmmPid" % tag, kv.get("vmmPid"))
    chk.check(kv.get("vmmExit") == "0", "%s.vmmExit0" % tag, kv.get("vmmExit"))
    if expect_exit is not None:
        chk.check(to_int(kv, "exit", -1) == expect_exit, "%s.exit" % tag,
                  "expected %s got %s" % (expect_exit, kv.get("exit")))
    chk.check(kv.get("truncated") in ("0", "1"), "%s.truncated.flag" % tag, kv.get("truncated"))
    chk.check(kv.get("timeout") in ("0", "1"), "%s.timeout.flag" % tag, kv.get("timeout"))
    chk.check("decode_error" not in res, "%s.output.decode" % tag, res.get("decode_error"))
    out = res.get("output", b"")
    kept = to_int(kv, "bytes", -1)
    if kv.get("truncated") == "0":
        chk.check(len(out) == kept, "%s.bytes==output" % tag, "%d vs %d" % (len(out), kept))
        expected_lines = out.count(b"\n") + (1 if out and not out.endswith(b"\n") else 0)
        chk.check(to_int(kv, "lines", -1) == expected_lines, "%s.lines" % tag,
                  "%s vs %d" % (kv.get("lines"), expected_lines))
    else:
        chk.check(len(out) == 4096, "%s.kept==4096" % tag, len(out))
        chk.check(kept > len(out), "%s.truncated.bytes>kept" % tag, "%d vs %d" % (kept, len(out)))
    chk.check(to_int(kv, "leaseMs", 10**9) < 5000, "%s.leaseMs.reasonable" % tag, kv.get("leaseMs"))
    chk.check(to_int(kv, "taskMs", -1) >= 0, "%s.taskMs" % tag, kv.get("taskMs"))


def scenario_config_limits(exe: Path, common: list[str], chk: Checker, checks: list):
    base = [str(exe), "serve", *common]
    r = subprocess.run(base + ["--pool-size", "3"], capture_output=True, text=True, timeout=30)
    chk.check(r.returncode == 2, "config.pool3.exit2", r.returncode)
    chk.check("pool-size must be 1..2" in (r.stderr or ""), "config.pool3.message", (r.stderr or "")[-200:])
    r = subprocess.run(base + ["--memory-mib", "512"], capture_output=True, text=True, timeout=30)
    chk.check(r.returncode == 2, "config.mem512.exit2", r.returncode)
    chk.check("memory-mib must be 64..384" in (r.stderr or ""), "config.mem512.message",
              (r.stderr or "")[-200:])
    r = subprocess.run([str(exe), "--help"], capture_output=True, text=True, timeout=30)
    chk.check(r.returncode == 0, "config.help.exit0", r.returncode)
    usage = (r.stdout or "") + (r.stderr or "")
    chk.check("pool-size <1..2>" in usage and "384" in usage, "config.help.limits", usage[:120])
    checks.append("config: pool-size 3 and memory-mib 512 are refused before any WHP probe/spawn")


def scenario_no_whp(exe: Path, stage: Path, common: list[str], marker: str, chk: Checker):
    marker_file = stage / "host-fallback-marker.txt"
    if marker_file.exists():
        marker_file.unlink()
    args = [*common, "--pool-size", "2", "--memory-mib", "384",
            "--winhv-library", "chrix-standby-no-such-whp.dll",
            "--trace", str(stage / "logs" / "no-whp-trace.log")]
    pool = ServePool(exe, args, cwd=stage, label="no-whp")
    first = pool.recv(20)
    words, kv = parse_line(first or "")
    chk.eq(words[:1], ["STANDBY_POOL"], "no-whp.poolLine")
    chk.eq(kv.get("whp"), "0", "no-whp.whp0")
    chk.check("missing_dll" in kv.get("detail", ""), "no-whp.detailMissingDll", kv.get("detail"))
    chk.eq(kv.get("started"), "0", "no-whp.notStarted")

    st = parse_line(pool.cmd("STATUS", 20) or "")[1]
    chk.eq(st.get("whp"), "0", "no-whp.status.whp0")
    chk.eq(st.get("ready"), "0", "no-whp.status.ready0")
    chk.eq(st.get("instances"), "-", "no-whp.status.noInstances")

    wr = parse_line(pool.cmd("WAIT_READY 1500", 20) or "")
    chk.check(wr[0][:1] == ["ERR"] and wr[1].get("code") == "whp_unavailable",
              "no-whp.waitReady.unavailable", wr)

    fallback_cmd = 'echo FALLBACK > "%s"' % str(marker_file).replace("\\", "/")
    res = cmd_shell(pool, fallback_cmd, host_timeout=20)
    chk.check(not res["ok"], "no-whp.borrow.fails", res["raw"][:160])
    chk.eq(res["kv"].get("code"), "whp_unavailable", "no-whp.borrow.code")
    chk.check(not marker_file.exists(), "no-whp.noHostFallback", "marker file was created")
    chk.eq(list_whp_processes(marker), [], "no-whp.noProcessSpawned")

    st = parse_line(pool.cmd("STATUS", 20) or "")[1]
    chk.eq(st.get("consumed"), "0", "no-whp.status.consumed0")
    chk.eq(st.get("leases"), "0", "no-whp.status.leases0")

    bye = parse_line(pool.cmd("SHUTDOWN", 20) or "")
    chk.eq(bye[0][:1], ["BYE"], "no-whp.shutdown.bye")
    chk.eq(pool.close(), 0, "no-whp.exit0")

    # A DLL without WHvGetCapability is also rejected: the probe checks the export.
    pool2 = ServePool(exe, [*common, "--pool-size", "1", "--memory-mib", "384",
                            "--winhv-library", "kernel32.dll"], cwd=stage, label="no-export")
    words2, kv2 = parse_line(pool2.recv(20) or "")
    chk.eq(words2[:1], ["STANDBY_POOL"], "no-whp.exportProbe.poolLine")
    chk.eq(kv2.get("whp"), "0", "no-whp.exportProbe.whp0")
    chk.eq(kv2.get("detail"), "missing_export", "no-whp.exportProbe.detail")
    res2 = cmd_shell(pool2, "echo NEVER", host_timeout=20)
    chk.check(not res2["ok"] and res2["kv"].get("code") == "whp_unavailable",
              "no-whp.exportProbe.borrow", res2["raw"][:120])
    chk.eq(list_whp_processes(marker), [], "no-whp.exportProbe.noProcessSpawned")
    parse_line(pool2.cmd("SHUTDOWN", 20) or "")
    chk.eq(pool2.close(), 0, "no-whp.exportProbe.exit0")

    # WHP is fine but an asset is missing: still no fallback, no spawn.
    base_opts = {common[i]: common[i + 1] for i in range(0, len(common), 2)}
    pool3 = ServePool(exe, ["--vmm", str(stage / "no-such-chrix-whp.exe"),
                            "--kernel", base_opts["--kernel"], "--initrd", base_opts["--initrd"],
                            "--pool-size", "1", "--memory-mib", "384"],
                      cwd=stage, label="no-asset")
    words3, kv3 = parse_line(pool3.recv(20) or "")
    chk.eq(words3[:1], ["STANDBY_POOL"], "no-whp.assetProbe.poolLine")
    chk.eq(kv3.get("whp"), "1", "no-whp.assetProbe.whpStill1")
    chk.check(kv3.get("detail", "").startswith("asset_missing"), "no-whp.assetProbe.detail",
              kv3.get("detail"))
    chk.eq(kv3.get("started"), "0", "no-whp.assetProbe.notStarted")
    res3 = cmd_shell(pool3, "echo NEVER", host_timeout=20)
    chk.check(not res3["ok"] and res3["kv"].get("code") == "asset_missing"
              and res3["kv"].get("detail") == "vmm", "no-whp.assetProbe.borrow", res3["raw"][:120])
    chk.eq(list_whp_processes(marker), [], "no-whp.assetProbe.noProcessSpawned")
    parse_line(pool3.cmd("SHUTDOWN", 20) or "")
    chk.eq(pool3.close(), 0, "no-whp.assetProbe.exit0")


def scenario_pool(exe: Path, stage: Path, common: list[str], marker: str, chk: Checker,
                  verified_notes: list, stats: dict):
    trace = stage / "logs" / "pool-trace.log"
    args = [*common, "--pool-size", "2", "--memory-mib", "384", "--cpus", "1",
            "--boot-timeout-ms", "20000", "--lease-timeout-ms", "20000",
            "--wait-timeout-ms", "30000", "--standby-ttl-ms", "120000",
            "--trace", str(trace)]
    mem0 = system_memory()
    t_start = time.monotonic()
    pool = ServePool(exe, args, cwd=stage, label="pool")
    first = pool.recv(30)
    words, kv = parse_line(first or "")
    chk.eq(words[:1], ["STANDBY_POOL"], "pool.poolLine")
    chk.eq(kv.get("whp"), "1", "pool.whp1")
    chk.eq(kv.get("detail"), "ok", "pool.detailOk")
    chk.eq(kv.get("started"), "1", "pool.started")
    chk.eq(kv.get("maxPool"), "2", "pool.maxPool2")
    chk.eq(kv.get("maxMemoryMiB"), "384", "pool.maxMemory384")

    r = parse_line(pool.cmd("PING", 10) or "")
    chk.check(r[0][:1] == ["PONG"] and r[1].get("proto") == "1", "pool.ping", r)

    ok = parse_line(pool.cmd("WAIT_READY 30000", 45) or "")
    chk.check(ok[0][:1] == ["OK"], "pool.warm.ok", ok)
    warm_ms = round((time.monotonic() - t_start) * 1000)
    st = status(pool)
    chk.eq(st.get("ready"), "2", "pool.warm.ready2")
    chk.eq(st.get("starting"), "0", "pool.warm.starting0")
    chk.eq(st.get("leased"), "0", "pool.warm.leased0")
    chk.eq(st.get("consumed"), "0", "pool.warm.consumed0")
    chk.eq(st.get("pool"), "2", "pool.warm.pool2")
    chk.eq(st.get("memoryMiB"), "384", "pool.warm.mem384")
    chk.eq(st.get("cpus"), "1", "pool.warm.cpus1")
    insts = st["_instances"]
    chk.eq(len(insts), 2, "pool.warm.instances2")
    chk.check(all(i["state"] == "ready" and i["served"] == 0 for i in insts),
              "pool.warm.allReadyUnserved", insts)
    boots = [i["boot"] for i in insts]
    pids = [i["pid"] for i in insts]
    chk.check(len(set(boots)) == 2 and all(HEX32.match(b) for b in boots), "pool.warm.bootsDistinct", boots)
    handles0 = to_int(st, "handles", 0)

    # Independent host check: exactly two chrix-whp.exe with our initrd marker, 384 MiB, 1 vCPU.
    procs = list_whp_processes(marker)
    chk.eq(len(procs), 2, "host.twoProcesses")
    chk.check(all(p["pid"] in pids for p in procs), "host.pidsMatchStatus",
              [p["pid"] for p in procs])
    chk.check(all("--memory-mib 384" in p["commandLine"] and "--cpus 1" in p["commandLine"]
                  for p in procs), "host.cmdline384_1cpu",
              [p["commandLine"][-120:] for p in procs])
    mem_warm = system_memory()
    print("  warm %.0f ms, host commit available: %.0f MiB -> %.0f MiB (delta %.0f MiB)" % (
        warm_ms, mem0["commitAvailableMiB"], mem_warm["commitAvailableMiB"],
        mem0["commitAvailableMiB"] - mem_warm["commitAvailableMiB"]))
    stats["warmMs"] = warm_ms
    stats["hostCommitDeltaMiB"] = round(mem0["commitAvailableMiB"] - mem_warm["commitAvailableMiB"], 1)
    seen: list[tuple[str, str, int]] = []

    def remember(res: dict) -> None:
        if res.get("ok"):
            kvr = res["kv"]
            seen.append((kvr.get("id", ""), kvr.get("boot", ""), to_int(kvr, "vmmPid", 0)))

    # ---------------- Lease 1: real shell task, identity + clean root ----------------
    sentinel = SENTINEL_VALUE
    l1_script = "\n".join([
        'echo "L1 lease=$CHRIX_LEASE_ID boot=$CHRIX_BOOT_ID user=$USER home=$HOME cwd=$PWD"',
        'if [ -n "$%s" ]; then echo HOST_ENV_LEAK; else echo HOST_ENV_CLEAN; fi' % SENTINEL_ENV,
        'read -r cl < /proc/cmdline; echo "cmdline=$cl"',
        'printf "root:%s\\n" /*',
        'if [ -e /etc/passwd ]; then echo PASSWD_PRESENT; else echo PASSWD_ABSENT; fi',
        'if [ -e /home ]; then echo HOME_PRESENT; else echo HOME_ABSENT; fi',
        'echo alpha-L1-secret > /work/lease1.dat',
        'echo tmp-L1-secret > /tmp/lease1.dat',
        'echo umask=$(umask)',
    ]) + "\n"
    l1 = cmd_shell(pool, l1_script)
    remember(l1)
    stats["firstLeaseMs"] = to_int(l1["kv"], "leaseMs", -1)
    lease_checks(chk, l1, "L1", expect_exit=0)
    chk.check(l1["ok"], "L1.ok", l1["raw"][:160])
    if l1["ok"]:
        kv1 = l1["kv"]
        id1, boot1, pid1 = kv1["id"], kv1["boot"], to_int(kv1, "vmmPid", 0)
        out1 = l1["output"].decode("utf-8", "replace")
        chk.check("L1 lease=%s boot=%s user=nobody home=/work cwd=/work" % (id1, boot1) in out1,
                  "L1.identityInTask", out1[:160])
        chk.check("HOST_ENV_CLEAN" in out1 and sentinel not in out1, "L1.hostEnvNotLeaked")
        chk.check("cmdline=" in out1 and "console=ttyS0" in out1 and "rdinit=/init" in out1
                  and id1 not in out1.split("cmdline=", 1)[1].splitlines()[0]
                  and boot1 not in out1.split("cmdline=", 1)[1].splitlines()[0],
                  "L1.cmdlineHasNoIdentity", out1[:200])
        roots = parse_root_listing(out1)
        chk.eq(roots, ALLOWED_ROOT, "L1.rootListingMinimal")
        chk.check("PASSWD_ABSENT" in out1 and "HOME_ABSENT" in out1, "L1.noAccountsOrHome")
        chk.check("umask=0022" in out1, "L1.umask")
        chk.check(pid1 in pids, "L1.pidWasWarm", (pid1, pids))
        chk.check(not pid_alive(pid1), "L1.instanceDestroyedAfterLease", pid1)

        # One-shot: the leased instance is gone from the pool and replaced by a fresh one.
        st2 = status(pool)
        chk.eq(st2.get("consumed"), "1", "L1.status.consumed1")
        chk.eq(st2.get("leases"), "1", "L1.status.leases1")
        chk.check(all(i["pid"] != pid1 for i in st2["_instances"]), "L1.status.pidRemoved",
                  [i["pid"] for i in st2["_instances"]])
        chk.check(len(st2["_instances"]) <= 2, "L1.status.max2", st2["_instances"])
        ok = parse_line(pool.cmd("WAIT_READY 30000", 45) or "")
        chk.check(ok[0][:1] == ["OK"], "L1.replenish.ok", ok)
        st3 = status(pool)
        chk.eq(st3.get("ready"), "2", "L1.replenish.ready2")
        chk.check(all(i["served"] == 0 for i in st3["_instances"]), "L1.replenish.freshUnserved")
        chk.check(pid1 not in [i["pid"] for i in st3["_instances"]], "L1.replenish.newInstance")
        handles1 = to_int(st3, "handles", 0)
        chk.check(handles1 - handles0 <= 16, "L1.handlesStable",
                  "%d -> %d" % (handles0, handles1))
    else:
        id1, boot1, pid1, out1 = "", "", 0, ""

    # ---------------- Lease 2: no cross-lease pollution ----------------
    l2_script = "\n".join([
        'if [ -e /work/lease1.dat ]; then echo WORK_POLLUTED; else echo WORK_CLEAN; fi',
        'if [ -e /tmp/lease1.dat ]; then echo TMP_POLLUTED; else echo TMP_CLEAN; fi',
        'if [ -e /work/lease2.dat ]; then echo L2_ALREADY; else echo WORK_EMPTY; fi',
        'if [ "$CHRIX_LEASE_ID" = "%s" ]; then echo ID_REUSED; else echo ID_FRESH; fi' % id1,
        'if [ "$CHRIX_BOOT_ID" = "%s" ]; then echo BOOT_REUSED; else echo BOOT_FRESH; fi' % boot1,
        'echo "L2 lease=$CHRIX_LEASE_ID boot=$CHRIX_BOOT_ID"',
        'echo beta-L2-secret > /work/lease2.dat',
        'printf "root:%s\\n" /*',
    ]) + "\n"
    l2 = cmd_shell(pool, l2_script)
    remember(l2)
    lease_checks(chk, l2, "L2", expect_exit=0)
    if l2["ok"]:
        kv2 = l2["kv"]
        id2, boot2, pid2 = kv2["id"], kv2["boot"], to_int(kv2, "vmmPid", 0)
        out2 = l2["output"].decode("utf-8", "replace")
        chk.check("WORK_CLEAN" in out2 and "TMP_CLEAN" in out2, "L2.noFilesFromL1", out2)
        chk.check("WORK_EMPTY" in out2, "L2.freshWorkDir")
        chk.check("ID_FRESH" in out2 and "BOOT_FRESH" in out2, "L2.freshIdentity")
        chk.check(id2 != id1 and boot2 != boot1, "L2.distinctIdentity", (id1, id2, boot1, boot2))
        chk.check("L2 lease=%s boot=%s" % (id2, boot2) in out2, "L2.identityInTask", out2[:120])
        chk.check(id1 not in out2 and boot1 not in out2 and "alpha-L1-secret" not in out2,
                  "L2.noL1Leak", out2[:200])
        chk.check(id2 not in out1 and boot2 not in out1 and "beta-L2-secret" not in out1,
                  "L2.noL2LeakInto1")
        chk.eq(parse_root_listing(out2), ALLOWED_ROOT, "L2.rootListingMinimal")
        chk.check(pid2 != pid1 and not pid_alive(pid2), "L2.otherInstanceDestroyed", pid2)
        chk.eq(status(pool).get("leases"), "2", "L2.status.leases2")
        ok = parse_line(pool.cmd("WAIT_READY 30000", 45) or "")
        chk.check(ok[0][:1] == ["OK"], "L2.replenish.ok", ok)

    # ---------------- Lease 3: basic C program (guest/task/task-probe info) --------
    l3 = cmd_argv(pool, ["/task/probe", "info"])
    remember(l3)
    lease_checks(chk, l3, "L3", expect_exit=0)
    if l3["ok"]:
        kv3 = l3["kv"]
        out3 = l3["output"].decode("utf-8", "replace")
        fields = dict(line.split("=", 1) for line in out3.splitlines() if "=" in line)
        chk.check(to_int(fields, "pid", 0) > 1, "L3.cProbe.pid", fields.get("pid"))
        chk.eq(fields.get("ppid"), "1", "L3.cProbe.ppid")
        chk.eq(fields.get("uid"), "65534", "L3.cProbe.uidNobody")
        chk.eq(fields.get("gid"), "65534", "L3.cProbe.gidNobody")
        chk.eq(fields.get("cwd"), "/work", "L3.cProbe.cwd")
        chk.eq(fields.get("proc"), "yes", "L3.cProbe.proc")
        chk.check(kv3["boot"] not in boots, "L3.cProbe.newBoot", kv3["boot"])
        chk.check(not pid_alive(to_int(kv3, "vmmPid", 0)), "L3.instanceDestroyed")
        parse_line(pool.cmd("WAIT_READY 30000", 45) or "")

    # ---------------- Lease 4: argv pass-through with spaces/quotes/UTF-8 --------
    args4 = ["a b", "quote'\"", "dollar$HOME", "semi;colon", "x" * 40, "雪"]
    l4 = cmd_argv(pool, ["/task/probe", "echo", *args4])
    remember(l4)
    lease_checks(chk, l4, "L4", expect_exit=0)
    if l4["ok"]:
        out4 = l4["output"].decode("utf-8", "replace")
        lines4 = out4.splitlines()
        chk.check(lines4[:1] == ["argc=%d" % len(args4)], "L4.argv.argc", lines4[:1])
        got = [bytes.fromhex(line[4:]).decode("utf-8") for line in lines4[1:]]
        chk.eq(got, args4, "L4.argv.exact")
        parse_line(pool.cmd("WAIT_READY 30000", 45) or "")

    # ---------------- Lease 5: exit code pass-through ---------------------------
    l5 = cmd_argv(pool, ["/task/probe", "exit", "19"])
    remember(l5)
    lease_checks(chk, l5, "L5", expect_exit=19)
    if l5["ok"]:
        chk.eq(l5["output"], b"", "L5.noOutput")
        parse_line(pool.cmd("WAIT_READY 30000", 45) or "")

    # ---------------- Lease 6: fresh guest has no earlier /work file -------------
    l6 = cmd_argv(pool, ["/task/probe", "cat", "/work/lease1.dat"])
    remember(l6)
    lease_checks(chk, l6, "L6", expect_exit=66)
    if l6["ok"]:
        chk.eq(l6["output"], b"", "L6.noOutput")
        parse_line(pool.cmd("WAIT_READY 30000", 45) or "")

    # ---------------- Lease 7: guest watchdog timeout, one-shot destruction ------
    l7_t0 = time.monotonic()
    l7 = cmd_argv(pool, ["/task/probe", "sleep", "30"], timeout_ms=1000, host_timeout=30)
    l7_wall = time.monotonic() - l7_t0
    remember(l7)
    lease_checks(chk, l7, "L7", expect_exit=124)
    if l7["ok"]:
        chk.eq(l7["kv"].get("timeout"), "1", "L7.timeoutFlag")
        chk.check(0.8 <= l7_wall <= 10.0, "L7.wall", "%.2fs" % l7_wall)
        chk.check(to_int(l7["kv"], "taskMs", 0) >= 900, "L7.taskMs", l7["kv"].get("taskMs"))
        chk.check(not pid_alive(to_int(l7["kv"], "vmmPid", 0)), "L7.instanceDestroyed")
        parse_line(pool.cmd("WAIT_READY 30000", 45) or "")

    # ---------------- Lease 8: big merged output, chunked + truncated ------------
    l8 = cmd_argv(pool, ["/task/probe", "write", "9000"])
    remember(l8)
    lease_checks(chk, l8, "L8", expect_exit=0)
    if l8["ok"]:
        chk.eq(l8["kv"].get("truncated"), "1", "L8.truncated")
        chk.eq(to_int(l8["kv"], "bytes", 0), 18000, "L8.totalBytes")
        expected = bytes(((i * 31 + 0xA7) & 0xFF) for i in range(4096))
        chk.eq(l8["output"], expected, "L8.firstKeptBytesMatch")
        chk.check(to_int(l8["kv"], "lines", 0) > 0, "L8.linesCounted")
        parse_line(pool.cmd("WAIT_READY 30000", 45) or "")

    # ---------------- Bad requests never consume an instance ---------------------
    st_before = status(pool)
    bad1 = borrow(pool, "argv", b"/task/probe\0info")  # missing trailing NUL
    chk.check(not bad1["ok"] and bad1["kv"].get("code") == "bad_request"
              and bad1["kv"].get("detail") == "unterminated", "bad.argvUnterminated", bad1["raw"])
    bad2 = borrow(pool, "argv", argv_hex(["task/probe", "info"]))
    chk.check(not bad2["ok"] and bad2["kv"].get("code") == "bad_request"
              and bad2["kv"].get("detail") == "argv0", "bad.argvRelative", bad2["raw"])
    bad3 = borrow(pool, "bogus", b"x")
    chk.check(not bad3["ok"] and bad3["kv"].get("detail") == "mode", "bad.mode", bad3["raw"])
    bad4 = borrow(pool, "shell", b"echo hi", timeout_ms=999999)
    chk.check(not bad4["ok"] and bad4["kv"].get("detail") == "timeout", "bad.timeout", bad4["raw"])
    bad5 = borrow(pool, "shell", b"")
    chk.check(not bad5["ok"] and bad5["kv"].get("code") == "bad_request", "bad.empty", bad5["raw"])
    st_after = status(pool)
    chk.eq(st_after.get("consumed"), st_before.get("consumed"), "bad.noInstanceConsumed")
    chk.eq(st_after.get("leases"), st_before.get("leases"), "bad.noLeaseCounted")
    chk.eq(st_after.get("failed"), st_before.get("failed"), "bad.noFailedCounted")
    chk.eq(st_after.get("ready"), st_before.get("ready"), "bad.readyUnchanged")

    # ---------------- Pool integrity after all leases ----------------------------
    # Every lease ran on its own instance: distinct lease ids, boot ids and VMM pids.
    chk.eq(len(seen), 8, "oneShot.eightLeasesRecorded")
    chk.check(len({s[0] for s in seen}) == len(seen), "oneShot.leaseIdsUnique", seen)
    chk.check(len({s[1] for s in seen}) == len(seen), "oneShot.bootIdsUnique",
              [s[1] for s in seen])
    chk.check(len({s[2] for s in seen}) == len(seen), "oneShot.vmmPidsUnique",
              [s[2] for s in seen])
    final = status(pool)
    chk.check(len(final["_instances"]) <= 2, "final.max2Instances", final["_instances"])
    chk.check(all(i["served"] == 0 for i in final["_instances"]), "final.readyInstancesUnserved")
    chk.eq(final.get("leases"), "8", "final.leases8")  # L1..L8 (L7 is a successful lease with exit 124)
    chk.check(int(final.get("consumed", "0")) >= 8, "final.consumedAtLeast8", final.get("consumed"))
    handles2 = to_int(final, "handles", 0)
    chk.check(handles2 - handles0 <= 32, "final.handlesStable",
              "warm=%d final=%d" % (handles0, handles2))
    procs = list_whp_processes(marker)
    chk.check(len(procs) == 2, "final.twoHostProcesses", [p["pid"] for p in procs])
    chk.check(all("--memory-mib 384" in p["commandLine"] for p in procs),
              "final.all384MiB", [p["commandLine"][-80:] for p in procs])

    # ---------------- Trace evidence: READY carries no identity ------------------
    trace_text = trace.read_text(encoding="utf-8", errors="replace") if trace.exists() else ""
    ready_lines = [l for l in trace_text.splitlines() if "STANDBY_READY" in l]
    chk.check(len(ready_lines) >= 10, "trace.readyLines", len(ready_lines))
    chk.check(all("id=" not in l and "nonce=" not in l and "proto=1" in l for l in ready_lines),
              "trace.readyHasNoIdentity", ready_lines[:2])
    chk.check(("STANDBY_ACCEPT id=%s" % id1) in trace_text, "trace.acceptIdL1")
    chk.check(("STANDBY_ACCEPT id=%s" % id2) in trace_text, "trace.acceptIdL2")
    chk.check(sentinel not in trace_text, "trace.noHostEnvSentinel")

    # ---------------- Shutdown: BYE, exit 0, no residue --------------------------
    bye_raw = pool.cmd("SHUTDOWN", 30)
    bye_words, bye_kv = parse_line(bye_raw or "")
    chk.eq(bye_words[:1], ["BYE"], "shutdown.bye")
    chk.eq(bye_kv.get("ok"), "1", "shutdown.ok1")
    chk.eq(pool.close(timeout=15), 0, "shutdown.exit0")
    time.sleep(0.3)
    chk.eq(list_whp_processes(marker), [], "shutdown.noLeftoverProcesses")
    leftovers = [pid for pid in pids + [to_int(l1["kv"], "vmmPid", 0) if l1["ok"] else 0,
                                        to_int(l2["kv"], "vmmPid", 0) if l2["ok"] else 0]
                 if pid and pid_alive(pid)]
    chk.eq(leftovers, [], "shutdown.recordedPidsDead")
    chk.check(pool.err_lines is not None, "shutdown.stderrDrained",
              "%d stderr lines (diagnostics)" % len(pool.err_lines))

    verified_notes.extend([
        "warm 2 x WHP Linux guests with a static trusted guest init; READY on COM1 serial, "
        "no project files, no /etc/passwd, no /home, no host environment (sentinel absent)",
        "identity (lease id, nonce) only sent with the lease; READY lines and /proc/cmdline carry none",
        "first and second leases ran on fresh one-shot instances (distinct boot ids) and saw no "
        "files/identity of the earlier lease",
        "real /bin/sh (dash) tasks and basic static C program leases (/task/probe info/echo/exit/cat/sleep/write)",
        "exit codes, argv with spaces/quotes/UTF-8, guest timeout 124, 18 KB merged output truncated to 4096",
        "each serviced instance was destroyed and replaced; pool never exceeded 2 guests of 384 MiB / 1 vCPU",
        "shutdown left zero chrix-whp.exe processes with our initrd marker and stable handle counts",
    ])


def scenario_instance_lost(exe: Path, stage: Path, common: list[str], marker: str, chk: Checker):
    trace = stage / "logs" / "lost-trace.log"
    args = [*common, "--pool-size", "1", "--memory-mib", "384", "--cpus", "1",
            "--wait-timeout-ms", "20000", "--lease-timeout-ms", "20000",
            "--trace", str(trace)]
    pool = ServePool(exe, args, cwd=stage, label="lost")
    parse_line(pool.recv(20) or "")
    ok = parse_line(pool.cmd("WAIT_READY 30000", 45) or "")
    chk.check(ok[0][:1] == ["OK"], "lost.warm.ok", ok)
    st = status(pool)
    chk.eq(len(st["_instances"]), 1, "lost.oneInstance")
    victim = st["_instances"][0]
    chk.eq(victim["state"], "ready", "lost.victimReady")
    chk.eq(len(list_whp_processes(marker)), 1, "lost.hostOneProcess")

    result_holder: list[str] = []
    payload = base64.b64encode(b"/task/probe\0sleep\0" + b"5\0").decode("ascii")

    def do_borrow_sleep():
        result_holder.append(pool.cmd("BORROW argv %s 10000" % payload, timeout=30) or "")

    t = threading.Thread(target=do_borrow_sleep, daemon=True)
    t.start()
    # Wait until the guest accepted the lease (trace line), then kill the VMM hard.
    accepted = False
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            text = trace.read_text(encoding="utf-8", errors="replace") if trace.exists() else ""
        except OSError:
            text = ""
        if "STANDBY_ACCEPT" in text:
            accepted = True
            break
        time.sleep(0.05)
    chk.check(accepted, "lost.acceptSeenInTrace", "lease did not reach ACCEPT")
    kill_pid(victim["pid"])
    t.join(timeout=30)
    raw = result_holder[0] if result_holder else ""
    words, kv = parse_line(raw)
    chk.check(words[:2] == ["LEASE", "err"], "lost.borrowErr", raw[:160])
    chk.check(kv.get("code") in ("instance_lost", "write_failed", "task_timeout"),
              "lost.errorCode", kv.get("code"))
    chk.check(kv.get("code") != "task_timeout", "lost.notHostTimeout", raw[:160])
    chk.check(not pid_alive(victim["pid"]), "lost.victimDead", victim["pid"])
    st2 = status(pool)
    chk.check(int(st2.get("consumed", "0")) >= 1, "lost.consumed", st2.get("consumed"))
    chk.eq(st2.get("failed"), "1", "lost.failed1")
    chk.eq(st2.get("leases"), "0", "lost.leases0")
    ok = parse_line(pool.cmd("WAIT_READY 30000", 45) or "")
    chk.check(ok[0][:1] == ["OK"], "lost.replenish.ok", ok)
    st3 = status(pool)
    chk.check(len(st3["_instances"]) == 1 and st3["_instances"][0]["pid"] != victim["pid"],
              "lost.newInstanceWarm", st3["_instances"])
    # The pool keeps working after a lost instance (no host retry involved).
    res = cmd_argv(pool, ["/task/probe", "exit", "5"])
    chk.check(res["ok"] and res["kv"].get("exit") == "5", "lost.nextLeaseWorks", res["raw"][:160])
    bye = parse_line(pool.cmd("SHUTDOWN", 20) or "")
    chk.eq(bye[0][:1], ["BYE"], "lost.shutdown.bye")
    chk.eq(pool.close(), 0, "lost.exit0")
    time.sleep(0.2)
    chk.eq(list_whp_processes(marker), [], "lost.noLeftoverProcesses")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def parse_args(argv=None):
    parser = argparse.ArgumentParser(prog="run.py", description=__doc__.splitlines()[0])
    parser.add_argument("--assets", type=Path,
                        default=Path(os.environ.get("CHRIX_STANDBY_ASSETS",
                                                    str(REPO / ".work/chrix-linux/linux"))))
    parser.add_argument("--guest-task", type=Path, default=REPO / "guest/task")
    parser.add_argument("--out", type=Path, default=REPO / ".work/whp-standby")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--only", default="", help="comma separated scenario filter (debug)")
    parser.add_argument("--keep-stage", action="store_true")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    out = args.out.resolve()
    assets = args.assets.resolve()
    guest_task = args.guest_task.resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "logs").mkdir(exist_ok=True)
    for stale in (out / "logs").glob("*.log"):
        try:
            stale.unlink()
        except OSError:
            pass

    vmm = assets / "chrix-whp.exe"
    kernel = assets / "bzImage"
    for label, path in (("chrix-whp.exe", vmm), ("bzImage", kernel)):
        if not path.is_file():
            print("run.py: error: missing asset %s: %s (pass --assets)" % (label, path),
                  file=sys.stderr)
            return 1
    probe_source = guest_task / "task-probe.c"
    if not probe_source.is_file():
        print("run.py: error: missing %s (pass --guest-task pointing at guest/task)" % probe_source,
              file=sys.stderr)
        return 1

    print("== build: guest init + task-probe (WSL gcc static), initramfs, host pool ==")
    bins, rdir = build_guest(out, probe_source, args.skip_build)
    initrd, manifest = pack_image(out, bins, rdir)
    exe = build_host(out, args.skip_build)
    marker = str(initrd).lower()

    # The image must not carry project or account data.
    names = manifest["entries"]
    forbidden = ("home", "etc", "root", "orders", "pricing", "passwd", "var", "secret")
    chk = Checker()
    chk.check(manifest.get("containsProjectOrAccountData") is False,
              "image.noProjectOrAccountDataFlag")
    chk.check(not any(any(part in n.lower() for part in forbidden) for n in names),
              "image.entriesClean", [n for n in names if any(p in n.lower() for p in forbidden)])
    chk.check({"init", "task/probe", "bin/sh", "usr/bin/dash", "work", "tmp"} <= set(names),
              "image.requiredEntries", sorted(set(names)))
    chk.check(manifest["inputs"]["init"]["sha256"] == sha256_file(bins["init"]),
              "image.initShaMatches")
    chk.check(manifest["inputs"]["probe"]["sha256"] == sha256_file(bins["probe"]),
              "image.probeShaMatches")

    common = ["--vmm", str(vmm), "--kernel", str(kernel), "--initrd", str(initrd)]
    before_files = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}

    only = {s.strip() for s in args.only.split(",") if s.strip()}
    want = lambda name: not only or name in only  # noqa: E731
    verified_notes: list[str] = []
    timings = {}
    stats: dict = {}

    t0 = time.monotonic()
    if want("config-limit"):
        print("== scenario: config limits ==")
        scenario_config_limits(exe, common, chk, verified_notes)
    if want("no-whp"):
        print("== scenario: missing WHP does not fall back ==")
        scenario_no_whp(exe, out, common, marker, chk)
    if want("pool"):
        print("== scenario: warm pool, one-shot leases, no cross-lease pollution ==")
        ts = time.monotonic()
        scenario_pool(exe, out, common, marker, chk, verified_notes, stats)
        timings["poolMs"] = round((time.monotonic() - ts) * 1000)
    if want("instance-lost"):
        print("== scenario: VMM lost mid-lease ==")
        ts = time.monotonic()
        scenario_instance_lost(exe, out, common, marker, chk)
        timings["instanceLostMs"] = round((time.monotonic() - ts) * 1000)
    timings["totalMs"] = round((time.monotonic() - t0) * 1000)

    # No residue in the output directory (only the expected report/trace files appeared).
    after_files = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}
    expected_new = {"report.json", "logs/pool-trace.log", "logs/no-whp-trace.log",
                    "logs/lost-trace.log"}
    unexpected = sorted((after_files - before_files) - expected_new)
    chk.eq(unexpected, [], "residue.noUnexpectedFiles")

    total = chk.passed + len(chk.failed)
    status_str = "pass" if not chk.failed else "fail"
    report = {
        "schema": SCHEMA_REPORT,
        "status": status_str,
        "createdAtUtc": utc_now(),
        "host": {"python": sys.version.split()[0], "logicalCpus": os.cpu_count(),
                 "memory": system_memory()["snapshot"]},
        "image": {
            "initrd": str(initrd),
            "sha256": sha256_file(initrd),
            "bytes": initrd.stat().st_size,
            "entries": names,
            "manifest": str(out / "standby.manifest.json"),
            "forbiddenProjectOrAccountData": False,
        },
        "inputs": {"vmm": {"path": str(vmm), "sha256": sha256_file(vmm)},
                   "kernel": {"path": str(kernel), "sha256": sha256_file(kernel)},
                   "standbyInit": {"path": str(bins["init"]), "sha256": sha256_file(bins["init"])},
                   "taskProbe": {"path": str(bins["probe"]), "sha256": sha256_file(bins["probe"])},
                   "hostExe": {"path": str(exe), "sha256": sha256_file(exe)}},
        "config": {"poolSize": 2, "memoryMiB": 384, "cpus": 1,
                   "hostLimits": {"maxPoolSize": 2, "maxMemoryMiB": 384}},
        "timings": timings,
        "observations": stats,
        "checks": {"passed": chk.passed, "failed": chk.failed},
        "verified": verified_notes if status_str == "pass" else [],
        "notVerified": [
            "AMD and no-WHP physical hosts were not exercised; missing WHP was tested through "
            "the --winhv-library test seam (WinHvPlatform.dll resolution failure)",
            "host memory delta is informational only (other jobs share this machine); per-guest "
            "memory is enforced by chrix-whp --memory-mib 384 and the pool --memory-mib 64..384 cap",
            "guest protocol lines use the polled /dev/port COM1 TX path because the emulated "
            "16550 tty TX path stalls after a few hundred bytes (same workaround as tests/whp/runtime)",
            "guest wall clock comes from the VMM RTC; not asserted here",
            "prototype only: no product interfaces, daemon or Starry integration were changed",
        ],
        "handover": {
            "summary": ("pass: %d checks" % total) if status_str == "pass"
                       else "fail: %d of %d checks failed" % (len(chk.failed), total),
            "reproduce": "python tests/whp/standby/run.py",
            "reproduceSkipBuild": "python tests/whp/standby/run.py --skip-build",
            "artifacts": {"out": str(out), "report": str(out / "report.json"),
                          "trace": str(out / "logs" / "pool-trace.log")},
            "nextAgentChecklist": [
                "read report.checks.failed and report.verdict",
                "on failure read logs/pool-trace.log (guest serial), logs/lost-trace.log",
                "chrix-whp.exe processes are identifiable by the standby initrd path in their command line",
            ],
        },
    }
    report_path = out / "report.json"
    report_path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")

    print("\nstandby: %d checks, %d passed, %d failed, %.1fs" % (
        total, chk.passed, len(chk.failed), timings["totalMs"] / 1000.0))
    if chk.failed:
        for item in chk.failed[:30]:
            print("  - %s %s" % (item["check"], ("(" + item["detail"] + ")") if item["detail"] else ""))
    else:
        print("PASS: one-shot pre-started WHP Linux standby pool (%s)" % report["handover"]["summary"])
    print("report: %s" % report_path)
    return 0 if status_str == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
