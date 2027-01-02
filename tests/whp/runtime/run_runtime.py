#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run concurrent Chrix WHP runtime guests and assert their behaviour.

Every guest boots the same minimal initramfs (tests/whp/runtime) with its own
markers on the kernel command line:

    chrix.rt.id=g<N>  chrix.rt.token=<host random>  chrix.rt.port=<same port>

Inside the guest a loopback rt-http service listens on 127.0.0.1:<port>, the
real runtimes run small probes against it (.NET 11, node, python, bash, sh),
and the guest prints one chunked RT_RUNTIME=<json> report.  This driver

  * cleans stale processes/files of earlier runs before starting (startup cleanup),
  * checks host commit availability (reserve 3 GiB + guest memory) and SKIPs when
    there is not enough memory,
  * starts all guests concurrently (default 4 x 384 MiB, 2 vCPU, same port),
  * reassembles and asserts CPU / clock / versions / port / markers per guest,
  * proves no cross-talk (tokens and per-boot nonces never appear in another
    guest's serial output; boot ids are distinct),
  * verifies no chrix-whp.exe process is left behind and writes a JSON report
    with diagnostics for the next agent to pick up (handover).

Reports go to <out>/report.json (default .work/whp-runtime/report.json);
per-guest serial output and stderr are kept in <out>/run/.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

MIB = 1024 * 1024
SCHEMA_REPORT = "chrix.whp-runtime.report.v1"
SCHEMA_GUEST = "chrix.whp-runtime.guest.v1"
BASE_CMDLINE = "console=ttyS0 quiet nokaslr panic=1 rdinit=/init"
CHUNK_RE = re.compile(r"^RT_RUNTIME_CHUNK=(\d+)/(\d+) (.*)$")
EXIT_RE = re.compile(r"^CHRIX_EXIT=(\d{1,3})$")
REAL_CLOCK_MIN = 1577836800  # 2020-01-01T00:00:00Z
REAL_CLOCK_MAX = 4102444800  # 2100-01-01T00:00:00Z


# ---------------------------------------------------------------------------
# Host memory accounting (GetPerformanceInfo, same source as native/memory)
# ---------------------------------------------------------------------------
class PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t),
        ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t),
        ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t),
        ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t),
        ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t),
        ("HandleCount", ctypes.c_ulong),
        ("ProcessCount", ctypes.c_ulong),
        ("ThreadCount", ctypes.c_ulong),
    ]


def system_memory() -> dict:
    if os.name != "nt":
        raise SystemExit("run_runtime.py must run on the Windows WHP host")
    info = PERFORMANCE_INFORMATION()
    info.cb = ctypes.sizeof(info)
    if not ctypes.windll.psapi.GetPerformanceInfo(ctypes.byref(info), info.cb):
        raise OSError("GetPerformanceInfo failed: %s" % ctypes.WinError())
    page = int(info.PageSize)
    limit = int(info.CommitLimit) * page
    total = int(info.CommitTotal) * page
    return {
        "commitLimitBytes": limit,
        "commitTotalBytes": total,
        "commitAvailableBytes": max(0, limit - total),
        "physicalTotalBytes": int(info.PhysicalTotal) * page,
        "physicalAvailableBytes": int(info.PhysicalAvailable) * page,
        "pageSize": page,
        "processCount": int(info.ProcessCount),
        "snapshot": {
            "commitLimitMiB": round(limit / MIB, 1),
            "commitUsedMiB": round(total / MIB, 1),
            "commitAvailableMiB": round(max(0, limit - total) / MIB, 1),
        },
    }


# ---------------------------------------------------------------------------
# chrix-whp.exe process housekeeping
# ---------------------------------------------------------------------------
def list_whp_processes(marker: str) -> list[dict]:
    ps = ("Get-CimInstance Win32_Process -Filter \"Name='chrix-whp.exe'\" | "
          "Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress")
    result = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                            capture_output=True, text=True, timeout=60)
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


def kill_pid(pid: int) -> None:
    subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, text=True, timeout=30)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
class Checker:
    def __init__(self, guest: str):
        self.guest = guest
        self.passed = 0
        self.failures: list[dict] = []

    def check(self, cond, name: str, detail=None) -> bool:
        if cond:
            self.passed += 1
        else:
            self.failures.append({"guest": self.guest, "check": name,
                                  "detail": "" if detail is None else str(detail)[:300]})
        return bool(cond)


def normalize_serial(text: str) -> list[str]:
    # The guest tty emits CRLF (observed as CR CR LF); strip trailing CRs and
    # keep one entry per line.
    return [raw.rstrip("\r") for raw in text.split("\n")]


def parse_guest_report(lines: list[str]):
    chunks: dict[int, str] = {}
    total = None
    for line in lines:
        match = CHUNK_RE.match(line)
        if not match:
            continue
        index, count, part = int(match.group(1)), int(match.group(2)), match.group(3)
        if total is None:
            total = count
        if count != total:
            return None, "mixed chunk totals"
        if index in chunks:
            return None, "duplicate chunk %d" % index
        chunks[index] = part
    single = [line for line in lines if line.startswith("RT_RUNTIME=")]
    if chunks:
        if single:
            return None, "both chunked and single report lines"
        if total is None or len(chunks) != total or sorted(chunks) != list(range(1, total + 1)):
            return None, "incomplete chunks %d/%s" % (len(chunks), total)
        text = "".join(chunks[i] for i in range(1, total + 1))
    elif single:
        if len(single) != 1:
            return None, "multiple RT_RUNTIME lines"
        text = single[0].split("=", 1)[1]
    else:
        return None, "no RT_RUNTIME report line"
    try:
        return json.loads(text), None
    except ValueError as exc:
        return None, "bad report json: %s" % exc


def validate_guest(entry: dict, lines: list[str], cfg: argparse.Namespace,
                   expected: dict | None) -> tuple[Checker, dict | None, list[dict]]:
    gid = entry["id"]
    token = entry["token"]
    chk = Checker(gid)

    # ---- task-init / VMM markers ------------------------------------------
    chk.check("CHRIX_READY" in lines, "serial.chrixReady")
    exit_lines = [line for line in lines if EXIT_RE.match(line)]
    chk.check(bool(exit_lines) and exit_lines[-1] == "CHRIX_EXIT=0", "serial.chrixExit0",
              exit_lines[-1] if exit_lines else "missing")
    chk.check(not entry["timedOut"], "whp.notTimedOut")
    chk.check(entry["returncode"] == 0, "whp.exit0", entry["returncode"])
    chk.check("guest shutdown" in entry["stderr"], "whp.guestShutdown",
              entry["stderr"].strip().splitlines()[-1] if entry["stderr"].strip() else "no stderr")
    rt_errors = [line for line in lines if line.startswith("RT_ERROR=")]
    chk.check(not rt_errors, "serial.noRtError", "; ".join(rt_errors[:3]))

    # ---- report ------------------------------------------------------------
    report, err = parse_guest_report(lines)
    chk.check(report is not None, "report.parse", err)
    if not isinstance(report, dict):
        return chk, None, []

    chk.check(report.get("schema") == SCHEMA_GUEST, "report.schema", report.get("schema"))
    chk.check(report.get("guest") == gid, "report.guest", report.get("guest"))
    chk.check(report.get("token") == token, "report.token")
    nonce = report.get("nonce") or ""
    chk.check(isinstance(nonce, str) and len(nonce) >= 8, "report.nonce", nonce)
    chk.check(report.get("port") == cfg.port, "report.port", report.get("port"))

    # ---- loopback HTTP service (real version/build/port) -------------------
    service = report.get("service") or {}
    chk.check(service.get("name") == "rt-http", "service.name", service.get("name"))
    chk.check(service.get("addr") == "127.0.0.1", "service.addr", service.get("addr"))
    chk.check(service.get("port") == cfg.port, "service.port", service.get("port"))
    chk.check(isinstance(service.get("pid"), int) and service["pid"] > 0, "service.pid", service.get("pid"))
    chk.check(bool(service.get("version")) and bool(service.get("build")), "service.versionBuild",
              "%s/%s" % (service.get("version"), service.get("build")))
    if expected:
        chk.check(service.get("version") == expected.get("rtHttpVersion"), "service.version",
                  service.get("version"))
        chk.check(service.get("build") == expected.get("rtHttpBuild"), "service.build",
                  service.get("build"))

    # ---- kernel / cpu ------------------------------------------------------
    kernel = report.get("kernel") or {}
    chk.check(isinstance(kernel.get("release"), str) and len(kernel["release"]) > 2,
              "kernel.release", kernel.get("release"))
    cmdline = kernel.get("cmdline") or ""
    for needle, name in (("chrix.rt.id=%s" % gid, "id"),
                         ("chrix.rt.token=%s" % token, "token"),
                         ("chrix.rt.port=%d" % cfg.port, "port")):
        chk.check(needle in cmdline, "kernel.cmdline.%s" % name, cmdline[-120:])
    cpu = report.get("cpu") or {}
    chk.check(cpu.get("count") == cfg.cpus, "cpu.count", cpu.get("count"))
    seen_by = cpu.get("seenBy") or {}
    for runtime in ("dotnet", "node", "python"):
        chk.check(seen_by.get(runtime) == cfg.cpus, "cpu.seenBy.%s" % runtime, seen_by.get(runtime))
    expected_online = "0" if cfg.cpus == 1 else "0-%d" % (cfg.cpus - 1)
    chk.check(cpu.get("online") == expected_online, "cpu.online", cpu.get("online"))
    chk.check(isinstance(cpu.get("model"), str) and cpu["model"] not in ("", "unknown"),
              "cpu.model", cpu.get("model"))
    memory = report.get("memory") or {}
    chk.check(isinstance(memory.get("totalKb"), int) and memory["totalKb"] > 200000,
              "memory.totalKb", memory.get("totalKb"))
    chk.check(isinstance(memory.get("availKb"), int) and memory["availKb"] > 0,
              "memory.availKb", memory.get("availKb"))

    # ---- clock -------------------------------------------------------------
    clock = report.get("clock") or {}
    chk.check(isinstance(clock.get("uptimeStartS"), (int, float)) and clock["uptimeStartS"] > 0,
              "clock.uptimeStartS", clock.get("uptimeStartS"))
    chk.check(isinstance(clock.get("uptimeEndS"), (int, float)) and
              clock["uptimeEndS"] > clock["uptimeStartS"], "clock.uptimeAdvances",
              "%s->%s" % (clock.get("uptimeStartS"), clock.get("uptimeEndS")))
    chk.check(isinstance(clock.get("monoMs"), int) and clock["monoMs"] > 0, "clock.monoMs",
              clock.get("monoMs"))
    chk.check(clock.get("bootMs", 0) >= clock.get("monoMs", 0) - 5, "clock.bootGeMono",
              "%s/%s" % (clock.get("bootMs"), clock.get("monoMs")))
    chk.check(clock.get("monoResNs") == 1, "clock.monoResNs", clock.get("monoResNs"))
    chk.check(isinstance(clock.get("realS"), int) and REAL_CLOCK_MIN <= clock["realS"] < REAL_CLOCK_MAX,
              "clock.realS", clock.get("realS"))
    chk.check(isinstance(clock.get("realMs"), int) and clock["realMs"] // 1000 == clock.get("realS"),
              "clock.realMsMatchesS", "%s/%s" % (clock.get("realMs"), clock.get("realS")))
    chk.check(isinstance(clock.get("pythonSleepDeltaMs"), int) and
              clock["pythonSleepDeltaMs"] >= 150, "clock.sleepAdvanceMs", clock.get("pythonSleepDeltaMs"))
    chk.check(isinstance(clock.get("pythonSleepLocalMs"), (int, float)) and
              clock["pythonSleepLocalMs"] >= 150, "clock.sleepLocalMs", clock.get("pythonSleepLocalMs"))

    # ---- versions ----------------------------------------------------------
    versions = report.get("versions") or {}
    chk.check(versions.get("sh") == "posix-sh", "versions.sh", versions.get("sh"))
    if expected:
        for key in ("dotnet", "node", "python", "bash"):
            chk.check(versions.get(key) == expected.get(key), "versions.%s" % key, versions.get(key))
        chk.check(versions.get("rtHttp") == expected.get("rtHttpVersion"), "versions.rtHttp",
                  versions.get("rtHttp"))
    framework = versions.get("dotnetFramework") or ""
    chk.check("11." in framework or "11." in str(versions.get("dotnet")), "versions.dotnetFramework",
              framework)
    chk.check(isinstance(versions.get("nodeV8"), str) and len(versions["nodeV8"]) > 3,
              "versions.nodeV8", versions.get("nodeV8"))
    chk.check(versions.get("pythonImplementation") == "cpython", "versions.pythonImplementation",
              versions.get("pythonImplementation"))

    # ---- probes and per-runtime facts --------------------------------------
    probes = report.get("probes") or {}
    for name in ("python", "dotnet", "node", "bash", "sh", "payload"):
        chk.check(probes.get(name) == 0, "probes.%s" % name, probes.get(name))
    facts = report.get("facts") or {}
    for comp in ("dotnet", "node", "python", "bash", "sh"):
        fact = facts.get(comp)
        ok = isinstance(fact, dict) and fact.get("component") == comp and fact.get("guest") == gid
        if comp != "sh":
            ok = ok and fact.get("token") == token and fact.get("nonce") == nonce
        else:
            ok = ok and fact.get("bashVarUnset") is True and fact.get("arith") == 42
        chk.check(ok, "facts.%s" % comp, fact if not isinstance(fact, dict) else fact.get("guest"))

    handover = report.get("handover") or {}
    chk.check(handover.get("state") == "ok", "handover.state", handover.get("state"))
    chk.check(handover.get("failures") == [], "handover.failures", handover.get("failures"))
    chk.check(handover.get("bootId") == nonce, "handover.bootId")
    chk.check(handover.get("ledgerCount") == 4, "handover.ledgerCount", handover.get("ledgerCount"))

    # ---- RT_PROBE lines (per-runtime serial evidence) ----------------------
    probe_facts: dict[str, dict] = {}
    for line in lines:
        if not line.startswith("RT_PROBE="):
            continue
        try:
            obj = json.loads(line.split("=", 1)[1])
        except ValueError:
            chk.check(False, "rtprobe.json", line[:100])
            continue
        comp = obj.get("component")
        chk.check(comp not in probe_facts, "rtprobe.unique.%s" % comp)
        probe_facts[comp] = obj
    chk.check(sorted(probe_facts) == ["bash", "dotnet", "node", "python", "sh"],
              "rtprobe.components", sorted(probe_facts))
    for comp, obj in probe_facts.items():
        chk.check(obj.get("guest") == gid, "rtprobe.%s.guest" % comp, obj.get("guest"))
        if comp in ("dotnet", "node", "python", "bash"):
            chk.check(obj.get("token") == token and obj.get("nonce") == nonce,
                      "rtprobe.%s.markers" % comp)
    if expected:
        chk.check((probe_facts.get("dotnet") or {}).get("runtime") == expected["dotnet"],
                  "rtprobe.dotnet.runtime")
        chk.check((probe_facts.get("node") or {}).get("node") == expected["node"], "rtprobe.node.version")
        chk.check((probe_facts.get("python") or {}).get("python") == expected["python"],
                  "rtprobe.python.version")
        chk.check((probe_facts.get("bash") or {}).get("bash") == expected["bash"],
                  "rtprobe.bash.version")

    return chk, report, [probe_facts.get(k) for k in sorted(probe_facts)]


# ---------------------------------------------------------------------------
# Guest launch / collection
# ---------------------------------------------------------------------------
def launch_guest(cfg, guest_id: str, token: str, t0: float) -> dict:
    cmdline = "%s chrix.rt.id=%s chrix.rt.token=%s chrix.rt.port=%d" % (
        cfg.cmdline_base, guest_id, token, cfg.port)
    argv = [str(cfg.whp), "--kernel", str(cfg.kernel), "--initrd", str(cfg.initrd),
            "--memory-mib", str(cfg.memory_mib), "--cpus", str(cfg.cpus),
            "--no-stdin", "--timeout-ms", str(cfg.timeout_ms), "--cmdline", cmdline]
    started = time.monotonic()
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return {"id": guest_id, "token": token, "cmdline": cmdline, "argv": argv,
            "proc": proc, "started": started, "startOffsetMs": round((started - t0) * 1000),
            "timedOut": False, "returncode": None, "stdout": "", "stderr": ""}


def collect_guest(entry: dict, timeout_s: float) -> None:
    proc = entry["proc"]
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        entry["timedOut"] = True
    entry["ended"] = time.monotonic()
    entry["endOffsetMs"] = round((entry["ended"] - entry["_t0"]) * 1000)
    entry["durationMs"] = round((entry["ended"] - entry["started"]) * 1000)
    entry["returncode"] = proc.returncode
    entry["stdout"] = (out or b"").decode("utf-8", "replace")
    entry["stderr"] = (err or b"").decode("utf-8", "replace")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def parse_args(argv=None):
    here = Path(__file__).resolve().parent
    repo = here.parents[2]
    parser = argparse.ArgumentParser(prog="run_runtime.py", description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=repo)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--whp", type=Path, default=None)
    parser.add_argument("--kernel", type=Path, default=None)
    parser.add_argument("--initrd", type=Path, default=None)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--guests", type=int, default=4)
    parser.add_argument("--memory-mib", type=int, default=384)
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--port", type=int, default=19080)
    parser.add_argument("--reserve-commit-mib", type=int, default=3072)
    parser.add_argument("--timeout-ms", type=int, default=30000)
    parser.add_argument("--cmdline-base", default=BASE_CMDLINE)
    parser.add_argument("--show-report", action="store_true")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    args.out = (args.out or (root / ".work" / "whp-runtime")).resolve()
    args.whp = (args.whp or (root / ".work" / "whp-assets" / "chrix-whp.exe")).resolve()
    args.kernel = (args.kernel or (root / ".work" / "whp-assets" / "bzImage")).resolve()
    args.initrd = (args.initrd or (args.out / "initrd.cpio.gz")).resolve()
    args.manifest = (args.manifest or (args.initrd.parent / "manifest.json")).resolve()
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    for label, path in (("chrix-whp.exe", args.whp), ("bzImage", args.kernel),
                        ("initrd", args.initrd)):
        if not path.exists():
            print("run_runtime: error: %s not found: %s" % (label, path), file=sys.stderr)
            return 1
    if not 1 <= args.guests <= 8:
        print("run_runtime: error: --guests must be 1..8", file=sys.stderr)
        return 1
    if not 64 <= args.memory_mib <= 4096:
        print("run_runtime: error: --memory-mib must be 64..4096", file=sys.stderr)
        return 1

    out = args.out
    run_dir = out / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    report_path = out / "report.json"

    expected = None
    manifest = None
    if args.manifest.exists():
        try:
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            expected = manifest.get("expected")
        except (OSError, ValueError) as exc:
            print("run_runtime: error: bad manifest %s: %s" % (args.manifest, exc), file=sys.stderr)
            return 1

    # ---- startup cleanup ---------------------------------------------------
    cleanup = {"staleProcessesKilled": [], "staleRunFilesRemoved": [],
               "leftoverProcesses": [], "notes": []}
    for stale in list_whp_processes(str(args.initrd)):
        kill_pid(stale["pid"])
        cleanup["staleProcessesKilled"].append(stale)
    if cleanup["staleProcessesKilled"]:
        time.sleep(0.4)
        still = list_whp_processes(str(args.initrd))
        if still:
            cleanup["notes"].append("stale processes still alive after taskkill: %s" %
                                    [item["pid"] for item in still])
    for old in sorted(run_dir.iterdir()):
        if old.is_file():
            cleanup["staleRunFilesRemoved"].append(old.name)
            old.unlink()

    # ---- host commit check (skip when memory is not enough) ----------------
    mem_before = system_memory()
    required_mib = args.reserve_commit_mib + args.guests * args.memory_mib
    config = {
        "guests": args.guests,
        "memoryMiB": args.memory_mib,
        "cpus": args.cpus,
        "port": args.port,
        "reserveCommitMiB": args.reserve_commit_mib,
        "requiredCommitMiB": required_mib,
        "timeoutMs": args.timeout_ms,
        "cmdlineBase": args.cmdline_base,
    }
    image = {
        "initrd": str(args.initrd),
        "initrdSha256": hashlib.sha256(args.initrd.read_bytes()).hexdigest(),
        "initrdBytes": args.initrd.stat().st_size,
        "kernel": str(args.kernel),
        "kernelSha256": hashlib.sha256(args.kernel.read_bytes()).hexdigest(),
        "whp": str(args.whp),
        "whpSha256": hashlib.sha256(args.whp.read_bytes()).hexdigest(),
        "manifest": str(args.manifest) if manifest else None,
        "expected": expected,
    }

    if mem_before["commitAvailableBytes"] < required_mib * MIB:
        report = {
            "schema": SCHEMA_REPORT,
            "status": "skipped",
            "reason": "insufficient-host-commit",
            "createdAtUtc": utc_now(),
            "host": {"python": sys.version.split()[0], "logicalCpus": os.cpu_count(),
                     "memoryBefore": mem_before["snapshot"]},
            "config": config,
            "image": image,
            "cleanup": cleanup,
            "guests": [],
            "checks": {"passed": 0, "failed": []},
            "handover": {
                "summary": "skipped: host commit available %(avail).0f MiB < required %(req)d MiB "
                           "(reserve %(reserve)d MiB + %(guests)d x %(mem)d MiB)"
                           % {"avail": mem_before["commitAvailableBytes"] / MIB,
                              "req": required_mib, "reserve": args.reserve_commit_mib,
                              "guests": args.guests, "mem": args.memory_mib},
                "reproduce": "pwsh -NoProfile -File tests/whp/runtime/run.ps1",
            },
        }
        report_path.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print("SKIP: host commit available %.0f MiB < required %d MiB (reserve %d + %d x %d MiB)" % (
            mem_before["commitAvailableBytes"] / MIB, required_mib,
            args.reserve_commit_mib, args.guests, args.memory_mib))
        print("report: %s" % report_path)
        return 0

    # ---- launch all guests concurrently ------------------------------------
    t0 = time.monotonic()
    entries = []
    for index in range(1, args.guests + 1):
        guest_id = "g%d" % index
        token = secrets.token_hex(8)
        entry = launch_guest(args, guest_id, token, t0)
        entry["_t0"] = t0
        entries.append(entry)

    threads = []
    for entry in entries:
        thread = threading.Thread(target=collect_guest,
                                  args=(entry, args.timeout_ms / 1000.0 + 20.0))
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join()

    # ---- validate each guest ------------------------------------------------
    all_failures: list[dict] = []
    total_passed = 0
    results = []
    nonces: dict[str, str] = {}
    for entry in entries:
        lines = normalize_serial(entry["stdout"])
        serial_path = run_dir / ("%s.serial.log" % entry["id"])
        stderr_path = run_dir / ("%s.stderr.log" % entry["id"])
        serial_path.write_text(entry["stdout"], encoding="utf-8", errors="replace")
        stderr_path.write_text(entry["stderr"], encoding="utf-8", errors="replace")
        chk, report, probe_facts = validate_guest(entry, lines, args, expected)
        total_passed += chk.passed
        all_failures.extend(chk.failures)
        nonce = (report or {}).get("nonce") if isinstance(report, dict) else None
        if nonce:
            nonces[entry["id"]] = nonce
        summary = None
        if isinstance(report, dict):
            versions = report.get("versions") or {}
            clock = report.get("clock") or {}
            cpu = report.get("cpu") or {}
            service = report.get("service") or {}
            fact_tail = {
                "cpu": {"count": cpu.get("count"), "model": cpu.get("model"),
                        "online": cpu.get("online"), "seenBy": cpu.get("seenBy")},
                "clock": {"uptimeStartS": clock.get("uptimeStartS"),
                          "uptimeEndS": clock.get("uptimeEndS"),
                          "monoMs": clock.get("monoMs"), "realS": clock.get("realS"),
                          "sleepDeltaMs": clock.get("pythonSleepDeltaMs")},
                "versions": {k: versions.get(k) for k in
                             ("dotnet", "dotnetFramework", "node", "nodeV8", "python",
                              "pythonImplementation", "bash", "sh", "rtHttp")},
                "port": {"configured": args.port, "bound": service.get("port"),
                         "addr": service.get("addr")},
                "markers": {"id": report.get("guest"), "token": report.get("token"),
                            "nonce": report.get("nonce")},
            }
            summary = fact_tail
        results.append({
            "id": entry["id"],
            "token": entry["token"],
            "nonce": nonce,
            "whpExit": entry["returncode"],
            "timedOut": entry["timedOut"],
            "durationMs": entry["durationMs"],
            "startOffsetMs": entry["startOffsetMs"],
            "endOffsetMs": entry["endOffsetMs"],
            "serialBytes": len(entry["stdout"].encode("utf-8", "replace")),
            "serialSha256": sha256_text(entry["stdout"]),
            "serialLog": str(serial_path),
            "stderrLog": str(stderr_path),
            "rtProbeFacts": probe_facts,
            "summary": summary,
            "report": report,
            "checksPassed": chk.passed,
            "failures": chk.failures,
        })

    # ---- cross-guest assertions ---------------------------------------------
    host_chk = Checker("host")
    tokens = [entry["token"] for entry in entries]
    host_chk.check(len(set(tokens)) == len(tokens), "crosstalk.tokensDistinct", tokens)
    host_chk.check(len(set(nonces.values())) == args.guests and len(nonces) == args.guests,
                   "crosstalk.bootIdsDistinct", nonces)
    for result in results:
        entry = next(item for item in entries if item["id"] == result["id"])
        serial = entry["stdout"]
        for other in results:
            if other["id"] == result["id"]:
                continue
            host_chk.check(other["token"] not in serial,
                           "crosstalk.%s.tokenOf.%s" % (result["id"], other["id"]))
            if other.get("nonce"):
                host_chk.check(other["nonce"] not in serial,
                               "crosstalk.%s.bootIdOf.%s" % (result["id"], other["id"]))
    starts = [entry["started"] for entry in entries]
    ends = [entry["ended"] for entry in entries]
    host_chk.check(max(starts) < min(ends), "concurrency.allOverlap",
                   "starts=%s ends=%s" % (starts, ends))
    host_chk.check(all(result["whpExit"] == 0 for result in results), "concurrency.allExit0")

    # ---- post-run cleanup check --------------------------------------------
    time.sleep(0.2)
    leftover = list_whp_processes(str(args.initrd))
    cleanup["leftoverProcesses"] = leftover
    host_chk.check(not leftover, "cleanup.noLeftoverProcesses",
                   [item["pid"] for item in leftover])
    total_passed += host_chk.passed
    all_failures.extend(host_chk.failures)

    mem_after = system_memory()
    status = "pass" if not all_failures else "fail"

    # ---- report ------------------------------------------------------------
    verified = [
        "CHRIX_READY + CHRIX_EXIT=0 and whp exit 0 for every guest",
        "in-guest loopback rt-http on 127.0.0.1:<port>, same port on all guests",
        "real .NET 11 runtime + probe, node, python, bash, sh and the static C service all ran",
        "HTTP /healthz + /fact/<name> carried each guest's guest/token/boot-id nonce",
        "CPU count/model/online, monotonic/boot/wall clock advance, versions, port and markers asserted",
        "tokens and per-boot nonces distinct, never seen in another guest's serial output",
        "all guests ran concurrently and no chrix-whp.exe process was left behind",
    ]
    if status != "pass":
        verified = []
    handover = {
        "summary": ("pass: %d guests, port %d, 0 failures" % (args.guests, args.port)
                    if status == "pass" else
                    "fail: %d checks failed" % len(all_failures)),
        "generatedAtUtc": utc_now(),
        "reproduce": "pwsh -NoProfile -File tests/whp/runtime/run.ps1",
        "reproduceSkipBuild": "pwsh -NoProfile -File tests/whp/runtime/run.ps1 -SkipBuild",
        "buildOnly": "pwsh -NoProfile -File tests/whp/runtime/run.ps1 -BuildOnly",
        "artifacts": {
            "initrd": str(args.initrd),
            "manifest": str(args.manifest) if manifest else None,
            "report": str(report_path),
            "guestLogs": str(run_dir),
        },
        "verified": verified,
        "notVerified": [
            "no external network, disk or vsock is exercised (only 127.0.0.1 loopback inside each guest)",
            "guest wall clock comes from the VMM RTC (observed 2021-01-02 UTC on this VMM); only a plausible range is asserted, monotonic/boottime advance is asserted instead of host-UTC equality",
            "the WHP 16550 tty stalls on a single write above ~500 bytes, so the full JSON report is written straight to COM1 through /dev/port (one byte per pwrite at 0x3F8); a chunked tty fallback exists for hosts without CONFIG_DEVPORT; no VMM code was changed",
            "the WHP tty emits CR CR LF per newline (guest CRLF plus the VMM's Windows text-mode stdout); the parser strips trailing CRs",
            "only this Intel host was measured; AMD/no-WHP hosts and long-running stability were not",
        ],
        "nextAgentChecklist": [
            "read report.guests[].summary / .report for CPU, clock, versions, port and markers",
            "on failure read .work/whp-runtime/run/<id>.serial.log and <id>.stderr.log",
            "re-run without rebuilding: pwsh -NoProfile -File tests/whp/runtime/run.ps1 -SkipBuild",
        ],
    }
    report = {
        "schema": SCHEMA_REPORT,
        "status": status,
        "createdAtUtc": utc_now(),
        "host": {
            "python": sys.version.split()[0],
            "logicalCpus": os.cpu_count(),
            "memoryBefore": mem_before["snapshot"],
            "memoryAfter": mem_after["snapshot"],
            "commitReserveMiB": args.reserve_commit_mib,
            "commitRequiredMiB": required_mib,
        },
        "config": config,
        "image": image,
        "cleanup": cleanup,
        "concurrency": {
            "startedAll": starts,
            "endedAll": ends,
            "overlapped": max(starts) < min(ends),
            "wallMs": round((max(ends) - min(starts)) * 1000),
        },
        "guests": results,
        "checks": {"passed": total_passed, "failed": all_failures},
        "handover": handover,
    }
    report_path.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    # ---- console summary ----------------------------------------------------
    print("runtime: %d x WHP guest, %d MiB, %d vCPU, port %d, reserve %d MiB, host commit free %s MiB" % (
        args.guests, args.memory_mib, args.cpus, args.port, args.reserve_commit_mib,
        mem_before["snapshot"]["commitAvailableMiB"]))
    for result in results:
        summary = result["summary"] or {}
        versions = summary.get("versions") or {}
        clock = summary.get("clock") or {}
        cpu = summary.get("cpu") or {}
        port = summary.get("port") or {}
        ok = not result["failures"]
        print("  %s %s  whpExit=%s %dms  cpu=%sx %s  port=%s/%s  nonce=%s  dotnet=%s node=%s python=%s bash=%s sh=%s clockDelta=%sms" % (
            result["id"], "PASS" if ok else "FAIL", result["whpExit"], result["durationMs"],
            cpu.get("count"), cpu.get("model"), port.get("bound"), port.get("addr"),
            (result["nonce"] or "")[:8], versions.get("dotnet"), versions.get("node"),
            versions.get("python"), versions.get("bash"), versions.get("sh"),
            clock.get("sleepDeltaMs")))
    if cleanup["staleProcessesKilled"]:
        print("startup cleanup: killed %d stale chrix-whp process(es)" % len(cleanup["staleProcessesKilled"]))
    if cleanup["staleRunFilesRemoved"]:
        print("startup cleanup: removed %d stale run file(s)" % len(cleanup["staleRunFilesRemoved"]))
    if all_failures:
        print("FAIL: %d checks failed" % len(all_failures))
        for item in all_failures[:24]:
            print("  - [%s] %s %s" % (item["guest"], item["check"],
                                      ("(" + item["detail"] + ")") if item["detail"] else ""))
        for result in results:
            if not result["failures"]:
                continue
            serial_path = Path(result["serialLog"])
            tail = serial_path.read_text(encoding="utf-8", errors="replace").splitlines()[-12:]
            print("  serial tail %s:" % result["id"])
            for line in tail:
                print("    " + line[:180])
    else:
        print("PASS: %d concurrent WHP guests on 127.0.0.1:%d, distinct boot ids, 0 cross-talk, 0 leftover processes" % (
            args.guests, args.port))
    print("report: %s" % report_path)
    if args.show_report:
        print(report_path.read_text(encoding="utf-8"))
    return 0 if status == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
