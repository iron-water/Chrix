#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""P3.1 2 MiB large-page A/B: guest RAM backed by MEM_LARGE_PAGES vs plain 4 KiB pages.

Both arms run the exact same guest workload; only the Broker's RAM section differs:

  lp  -> Broker-owned 2 MiB section (SEC_LARGE_PAGES), the production default once the host
         token really holds SeLockMemoryPrivilege
  4k  -> CHRIX_NO_LARGE_PAGES=1 forces the 4 KiB control group on the same host/token

The whole guest lifecycle (start -> benchmark -> stop) stays inside one process so the
Broker/Worker children survive the measurement. Rounds are interleaved (4k, lp, 4k, lp, ...)
to cancel machine drift.

Usage (elevated shell, from repo root):
  python -B -u tests/admin-tier/p31_large_pages_ab.py --rounds 3 --out .work/p31-bench/ab.json
"""
import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RT = ROOT / ".work" / "p32-rt"
ASSETS = ROOT / ".work" / "w13-aot" / "amd64-assets-git" / "manifest.json"

# Guest-side workload: tmpfs memory bandwidth + SHA-256 (read path) + MemTotal as a sanity check.
# Three iterations per boot so the host-CPU signal rises above the ~1 s measurement noise floor.
GUEST_SCRIPT = r"""
set -u
now() { date +%s%N; }
ms() { echo $(( ($2 - $1) / 1000000 )); }
echo "memtotal_kb=$(awk '/MemTotal/ {print $2}' /proc/meminfo)"
echo "nproc=$(nproc)"
shm=/dev/shm
[ -d "$shm" ] || shm=/tmp
echo "shm=$shm"
tm=0; tr=0; ts=0; digest=none
for it in 1 2 3; do
  rm -f $shm/p31b
  # 1) 192 MiB sequential memset into tmpfs (1 MiB chunks, fsync)
  t0=$(now); dd if=/dev/zero of=$shm/p31b bs=1M count=192 conv=fsync status=none; t1=$(now)
  tm=$(( tm + $(ms "$t0" "$t1") ))
  # 2) 192 MiB sequential read back
  t0=$(now); dd if=$shm/p31b of=/dev/null bs=1M status=none; t1=$(now)
  tr=$(( tr + $(ms "$t0" "$t1") ))
  # 3) 192 MiB SHA-256 (read + crypto, no allocation)
  t0=$(now); digest=$(sha256sum $shm/p31b | cut -c1-16); t1=$(now)
  ts=$(( ts + $(ms "$t0" "$t1") ))
done
echo "memset192_ms=$tm read192_ms=$tr sha192_ms=$ts digest=$digest"
rm -f $shm/p31b
echo "guest_done=1"
"""

WORKER_SAMPLE_PS = (
    "$out=@();"
    "$b=Get-Process -Id {pid} -ErrorAction SilentlyContinue;"
    "if($b){{$out += ('brokerCpuS=' + [math]::Round($b.TotalProcessorTime.TotalSeconds,3) + ' brokerWsMiB=' + [math]::Round($b.WorkingSet64/1MB,1))}};"
    "$w=Get-Process -Name Chrix.Worker -ErrorAction SilentlyContinue;"
    "if($w){{$c=0.0;$ws=0L;$pk=0L;foreach($x in $w){{$c+=$x.TotalProcessorTime.TotalSeconds;$ws+=$x.WorkingSet64;$pk+=$x.PeakWorkingSet64}};"
    "$out += ('workerCpuS=' + [math]::Round($c,3) + ' workerWsMiB=' + [math]::Round($ws/1MB,1) + ' workerPeakMiB=' + [math]::Round($pk/1MB,1))}};"
    "Write-Output ($out -join ' ')"
)


def run_cli(cli: Path, env: dict, *args: str, timeout: int = 120, check: bool = True):
    r = subprocess.run([str(cli), *args], env=env, stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=timeout,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(args)} rc={r.returncode}\n{r.stdout}\n{r.stderr}")
    return r


def parse_metrics(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        for key, val in re.findall(r"([a-z0-9_]+)=([^\s]+)", line.strip()):
            try:
                out[key] = int(val)
            except ValueError:
                out[key] = val
    return out


def is_elevated() -> bool:
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def sample_procs(broker_pid: int) -> dict:
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        WORKER_SAMPLE_PS.format(pid=broker_pid)],
                       capture_output=True, text=True, timeout=60,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    out = {}
    for key, val in re.findall(r"([A-Za-z0-9_]+)=([-\d.]+)", r.stdout):
        try:
            out[key] = float(val)
        except ValueError:
            pass
    return out


def run_arm(cli: Path, base_env: dict, env_name: str, mode: str, ram: int, cpus: int,
            large_pages_priv: bool) -> dict:
    env = dict(base_env)
    if mode == "4k":
        env["CHRIX_NO_LARGE_PAGES"] = "1"
    else:
        env.pop("CHRIX_NO_LARGE_PAGES", None)
    log_path = Path(env["CHRIX_HOME"]) / f"{env_name}-{mode}-boot.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    args = [str(cli), "start", env_name, "jit", "--init", "chrix", "--cpus", str(cpus), "--large-pages"]
    if is_elevated():
        args.append("--admin-opt-in")
    report = {"mode": mode, "forced4k": mode == "4k", "ramMiB": ram, "cpus": cpus}
    log_f = log_path.open("wb")
    proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=log_f,
                            stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        t0 = time.perf_counter()
        deadline = time.monotonic() + 150
        ready = False
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                r = run_cli(cli, env, "exec", env_name, "printf READY", "--timeout", "5",
                            timeout=25, check=False)
                if r.returncode == 0 and r.stdout.strip() == "READY":
                    ready = True
                    break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.25)
        report["bootToReadySeconds"] = round(time.perf_counter() - t0, 3)
        if not ready:
            report["error"] = "guest did not become ready"
        else:
            at_ready = sample_procs(proc.pid)
            payload = base64.b64encode(GUEST_SCRIPT.encode()).decode()
            cmd = f"printf '%s' '{payload}' | base64 -d > /tmp/p31.sh && bash /tmp/p31.sh"
            r = run_cli(cli, env, "exec", env_name, cmd, "--timeout", "110", timeout=150, check=False)
            report["metrics"] = parse_metrics(r.stdout)
            report["guestDone"] = report["metrics"].get("guest_done") == 1
            if r.returncode != 0 or not report["guestDone"]:
                report["error"] = f"guest benchmark rc={r.returncode} out={r.stdout[-400:]} err={r.stderr[-400:]}"
            after = sample_procs(proc.pid)
            # Host CPU seconds burned to run the identical guest workload (emulator cost, not wall time).
            for who in ("worker", "broker"):
                b, a = at_ready.get(f"{who}CpuS"), after.get(f"{who}CpuS")
                if b is not None and a is not None:
                    report[f"{who}CpuBenchSeconds"] = round(a - b, 3)
            report["workerPeakMiB"] = after.get("workerPeakMiB")
            report["workerWsMiB"] = after.get("workerWsMiB")
    finally:
        run_cli(cli, env, "stop", env_name, check=False, timeout=90)
        try:
            proc.wait(timeout=45)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=15)
        log_f.close()
        text = log_path.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"\[broker\].*?tier=(\S+) largePages=(\w+).*?cpuCapPct=(\d+)", text)
        report["brokerTier"] = m.group(1) if m else None
        report["brokerLargePages"] = (m.group(2) == "True") if m else None
        report["fallbackLine"] = "[memory] large-pages requested but" in text
        report["forced4kLine"] = "CHRIX_NO_LARGE_PAGES=1" in text
        report["logTail"] = text.splitlines()[-12:]
        # The control arm must really run 4 KiB pages and the lp arm must really be large-page backed.
        if large_pages_priv and mode == "4k" and report["brokerLargePages"]:
            report["error"] = "control arm was large-page backed despite CHRIX_NO_LARGE_PAGES=1"
        if mode == "lp" and report["brokerLargePages"] is False:
            report["error"] = report.get("error") or "lp arm did not get a large-page section"
    return report


def median(values):
    vals = sorted(v for v in values if isinstance(v, (int, float)))
    if not vals:
        return None
    mid = len(vals) // 2
    return vals[mid] if len(vals) % 2 else round((vals[mid - 1] + vals[mid]) / 2, 3)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=str(RT / "chrix.exe"))
    ap.add_argument("--runtime", default=str(RT))
    ap.add_argument("--home", default=str(ROOT / ".work" / "p31-bench" / "home"))
    ap.add_argument("--assets", default=str(ASSETS))
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--cpus", type=int, default=4)
    ap.add_argument("--ram", type=int, default=384)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    cli = Path(args.cli)
    if not cli.is_file():
        print(f"missing cli: {cli}", file=sys.stderr)
        return 2
    if not Path(args.assets).is_file():
        print(f"missing asset manifest: {args.assets}", file=sys.stderr)
        return 2

    base_env = dict(os.environ)
    base_env["CHRIX_RUNTIME"] = str(Path(args.runtime) / "worker")
    base_env["CHRIX_HOME"] = str(Path(args.home))
    base_env["CHRIX_ASSETS"] = str(Path(args.assets))
    base_env.pop("CHRIX_NO_LARGE_PAGES", None)

    info = json.loads(run_cli(cli, base_env, "host-info").stdout)
    lp_priv = bool(info.get("HasLargePagePrivilege"))
    report = {
        "hostInfo": {k: info.get(k) for k in
                     ("IsElevated", "HasLargePagePrivilege", "LargePageMinimumBytes", "HasSignedWinTun")},
        "adminPrep": info.get("AdminPrep"),
        "arms": [],
    }
    if not lp_priv:
        report["error"] = "SeLockMemoryPrivilege missing from this token: sign out/in once and rerun"
        print(json.dumps(report, indent=2))
        return 3

    for mode in ("4k", "lp"):
        env_name = f"p31-{mode}"
        run_cli(cli, base_env, "create", env_name, "restricted", "--arch", "amd64", "--offline",
                "--ram", str(args.ram), "--cpus", str(args.cpus), check=False)

    for rnd in range(1, args.rounds + 1):
        for mode in ("4k", "lp"):
            arm = run_arm(cli, base_env, f"p31-{mode}", mode, args.ram, args.cpus, lp_priv)
            arm["round"] = rnd
            report["arms"].append(arm)
            print(f"[round {rnd}] {mode}: boot={arm.get('bootToReadySeconds')}s "
                  f"memset={arm.get('metrics', {}).get('memset192_ms')}ms "
                  f"read={arm.get('metrics', {}).get('read192_ms')}ms "
                  f"sha={arm.get('metrics', {}).get('sha192_ms')}ms "
                  f"workerCpu={arm.get('workerCpuBenchSeconds')}s "
                  f"largePages={arm.get('brokerLargePages')} ws={arm.get('workerPeakMiB')}MiB"
                  + (f" ERROR={arm['error']}" if arm.get("error") else ""), flush=True)

    summary = {}
    for mode in ("4k", "lp"):
        arms = [a for a in report["arms"] if a["mode"] == mode and not a.get("error")]
        summary[mode] = {
            "rounds": len(arms),
            "bootToReadySeconds": median([a.get("bootToReadySeconds") for a in arms]),
            "memset192Ms": median([a.get("metrics", {}).get("memset192_ms") for a in arms]),
            "read192Ms": median([a.get("metrics", {}).get("read192_ms") for a in arms]),
            "sha192Ms": median([a.get("metrics", {}).get("sha192_ms") for a in arms]),
            "workerPeakMiB": median([a.get("workerPeakMiB") for a in arms]),
            "workerCpuBenchSeconds": median([a.get("workerCpuBenchSeconds") for a in arms]),
            "brokerCpuBenchSeconds": median([a.get("brokerCpuBenchSeconds") for a in arms]),
            "largePagesBacked": all(a.get("brokerLargePages") for a in arms) if arms else None,
        }
    ratio = {}
    for key in ("bootToReadySeconds", "memset192Ms", "read192Ms", "sha192Ms",
                "workerCpuBenchSeconds", "brokerCpuBenchSeconds"):
        base = summary.get("4k", {}).get(key)
        fast = summary.get("lp", {}).get(key)
        ratio[key] = round(base / fast, 3) if base and fast else None
    report["summary"] = summary
    report["speedup4kOverLp"] = ratio
    report["errors"] = [f"{a['mode']}#{a['round']}: {a['error']}" for a in report["arms"] if a.get("error")]
    report["ok"] = not report["errors"] and all(
        summary[m]["rounds"] == args.rounds for m in ("4k", "lp"))

    print(json.dumps({"summary": summary, "speedup4kOverLp": ratio, "errors": report["errors"],
                      "ok": report["ok"]}, indent=2))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
