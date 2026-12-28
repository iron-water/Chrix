#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""P3.2 block I/O pipeline benchmark: sequential vs concurrent virtio-blk traffic.

The whole guest lifecycle (start -> benchmark -> stop) runs inside one process so the
Broker/Worker children stay alive for the duration of the measurement.

Usage (elevated shell, from repo root):
  python -B -u tests/admin-tier/p32_block_io.py --label before --out .work/p32-bench/block-before.json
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
ASSETS = ROOT / ".work" / "p12-bench" / "systemd-bundle" / "assets" / "amd64" / "manifest.json"

GUEST_SCRIPT = r"""
set -u
now() { date +%s%N; }
ms() { echo $(( ($2 - $1) / 1000000 )); }
cd /tmp || exit 1
# Microbenchmark tuning: disable request merging and readahead so each dd request really
# reaches the virtio queue (otherwise the guest block layer hides the transport behind merges).
echo 2 > /sys/block/vdb/queue/nomerges 2>/dev/null
echo 0 > /sys/block/vdb/queue/read_ahead_kb 2>/dev/null
echo "nr_requests=$(cat /sys/block/vdb/queue/nr_requests 2>/dev/null)"
echo "nomerges=$(cat /sys/block/vdb/queue/nomerges 2>/dev/null)"
echo "read_ahead_kb=$(cat /sys/block/vdb/queue/read_ahead_kb 2>/dev/null)"
echo "mq_queues=$(ls /sys/block/vdb/mq 2>/dev/null | tr '\n' ',' )"
echo "scheduler=$(cat /sys/block/vdb/queue/scheduler 2>/dev/null)"
statnow() { awk '{print $1, $3, $5, $7, $10, $11}' /sys/block/vdb/stat; }
begin() { set -- $(statnow); brio=$1; brs=$2; bwio=$3; bws=$4; biot=$5; btq=$6; t0=$(now); }
end() { t1=$(now); set -- $(statnow);
  echo "ms=$(ms "$t0" "$t1") drio=$(( $1 - brio )) drsect=$(( $2 - brs )) dwio=$(( $3 - bwio )) dwsect=$(( $4 - bws )) dioticks=$(( $5 - biot )) dtimeq=$(( $6 - btq ))"; }
dropcache() { sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; sync; }

### S1 sequential 16 MiB write (1 MiB chunks, fsync)
rm -f /tmp/b0
t=$(begin; dd if=/dev/zero of=/tmp/b0 bs=1M count=16 conv=fsync status=none; end)
echo "s1_write16m $t"

### S2 sequential 16 MiB read after cache drop (64 KiB chunks)
dropcache
t=$(begin; dd if=/tmp/b0 of=/dev/null bs=64k status=none; end)
echo "s2_read16m $t"

### S3 sequential 1 MiB read after cache drop (4 KiB chunks -> 256 device requests)
dropcache
t=$(begin; dd if=/tmp/b0 of=/dev/null bs=4k count=256 status=none; end)
echo "s3_read1m_4k $t"

### S4 eight concurrent 2 MiB writes (fsync each)
rm -f /tmp/p1 /tmp/p2 /tmp/p3 /tmp/p4 /tmp/p5 /tmp/p6 /tmp/p7 /tmp/p8
begin
for i in 1 2 3 4 5 6 7 8; do dd if=/dev/zero of=/tmp/p$i bs=1M count=2 conv=fsync status=none & done
wait
t=$(end); echo "s4_par8_write16m $t"

### S5 eight concurrent 2 MiB reads after cache drop (64 KiB chunks)
dropcache
begin
for i in 1 2 3 4 5 6 7 8; do dd if=/tmp/p$i of=/dev/null bs=64k status=none & done
wait
t=$(end); echo "s5_par8_read16m $t"

### S6 eight concurrent 4 KiB read streams after cache drop (256 device requests total)
dropcache
begin
for i in 1 2 3 4 5 6 7 8; do dd if=/tmp/p$i of=/dev/null bs=4k count=32 status=none & done
wait
t=$(end); echo "s6_par8_read4k $t"

### S7 raw block device: 1024 sequential 4 KiB reads (one outstanding request)
begin
dd if=/dev/vdb of=/dev/null bs=4k count=1024 skip=2048 status=none
wait
t=$(end); echo "s7_raw4k_seq $t"

### S8 raw block device: 8 processes x 128 4 KiB reads (eight outstanding requests)
begin
for i in 0 1 2 3 4 5 6 7; do dd if=/dev/vdb of=/dev/null bs=4k count=128 skip=$((2048+i*4096)) status=none & done
wait
t=$(end); echo "s8_raw4k_par8 $t"

rm -f /tmp/b0 /tmp/p1 /tmp/p2 /tmp/p3 /tmp/p4 /tmp/p5 /tmp/p6 /tmp/p7 /tmp/p8
sync
echo "guest_done=1"
"""

RANDOM_SCRIPT = r"""
import os, sys, threading, time, random, hashlib
path = '/tmp/r0'
size = 16 * 1024 * 1024
random.seed(1234)
offs = [random.randrange(0, (size - 4096) // 4096) * 4096 for _ in range(256)]
mode = sys.argv[1]
def fadvise_rand(fd):
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)
    except OSError:
        pass

if mode == 'single':
    fd = os.open(path, os.O_RDONLY)
    fadvise_rand(fd)
    t0 = time.time()
    for o in offs:
        os.pread(fd, 4096, o)
    print('s9_rand4k_single ms=%d requests=%d' % (round(1000 * (time.time() - t0)), len(offs)))
    os.close(fd)
else:
    errs = []
    def work(chunk):
        fd = os.open(path, os.O_RDONLY)
        try:
            fadvise_rand(fd)
            for o in chunk:
                os.pread(fd, 4096, o)
        except Exception as exc:
            errs.append(repr(exc))
        finally:
            os.close(fd)
    groups = [offs[i::8] for i in range(8)]
    ths = [threading.Thread(target=work, args=(g,)) for g in groups]
    t0 = time.time()
    [t.start() for t in ths]
    [t.join() for t in ths]
    if errs:
        raise RuntimeError('rand4k par8 errors: ' + ', '.join(errs))
    print('s10_rand4k_par8 ms=%d requests=%d' % (round(1000 * (time.time() - t0)), len(offs)))
"""


def cli_env(args: argparse.Namespace) -> dict:
    env = dict(os.environ)
    env["CHRIX_RUNTIME"] = str(Path(args.runtime) / "worker")
    env["CHRIX_HOME"] = str(Path(args.home))
    env["CHRIX_ASSETS"] = str(Path(args.assets))
    return env


def run_cli(cli: list[str], env: dict, *args: str, timeout: int = 120, check: bool = True):
    r = subprocess.run([*cli, *args], env=env, stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=timeout,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(args)} rc={r.returncode}\n{r.stdout}\n{r.stderr}")
    return r


def parse_metrics(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        kv = dict(re.findall(r"([a-z0-9_]+)=([^\s]+)", line))
        if not kv:
            continue
        step = line.split(" ", 1)[0]
        if re.fullmatch(r"s\d+_[a-z0-9_]+", step):
            prefix = step
        else:
            prefix = ""
        for key, val in kv.items():
            name = f"{prefix}_{key}" if prefix else key
            try:
                out[name] = int(val)
            except ValueError:
                out[name] = val
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=str(RT / "chrix.exe"))
    ap.add_argument("--runtime", default=str(RT))
    ap.add_argument("--home", default=str(ROOT / ".work" / "p32-home"))
    ap.add_argument("--assets", default=str(ASSETS))
    ap.add_argument("--env-name", default="p32io")
    ap.add_argument("--cpus", type=int, default=4)
    ap.add_argument("--ram", type=int, default=384)
    ap.add_argument("--label", default="run")
    ap.add_argument("--out", default="")
    ap.add_argument("--reuse-env", action="store_true")
    ap.add_argument("--direct", action="store_true", help="own the broker, switches and counters instead of reusing a daemon")
    args = ap.parse_args()

    cli = [args.cli] + (["--internal-app"] if args.direct else [])
    env = cli_env(args)
    if not Path(args.cli).is_file():
        print(f"missing cli: {cli}", file=sys.stderr)
        return 2
    if not Path(args.assets).is_file():
        print(f"missing asset manifest: {args.assets}", file=sys.stderr)
        return 2

    if not args.reuse_env:
        run_cli(cli, env, "create", args.env_name, "restricted", "--arch", "amd64",
                "--offline", "--ram", str(args.ram), "--cpus", str(args.cpus), check=False)

    log_path = Path(args.home) / f"{args.env_name}-{args.label}-boot.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_f = log_path.open("wb")
    start_args = [*cli, "start", args.env_name, "jit", "--init", "chrix",
                  "--cpus", str(args.cpus), "--admin-opt-in"]
    proc = subprocess.Popen(start_args, env=env, stdin=subprocess.DEVNULL, stdout=log_f,
                            stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
    report = {"label": args.label, "cpus": args.cpus, "ramMiB": args.ram, "metrics": {}}
    try:
        deadline = time.monotonic() + 120
        ready = False
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                r = run_cli(cli, env, "exec", args.env_name, "printf READY", "--timeout", "5",
                            timeout=25, check=False)
                if r.returncode == 0 and r.stdout.strip() == "READY":
                    ready = True
                    break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.25)
        if not ready:
            report["error"] = "guest did not become ready"
        else:
            payload = base64.b64encode(GUEST_SCRIPT.encode()).decode()
            cmd = f"printf '%s' '{payload}' | base64 -d > /tmp/p32io.sh && bash /tmp/p32io.sh"
            t0 = time.perf_counter()
            r = run_cli(cli, env, "exec", args.env_name, cmd, "--timeout", "110", timeout=140,
                        check=False)
            report["guestWallSeconds"] = round(time.perf_counter() - t0, 3)
            report["guestStdout"] = r.stdout
            if r.returncode != 0:
                report["error"] = f"guest benchmark rc={r.returncode} stderr={r.stderr[-500:]}"
            report["metrics"] = parse_metrics(r.stdout)
            report["guestDone"] = report["metrics"].get("guest_done") == 1
            if report["guestDone"]:
                rand_b64 = base64.b64encode(RANDOM_SCRIPT.encode()).decode()
                rand_cmd = (
                    "set -u; cd /tmp; dd if=/dev/zero of=/tmp/r0 bs=1M count=16 conv=fsync status=none; "
                    f"printf '%s' '{rand_b64}' | base64 -d > /tmp/rand4k.py; "
                    "read rio _ rsect _ wio _ wsect _ < /sys/block/vdb/stat; "
                    "sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; sync; "
                    "python3 /tmp/rand4k.py single; "
                    "read rio2 _ rsect2 _ _ _ _ _ < /sys/block/vdb/stat; "
                    "echo \"s9_rand4k_single drio=$((rio2-rio)) drsect=$((rsect2-rsect))\"; "
                    "sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; sync; "
                    "python3 /tmp/rand4k.py par8; "
                    "read rio3 _ rsect3 _ _ _ _ _ < /sys/block/vdb/stat; "
                    "echo \"s10_rand4k_par8 drio=$((rio3-rio2)) drsect=$((rsect3-rsect2))\"; "
                    "rm -f /tmp/r0 /tmp/rand4k.py; sync; echo rand_done=1"
                )
                r2 = run_cli(cli, env, "exec", args.env_name, rand_cmd, "--timeout", "110",
                             timeout=140, check=False)
                report["randStdout"] = r2.stdout
                if r2.returncode != 0:
                    report["error"] = f"random read benchmark rc={r2.returncode} stderr={r2.stderr[-500:]}"
                report["metrics"].update(parse_metrics(r2.stdout))
                report["randDone"] = (
                    report["metrics"].get("rand_done") == 1
                    and isinstance(report["metrics"].get("s9_rand4k_single_ms"), int)
                    and isinstance(report["metrics"].get("s10_rand4k_par8_ms"), int)
                )
                if not report["randDone"] and report.get("error") is None:
                    report["error"] = "random read benchmark incomplete or failed"
    finally:
        run_cli(cli, env, "stop", args.env_name, check=False, timeout=90)
        try:
            proc.wait(timeout=45)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=15)
        log_f.close()
        report["brokerExit"] = proc.returncode
        text = log_path.read_text(encoding="utf-8", errors="replace")
        report["logTail"] = text.splitlines()[-25:]
        if args.direct:
            summary = next((s for s in text.splitlines() if s.startswith('[broker] appContainer=')), '')
            fields = report['broker'] = dict(re.findall(r'(\w+)=(\S+)', summary))
            if proc.returncode != 0 or fields.get('exit') != '0' or fields.get('appContainer') != 'true' or fields.get('capabilities') != '0':
                report.setdefault('error', 'missing broker telemetry or unsuccessful shutdown')

    print(json.dumps(report, indent=2))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    ok = report.get("error") is None and report.get("guestDone") is True and report.get("randDone") is True
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
