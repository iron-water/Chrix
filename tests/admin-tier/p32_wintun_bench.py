#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""P3.2 WinTUN data-plane benchmark: signed wintun.dll L2<->L3 throughput and fairness.

Runs one elevated, opt-in guest with --net-wintun and measures:
  * host -> guest bulk transfer through the helper forward proxy (WinTUN L3 -> L2 -> guest virtio-net)
  * guest -> host bulk transfer through the WinTUN adapter into the Windows stack
  * four concurrent flows for fairness (max/min ratio per flow)
  * adapter / NAT / firewall cleanup after the guest exits

Usage (elevated shell, repo root):
  python -B -u tests/admin-tier/p32_wintun_bench.py --out .work/p32-bench/wintun.json
"""
import argparse
import base64
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RT = ROOT / ".work" / "p32-rt"
ASSETS = ROOT / ".work" / "p12-bench" / "systemd-bundle" / "assets" / "amd64" / "manifest.json"

GUEST_NET = r"""
import hashlib, socket, struct, sys, threading, time

MODE = sys.argv[1]
CHUNK = 262144

def read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(min(CHUNK, n - len(buf)))
        if not part:
            break
        buf += part
    return bytes(buf)

def serve_one(conn):
    try:
        hdr = read_exact(conn, 4)
        if len(hdr) != 4:
            return
        n = struct.unpack('<I', hdr)[0]
        h = hashlib.sha256()
        got = 0
        while got < n:
            part = conn.recv(min(CHUNK, n - got))
            if not part:
                break
            h.update(part)
            got += len(part)
        conn.sendall(h.hexdigest().encode('ascii'))
        block = b'\x5a' * CHUNK
        sent = 0
        while sent < n:
            k = min(CHUNK, n - sent)
            conn.sendall(block[:k])
            sent += k
    finally:
        try:
            conn.close()
        except OSError:
            pass

def do_serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', port))
    s.listen(16)
    open('/tmp/net.ready', 'w').write('OK')
    while True:
        conn, _ = s.accept()
        threading.Thread(target=serve_one, args=(conn,), daemon=True).start()

def flow(host, port, n, results, idx):
    try:
        t0 = time.time()
        sock = socket.create_connection((host, port), timeout=30)
        sock.settimeout(120)
        sock.sendall(struct.pack('<I', n))
        payload = b'\xa5' * CHUNK
        sent = 0
        while sent < n:
            k = min(CHUNK, n - sent)
            sock.sendall(payload[:k])
            sent += k
        digest = read_exact(sock, 64)
        t1 = time.time()
        got = 0
        while got < n:
            part = sock.recv(min(CHUNK, n - got))
            if not part:
                break
            got += len(part)
        t2 = time.time()
        sock.close()
        results[idx] = {
            'upMBps': round(n / 1048576.0 / max(t1 - t0, 1e-6), 2),
            'downMBps': round(n / 1048576.0 / max(t2 - t1, 1e-6), 2),
            'digest': digest.decode('ascii', 'replace'),
            'upSec': round(t1 - t0, 3),
            'downSec': round(t2 - t1, 3),
        }
    except Exception as exc:  # noqa: BLE001 - surfaced in the report
        results[idx] = {'error': f'{type(exc).__name__}: {exc}'}

def do_client(host, port, n, flows):
    results = [None] * flows
    per = max(1, n // flows)
    threads = [threading.Thread(target=flow, args=(host, port, per, results, i)) for i in range(flows)]
    t0 = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.time() - t0
    oks = [r for r in results if r and 'error' not in r]
    agg_up = sum(r['upMBps'] for r in oks)
    agg_down = sum(r['downMBps'] for r in oks)
    fair_up = round(min(r['upMBps'] for r in oks) / max(r['upMBps'] for r in oks), 3) if oks else None
    fair_down = round(min(r['downMBps'] for r in oks) / max(r['downMBps'] for r in oks), 3) if oks else None
    print('RESULT ' + __import__('json').dumps({
        'mode': 'client', 'host': host, 'port': port, 'flows': flows,
        'bytesPerFlow': per, 'wallSec': round(wall, 3), 'perFlow': results,
        'aggregateUpMBps': round(agg_up, 2), 'aggregateDownMBps': round(agg_down, 2),
        'fairnessUp': fair_up, 'fairnessDown': fair_down,
    }))

if MODE == 'serve':
    do_serve(int(sys.argv[2]))
elif MODE == 'client':
    do_client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
else:
    sys.exit(2)
"""

HOST_NET = r"""
import hashlib, socket, struct, sys, threading, time, json

CHUNK = 262144
MODE = sys.argv[1]

def read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(min(CHUNK, n - len(buf)))
        if not part:
            break
        buf += part
    return bytes(buf)

def serve_one(conn):
    try:
        hdr = read_exact(conn, 4)
        if len(hdr) != 4:
            return
        n = struct.unpack('<I', hdr)[0]
        h = hashlib.sha256()
        got = 0
        while got < n:
            part = conn.recv(min(CHUNK, n - got))
            if not part:
                break
            h.update(part)
            got += len(part)
        conn.sendall(h.hexdigest().encode('ascii'))
        block = b'\x5a' * CHUNK
        sent = 0
        while sent < n:
            k = min(CHUNK, n - sent)
            conn.sendall(block[:k])
            sent += k
    finally:
        try:
            conn.close()
        except OSError:
            pass

def do_serve(bind_ip, port, ready_path):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind_ip, port))
    s.listen(16)
    open(ready_path, 'w').write('OK')
    while True:
        conn, _ = s.accept()
        threading.Thread(target=serve_one, args=(conn,), daemon=True).start()

def flow(host, port, n, results, idx):
    try:
        t0 = time.time()
        sock = socket.create_connection((host, port), timeout=30)
        sock.settimeout(180)
        sock.sendall(struct.pack('<I', n))
        payload = b'\xa5' * CHUNK
        sent = 0
        while sent < n:
            k = min(CHUNK, n - sent)
            sock.sendall(payload[:k])
            sent += k
        digest = read_exact(sock, 64)
        t1 = time.time()
        got = 0
        while got < n:
            part = sock.recv(min(CHUNK, n - got))
            if not part:
                break
            got += len(part)
        t2 = time.time()
        sock.close()
        results[idx] = {'upMBps': round(n / 1048576.0 / max(t1 - t0, 1e-6), 2),
                        'downMBps': round(n / 1048576.0 / max(t2 - t1, 1e-6), 2),
                        'upSec': round(t1 - t0, 3), 'downSec': round(t2 - t1, 3),
                        'digest': digest.decode('ascii', 'replace')}
    except Exception as exc:  # noqa: BLE001
        results[idx] = {'error': f'{type(exc).__name__}: {exc}'}

def do_client(host, port, n, flows):
    results = [None] * flows
    per = max(1, n // flows)
    threads = [threading.Thread(target=flow, args=(host, port, per, results, i)) for i in range(flows)]
    t0 = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.time() - t0
    oks = [r for r in results if r and 'error' not in r]
    agg_up = sum(r['upMBps'] for r in oks)
    agg_down = sum(r['downMBps'] for r in oks)
    fair_up = round(min(r['upMBps'] for r in oks) / max(r['upMBps'] for r in oks), 3) if oks else None
    fair_down = round(min(r['downMBps'] for r in oks) / max(r['downMBps'] for r in oks), 3) if oks else None
    print(json.dumps({'mode': 'client', 'host': host, 'port': port, 'flows': flows, 'bytesPerFlow': per,
                      'wallSec': round(wall, 3), 'perFlow': results,
                      'aggregateUpMBps': round(agg_up, 2), 'aggregateDownMBps': round(agg_down, 2),
                      'fairnessUp': fair_up, 'fairnessDown': fair_down}))

if MODE == 'serve':
    do_serve(sys.argv[2], int(sys.argv[3]), sys.argv[4])
elif MODE == 'client':
    do_client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
else:
    sys.exit(2)
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run(cmd, env=None, timeout=120, check=False):
    return subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=timeout, check=check, creationflags=subprocess.CREATE_NO_WINDOW)


def cli(args, env, *rest, timeout=120, check=True):
    r = run([str(args.cli), *rest], env=env, timeout=timeout, check=False)
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(rest)} rc={r.returncode}\n{r.stdout}\n{r.stderr}")
    return r


def adapter_state():
    r = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             "Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'ChrixTun-*' } | "
             "Select-Object Name,Status -ExpandProperty Name"], timeout=60)
    adapters = [x for x in r.stdout.splitlines() if x.strip()]
    r2 = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
              "Get-NetNat -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'Chrix-Temp-Nat-*' } | "
              "Select-Object -ExpandProperty Name"], timeout=60)
    nats = [x for x in r2.stdout.splitlines() if x.strip()]
    r3 = run(["netsh", "advfirewall", "firewall", "show", "rule", "name=Chrix-Temp-*"], timeout=60)
    rules = [x for x in r3.stdout.splitlines() if "Chrix-Temp-" in x]
    return {"adapters": adapters, "nats": nats, "firewallRules": rules}


def upload_guest_file(args, env, content: str, guest_path: str) -> None:
    """Exec commands are capped at 4096 bytes, so stream the payload in base64 chunks."""
    raw = content.encode()
    parts = [raw[i:i + 2000] for i in range(0, len(raw), 2000)]
    first = base64.b64encode(parts[0]).decode()
    cli(args, env, "exec", args.env_name,
        f"printf '%s' '{first}' | base64 -d > {guest_path}", "--timeout", "20", timeout=40)
    for part in parts[1:]:
        b = base64.b64encode(part).decode()
        cli(args, env, "exec", args.env_name,
            f"printf '%s' '{b}' | base64 -d >> {guest_path}", "--timeout", "20", timeout=40)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=str(RT / "chrix.exe"))
    ap.add_argument("--runtime", default=str(RT))
    ap.add_argument("--home", default=str(ROOT / ".work" / "p32-net-home"))
    ap.add_argument("--assets", default=str(ASSETS))
    ap.add_argument("--env-name", default="p32net")
    ap.add_argument("--payload-mb", type=int, default=32)
    ap.add_argument("--flows", type=int, default=4)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    env = dict(os.environ)
    env["CHRIX_RUNTIME"] = str(Path(args.runtime) / "worker")
    env["CHRIX_HOME"] = str(Path(args.home))
    env["CHRIX_ASSETS"] = str(Path(args.assets))
    host = cli(args, env, "host-info", timeout=120)
    info = json.loads(host.stdout)
    report = {"hostInfo": {k: info.get(k) for k in ("IsElevated", "HasSignedWinTun", "SignedWinTunPath", "LargePageMinimumBytes")}}
    if not info.get("IsElevated"):
        report["error"] = "elevation required for --net-wintun"
        print(json.dumps(report, indent=2))
        return 3
    if not info.get("HasSignedWinTun"):
        report["error"] = "no Authenticode-verified wintun.dll (set CHRIX_WINTUN_DLL or place it next to the worker)"
        print(json.dumps(report, indent=2))
        return 3

    fwd_port = free_port()
    host_port = free_port()
    payload = args.payload_mb * 1024 * 1024
    # Fresh environment every run: the forward grant is frozen at create time.
    import shutil
    shutil.rmtree(Path(args.home), ignore_errors=True)
    report["before"] = adapter_state()
    cli(args, env, "create", args.env_name, "trusted", "--arch", "amd64", "--ram", "384", "--cpus", "2",
        "--forward", f"127.0.0.1:{fwd_port}=18888", check=False)

    log_path = Path(args.home) / f"{args.env_name}-boot.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_f = log_path.open("wb")
    proc = subprocess.Popen([str(args.cli), "start", args.env_name, "jit", "--init", "chrix", "--cpus", "2",
                             "--admin-opt-in", "--net-wintun"], env=env, stdin=subprocess.DEVNULL,
                            stdout=log_f, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
    host_srv = None
    ready_path = Path(args.home) / "wintun-host-ready"
    try:
        deadline = time.monotonic() + 150
        ready = False
        while time.monotonic() < deadline and proc.poll() is None:
            r = cli(args, env, "exec", args.env_name, "printf READY", "--timeout", "5", timeout=25, check=False)
            if r.returncode == 0 and r.stdout.strip() == "READY":
                ready = True
                break
            time.sleep(0.3)
        if not ready:
            report["error"] = "guest did not become ready"
        else:
            ip = cli(args, env, "exec", args.env_name, "ip -4 addr show | grep -o '192\\.168\\.127\\.[0-9]*' | head -1", "--timeout", "20", timeout=40, check=False)
            report["guestIp"] = ip.stdout.strip()
            route = cli(args, env, "exec", args.env_name, "ip route show default; cat /etc/resolv.conf | head -2", "--timeout", "20", timeout=40, check=False)
            report["guestRoute"] = route.stdout.strip()
            boot = log_path.read_text(encoding="utf-8", errors="replace")
            report["wintunReadyLine"] = [x for x in boot.splitlines() if "[wintun]" in x][:2]
            report["netMode"] = [x for x in boot.splitlines() if "netMode=" in x][-1:] 

            # 1) host -> guest bulk transfer through the forward proxy (WinTUN L3 <-> L2)
            upload_guest_file(args, env, GUEST_NET, "/tmp/net.py")
            started = cli(args, env, "exec", args.env_name,
                          "rm -f /tmp/net.ready; (nohup python3 /tmp/net.py serve 18888 >/tmp/net.log 2>&1 </dev/null &); "
                          "for i in $(seq 1 60); do [ -f /tmp/net.ready ] && echo LISTENING && break; sleep 0.25; done",
                          "--timeout", "40", timeout=70, check=False)
            report["guestServer"] = started.stdout.strip()[-120:]
            hostc = base64.b64encode(HOST_NET.encode()).decode()
            host_py = Path(args.home) / "hostnet.py"
            host_py.write_text(HOST_NET, encoding="utf-8")
            r = run([sys.executable, "-B", "-u", str(host_py), "client", "127.0.0.1", str(fwd_port), str(payload), "1"], timeout=240)
            report["hostToGuest1"] = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {"error": r.stderr[-400:]}
            r = run([sys.executable, "-B", "-u", str(host_py), "client", "127.0.0.1", str(fwd_port), str(payload), str(args.flows)], timeout=300)
            report["hostToGuestN"] = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {"error": r.stderr[-400:]}

            # 2) guest -> host bulk transfer straight through the WinTUN adapter
            srv_proc = subprocess.Popen([sys.executable, "-B", "-u", str(host_py), "serve", "192.168.127.1", str(host_port), str(ready_path)],
                                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        creationflags=subprocess.CREATE_NO_WINDOW)
            host_srv = srv_proc
            for _ in range(60):
                if ready_path.exists():
                    break
                time.sleep(0.2)
            gres = cli(args, env, "exec", args.env_name,
                       f"python3 /tmp/net.py client 192.168.127.1 {host_port} {payload} 1",
                       "--timeout", "120", timeout=150, check=False)
            report["guestToHost1"] = parse_guest_result(gres.stdout)
            gres = cli(args, env, "exec", args.env_name,
                       f"python3 /tmp/net.py client 192.168.127.1 {host_port} {payload} {args.flows}",
                       "--timeout", "120", timeout=150, check=False)
            report["guestToHostN"] = parse_guest_result(gres.stdout)
    finally:
        if host_srv is not None:
            try:
                host_srv.kill()
            except OSError:
                pass
        cli(args, env, "stop", args.env_name, check=False, timeout=120)
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=15)
        log_f.close()
        time.sleep(1.5)
        report["after"] = adapter_state()
        report["brokerExit"] = proc.returncode
        report["logTail"] = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-12:]

    ok = report.get("error") is None and not report["after"]["adapters"] and not report["after"]["nats"] and not report["after"]["firewallRules"]
    report["cleanupOk"] = ok
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0 if ok else 1


def parse_guest_result(text: str):
    for line in text.splitlines():
        if line.startswith("RESULT "):
            return json.loads(line[7:])
    return {"error": text.strip()[-400:]}


if __name__ == "__main__":
    sys.exit(main())
