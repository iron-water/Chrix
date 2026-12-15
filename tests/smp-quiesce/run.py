#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""F1.1 Automated Verification: Multi-vCPU + Concurrent Virtio DMA Quiesce,
Cold-Restart / Restore Cache Discard, and Corrupted Snapshot/Import Rejection.

Runs strictly in an isolated CHRIX_HOME and isolated CHRIX_JITCACHE_DIR
(never touches R:\\chrix-home\\chrix or any live Chrix instance).
Zero third-party Python dependencies.
"""
from __future__ import annotations

import argparse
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
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOST_GATEWAY_IP = "192.168.127.254"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class EchoTcpServer:
    """Host-side multithreaded TCP echo server on 127.0.0.1:<ephemeral>."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.25)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.connections = 0
        self.bytes_echoed = 0
        self._threads: list[threading.Thread] = []
        self._accept_th = threading.Thread(target=self._accept_loop, name="f11-echo-accept", daemon=True)

    def start(self) -> None:
        self._accept_th.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self.connections += 1
            th = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            th.start()
            self._threads.append(th)

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(15.0)
            while not self._stop.is_set():
                try:
                    data = conn.recv(65536)
                except socket.timeout:
                    continue
                if not data:
                    break
                conn.sendall(data)
                with self._lock:
                    self.bytes_echoed += len(data)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._accept_th.join(timeout=3.0)


GUEST_STRESS_SCRIPT = r'''#!/usr/bin/env python3
import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path


def det_bytes(seed_tag: str, size: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < size:
        out.extend(hashlib.sha256(f"{seed_tag}:{ctr}".encode()).digest())
        ctr += 1
    return bytes(out[:size])


def sha256_path(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        while True:
            b = f.read(65536)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def fsync_dir(d: Path) -> None:
    fd = os.open(str(d), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def cmd_stress(cfg: dict) -> None:
    blk_dir = Path(cfg["blkDir"])
    p9_dir = Path(cfg["p9Dir"])
    code_dir = Path(cfg["codeDir"])
    net_host = cfg["netHost"]
    net_port = int(cfg["netPort"])
    tag = cfg["tag"]
    iters = int(cfg.get("iters", 1))

    blk_dir.mkdir(parents=True, exist_ok=True)
    p9_dir.mkdir(parents=True, exist_ok=True)
    code_dir.mkdir(parents=True, exist_ok=True)

    # Write initial versioned executable witness
    ver_script = code_dir / "ver.sh"
    ver_script.write_text("#!/bin/sh\necho VER-1-" + tag + "\n", encoding="ascii")
    os.chmod(ver_script, 0o755)

    errors: list[str] = []
    err_lock = threading.Lock()
    stats = {
        "blkFiles": 0,
        "blkBytes": 0,
        "blkFsyncs": 0,
        "p9Files": 0,
        "p9Bytes": 0,
        "p9Renames": 0,
        "p9Fsyncs": 0,
        "netStreams": 0,
        "netBytes": 0,
        "netMismatches": 0,
        "forkExecCount": 0,
        "forkExecErrors": 0,
    }
    stats_lock = threading.Lock()
    barrier = threading.Barrier(16)

    def note_err(msg: str) -> None:
        with err_lock:
            errors.append(msg)

    # 4 concurrent virtio-blk workers: multi-round write + overwrite + fsync + read-back digest
    def blk_worker(wid: int) -> None:
        try:
            barrier.wait(timeout=20)
            n_files = 8 * iters
            for i in range(n_files):
                size = 4096 + ((wid * 7 + i * 13) % 16) * 4096  # 4..64 KiB
                name = f"b-w{wid}-f{i:03d}.bin"
                path = blk_dir / name
                # Round 1: initial write + fsync
                d0 = det_bytes(f"{tag}:blk:init:{wid}:{i}", size)
                with path.open("wb") as f:
                    f.write(d0)
                    f.flush()
                    os.fsync(f.fileno())
                # Round 2: in-place overwrite + fsync + immediate read-back check
                d1 = det_bytes(f"{tag}:blk:final:{wid}:{i}", size)
                with path.open("r+b") as f:
                    f.seek(0)
                    f.write(d1)
                    f.flush()
                    os.fsync(f.fileno())
                got = path.read_bytes()
                if got != d1:
                    note_err(f"blk immediate mismatch {name}")
                with stats_lock:
                    stats["blkFiles"] += 1
                    stats["blkBytes"] += size * 2
                    stats["blkFsyncs"] += 2
        except Exception as exc:
            note_err(f"blk_worker[{wid}]: {type(exc).__name__}: {exc}")

    # 4 concurrent 9P workers: write temp -> fsync -> atomic rename -> read-back verify
    def p9_worker(wid: int) -> None:
        try:
            barrier.wait(timeout=20)
            n_files = 6 * iters
            for i in range(n_files):
                size = 4096 + ((wid * 5 + i * 11) % 12) * 4096  # 4..48 KiB
                tmp = p9_dir / f".tmp-w{wid}-f{i:03d}"
                dst = p9_dir / f"p9-w{wid}-f{i:03d}.bin"
                data = det_bytes(f"{tag}:p9:{wid}:{i}", size)
                with tmp.open("wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, dst)
                got = dst.read_bytes()
                if got != data:
                    note_err(f"9p immediate mismatch {dst.name}")
                with stats_lock:
                    stats["p9Files"] += 1
                    stats["p9Bytes"] += size
                    stats["p9Renames"] += 1
                    stats["p9Fsyncs"] += 1
        except Exception as exc:
            note_err(f"p9_worker[{wid}]: {type(exc).__name__}: {exc}")

    # 4 concurrent virtio-net TCP echo workers with full SHA-256 verification
    def net_worker(wid: int) -> None:
        try:
            barrier.wait(timeout=20)
            chunks = 16 * iters
            chunk_sz = 16384
            s = socket.create_connection((net_host, net_port), timeout=20.0)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(20.0)
            try:
                tx_h = hashlib.sha256()
                rx_h = hashlib.sha256()
                total = 0
                for c in range(chunks):
                    payload = det_bytes(f"{tag}:net:{wid}:{c}", chunk_sz)
                    tx_h.update(payload)
                    s.sendall(payload)
                    got = 0
                    while got < chunk_sz:
                        b = s.recv(chunk_sz - got)
                        if not b:
                            raise EOFError(f"net EOF at chunk {c} got {got}/{chunk_sz}")
                        rx_h.update(b)
                        got += len(b)
                    total += chunk_sz
                ok = tx_h.hexdigest() == rx_h.hexdigest()
                with stats_lock:
                    stats["netStreams"] += 1
                    stats["netBytes"] += total
                    if not ok:
                        stats["netMismatches"] += 1
                if not ok:
                    note_err(f"net_worker[{wid}] digest mismatch")
            finally:
                s.close()
        except Exception as exc:
            note_err(f"net_worker[{wid}]: {type(exc).__name__}: {exc}")

    # 4 concurrent fork/exec + code-page churn workers
    def fork_worker(wid: int) -> None:
        try:
            barrier.wait(timeout=20)
            loops = 24 * iters
            for i in range(loops):
                if i % 3 == 0:
                    r = subprocess.run(["/bin/true"], capture_output=True, timeout=15)
                    ok = r.returncode == 0
                elif i % 3 == 1:
                    r = subprocess.run([str(ver_script)], capture_output=True, text=True, timeout=15)
                    ok = r.returncode == 0 and r.stdout.strip() == f"VER-1-{tag}"
                else:
                    r = subprocess.run(
                        ["/bin/sh", "-c", f"echo w{wid}-{i} | sha256sum"],
                        capture_output=True, text=True, timeout=15,
                    )
                    want = hashlib.sha256(f"w{wid}-{i}\n".encode()).hexdigest()
                    ok = r.returncode == 0 and r.stdout.startswith(want)
                with stats_lock:
                    stats["forkExecCount"] += 1
                    if not ok:
                        stats["forkExecErrors"] += 1
                if not ok:
                    note_err(f"fork_worker[{wid}] iter={i} failed")
        except Exception as exc:
            note_err(f"fork_worker[{wid}]: {type(exc).__name__}: {exc}")

    t0 = time.monotonic()
    threads = []
    for wid in range(4):
        threads.append(threading.Thread(target=blk_worker, args=(wid,)))
        threads.append(threading.Thread(target=p9_worker, args=(wid,)))
        threads.append(threading.Thread(target=net_worker, args=(wid,)))
        threads.append(threading.Thread(target=fork_worker, args=(wid,)))
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)

    # Build deterministic sorted SHA-256 manifests for both blk and 9P and fsync directories
    def write_manifest(d: Path) -> tuple[str, int]:
        entries = []
        for p in sorted(d.iterdir()):
            if p.is_file() and p.name != "manifest.sha256" and not p.name.startswith("."):
                entries.append(f"{sha256_path(p)}  {p.name}\n")
        text = "".join(entries)
        mf = d / "manifest.sha256"
        with mf.open("w", encoding="ascii") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        fsync_dir(d)
        return hashlib.sha256(text.encode("ascii")).hexdigest(), len(entries)

    blk_manifest_sha, blk_count = write_manifest(blk_dir)
    p9_manifest_sha, p9_count = write_manifest(p9_dir)
    os.sync()

    out = {
        "ok": len(errors) == 0 and stats["netMismatches"] == 0 and stats["forkExecErrors"] == 0,
        "elapsedMs": elapsed_ms,
        "nproc": os.cpu_count(),
        "stats": stats,
        "blkManifestSha": blk_manifest_sha,
        "blkManifestFiles": blk_count,
        "p9ManifestSha": p9_manifest_sha,
        "p9ManifestFiles": p9_count,
        "verOut": subprocess.check_output([str(ver_script)], text=True).strip(),
        "errors": errors[:20],
    }
    print("RESULT " + json.dumps(out))


def cmd_verify(cfg: dict) -> None:
    blk_dir = Path(cfg["blkDir"])
    want_sha = cfg["wantManifestSha"]
    want_count = int(cfg["wantFileCount"])
    mf = blk_dir / "manifest.sha256"
    if not mf.is_file():
        print("RESULT " + json.dumps({"ok": False, "error": "manifest.sha256 missing"}))
        return
    saved_text = mf.read_text(encoding="ascii")
    entries = []
    mismatches = []
    for p in sorted(blk_dir.iterdir()):
        if p.is_file() and p.name != "manifest.sha256" and not p.name.startswith("."):
            entries.append(f"{sha256_path(p)}  {p.name}\n")
    actual_text = "".join(entries)
    actual_sha = hashlib.sha256(actual_text.encode("ascii")).hexdigest()
    saved_sha = hashlib.sha256(saved_text.encode("ascii")).hexdigest()
    if actual_text != saved_text:
        mismatches.append("recomputed manifest differs from saved manifest.sha256")
    if actual_sha != want_sha:
        mismatches.append(f"manifest sha {actual_sha} != {want_sha}")
    if len(entries) != want_count:
        mismatches.append(f"file count {len(entries)} != {want_count}")
    extra = {}
    if cfg.get("verScript"):
        vp = Path(cfg["verScript"])
        if vp.is_file():
            extra["verOut"] = subprocess.check_output([str(vp)], text=True).strip()
        else:
            mismatches.append("verScript missing")
    print("RESULT " + json.dumps({
        "ok": len(mismatches) == 0,
        "actualSha": actual_sha,
        "savedSha": saved_sha,
        "fileCount": len(entries),
        "mismatches": mismatches,
        **extra,
    }))


def cmd_bg_storm(cfg: dict) -> None:
    """Spawn a detached continuous multi-device DMA + fork/exec storm until poweroff kills it."""
    blk_dir = Path(cfg["blkDir"])
    p9_dir = Path(cfg["p9Dir"])
    net_host = cfg["netHost"]
    net_port = int(cfg["netPort"])
    marker = Path(cfg["committedMarker"])
    marker_val = cfg["committedValue"]

    blk_dir.mkdir(parents=True, exist_ok=True)
    p9_dir.mkdir(parents=True, exist_ok=True)
    # Write and durably fsync a committed witness BEFORE launching the storm
    with marker.open("w", encoding="ascii") as f:
        f.write(marker_val)
        f.flush()
        os.fsync(f.fileno())
    fsync_dir(marker.parent)
    os.sync()

    # Overwrite ver.sh to VER-2 to prove cache discard / fresh execution after restart
    if cfg.get("verScript") and cfg.get("newVerOut"):
        vp = Path(cfg["verScript"])
        with vp.open("w", encoding="ascii") as f:
            f.write("#!/bin/sh\necho " + cfg["newVerOut"] + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(vp, 0o755)
        fsync_dir(vp.parent)
        os.sync()

    # Fork detached daemon that hammers blk, 9P, net, and fork/exec concurrently
    pid = os.fork()
    if pid > 0:
        print("RESULT " + json.dumps({"ok": True, "stormPid": pid, "committed": marker_val}))
        return
    os.setsid()
    devnull = os.open("/dev/null", os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    if devnull > 2:
        os.close(devnull)

    def storm_blk(idx: int) -> None:
        buf = b"S" * 16384
        p = blk_dir / f"storm-blk-{idx}.tmp"
        while True:
            try:
                with p.open("wb") as f:
                    f.write(buf)
                    f.flush()
                    os.fsync(f.fileno())
                _ = p.read_bytes()
            except Exception:
                time.sleep(0.02)

    def storm_p9(idx: int) -> None:
        buf = b"P" * 8192
        p = p9_dir / f"storm-p9-{idx}.tmp"
        while True:
            try:
                with p.open("wb") as f:
                    f.write(buf)
                    f.flush()
                    os.fsync(f.fileno())
                _ = p.read_bytes()
            except Exception:
                time.sleep(0.02)

    def storm_net() -> None:
        buf = b"N" * 8192
        while True:
            try:
                s = socket.create_connection((net_host, net_port), timeout=5.0)
                s.settimeout(5.0)
                try:
                    for _ in range(32):
                        s.sendall(buf)
                        got = 0
                        while got < len(buf):
                            b = s.recv(len(buf) - got)
                            if not b:
                                break
                            got += len(b)
                finally:
                    s.close()
            except Exception:
                time.sleep(0.05)

    def storm_fork() -> None:
        while True:
            try:
                subprocess.run(["/bin/true"], timeout=5)
            except Exception:
                time.sleep(0.02)

    for i in range(2):
        threading.Thread(target=storm_blk, args=(i,), daemon=True).start()
        threading.Thread(target=storm_p9, args=(i,), daemon=True).start()
    threading.Thread(target=storm_net, daemon=True).start()
    threading.Thread(target=storm_fork, daemon=True).start()
    time.sleep(120)


if __name__ == "__main__":
    mode = sys.argv[1]
    cfg = json.loads(sys.argv[2])
    if mode == "stress":
        cmd_stress(cfg)
    elif mode == "verify":
        cmd_verify(cfg)
    elif mode == "bg_storm":
        cmd_bg_storm(cfg)
    else:
        raise SystemExit(f"unknown mode {mode}")
'''


def parse_result(stdout: str) -> dict:
    for ln in reversed(stdout.splitlines()):
        if ln.startswith("RESULT "):
            return json.loads(ln[7:])
    raise RuntimeError(f"missing RESULT marker:\n{stdout[-800:]}")


def parse_boot_log(log_text: str) -> dict:
    info: dict = {
        "devices": None,
        "broker": {},
        "quiesce": None,
        "secondaryErrors": [],
        "virtioRejects": [],
    }
    for ln in log_text.splitlines():
        if ln.startswith("[devices] "):
            try:
                info["devices"] = json.loads(ln[len("[devices] "):])
            except json.JSONDecodeError:
                pass
        elif ln.startswith("[broker] "):
            for tok in ln[len("[broker] "):].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    info["broker"][k] = v
        elif ln.startswith("[quiesce] "):
            q = {}
            for tok in ln[len("[quiesce] "):].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    q[k] = v
            info["quiesce"] = q
        elif "[chrix-smp]" in ln:
            info["secondaryErrors"].append(ln)
        elif "[virtio] reject" in ln:
            info["virtioRejects"].append(ln)
    return info


class ChrixEnv:
    def __init__(self, runtime_dir: Path, assets: Path, home_dir: Path, jitcache_dir: Path):
        self.runtime_dir = runtime_dir
        self.cli = runtime_dir / "chrix.exe"
        self.worker_exe = runtime_dir / "worker" / "Chrix.Worker.exe"
        self.assets = assets
        self.home = home_dir
        self.jitcache = jitcache_dir
        self.home.mkdir(parents=True, exist_ok=True)
        self.jitcache.mkdir(parents=True, exist_ok=True)
        self.env = {
            **os.environ,
            "CHRIX_HOME": str(self.home),
            "CHRIX_RUNTIME": str(self.runtime_dir / "worker"),
            "CHRIX_ASSETS": str(self.assets),
            "CHRIX_JITCACHE_DIR": str(self.jitcache),
            "CHRIX_NO_WARM_POOL": "1",
        }
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy",
                  "CHRIX_IMPORT_MAX_ARCHIVE_BYTES", "CHRIX_COLD_SPACE_BUDGET_BYTES"):
            self.env.pop(k, None)

    def run_cli(self, *args: str, timeout: int = 120, check: bool = True, extra_env: dict | None = None) -> subprocess.CompletedProcess:
        env = self.env if not extra_env else {**self.env, **extra_env}
        r = subprocess.run(
            [str(self.cli), *args],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if check and r.returncode != 0:
            raise RuntimeError(
                f"chrix {' '.join(args)} failed rc={r.returncode}\nSTDOUT:\n{r.stdout[-800:]}\nSTDERR:\n{r.stderr[-800:]}"
            )
        return r

    def start_guest(self, name: str, cpus: int, ram: int, *, net_fast: bool = False, log_tag: str = "") -> tuple[subprocess.Popen, Path, object]:
        tag = log_tag or f"{name}-{uuid.uuid4().hex[:6]}"
        log_path = self.home / f"boot-{tag}.log"
        start_args = [str(self.cli), "start", name, "jit", "--init", "chrix", "--cpus", str(cpus), "--ram", str(ram)]
        if net_fast:
            start_args.append("--net-fast")
        lf = log_path.open("wb")
        proc = subprocess.Popen(
            start_args,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=lf,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        deadline = time.monotonic() + 120.0
        while time.monotonic() < deadline and proc.poll() is None:
            r = self.run_cli("exec", name, "printf READY", "--timeout", "5", timeout=20, check=False)
            if r.returncode == 0 and r.stdout.strip() == "READY":
                return proc, log_path, lf
            time.sleep(0.25)
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            pass
        lf.close()
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-1400:]
        raise RuntimeError(f"guest {name} failed to boot (poll={proc.poll()}):\n{tail}")

    def stop_guest(self, name: str, proc: subprocess.Popen, log_path: Path, lf) -> tuple[int, float, dict]:
        t0 = time.monotonic()
        try:
            r = self.run_cli("stop", name, timeout=90, check=False)
            wait_rc = proc.wait(timeout=30)
            stop_ms = round((time.monotonic() - t0) * 1000.0, 2)
        except Exception:
            try:
                proc.terminate()
                proc.wait(timeout=10)
            except Exception:
                pass
            lf.close()
            raise
        lf.close()
        text = log_path.read_text(encoding="utf-8", errors="replace")
        parsed = parse_boot_log(text)
        if r.returncode != 0:
            raise RuntimeError(f"chrix stop {name} returned {r.returncode}: {r.stderr[-400:]}\nlog:\n{text[-1200:]}")
        return wait_rc, stop_ms, parsed

    def put_text(self, name: str, text: str, guest_path: str) -> None:
        tmp = self.home / f"up-{uuid.uuid4().hex[:8]}"
        tmp.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))
        try:
            self.run_cli("put", name, str(tmp), guest_path, timeout=45)
        finally:
            tmp.unlink(missing_ok=True)


class Recorder:
    def __init__(self) -> None:
        self.checks: list[dict] = []

    def record(self, name: str, ok: bool, detail: dict | str = "") -> None:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        status = "PASS" if ok else "FAIL"
        summary = json.dumps(detail, ensure_ascii=False) if isinstance(detail, dict) else str(detail)
        print(f"[{status}] {name}: {summary}", flush=True)


def verify_host_p9_manifest(p9_host_dir: Path, want_sha: str, want_count: int) -> tuple[bool, dict]:
    entries = []
    for p in sorted(p9_host_dir.iterdir()):
        if p.is_file() and p.name != "manifest.sha256" and not p.name.startswith(".") and not p.name.startswith("storm-"):
            entries.append(f"{sha256_file(p)}  {p.name}\n")
    text = "".join(entries)
    actual_sha = hashlib.sha256(text.encode("ascii")).hexdigest()
    mf = p9_host_dir / "manifest.sha256"
    saved_ok = mf.is_file() and mf.read_text(encoding="ascii") == text
    ok = (actual_sha == want_sha and len(entries) == want_count and saved_ok)
    return ok, {"actualSha": actual_sha, "wantSha": want_sha, "files": len(entries), "savedMatch": saved_ok}


def check_device_quiesce(parsed: dict, cpus: int, *, expect_net: bool = True, expect_blk_writes: bool = True) -> tuple[bool, dict]:
    devs = parsed.get("devices")
    broker = parsed.get("broker", {})
    if not devs:
        return False, {"error": "missing [devices] JSON line"}
    rejects_total = sum(int(d.get("Rejects", 0)) for d in devs.get("devices", []))
    blk_writes = sum(int(d.get("writes") or 0) for d in devs.get("devices", []))
    blk_flushes = sum(int(d.get("flush") or 0) for d in devs.get("devices", []))
    eth_tx = sum(int(d.get("tx") or 0) for d in devs.get("devices", []) if d.get("Id") == 1)
    eth_rx = sum(int(d.get("rx") or 0) for d in devs.get("devices", []) if d.get("Id") == 1)
    q = parsed.get("quiesce")
    q_ok = (
        q is not None
        and q.get("secJoined") == "true"
        and q.get("pending") == "0"
        and q.get("flushOk") == "true"
        and int(q.get("flushed", "0")) >= 1
    )
    ok = (
        devs.get("rc") == 0
        and devs.get("cpus") == cpus
        and rejects_total == 0
        and len(parsed.get("secondaryErrors", [])) == 0
        and len(parsed.get("virtioRejects", [])) == 0
        and broker.get("exit") == "0"
        and broker.get("denied") == "1"  # exactly 1 expected startup self-test denial (TryCallDenied 0xfffe)
        and broker.get("diskCache") == "durable"
        and q_ok
        and (not expect_blk_writes or (blk_writes > 0 and blk_flushes > 0))
        and (not expect_net or (eth_tx > 0 and eth_rx > 0))
    )
    return ok, {
        "rc": devs.get("rc"),
        "cpus": devs.get("cpus"),
        "rejects": rejects_total,
        "blkWrites": blk_writes,
        "blkFlushes": blk_flushes,
        "ethTx": eth_tx,
        "ethRx": eth_rx,
        "brokerExit": broker.get("exit"),
        "brokerDenied": broker.get("denied"),
        "diskCache": broker.get("diskCache"),
        "quiesce": q,
        "secondaryErrors": parsed.get("secondaryErrors"),
    }


def make_corrupt_zip(out_path: Path, files: list[tuple[str, bytes]]) -> None:
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data in files:
            zf.writestr(arcname, data)


def run_smp_stress_cycle(
    env: ChrixEnv,
    rec: Recorder,
    echo: EchoTcpServer,
    cpus: int,
    ram: int,
    iters: int,
    work_dir: Path,
) -> dict:
    name = f"env-{cpus}c"
    share_dir = work_dir / f"share-{cpus}c"
    share_dir.mkdir(parents=True, exist_ok=True)
    drive_letter = share_dir.drive[0].lower()
    guest_p9_mount = f"/mnt/{drive_letter}"

    env.run_cli("create", name, "trusted", "--arch", "amd64", "--ram", str(ram), "--cpus", str(cpus), "--share-rw", str(share_dir))

    # Boot 1: live-snapshot refusal + concurrent 4-subsystem DMA stress + clean stop
    proc, log_path, lf = env.start_guest(name, cpus, ram, net_fast=True, log_tag=f"{name}-stress")
    try:
        # Verify nproc + 9P mount + eth0
        r_chk = env.run_cli(
            "exec", name,
            f"set -e; nproc; test -d {guest_p9_mount}; ip -4 -o addr show | grep -q ' eth0 '",
            "--timeout", "15",
        )
        got_cpus = int(r_chk.stdout.strip().splitlines()[0])
        rec.record(f"smp_{cpus}c_topology", got_cpus == cpus, {"nproc": got_cpus, "expected": cpus, "p9Mount": guest_p9_mount})

        # Refuse live snapshot while VM holds exclusive lease
        r_live = env.run_cli("snapshot", name, "live-deny", check=False, timeout=20)
        snap_exists = (env.home / name / "snapshots" / "live-deny").exists()
        rec.record(
            f"smp_{cpus}c_live_snapshot_refused",
            r_live.returncode != 0 and not snap_exists,
            {"rc": r_live.returncode, "stderr": r_live.stderr.strip()[-160:], "dirCreated": snap_exists},
        )

        # Upload & execute concurrent 4-subsystem stress script
        env.put_text(name, GUEST_STRESS_SCRIPT, "/tmp/f11_stress.py")
        cfg = {
            "blkDir": f"/var/tmp/f11-blk-{cpus}c",
            "p9Dir": f"{guest_p9_mount}/p9-{cpus}c",
            "codeDir": f"/var/tmp/f11-code-{cpus}c",
            "netHost": HOST_GATEWAY_IP,
            "netPort": echo.port,
            "tag": f"run{cpus}c",
            "iters": iters,
        }
        r_stress = env.run_cli(
            "exec", name,
            f"python3 /tmp/f11_stress.py stress '{json.dumps(cfg)}'",
            "--timeout", "110",
            timeout=135,
        )
        stress_res = parse_result(r_stress.stdout)
        rec.record(f"smp_{cpus}c_concurrent_dma_stress", bool(stress_res.get("ok")), stress_res)
    finally:
        exit_rc, stop_ms, parsed = env.stop_guest(name, proc, log_path, lf)

    q_ok, q_detail = check_device_quiesce(parsed, cpus, expect_net=True, expect_blk_writes=True)
    rec.record(f"smp_{cpus}c_clean_stop_quiesce", exit_rc == 0 and q_ok, {"exitRc": exit_rc, "stopMs": stop_ms, **q_detail})

    # Post-stop disk quiescence: lease released immediately + overlay.ext4 hash stable over 500 ms
    disk_path = env.home / name / "overlay.ext4"
    sha_t0 = sha256_file(disk_path)
    time.sleep(0.5)
    sha_t1 = sha256_file(disk_path)
    rec.record(
        f"smp_{cpus}c_post_stop_disk_stable",
        sha_t0 == sha_t1,
        {"shaT0": sha_t0[:16], "shaT1": sha_t1[:16]},
    )

    # Host-side 9P share verification against guest-computed manifest
    p9_ok, p9_detail = verify_host_p9_manifest(
        share_dir / f"p9-{cpus}c",
        stress_res["p9ManifestSha"],
        stress_res["p9ManifestFiles"],
    )
    rec.record(f"smp_{cpus}c_host_9p_digest_match", p9_ok, p9_detail)

    # Boot 2+: Cold restart consistency verification + repeated active-DMA-during-stop rounds
    storm_rounds = 3 if cpus >= 4 else 1
    committed_marker_val = ""
    for sround in range(1, storm_rounds + 1):
        proc2, log_path2, lf2 = env.start_guest(name, cpus, ram, net_fast=True, log_tag=f"{name}-storm-r{sround}")
        committed_marker_val = f"COMMITTED-{cpus}c-r{sround}-{uuid.uuid4().hex[:10]}"
        try:
            env.put_text(name, GUEST_STRESS_SCRIPT, f"/tmp/f11_verify_r{sround}.py")
            if sround == 1:
                vcfg = {
                    "blkDir": f"/var/tmp/f11-blk-{cpus}c",
                    "wantManifestSha": stress_res["blkManifestSha"],
                    "wantFileCount": stress_res["blkManifestFiles"],
                    "verScript": f"/var/tmp/f11-code-{cpus}c/ver.sh",
                }
                r_ver = env.run_cli(
                    "exec", name,
                    f"python3 /tmp/f11_verify_r1.py verify '{json.dumps(vcfg)}'",
                    "--timeout", "60",
                )
                ver_res = parse_result(r_ver.stdout)
                ver_ok = bool(ver_res.get("ok")) and ver_res.get("verOut") == f"VER-1-run{cpus}c"
                rec.record(f"smp_{cpus}c_cold_restart_blk_digest", ver_ok, ver_res)

            # Launch continuous background 4-subsystem DMA storm + update ver.sh to VER-2, then stop mid-storm!
            scfg = {
                "blkDir": f"/var/tmp/f11-storm-{cpus}c",
                "p9Dir": f"{guest_p9_mount}/storm-{cpus}c",
                "netHost": HOST_GATEWAY_IP,
                "netPort": echo.port,
                "committedMarker": f"/var/tmp/f11-committed-{cpus}c.txt",
                "committedValue": committed_marker_val,
                "verScript": f"/var/tmp/f11-code-{cpus}c/ver.sh",
                "newVerOut": f"VER-2-run{cpus}c",
            }
            r_st = env.run_cli(
                "exec", name,
                f"python3 /tmp/f11_verify_r{sround}.py bg_storm '{json.dumps(scfg)}'",
                "--timeout", "30",
            )
            st_res = parse_result(r_st.stdout)
            assert st_res.get("ok"), f"bg_storm failed: {st_res}"
            time.sleep(1.2)  # let all 4 concurrent DMA storm threads saturate vdb/9P/eth0/fork across all vCPUs
        finally:
            exit_rc2, stop_ms2, parsed2 = env.stop_guest(name, proc2, log_path2, lf2)

        q2_ok, q2_detail = check_device_quiesce(parsed2, cpus, expect_net=False, expect_blk_writes=True)
        tag_r = "" if storm_rounds == 1 else f"_r{sround}"
        rec.record(
            f"smp_{cpus}c_mid_storm_stop_quiesce{tag_r}",
            exit_rc2 == 0 and q2_ok,
            {"exitRc": exit_rc2, "stopMs": stop_ms2, **q2_detail},
        )

    # Verify disk stable after mid-storm stop
    sha_s0 = sha256_file(disk_path)
    time.sleep(0.4)
    sha_s1 = sha256_file(disk_path)
    rec.record(f"smp_{cpus}c_post_storm_disk_stable", sha_s0 == sha_s1, {"sha": sha_s0[:16]})

    # Boot 3: Cold restart after mid-storm stop -> verify committed marker, intact Cycle 1 manifest, AND fresh VER-2 code
    proc3, log_path3, lf3 = env.start_guest(name, cpus, ram, net_fast=False, log_tag=f"{name}-post-storm")
    try:
        env.put_text(name, GUEST_STRESS_SCRIPT, "/tmp/f11_verify2.py")
        vcfg2 = {
            "blkDir": f"/var/tmp/f11-blk-{cpus}c",
            "wantManifestSha": stress_res["blkManifestSha"],
            "wantFileCount": stress_res["blkManifestFiles"],
            "verScript": f"/var/tmp/f11-code-{cpus}c/ver.sh",
        }
        r_ver2 = env.run_cli("exec", name, f"python3 /tmp/f11_verify2.py verify '{json.dumps(vcfg2)}'", "--timeout", "60")
        ver2_res = parse_result(r_ver2.stdout)
        r_mk = env.run_cli("exec", name, f"cat /var/tmp/f11-committed-{cpus}c.txt", "--timeout", "20")
        mk_ok = r_mk.stdout.strip() == committed_marker_val
        fresh_code_ok = ver2_res.get("verOut") == f"VER-2-run{cpus}c"
        rec.record(
            f"smp_{cpus}c_post_storm_restart_consistency",
            bool(ver2_res.get("ok")) and mk_ok and fresh_code_ok,
            {"manifestOk": ver2_res.get("ok"), "markerMatch": mk_ok, "verOut": ver2_res.get("verOut")},
        )
    finally:
        exit_rc3, stop_ms3, parsed3 = env.stop_guest(name, proc3, log_path3, lf3)

    q3_ok, q3_detail = check_device_quiesce(parsed3, cpus, expect_net=False, expect_blk_writes=False)
    rec.record(f"smp_{cpus}c_final_stop_quiesce", exit_rc3 == 0 and q3_ok, {"exitRc": exit_rc3, "stopMs": stop_ms3, **q3_detail})

    return {
        "name": name,
        "shareDir": share_dir,
        "blkManifestSha": stress_res["blkManifestSha"],
        "blkManifestFiles": stress_res["blkManifestFiles"],
        "committedMarkerVal": committed_marker_val,
    }


def run_restore_cache_and_corruption_suite(
    env: ChrixEnv,
    rec: Recorder,
    src_info: dict,
    ram: int,
    work_dir: Path,
) -> None:
    src_name = src_info["name"]
    src_dir = env.home / src_name
    src_meta_before = (src_dir / "environment.json").read_bytes()
    src_disk_before = sha256_file(src_dir / "overlay.ext4")
    share_drive = src_info["shareDir"].drive[0].lower()

    # 1. Cold snapshot + export
    snap_out = json.loads(env.run_cli("snapshot", src_name, "stress4c").stdout)
    snap_dir = src_dir / "snapshots" / "stress4c"
    snap_json = json.loads((snap_dir / "snapshot.json").read_bytes())
    snap_sha = sha256_file(snap_dir / "overlay.ext4")
    rec.record(
        "cold_snapshot_amd64_4c",
        snap_out.get("kind") == "cold-disk" and snap_json["UpperSha"] == src_disk_before == snap_sha,
        {"kind": snap_out.get("kind"), "backend": snap_out.get("backend"), "sha": snap_sha[:16]},
    )

    archive_path = work_dir / "stress4c.zip"
    env.run_cli("export", src_name, "stress4c", str(archive_path))
    rec.record("cold_export_amd64_4c", archive_path.is_file() and archive_path.stat().st_size > 1024, {"bytes": archive_path.stat().st_size})

    # 2. Restore + Import -> verify fresh IDs, restricted profile, zero host grants, bit-exact disk
    env.run_cli("restore", src_name, "stress4c", "restored-4c")
    env.run_cli("import", str(archive_path), "imported-4c")

    src_meta = json.loads(src_meta_before)
    seen_ids = {src_meta["Id"]}
    for target_name in ("restored-4c", "imported-4c"):
        tdir = env.home / target_name
        tm = json.loads((tdir / "environment.json").read_bytes())
        tdisk = sha256_file(tdir / "overlay.ext4")
        meta_ok = (
            tm["Id"] not in seen_ids
            and tm["Profile"] == "restricted"
            and not tm["Network"]
            and tm["Share"] is None
            and not tm["ShareWrite"]
            and not tm["Forwards"]
            and tm["RootSha"] == src_meta["RootSha"]
            and tdisk == src_disk_before
        )
        seen_ids.add(tm["Id"])
        rec.record(f"{target_name}_grants_discard_and_digest", meta_ok, {"id": tm["Id"], "profile": tm["Profile"], "sha": tdisk[:16]})

    # 3. Plant corrupted jitcache-v1 files in isolated CHRIX_JITCACHE_DIR and boot restored-4c (4c) + imported-4c (2c)
    existing_caches = list(env.jitcache.glob("*.bin"))
    tag_prefix = existing_caches[0].name.split("-")[0] if existing_caches else "deadbeefcafebabe"
    corrupt_jc_bad_magic = env.jitcache / f"{tag_prefix}-999998.bin"
    corrupt_jc_bad_magic.write_bytes(b"NOT_A_VALID_JITCACHE_HEADER" * 4)
    corrupt_jc_trunc = env.jitcache / f"{tag_prefix}-999999.bin"
    # Valid CHCJ magic + ver 1 + bogus total_bytes != file size
    corrupt_jc_trunc.write_bytes(struct.pack("<IIQIIII", 0x4A434843, 1, int(tag_prefix, 16), 9999999, 256, 1, 1024))

    for target_name, boot_cpus in (("restored-4c", 4), ("imported-4c", 2)):
        proc, log_path, lf = env.start_guest(target_name, boot_cpus, ram, net_fast=False, log_tag=f"{target_name}-boot")
        try:
            env.put_text(target_name, GUEST_STRESS_SCRIPT, "/tmp/f11_check_restored.py")
            vcfg = {
                "blkDir": "/var/tmp/f11-blk-4c",
                "wantManifestSha": src_info["blkManifestSha"],
                "wantFileCount": src_info["blkManifestFiles"],
                "verScript": "/var/tmp/f11-code-4c/ver.sh",
            }
            r_v = env.run_cli("exec", target_name, f"python3 /tmp/f11_check_restored.py verify '{json.dumps(vcfg)}'", "--timeout", "60")
            vres = parse_result(r_v.stdout)
            r_iso = env.run_cli(
                "exec", target_name,
                f"set -e; test ! -e /sys/class/net/eth0; "
                f"if grep -Fq ' /mnt/{share_drive} ' /proc/mounts; then exit 1; fi; "
                f"cat /var/tmp/f11-committed-4c.txt",
                "--timeout", "30",
            )
            iso_ok = r_iso.stdout.strip() == src_info["committedMarkerVal"]
            rec.record(
                f"{target_name}_boot_{boot_cpus}c_corrupt_jitcache_discard",
                bool(vres.get("ok")) and vres.get("verOut") == "VER-2-run4c" and iso_ok,
                {"manifestOk": vres.get("ok"), "verOut": vres.get("verOut"), "noNetOrShareAndMarkerOk": iso_ok},
            )
        finally:
            rc_t, stop_t, parsed_t = env.stop_guest(target_name, proc, log_path, lf)
        qt_ok, qt_detail = check_device_quiesce(parsed_t, boot_cpus, expect_net=False, expect_blk_writes=False)
        rec.record(f"{target_name}_stop_quiesce", rc_t == 0 and qt_ok, {"exitRc": rc_t, "stopMs": stop_t, **qt_detail})

    # 4. Corrupted snapshot & import rejection matrix
    bad_dir = work_dir / "corrupt-inputs"
    bad_dir.mkdir(parents=True, exist_ok=True)
    valid_manifest_bytes = (snap_dir / "snapshot.json").read_bytes()
    valid_manifest = json.loads(valid_manifest_bytes)
    valid_disk_bytes = (snap_dir / "overlay.ext4").read_bytes()

    def assert_import_rejected(case_id: str, dest: str, zip_path: Path, want_err: str) -> None:
        r = env.run_cli("import", str(zip_path), dest, check=False, timeout=60)
        leftover = (env.home / dest).exists() or any(env.home.glob(f".{dest}.creating-*"))
        err_text = r.stderr.strip()
        err_ok = want_err.lower() in err_text.lower()
        rec.record(
            f"reject_import_{case_id}",
            r.returncode != 0 and not leftover and err_ok,
            {"rc": r.returncode, "leftover": leftover, "wantErr": want_err, "err": err_text[-140:]},
        )

    # 4a. Wrong Kind ("hot-memory" instead of "cold-disk")
    z_kind = bad_dir / "bad-kind.zip"
    m_kind = dict(valid_manifest, Kind="hot-memory")
    make_corrupt_zip(z_kind, [("snapshot.json", json.dumps(m_kind).encode()), ("overlay.ext4", valid_disk_bytes[:4096])])
    assert_import_rejected("wrong_kind_hot_memory", "bi-kind", z_kind, "incompatible snapshot")

    # 4b. Wrong Version
    z_ver = bad_dir / "bad-version.zip"
    m_ver = dict(valid_manifest, Version=2)
    make_corrupt_zip(z_ver, [("snapshot.json", json.dumps(m_ver).encode()), ("overlay.ext4", valid_disk_bytes[:4096])])
    assert_import_rejected("wrong_version", "bi-ver", z_ver, "incompatible snapshot")

    # 4c. Wrong Architecture
    z_arch = bad_dir / "bad-arch.zip"
    m_arch = dict(valid_manifest, Architecture="riscv64")
    make_corrupt_zip(z_arch, [("snapshot.json", json.dumps(m_arch).encode()), ("overlay.ext4", valid_disk_bytes[:4096])])
    assert_import_rejected("wrong_arch", "bi-arch", z_arch, "incompatible snapshot architecture")

    # 4d. Wrong RootSha
    z_root = bad_dir / "bad-rootsha.zip"
    bad_root = ("0" if valid_manifest["RootSha"][0] != "0" else "1") + valid_manifest["RootSha"][1:]
    m_root = dict(valid_manifest, RootSha=bad_root)
    make_corrupt_zip(z_root, [("snapshot.json", json.dumps(m_root).encode()), ("overlay.ext4", valid_disk_bytes[:4096])])
    assert_import_rejected("wrong_rootsha", "bi-root", z_root, "incompatible snapshot")

    # 4e. Bit-flipped overlay.ext4 (digest mismatch against valid manifest)
    z_flip = bad_dir / "bitflip.zip"
    flipped = bytearray(valid_disk_bytes)
    flipped[4096] ^= 0x01
    make_corrupt_zip(z_flip, [("snapshot.json", valid_manifest_bytes), ("overlay.ext4", bytes(flipped))])
    assert_import_rejected("overlay_bitflip_digest", "bi-flip", z_flip, "staged disk digest mismatch")

    # 4f. Truncated overlay.ext4
    z_trunc_disk = bad_dir / "trunc-disk.zip"
    make_corrupt_zip(z_trunc_disk, [("snapshot.json", valid_manifest_bytes), ("overlay.ext4", valid_disk_bytes[:-512])])
    assert_import_rejected("overlay_truncated", "bi-trunc", z_trunc_disk, "length mismatch")

    # 4g. Forged non-Chrix ext4 superblock WITH matching recomputed UpperSha (tests superblock gate!)
    z_sb = bad_dir / "forged-superblock.zip"
    forged = bytearray(4096)
    forged_sha = hashlib.sha256(forged).hexdigest()
    m_forged = dict(valid_manifest, UpperSha=forged_sha, Bytes=len(forged))
    make_corrupt_zip(z_sb, [("snapshot.json", json.dumps(m_forged).encode()), ("overlay.ext4", bytes(forged))])
    assert_import_rejected("forged_non_chrix_superblock", "bi-sb", z_sb, "not a Chrix ext4 upper")

    # 4h. Extra 3rd entry in ZIP
    z_extra = bad_dir / "extra-entry.zip"
    make_corrupt_zip(z_extra, [("snapshot.json", valid_manifest_bytes), ("overlay.ext4", valid_disk_bytes[:4096]), ("evil.txt", b"x")])
    assert_import_rejected("extra_zip_entry", "bi-extra", z_extra, "unexpected archive entries")

    # 4i. Path traversal entry name in ZIP
    z_trav = bad_dir / "traversal.zip"
    make_corrupt_zip(z_trav, [("snapshot.json", valid_manifest_bytes), ("../escape.ext4", valid_disk_bytes[:4096])])
    assert_import_rejected("path_traversal_entry", "bi-trav", z_trav, "no disk")

    # 4j. Truncated ZIP container (cut EOCD)
    z_trunc_zip = bad_dir / "truncated.zip"
    raw_zip = archive_path.read_bytes()
    z_trunc_zip.write_bytes(raw_zip[: max(64, len(raw_zip) // 2)])
    assert_import_rejected("truncated_zip_archive", "bi-zip", z_trunc_zip, "invalid ZIP directory footer")

    # 4k. Corrupted local snapshots on restore + export
    corrupt_snap_flip = src_dir / "snapshots" / "corrupt-bitflip"
    shutil.copytree(snap_dir, corrupt_snap_flip)
    with (corrupt_snap_flip / "overlay.ext4").open("r+b") as f:
        f.seek(4096)
        b = f.read(1)
        f.seek(4096)
        f.write(bytes([b[0] ^ 0x80]))
    r_rf = env.run_cli("restore", src_name, "corrupt-bitflip", "br-flip", check=False, timeout=60)
    leftover_rf = (env.home / "br-flip").exists() or any(env.home.glob(".br-flip.creating-*"))
    rec.record(
        "reject_restore_bitflip",
        r_rf.returncode != 0 and not leftover_rf and "staged disk digest mismatch" in r_rf.stderr,
        {"rc": r_rf.returncode, "leftover": leftover_rf, "err": r_rf.stderr.strip()[-140:]},
    )

    bad_exp = bad_dir / "should-not-exist.zip"
    r_ef = env.run_cli("export", src_name, "corrupt-bitflip", str(bad_exp), check=False, timeout=60)
    rec.record(
        "reject_export_bitflip",
        r_ef.returncode != 0 and not bad_exp.exists() and "snapshot changed" in r_ef.stderr,
        {"rc": r_ef.returncode, "outExists": bad_exp.exists(), "err": r_ef.stderr.strip()[-140:]},
    )

    corrupt_snap_kind = src_dir / "snapshots" / "corrupt-kind"
    shutil.copytree(snap_dir, corrupt_snap_kind)
    (corrupt_snap_kind / "snapshot.json").write_text(json.dumps(dict(valid_manifest, Kind="hot-ram")), encoding="utf-8")
    r_rk = env.run_cli("restore", src_name, "corrupt-kind", "br-kind", check=False, timeout=60)
    leftover_rk = (env.home / "br-kind").exists() or any(env.home.glob(".br-kind.creating-*"))
    rec.record(
        "reject_restore_wrong_kind",
        r_rk.returncode != 0 and not leftover_rk and "incompatible snapshot" in r_rk.stderr,
        {"rc": r_rk.returncode, "leftover": leftover_rk, "err": r_rk.stderr.strip()[-140:]},
    )

    corrupt_snap_trunc = src_dir / "snapshots" / "corrupt-trunc"
    shutil.copytree(snap_dir, corrupt_snap_trunc)
    with (corrupt_snap_trunc / "overlay.ext4").open("r+b") as f:
        f.truncate(valid_manifest["Bytes"] - 512)
    r_rt = env.run_cli("restore", src_name, "corrupt-trunc", "br-trunc", check=False, timeout=60)
    leftover_rt = (env.home / "br-trunc").exists() or any(env.home.glob(".br-trunc.creating-*"))
    rec.record(
        "reject_restore_truncated",
        r_rt.returncode != 0 and not leftover_rt and "length mismatch" in r_rt.stderr,
        {"rc": r_rt.returncode, "leftover": leftover_rt, "err": r_rt.stderr.strip()[-140:]},
    )

    # 4l. Corrupted local template superblock rejected on template fork
    env.run_cli("template", "save", src_name, "tpl-good")
    tpl_bad_dir = env.home / ".templates" / "tpl-bad"
    shutil.copytree(env.home / ".templates" / "tpl-good", tpl_bad_dir)
    tjson = json.loads((tpl_bad_dir / "template.json").read_bytes())
    tjson["Name"] = "tpl-bad"
    (tpl_bad_dir / "template.json").write_text(json.dumps(tjson), encoding="utf-8")
    with (tpl_bad_dir / "overlay.ext4").open("r+b") as f:
        f.seek(1024 + 56)
        f.write(b"\x00\x00")
    r_tf = env.run_cli("template", "fork", "tpl-bad", "bt-fork", check=False, timeout=60)
    leftover_tf = (env.home / "bt-fork").exists() or any(env.home.glob(".bt-fork.creating-*"))
    rec.record(
        "reject_template_corrupt_superblock",
        r_tf.returncode != 0 and not leftover_tf and "not a Chrix ext4 upper" in r_tf.stderr,
        {"rc": r_tf.returncode, "leftover": leftover_tf, "err": r_tf.stderr.strip()[-140:]},
    )

    # 5. Original environment & valid checkpoint remain bit-identical after all operations & rejections
    orig_unchanged = (
        (src_dir / "environment.json").read_bytes() == src_meta_before
        and sha256_file(src_dir / "overlay.ext4") == src_disk_before
        and sha256_file(snap_dir / "overlay.ext4") == snap_sha
    )
    rec.record("original_and_valid_snapshot_unchanged", orig_unchanged, {"sha": src_disk_before[:16]})


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work/f11-quiesce/rt")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work/p12-bench/systemd-bundle/assets/amd64/manifest.json")
    ap.add_argument("--work-dir", type=Path, default=None)
    ap.add_argument("--ram", type=int, default=256)
    ap.add_argument("--cpus-list", default="2,4")
    ap.add_argument("--stress-iters", type=int, default=1)
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args()

    runtime_dir = args.runtime.resolve()
    assets_path = args.assets.resolve()
    if not (runtime_dir / "chrix.exe").is_file():
        raise SystemExit(f"missing chrix.exe in {runtime_dir}")
    if not assets_path.is_file():
        raise SystemExit(f"missing assets manifest {assets_path}")

    cpu_counts = [int(x.strip()) for x in args.cpus_list.split(",") if x.strip()]
    rec = Recorder()
    t_start = time.monotonic()

    tmp_ctx = None
    if args.work_dir is not None:
        work_dir = args.work_dir.resolve()
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="chrix-f11-")
        work_dir = Path(tmp_ctx.name).resolve()

    echo = EchoTcpServer()
    echo.start()
    try:
        env = ChrixEnv(runtime_dir, assets_path, work_dir / "home", work_dir / "jitcache")

        # 0. Worker transport & quiesce selftest
        r_self = subprocess.run(
            [str(env.worker_exe), "--selftest"],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        rec.record(
            "worker_device_selftest",
            r_self.returncode == 0 and "PASS transport:" in r_self.stdout,
            {"rc": r_self.returncode, "out": r_self.stdout.strip()[:220]},
        )

        # 1. Multi-vCPU concurrent DMA stress + clean stop + mid-storm stop + cold restart consistency
        last_info = None
        for cpus in cpu_counts:
            last_info = run_smp_stress_cycle(env, rec, echo, cpus, args.ram, args.stress_iters, work_dir)

        # 2. Snapshot / Export / Restore / Import + corrupt jitcache discard + corruption rejection matrix
        assert last_info is not None
        run_restore_cache_and_corruption_suite(env, rec, last_info, args.ram, work_dir)
    finally:
        echo.stop()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    passed = sum(1 for c in rec.checks if c["ok"])
    total = len(rec.checks)
    elapsed_s = round(time.monotonic() - t_start, 2)
    report = {
        "suite": "f11-smp-quiesce",
        "passed": passed,
        "total": total,
        "ok": passed == total,
        "elapsedSec": elapsed_s,
        "runtime": str(runtime_dir),
        "assets": str(assets_path),
        "cpusList": cpu_counts,
        "ramMiB": args.ram,
        "echoServerStats": {"connections": echo.connections, "bytesEchoed": echo.bytes_echoed},
        "checks": rec.checks,
    }
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSUMMARY: {passed}/{total} PASS in {elapsed_s}s", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
