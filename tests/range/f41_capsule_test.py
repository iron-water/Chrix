# SPDX-License-Identifier: GPL-2.0-or-later
"""F4.1 Automated Verification: Reproducible Capsules over Broker-only HTTP Range.

Runs strictly in an isolated CHRIX_HOME and local loopback HTTP Range Server fixture.
AppContainer Worker stays zero-network (`capabilities=0`, `netMode=none`) throughout.

Suites:
  1. Capsule export & cryptographic verify (Ubuntu 26.04.1 amd64 engineering capsule + optional Alpine x64)
  2. Cold on-demand Range run (partial fetch << 100%) + warm offline replay (0 fetches, server stopped)
     + bit-reproducible exit codes (0 and deterministic non-zero 42) & stdout SHA-256
  3. Optional real Alpine 3.24.4 x86-64 lightweight (64 MiB RAM, few-KB manifest) capsule cold + offline replay
  4. Broker-only verified initramfs blob fetch + negative tamper/redirect/truncation refusal
  5. 6 negative tamper / poisoning / malformed / downgrade / traversal / cross-arch / workspace-tamper categories
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import http.server
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canonical_capsule_digest(doc: dict) -> str:
    """Recompute F4.1 canonical capsuleDigest (matches product/Capsule.cs ComputeCapsuleDigest)."""
    payload: dict = {
        "version": doc["version"],
        "schema": doc["schema"],
        "name": doc["name"],
    }
    if doc.get("description"):
        payload["description"] = doc["description"]
    payload["architecture"] = doc["architecture"]
    payload["mode"] = doc["mode"]
    sp = doc["spec"]
    payload["spec"] = {
        "cpus": sp["cpus"],
        "ramMiB": sp["ramMiB"],
        "lightweight": sp["lightweight"],
        "network": sp["network"],
        "timeoutSeconds": sp["timeoutSeconds"],
    }
    kr = doc["kernel"]
    kobj: dict = {"sha256": kr["sha256"].lower(), "bytes": kr["bytes"]}
    if kr.get("profile"):
        kobj["profile"] = kr["profile"]
    payload["kernel"] = kobj
    ir = doc["initramfs"]
    payload["initramfs"] = {"sha256": ir["sha256"].lower(), "bytes": ir["bytes"]}
    rf = doc["rootfs"]
    payload["rootfs"] = {
        "name": rf["name"],
        "architecture": rf["architecture"],
        "format": rf["format"],
        "bytes": rf["bytes"],
        "chunkSize": rf["chunkSize"],
        "sha256": rf["sha256"].lower(),
        "chunks": [c.lower() for c in rf["chunks"]],
    }
    ep = doc["entrypoint"]
    ep_obj: dict = {"command": ep["command"], "workdir": ep["workdir"]}
    if ep.get("env"):
        ep_obj["env"] = {k: ep["env"][k] for k in sorted(ep["env"].keys())}
    payload["entrypoint"] = ep_obj
    if doc.get("workspace") is not None:
        ws = doc["workspace"]
        payload["workspace"] = {
            "mountPath": ws["mountPath"],
            "strictFiles": ws["strictFiles"],
            "rootSha256": ws["rootSha256"].lower(),
            "files": [
                {"path": f["path"], "bytes": f["bytes"], "sha256": f["sha256"].lower()}
                for f in sorted(ws["files"], key=lambda x: x["path"])
            ],
        }
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256_bytes(raw)


class CapsuleRangeServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, routes: dict[str, Path | bytes]):
        self.routes = routes
        self.lock = threading.Lock()
        self.requests: list[dict] = []
        self.fault_mode: str | None = None
        # fault_mode values:
        #   None
        #   "tamper_first_byte"
        #   "truncate_17"
        #   "oversize_1"
        #   "redirect_302"
        #   "full_200"
        #   "star_content_range"
        super().__init__(("127.0.0.1", 0), self._make_handler())

    def reset_stats(self) -> None:
        with self.lock:
            self.requests.clear()

    def _read_slice(self, target: Path | bytes, start: int, length: int) -> tuple[bytes, int]:
        if isinstance(target, bytes):
            return target[start : start + length], len(target)
        total = target.stat().st_size
        with open(target, "rb") as f:
            f.seek(start)
            return f.read(length), total

    def _total_len(self, target: Path | bytes) -> int:
        return len(target) if isinstance(target, bytes) else target.stat().st_size

    def _make_handler(self):
        srv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                target = srv.routes.get(self.path)
                rng = self.headers.get("Range")
                fault = srv.fault_mode
                with srv.lock:
                    srv.requests.append({"path": self.path, "range": rng, "fault": fault})

                if target is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if fault == "redirect_302":
                    self.send_response(302)
                    self.send_header("Location", "http://evil.invalid/poisoned.img")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                total = srv._total_len(target)

                # Full blob download (e.g. initramfs)
                if rng is None:
                    data, _ = srv._read_slice(target, 0, total)
                    if fault == "tamper_first_byte" and len(data) > 0:
                        b = bytearray(data)
                        b[0] ^= 0xFF
                        data = bytes(b)
                    elif fault == "truncate_17" and len(data) > 17:
                        data = data[:-17]
                        # Lie/omit Content-Length to test stream-EOF truncation detection!
                        self.send_response(200)
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(data)
                        self.wfile.flush()
                        self.close_connection = True
                        return
                    elif fault == "oversize_1":
                        data = data + b"\x42"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                if fault == "full_200":
                    # Respond 200 with a small fake body (or full if tiny) for a partial Range request
                    body = b"\x00" * min(total, 512 * 1024)
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                m = re.fullmatch(r"bytes=(\d+)-(\d+)", rng or "")
                if not m:
                    self.send_response(416)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                start, end = int(m.group(1)), int(m.group(2))
                if start > end or end >= total:
                    self.send_response(416)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                want = end - start + 1
                data, _ = srv._read_slice(target, start, want)
                if fault == "tamper_first_byte":
                    b = bytearray(data)
                    b[0] ^= 0xFF
                    data = bytes(b)
                elif fault == "truncate_17":
                    data = data[:-17]
                elif fault == "oversize_1":
                    data = data + b"\x99"

                cr_total = "*" if fault == "star_content_range" else str(total)
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/{cr_total}")
                if fault in ("oversize_1", "truncate_17"):
                    # Omit Content-Length and close connection so stream carries exact want+1 or want-17 bytes
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(data)
                    self.wfile.flush()
                    self.close_connection = True
                    return
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return Handler


class Runner:
    def __init__(self, runtime_dir: Path, assets_manifest: Path, home_dir: Path):
        self.runtime_dir = runtime_dir.resolve()
        self.cli = self.runtime_dir / "chrix.exe"
        self.worker = self.runtime_dir / "worker"
        self.assets = assets_manifest.resolve()
        self.home = home_dir.resolve()
        self.home.mkdir(parents=True, exist_ok=True)
        self.admin = is_admin()
        need(self.cli.is_file(), f"chrix.exe missing at {self.cli}")
        need((self.worker / "Chrix.Worker.exe").is_file(), f"Chrix.Worker.exe missing in {self.worker}")
        need(self.assets.is_file(), f"assets manifest missing at {self.assets}")

    def env(self, extra: dict[str, str] | None = None, drop_assets: bool = False) -> dict[str, str]:
        e = os.environ.copy()
        e["CHRIX_HOME"] = str(self.home)
        e["CHRIX_RUNTIME"] = str(self.worker)
        if drop_assets:
            e.pop("CHRIX_ASSETS", None)
        else:
            e["CHRIX_ASSETS"] = str(self.assets)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            e.pop(k, None)
        if extra:
            e.update(extra)
        return e

    def run(self, args: list[str], extra_env: dict[str, str] | None = None,
            drop_assets: bool = False, timeout: int = 120) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(self.cli), *args],
            env=self.env(extra_env, drop_assets=drop_assets),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )

    def run_capsule(self, extra_args: list[str], **kw) -> subprocess.CompletedProcess:
        cmd = ["capsule", "run", *extra_args]
        if self.admin and "--admin-opt-in" not in cmd:
            cmd.append("--admin-opt-in")
        return self.run(cmd, **kw)


def create_project_workspace(ws_dir: Path) -> None:
    """Create a deterministic self-verifying lightweight engineering project."""
    (ws_dir / "src").mkdir(parents=True, exist_ok=True)
    (ws_dir / "data").mkdir(parents=True, exist_ok=True)
    (ws_dir / "src" / "calc.py").write_text(
        "import hashlib, json, os, platform, sys\n"
        "with open('/workspace/data/vectors.json', 'r', encoding='utf-8') as f:\n"
        "    vecs = json.load(f)\n"
        "acc = 0\n"
        "for a, b in vecs['pairs']:\n"
        "    acc = (acc * 131 + a * b + 17) & 0xFFFFFFFF\n"
        "digest = hashlib.sha256(f\"{acc}:{os.environ.get('CAPSULE_SEED','')}:{platform.machine()}\".encode()).hexdigest()\n"
        "print(f'CAPSULE_CALC arch={platform.machine()} acc={acc} seed={os.environ.get(\"CAPSULE_SEED\")} sha={digest}')\n"
        "assert acc == vecs['expectedAcc'], f'acc mismatch {acc}'\n",
        encoding="utf-8",
        newline="\n",
    )
    pairs = [[3, 7], [11, 19], [23, 29], [31, 37], [41, 43]]
    acc = 0
    for a, b in pairs:
        acc = (acc * 131 + a * b + 17) & 0xFFFFFFFF
    (ws_dir / "data" / "vectors.json").write_text(
        json.dumps({"pairs": pairs, "expectedAcc": acc}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (ws_dir / "verify.sh").write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        "echo CAPSULE_ENV_LC=${LC_ALL:-unset} CAPSULE_SEED=${CAPSULE_SEED:-unset}\n"
        "echo CAPSULE_PWD=$(pwd)\n"
        "if command -v python3 >/dev/null 2>&1; then\n"
        "  python3 /workspace/src/calc.py\n"
        "else\n"
        "  awk 'BEGIN{s=0; for(i=1;i<=100;i++) s+=i*i; printf \"CAPSULE_AWK sum=%d\\n\", s}'\n"
        "fi\n"
        "sha256sum /workspace/data/vectors.json\n",
        encoding="utf-8",
        newline="\n",
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="F4.1 Reproducible Capsules over HTTP Range E2E Suite")
    ap.add_argument("--runtime", default=str(ROOT / ".work" / "f41-rt"))
    ap.add_argument("--assets", default=str(ROOT / ".work" / "f12-assets" / "manifest.json"))
    ap.add_argument("--alpine-squashfs", default="", help="Optional real Alpine x86-64 squashfs for few-KB manifest capsule test")
    ap.add_argument("--work", default=str(ROOT / ".work" / "f41-work"))
    ap.add_argument("--report", default="")
    args = ap.parse_args()

    work = Path(args.work).resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)

    assets_manifest = Path(args.assets).resolve()
    assets_dir = assets_manifest.parent
    assets_doc = json.loads(assets_manifest.read_text(encoding="utf-8"))
    ubuntu_squashfs = (assets_dir / assets_doc["Root"]).resolve()
    native_cpio = (assets_dir / assets_doc["Initrd"]).resolve()
    blank_ext4 = (assets_dir / assets_doc["Blank"]).resolve()
    need(ubuntu_squashfs.is_file() and native_cpio.is_file() and blank_ext4.is_file(), "missing amd64 assets")

    ws_dir = work / "project-workspace"
    create_project_workspace(ws_dir)

    home_main = work / "home-main"
    runner = Runner(Path(args.runtime), assets_manifest, home_main)
    results: dict = {"timestampUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "suites": {}}

    # ========================================================================
    # Suite 1 & 2: Ubuntu 26.04.1 amd64 Engineering Capsule (213.7 MiB Range)
    # ========================================================================
    print("\n=== Suite 1: Export & Verify Ubuntu 26.04.1 Engineering Capsule ===")
    routes: dict[str, Path | bytes] = {
        "/ubuntu-amd64.squashfs": ubuntu_squashfs,
        "/native.cpio": native_cpio,
    }
    alpine_sq = Path(args.alpine_squashfs).resolve() if args.alpine_squashfs else None
    if alpine_sq and alpine_sq.is_file():
        routes["/alpine-x64.squashfs"] = alpine_sq

    srv = CapsuleRangeServer(routes)
    srv_thr = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thr.start()
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    ubuntu_url = f"{base_url}/ubuntu-amd64.squashfs"
    initrd_url = f"{base_url}/native.cpio"

    cap_ubuntu = work / "ubuntu-verify.capsule.json"
    try:
        r_exp = runner.run([
            "capsule", "export",
            "--out", str(cap_ubuntu),
            "--name", "ubuntu-eng-verify",
            "--description", "Deterministic Ubuntu 26.04.1 amd64 Python verification capsule",
            "--arch", "amd64",
            "--rootfs", str(ubuntu_squashfs),
            "--chunk-size", "1048576",
            "--url", ubuntu_url,
            "--initramfs-url", initrd_url,
            "--cpus", "2",
            "--ram", "512",
            "--mode", "jit",
            "--workdir", "/workspace",
            "--cmd", "sh -eu /workspace/verify.sh",
            "--env", "LC_ALL=C",
            "--env", "CAPSULE_SEED=f41-2026",
            "--workspace", str(ws_dir),
            "--workspace-mount", "/workspace",
        ])
        need(r_exp.returncode == 0, f"capsule export failed: {r_exp.stderr}")
        exp_doc = json.loads(r_exp.stdout)
        need(exp_doc["exported"] is True and exp_doc["chunks"] == 214 and exp_doc["workspaceFiles"] == 3,
             f"unexpected export summary: {exp_doc}")
        need(exp_doc["manifestBytes"] < 24 * 1024, f"capsule manifest unexpectedly large: {exp_doc['manifestBytes']} B")

        r_ver = runner.run([
            "capsule", "verify", str(cap_ubuntu),
            "--check-runtime", "--check-cache", "--arch", "amd64", "--workspace", str(ws_dir),
        ])
        need(r_ver.returncode == 0, f"capsule verify failed: {r_ver.stderr}")
        ver_doc = json.loads(r_ver.stdout)
        need(ver_doc["valid"] is True and ver_doc["runtimeVerified"] is True and ver_doc["workspaceVerified"] is True
             and ver_doc["cachedChunks"] == 0, f"unexpected verify result: {ver_doc}")

        results["suites"]["suite1_export_verify"] = {
            "pass": True,
            "manifestBytes": exp_doc["manifestBytes"],
            "capsuleDigest": exp_doc["capsuleDigest"],
            "rootfsBytes": exp_doc["rootfsBytes"],
            "chunkSize": exp_doc["chunkSize"],
            "totalChunks": exp_doc["chunks"],
            "workspaceFiles": exp_doc["workspaceFiles"],
        }
        print(f"[PASS] Suite 1: exported {exp_doc['manifestBytes']} B capsule ({exp_doc['chunks']} chunks @ 1 MiB for {exp_doc['rootfsBytes']/1048576:.1f} MiB rootfs), verified runtime+workspace")

        # ====================================================================
        # Suite 2: Cold On-Demand Fetch << 100% + Offline Warm Replay (0 fetch)
        # ====================================================================
        print("\n=== Suite 2: Cold On-Demand Range Run & Zero-Fetch Offline Replay ===")
        srv.reset_stats()
        r_run1 = runner.run_capsule([str(cap_ubuntu), "--workspace", str(ws_dir), "--json"])
        need(r_run1.returncode == 0, f"Run 1 failed (rc={r_run1.returncode}):\nOUT:{r_run1.stdout}\nERR:{r_run1.stderr}")
        need("appContainer=true capabilities=0" in r_run1.stderr and "netMode=none" in r_run1.stderr,
             f"Worker zero-network invariant missing in Run 1 stderr:\n{r_run1.stderr}")
        run1 = json.loads(r_run1.stdout)
        srv_reqs_1 = len(srv.requests)
        need(run1["guestExit"] == 0 and run1["brokerExit"] == 0 and run1["workerNetwork"] is False, f"bad Run 1: {run1}")
        need(run1["sparse"] is True and run1["workspaceVerified"] is True, f"sparse/workspace check failed: {run1}")
        need("CAPSULE_CALC arch=x86_64" in run1["stdout"] and "CAPSULE_SEED=f41-2026" in run1["stdout"],
             f"missing expected guest verification output:\n{run1['stdout']}")
        need(0 < run1["fetchedChunks"] < run1["totalChunks"] * 0.40,
             f"on-demand fetch ratio too high: {run1['fetchedChunks']}/{run1['totalChunks']} ({run1['fetchedPct']}%)")
        need(srv_reqs_1 == run1["fetchedChunks"],
             f"server request count {srv_reqs_1} != broker fetchedChunks {run1['fetchedChunks']}")
        print(f"  Run 1 (cold): fetched {run1['fetchedChunks']}/{run1['totalChunks']} chunks ({run1['fetchedPct']}%), {run1['fetchedBytes']/1048576:.1f} MiB of {run1['rootfsBytes']/1048576:.1f} MiB, {run1['runtimeMs']} ms, stdoutSha={run1['stdoutSha256'][:16]}")

        # Also export & verify deterministic non-zero exit code capsule sharing the SAME rootfs cache!
        cap_exit42 = work / "ubuntu-exit42.capsule.json"
        r_e42 = runner.run([
            "capsule", "export",
            "--out", str(cap_exit42),
            "--name", "ubuntu-exit42",
            "--arch", "amd64",
            "--rootfs", str(ubuntu_squashfs),
            "--chunk-size", "1048576",
            "--url", ubuntu_url,
            "--cpus", "1",
            "--ram", "256",
            "--mode", "jit",
            "--cmd", "echo DETERMINISTIC_EXIT_42 && exit 42",
        ])
        need(r_e42.returncode == 0, f"export exit42 failed: {r_e42.stderr}")

        # Run 2: COMPLETELY SHUT DOWN HTTP Range server -> MUST serve 100% from local .range-cache-v1 with 0 fetches!
        srv.shutdown()
        srv.server_close()

        r_run2 = runner.run_capsule([str(cap_ubuntu), "--workspace", str(ws_dir), "--json"])
        need(r_run2.returncode == 0, f"Run 2 (offline cache replay) failed (rc={r_run2.returncode}):\nOUT:{r_run2.stdout}\nERR:{r_run2.stderr}")
        run2 = json.loads(r_run2.stdout)
        need(run2["guestExit"] == 0 and run2["brokerExit"] == 0, f"Run 2 exit failed: {run2}")
        need(run2["fetchedChunks"] == 0 and run2["fetchedBytes"] == 0 and run2["cacheHitReads"] > 0,
             f"Run 2 did not replay purely from local cache: {run2}")
        need(run2["stdoutSha256"] == run1["stdoutSha256"] and run2["stdout"] == run1["stdout"],
             f"Run 2 output NOT bit-reproducible!\nRun1={run1['stdoutSha256']}\nRun2={run2['stdoutSha256']}")

        # Verify exit 42 capsule ALSO runs 100% offline reusing the same rootfs cache & returns exact rc=42!
        r_rc42_a = runner.run_capsule([str(cap_exit42), "--json"])
        r_rc42_b = runner.run_capsule([str(cap_exit42), "--json"])
        need(r_rc42_a.returncode == 42 and r_rc42_b.returncode == 42,
             f"expected reproducible exit 42, got {r_rc42_a.returncode} / {r_rc42_b.returncode}")
        d42a, d42b = json.loads(r_rc42_a.stdout), json.loads(r_rc42_b.stdout)
        need(d42a["fetchedChunks"] == 0 and d42b["fetchedChunks"] == 0 and d42a["stdoutSha256"] == d42b["stdoutSha256"],
             f"exit42 capsule mismatch: {d42a} vs {d42b}")

        # Verify cache check passes on all cached chunks
        r_vc = runner.run(["capsule", "verify", str(cap_ubuntu), "--check-cache"])
        need(r_vc.returncode == 0, f"verify --check-cache failed: {r_vc.stderr}")
        vc_doc = json.loads(r_vc.stdout)
        need(vc_doc["cacheVerified"] is True and vc_doc["verifiedCachedChunks"] == run1["fetchedChunks"],
             f"unexpected verifiedCachedChunks: {vc_doc}")

        results["suites"]["suite2_ondemand_and_offline_replay"] = {
            "pass": True,
            "coldFetchedChunks": run1["fetchedChunks"],
            "totalChunks": run1["totalChunks"],
            "coldFetchedPct": run1["fetchedPct"],
            "coldFetchedBytes": run1["fetchedBytes"],
            "coldRuntimeMs": run1["runtimeMs"],
            "warmFetchedChunks": run2["fetchedChunks"],
            "warmFetchedBytes": run2["fetchedBytes"],
            "warmCacheHitReads": run2["cacheHitReads"],
            "warmRuntimeMs": run2["runtimeMs"],
            "reproducibleStdoutSha256": run1["stdoutSha256"],
            "reproducibleExit42Verified": True,
            "workerZeroNetworkVerified": True,
        }
        print(f"[PASS] Suite 2: Run 1 fetched {run1['fetchedChunks']}/{run1['totalChunks']} ({run1['fetchedPct']}%) -> Run 2 offline fetched 0 chunks ({run2['runtimeMs']} ms), bit-identical stdoutSha={run1['stdoutSha256'][:16]} & exit42")

        # ====================================================================
        # Suite 3: Optional Real Alpine 3.24.4 x86-64 Lightweight Capsule
        # ====================================================================
        if alpine_sq and alpine_sq.is_file():
            print("\n=== Suite 3: Lightweight Alpine 3.24.4 x86-64 Capsule (64 MiB RAM, few-KB manifest) ===")
            srv_alp = CapsuleRangeServer({"/alpine-x64.squashfs": alpine_sq})
            threading.Thread(target=srv_alp.serve_forever, daemon=True).start()
            alp_url = f"http://127.0.0.1:{srv_alp.server_address[1]}/alpine-x64.squashfs"
            cap_alp = work / "alpine-lw.capsule.json"
            try:
                r_ae = runner.run([
                    "capsule", "export",
                    "--out", str(cap_alp),
                    "--name", "alpine-324-lw",
                    "--arch", "amd64",
                    "--rootfs", str(alpine_sq),
                    "--chunk-size", "262144",
                    "--url", alp_url,
                    "--cpus", "1",
                    "--ram", "64",
                    "--mode", "jit",
                    "--lightweight",
                    "--workdir", "/workspace",
                    "--cmd", "cat /etc/alpine-release && sh -eu /workspace/verify.sh",
                    "--env", "LC_ALL=C",
                    "--env", "CAPSULE_SEED=alpine-f41",
                    "--workspace", str(ws_dir),
                ])
                need(r_ae.returncode == 0, f"Alpine capsule export failed: {r_ae.stderr}")
                ae_doc = json.loads(r_ae.stdout)
                need(ae_doc["manifestBytes"] < 10 * 1024, f"Alpine manifest should be a few KB, got {ae_doc['manifestBytes']} B")

                r_ar1 = runner.run_capsule([str(cap_alp), "--workspace", str(ws_dir), "--json"])
                need(r_ar1.returncode == 0, f"Alpine Run 1 failed: {r_ar1.stdout}\n{r_ar1.stderr}")
                ar1 = json.loads(r_ar1.stdout)
                need("3.24" in ar1["stdout"] and "CAPSULE_AWK sum=338350" in ar1["stdout"],
                     f"unexpected Alpine output:\n{ar1['stdout']}")
                need(0 < ar1["fetchedChunks"] < ar1["totalChunks"] * 0.60,
                     f"Alpine on-demand fetch ratio too high: {ar1['fetchedChunks']}/{ar1['totalChunks']}")

                # Shut down server -> Run 2 offline!
                srv_alp.shutdown()
                srv_alp.server_close()

                r_ar2 = runner.run_capsule([str(cap_alp), "--workspace", str(ws_dir), "--json"])
                need(r_ar2.returncode == 0, f"Alpine Run 2 offline failed: {r_ar2.stderr}")
                ar2 = json.loads(r_ar2.stdout)
                need(ar2["fetchedChunks"] == 0 and ar2["fetchedBytes"] == 0 and ar2["stdoutSha256"] == ar1["stdoutSha256"],
                     f"Alpine Run 2 replay mismatch: {ar2}")
                results["suites"]["suite3_alpine_lightweight_capsule"] = {
                    "pass": True,
                    "manifestBytes": ae_doc["manifestBytes"],
                    "ramMiB": 64,
                    "coldFetchedChunks": ar1["fetchedChunks"],
                    "totalChunks": ar1["totalChunks"],
                    "coldFetchedPct": ar1["fetchedPct"],
                    "coldRuntimeMs": ar1["runtimeMs"],
                    "warmFetchedChunks": ar2["fetchedChunks"],
                    "warmRuntimeMs": ar2["runtimeMs"],
                    "stdoutSha256": ar1["stdoutSha256"],
                }
                print(f"[PASS] Suite 3: Alpine 3.24.4 x86-64 (manifest={ae_doc['manifestBytes']} B, 64 MiB RAM): cold {ar1['fetchedChunks']}/{ar1['totalChunks']} ({ar1['fetchedPct']}%), offline replay 0 fetches ({ar2['runtimeMs']} ms)")
            finally:
                try:
                    srv_alp.shutdown()
                    srv_alp.server_close()
                except Exception:
                    pass

        # ====================================================================
        # Suite 4: Broker-Only Verified Initramfs Blob Fetch (+ Negative Tamper)
        # ====================================================================
        print("\n=== Suite 4: Broker-Only Verified Initramfs Blob Fetch ===")
        srv_blob = CapsuleRangeServer({
            "/ubuntu-amd64.squashfs": ubuntu_squashfs,
            "/native.cpio": native_cpio,
        })
        threading.Thread(target=srv_blob.serve_forever, daemon=True).start()
        try:
            b_base = f"http://127.0.0.1:{srv_blob.server_address[1]}"
            home_blob = work / "home-blob"
            r_blob_runner = Runner(Path(args.runtime), assets_manifest, home_blob)

            # Negative blob attacks first (tampered, truncated, oversized, 302 redirect)
            for fm, expect_kw in [
                ("tamper_first_byte", "SHA-256 mismatch"),
                ("truncate_17", "truncated"),
                ("oversize_1", "Content-Length mismatch"),
                ("redirect_302", "302"),
            ]:
                srv_blob.fault_mode = fm
                r_bf = r_blob_runner.run_capsule(
                    [str(cap_exit42), "--url", f"{b_base}/ubuntu-amd64.squashfs",
                     "--initramfs-url", f"{b_base}/native.cpio", "--blank", str(blank_ext4)],
                    drop_assets=True,
                )
                need(r_bf.returncode != 0 and expect_kw.lower() in r_bf.stderr.lower(),
                     f"blob fault {fm} expected '{expect_kw}', got rc={r_bf.returncode} err={r_bf.stderr}")

            # Positive blob fetch with zero CHRIX_ASSETS (Broker downloads & verifies initramfs + Range rootfs!)
            srv_blob.fault_mode = None
            r_bp = r_blob_runner.run_capsule(
                [str(cap_exit42), "--url", f"{b_base}/ubuntu-amd64.squashfs",
                 "--initramfs-url", f"{b_base}/native.cpio", "--blank", str(blank_ext4), "--json"],
                drop_assets=True,
            )
            need(r_bp.returncode == 42, f"positive blob run failed rc={r_bp.returncode} err={r_bp.stderr}")
            blob_cache_file = home_blob / ".range-cache-v1" / "blobs" / (assets_doc["InitrdSha"] + ".bin")
            need(blob_cache_file.is_file(), "verified initramfs blob was not cached under .range-cache-v1/blobs/")
            results["suites"]["suite4_verified_initramfs_blob"] = {
                "pass": True,
                "faultModesRefused": 4,
                "blobCachedAndBooted": True,
            }
            print("[PASS] Suite 4: Broker-only initramfs blob fetch refused tamper/trunc/oversize/302 and booted verified blob")
        finally:
            srv_blob.shutdown()
            srv_blob.server_close()

        # ====================================================================
        # Suite 5: 6 Negative Categories (Tamper, Poisoning, Malformed, Cross-Arch, Workspace)
        # ====================================================================
        print("\n=== Suite 5: 6 Negative Tamper / Poisoning / Malformed / Cross-Arch Categories ===")
        neg_counts = {}
        orig_doc = json.loads(cap_ubuntu.read_text(encoding="utf-8"))

        def write_mutated(tag: str, mut_fn, recompute_digest: bool = False) -> Path:
            d = json.loads(json.dumps(orig_doc))
            mut_fn(d)
            if recompute_digest:
                d["capsuleDigest"] = canonical_capsule_digest(d)
            p = work / f"neg-{tag}.capsule.json"
            p.write_text(json.dumps(d, indent=2), encoding="utf-8")
            return p

        # --- Category 5.1 & 5.2: Live HTTP Range Poisoning (tamper, truncate, oversize, 302, 200, /*) ---
        srv_neg = CapsuleRangeServer({"/ubuntu-amd64.squashfs": ubuntu_squashfs})
        threading.Thread(target=srv_neg.serve_forever, daemon=True).start()
        neg_url = f"http://127.0.0.1:{srv_neg.server_address[1]}/ubuntu-amd64.squashfs"
        try:
            home_poison = work / "home-poison"
            poison_runner = Runner(Path(args.runtime), assets_manifest, home_poison)

            # 5.1a: Manifest chunk hash tampered WITHOUT recomputing capsuleDigest -> verify rejects
            p_m_tamper = write_mutated("chunk-raw", lambda d: d["rootfs"]["chunks"].__setitem__(0, "0" * 64), recompute_digest=False)
            r_mt = poison_runner.run(["capsule", "verify", str(p_m_tamper)])
            need(r_mt.returncode != 0 and "capsuleDigest mismatch" in r_mt.stderr, f"expected capsuleDigest mismatch: {r_mt.stderr}")

            # 5.1b: Manifest chunk hash tampered WITH recomputed capsuleDigest -> live Range fetch rejects SHA-256!
            p_m_re = write_mutated("chunk-rehash", lambda d: d["rootfs"]["chunks"].__setitem__(0, "0" * 64), recompute_digest=True)
            srv_neg.fault_mode = None
            r_mr = poison_runner.run_capsule([str(p_m_re), "--url", neg_url, "--workspace", str(ws_dir)])
            need(r_mr.returncode != 0 and "SHA-256 mismatch" in r_mr.stderr, f"expected chunk SHA-256 mismatch on run: {r_mr.stderr}")

            # 5.2: Live Range Server protocol & payload poisoning (all 6 attacks against fresh empty cache!)
            for fm, kw in [
                ("tamper_first_byte", "SHA-256 mismatch"),
                ("truncate_17", "truncated"),
                ("oversize_1", "oversized"),
                ("redirect_302", "302"),
                ("full_200", "200"),
                ("star_content_range", "Content-Range mismatch"),
            ]:
                # Fresh home per attack ensures chunk 0 is always uncached and proves zero poisoning
                h_atk = work / f"home-atk-{fm}"
                atk_runner = Runner(Path(args.runtime), assets_manifest, h_atk)
                srv_neg.fault_mode = fm
                r_atk = atk_runner.run_capsule([str(cap_ubuntu), "--url", neg_url, "--workspace", str(ws_dir)])
                need(r_atk.returncode != 0 and kw.lower() in r_atk.stderr.lower(),
                     f"Range attack '{fm}' expected '{kw}', got rc={r_atk.returncode} err={r_atk.stderr}")
                st_atk = json.loads(atk_runner.run(["distro", "range-status", orig_doc["rootfs"]["sha256"]]).stdout)
                need(st_atk["images"][0]["cachedChunks"] == 0,
                     f"cache was poisoned by attack '{fm}': {st_atk}")
            neg_counts["httpRangePoisoningRefused"] = 6
        finally:
            srv_neg.shutdown()
            srv_neg.server_close()

        # --- Category 5.3: Offline Sparse Cache Disk Poisoning ---
        sparse_file = home_main / ".range-cache-v1" / orig_doc["rootfs"]["sha256"] / "image.sparse"
        need(sparse_file.is_file(), "expected sparse file in home_main")
        with open(sparse_file, "r+b") as sf:
            orig_b0 = sf.read(1)
            sf.seek(0)
            sf.write(bytes([orig_b0[0] ^ 0xFF]))
        r_vc_bad = runner.run(["capsule", "verify", str(cap_ubuntu), "--check-cache"])
        need(r_vc_bad.returncode != 0 and "cached sparse chunk 0 SHA-256 mismatch" in r_vc_bad.stderr,
             f"verify --check-cache missed disk tampering: {r_vc_bad.stderr}")
        r_run_bad_cache = runner.run_capsule([str(cap_ubuntu), "--workspace", str(ws_dir)])
        need(r_run_bad_cache.returncode != 0 and "cached sparse chunk 0 SHA-256 mismatch" in r_run_bad_cache.stderr,
             f"capsule run missed offline sparse cache tampering: {r_run_bad_cache.stderr}")
        # Restore byte 0 cleanly
        with open(sparse_file, "r+b") as sf:
            sf.seek(0)
            sf.write(orig_b0)
        neg_counts["offlineSparseCacheTamperRefused"] = 2

        # --- Category 5.4: Malformed / Downgraded / Traversal / Reparse-Point Manifests ---
        bad_manifests = [
            ("missing-digest", lambda d: d.pop("capsuleDigest", None), False, "capsuleDigest"),
            ("bad-version", lambda d: d.__setitem__("version", 2), False, "version"),
            ("bad-schema", lambda d: d.__setitem__("schema", "chrix.capsule/v99"), False, "schema"),
            ("unlocked-kernel", lambda d: d["kernel"].__setitem__("sha256", ""), True, "kernel.sha256"),
            ("unlocked-initrd", lambda d: d["initramfs"].__setitem__("sha256", "not-a-hash"), True, "initramfs.sha256"),
            ("bad-chunksize", lambda d: d["rootfs"].__setitem__("chunkSize", 100000), True, "power of two"),
            ("truncated-chunks", lambda d: d["rootfs"]["chunks"].pop(), True, "chunk digest count"),
            ("url-creds", lambda d: d["rootfs"].__setitem__("url", "http://user:pass@127.0.0.1:9999/img"), False, "credentials"),
            ("workdir-traversal", lambda d: d["entrypoint"].__setitem__("workdir", "/workspace/../etc"), True, "traversal"),
            ("ws-path-traversal", lambda d: d["workspace"]["files"][0].__setitem__("path", "../escape.sh"), True, "relative path"),
            ("ws-mount-etc", lambda d: d["workspace"].__setitem__("mountPath", "/etc"), True, "system directory"),
        ]
        for tag, fn, rehash, kw in bad_manifests:
            pm = write_mutated(tag, fn, recompute_digest=rehash)
            r_bm = runner.run(["capsule", "verify", str(pm)])
            need(r_bm.returncode != 0 and kw.lower() in r_bm.stderr.lower(),
                 f"malformed '{tag}' expected '{kw}', got rc={r_bm.returncode} err={r_bm.stderr}")

        # Reparse-point (Windows junction) directory refusal for workspace
        junc_ws = work / "ws-junction"
        r_mkj = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_ws), str(ws_dir)],
            capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        need(r_mkj.returncode == 0, f"failed to create test junction: {r_mkj.stdout} {r_mkj.stderr}")
        r_junc = runner.run(["capsule", "verify", str(cap_ubuntu), "--workspace", str(junc_ws)])
        need(r_junc.returncode != 0 and "reparse point" in r_junc.stderr.lower(),
             f"junction workspace not refused: {r_junc.stderr}")
        subprocess.run(["cmd", "/c", "rmdir", str(junc_ws)], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        neg_counts["malformedAndTraversalRefused"] = len(bad_manifests) + 1

        # --- Category 5.5: Cross-Architecture & Kernel/Initramfs Lock Mismatch ---
        p_xarch1 = write_mutated("xarch-inner", lambda d: d.__setitem__("architecture", "arm64"), recompute_digest=True)
        r_xa1 = runner.run(["capsule", "verify", str(p_xarch1)])
        need(r_xa1.returncode != 0 and "cross-architecture mismatch" in r_xa1.stderr.lower(), f"xarch inner not rejected: {r_xa1.stderr}")

        p_xarch2 = write_mutated(
            "xarch-full",
            lambda d: (d.__setitem__("architecture", "arm64"), d["rootfs"].__setitem__("architecture", "arm64")),
            recompute_digest=True,
        )
        r_xa2 = runner.run(["capsule", "verify", str(p_xarch2), "--arch", "amd64"])
        need(r_xa2.returncode != 0 and "architecture mismatch" in r_xa2.stderr.lower(), f"xarch --arch not rejected: {r_xa2.stderr}")

        p_bad_k = write_mutated("bad-kernel", lambda d: d["kernel"].__setitem__("sha256", "a" * 64), recompute_digest=True)
        r_bk = runner.run(["capsule", "verify", str(p_bad_k), "--check-runtime"])
        need(r_bk.returncode != 0 and "locked kernel SHA-256 mismatch" in r_bk.stderr, f"bad kernel sha not rejected: {r_bk.stderr}")

        p_bad_i = write_mutated("bad-initrd", lambda d: d["initramfs"].__setitem__("sha256", "b" * 64), recompute_digest=True)
        r_bi = runner.run(["capsule", "verify", str(p_bad_i), "--check-runtime"])
        need(r_bi.returncode != 0 and "not found locally" in r_bi.stderr.lower(), f"bad initrd sha not rejected: {r_bi.stderr}")
        neg_counts["crossArchAndKernelInitrdMismatchRefused"] = 4

        # --- Category 5.6: Locked Workspace Tampering & Unpinned Extra File ---
        ws_bad = work / "ws-tampered"
        shutil.copytree(ws_dir, ws_bad)
        with open(ws_bad / "src" / "calc.py", "ab") as f:
            f.write(b"# tampered\n")
        r_wt = runner.run_capsule([str(cap_ubuntu), "--workspace", str(ws_bad)])
        need(r_wt.returncode != 0 and "size mismatch" in r_wt.stderr.lower(), f"tampered workspace not rejected: {r_wt.stderr}")

        ws_extra = work / "ws-extra"
        shutil.copytree(ws_dir, ws_extra)
        (ws_extra / "unpinned.txt").write_text("sneaky\n", encoding="utf-8")
        r_we = runner.run_capsule([str(cap_ubuntu), "--workspace", str(ws_extra)])
        need(r_we.returncode != 0 and "unexpected unpinned file" in r_we.stderr.lower(), f"extra unpinned file not rejected: {r_we.stderr}")

        r_wmiss = runner.run_capsule([str(cap_ubuntu)])
        need(r_wmiss.returncode != 0 and "--workspace" in r_wmiss.stderr, f"missing required --workspace not rejected: {r_wmiss.stderr}")
        neg_counts["workspaceTamperRefused"] = 3

        results["suites"]["suite5_negative_fail_closed"] = {"pass": True, **neg_counts}
        total_neg = sum(neg_counts.values()) + 2  # +2 for 5.1a/5.1b
        print(f"[PASS] Suite 5: all {total_neg} negative cases refused fail-closed ({neg_counts})")
    finally:
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass

    results["allPassed"] = True
    if args.report:
        Path(args.report).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print("\n=== F4.1 ALL CAPSULE SUITES PASSED ===")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        traceback.print_exc()
        print(f"\n[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
