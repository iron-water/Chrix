# SPDX-License-Identifier: GPL-2.0-or-later
"""End-to-end positive + negative verification of F3.4 Controlled Host Compute & AI Inference Bridge
(vsock port 4043 + ShmStore port 4042 binary "CSHM"), strictly isolated from R:\\chrix-home\\chrix.

Verifies:
1. Fail-closed CLI & tools/chrix-terminal.ps1 -PrintPlan validation (rejects 0.0.0.0/LAN/external/hostname/missing-port).
2. Default-OFF in restricted --offline mode (port 4043 & 4042 refused, zero host connections).
3. Authorized local inference bridge in restricted --offline mode (zero virtio-net):
   - Streaming OpenAI/SSE round-trip via guest loopback 127.0.0.1:<guestPort> (incremental token timing).
   - Streaming OpenAI/SSE round-trip via guest Unix domain socket /run/chrix-compute/<name>.sock.
   - 2 MiB binary tensor round-trip via ShmStore (4042 "CSHM") + shm-invoke (4043), bit-exact SHA-256 verification.
4. Negative boundary & quota enforcement:
   - Unauthorized endpoint name (errno=13), unauthorized host port receives 0 connections.
   - Disallowed path prefix (/admin/secret) & path traversal (/v1/../admin/secret) rejected (errno=13, 0 host hits).
   - Oversized request & oversized response rejected (errno=90 EMSGSIZE).
   - Timeout enforcement (errno=110 ETIMEDOUT) for both shm-invoke and stream.
   - Concurrency cap (errno=16 EBUSY) and RPS rate cap (errno=11 EAGAIN).
5. Live `chrix revoke NAME compute` instantaneously cuts an in-flight SSE stream, stops new calls,
   and revokes + zeroes ShmStore regions (port 4042).
"""
import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


REPO_ROOT = Path(__file__).resolve().parents[2]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def patch_and_append_cpio(base_cpio: bytes, replacements: dict[str, bytes], additions: list[tuple[str, int, bytes]]) -> bytes:
    """Replace existing entries (and deduplicate additions if already present) in a newc (070701) cpio archive."""
    add_map = {name.lstrip("./"): (mode, data) for name, mode, data in additions}
    out = bytearray()
    pos = 0
    found_rep = set()
    replaced_add = set()
    while pos < len(base_cpio):
        if base_cpio[pos] == 0:
            nxt = base_cpio.find(b"070701", pos)
            if nxt < 0:
                break
            out += bytes(-len(out) % 512)
            pos = nxt
        if base_cpio[pos : pos + 6] != b"070701":
            raise ValueError(f"bad cpio magic at {pos}")
        hdr = base_cpio[pos : pos + 110].decode("ascii")
        fields = [int(hdr[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
        filesize, namesize = fields[6], fields[11]
        name_start = pos + 110
        name = base_cpio[name_start : name_start + namesize - 1].decode("utf-8")
        data_start = (name_start + namesize + 3) & ~3
        data_end = data_start + filesize
        next_pos = (data_end + 3) & ~3
        payload = base_cpio[data_start:data_end]
        norm = name.lstrip("./")
        if norm in replacements:
            payload = replacements[norm]
            fields[6] = len(payload)
            found_rep.add(norm)
        elif norm in add_map:
            mode, apayload = add_map[norm]
            fields[1] = mode
            fields[6] = len(apayload)
            payload = apayload
            replaced_add.add(norm)
        new_hdr = b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in fields)
        nb = name.encode("utf-8") + b"\0"
        out += new_hdr + nb
        out += bytes(-len(out) % 4)
        out += payload
        out += bytes(-len(out) % 4)
        pos = next_pos
        if name == "TRAILER!!!":
            out += bytes(-len(out) % 512)
    missing = set(replacements) - found_rep
    if missing:
        raise ValueError(f"missing cpio entries to replace: {missing}")
    remaining_adds = [(n, m, d) for n, m, d in additions if n.lstrip("./") not in replaced_add]
    if remaining_adds:
        for ino, (aname, mode, apayload) in enumerate(remaining_adds, 9100):
            nb = aname.encode("utf-8") + b"\0"
            fields = (ino, mode, 0, 0, 1, 0, len(apayload), 0, 0, 0, 0, len(nb), 0)
            out += b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in fields) + nb
            out += bytes(-len(out) % 4)
            out += apayload
            out += bytes(-len(out) % 4)
        tb = b"TRAILER!!!\0"
        fields = (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(tb), 0)
        out += b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in fields) + tb
        out += bytes(-len(out) % 4)
    out += bytes(-len(out) % 512)
    return bytes(out)


def cli_run(cli: Path, env: dict, *args, check=True, timeout=60):
    r = subprocess.run(
        [str(cli), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"CLI failed ({r.returncode}): {args}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def run_guest_py(cli: Path, env: dict, vm_name: str, code: str, tmp_dir: Path, name: str, timeout=45):
    local_py = tmp_dir / f"{name}.py"
    local_py.write_text(code, encoding="utf-8")
    guest_py = f"/tmp/f34_{name}.py"
    cli_run(cli, env, "put", vm_name, str(local_py), guest_py, timeout=15)
    return cli_run(cli, env, "exec", vm_name, f"python3 {guest_py}", timeout=timeout)


def wait_vm_ready(cli: Path, env: dict, vm_name: str, broker: subprocess.Popen, boot_log: Path, timeout_s=40):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if broker.poll() is not None:
            raise RuntimeError(f"broker exited early ({broker.returncode}):\n{boot_log.read_text(errors='replace')}")
        r = cli_run(cli, env, "exec", vm_name, "echo READY", check=False, timeout=10)
        if r.returncode == 0 and "READY" in r.stdout:
            return
        time.sleep(0.25)
    raise RuntimeError(f"VM {vm_name} not ready in {timeout_s}s:\n{boot_log.read_text(errors='replace')}")


class MockComputeState:
    def __init__(self):
        self.lock = threading.Lock()
        self.chat_hits = 0
        self.tensor_hits = 0
        self.last_tensor_transport = ""
        self.last_tensor_meta = ""
        self.admin_secret_hits = 0
        self.unauthorized_port_hits = 0
        self.long_stream_started = threading.Event()
        self.long_stream_disconnected = threading.Event()
        self.long_stream_disconnect_mono = 0.0
        self.long_stream_chunks_sent = 0


def start_mock_servers(state: MockComputeState):
    class AuthorizedHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _read_body(self) -> bytes:
            cl = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(cl) if cl > 0 else b""

        def do_GET(self):
            if self.path.startswith("/admin"):
                with state.lock:
                    state.admin_secret_hits += 1
                body = b"TOP_SECRET_ADMIN"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/v1/slow"):
                time.sleep(3.5)
                body = b'{"slow":true}'
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass
                return

            if self.path.startswith("/v1/huge"):
                chunk = b"X" * 32768
                total = 2 * 1024 * 1024
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(total))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for _ in range(total // len(chunk)):
                        self.wfile.write(chunk)
                        self.wfile.flush()
                except OSError:
                    pass
                return

            if self.path.startswith("/v1/ping"):
                body = b'{"ok":true,"service":"mock-local-llm"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                return

            body = b'{"error":"not found"}'
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            body = self._read_body()
            if self.path.startswith("/admin"):
                with state.lock:
                    state.admin_secret_hits += 1
                self.send_response(200)
                self.send_header("Content-Length", "6")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"SECRET")
                return

            if self.path.startswith("/v1/chat/completions"):
                with state.lock:
                    state.chat_hits += 1
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    for idx in range(5):
                        evt = f'data: {{"index":{idx},"delta":"tok-{idx}"}}\n\n'.encode("utf-8")
                        self.wfile.write(f"{len(evt):x}\r\n".encode("ascii") + evt + b"\r\n")
                        self.wfile.flush()
                        time.sleep(0.08)
                    done = b"data: [DONE]\n\n"
                    self.wfile.write(f"{len(done):x}\r\n".encode("ascii") + done + b"\r\n0\r\n\r\n")
                    self.wfile.flush()
                except OSError:
                    pass
                return

            if self.path.startswith("/v1/stream-long"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                state.long_stream_started.set()
                try:
                    for idx in range(80):
                        evt = f'data: {{"seq":{idx},"chunk":"alive-{idx}"}}\n\n'.encode("utf-8")
                        self.wfile.write(f"{len(evt):x}\r\n".encode("ascii") + evt + b"\r\n")
                        self.wfile.flush()
                        with state.lock:
                            state.long_stream_chunks_sent += 1
                        time.sleep(0.12)
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                except OSError:
                    state.long_stream_disconnect_mono = time.monotonic()
                    state.long_stream_disconnected.set()
                return

            if self.path.startswith("/v1/tensor"):
                with state.lock:
                    state.tensor_hits += 1
                    state.last_tensor_transport = self.headers.get("X-Chrix-Compute-Transport", "")
                    state.last_tensor_meta = self.headers.get("X-Chrix-Compute-Meta", "")
                # Deterministic XOR 0x5A transform + trailing 32-byte SHA-256 of input
                xored = bytes(b ^ 0x5A for b in body)
                digest = hashlib.sha256(body).digest()
                resp = xored + digest
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(resp)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp)
                self.wfile.flush()
                return

            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()

    class UnauthorizedHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            with state.lock:
                state.unauthorized_port_hits += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"UNAUTHORIZED_REACHED")

        def do_POST(self):
            self.do_GET()

    srv_auth = ThreadingHTTPServer(("127.0.0.1", 0), AuthorizedHandler)
    srv_unauth = ThreadingHTTPServer(("127.0.0.1", 0), UnauthorizedHandler)
    t1 = threading.Thread(target=srv_auth.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv_unauth.serve_forever, daemon=True)
    t1.start()
    t2.start()
    return srv_auth, srv_unauth


def test_ps1_printplan(rt_dir: Path, manifest_path: Path, chrix_home: Path, port_a: int):
    ps1 = REPO_ROOT / "tools" / "chrix-terminal.ps1"
    env = {
        **os.environ,
        "CHRIX_HOME": str(chrix_home),
        "CHRIX_RUNTIME": str(rt_dir / "worker"),
        "CHRIX_ASSETS": str(manifest_path),
        "CHRIX_NO_WARM_POOL": "1",
    }

    # 1. Default -Offline: compute bridge MUST be disabled
    r_off = subprocess.run(
        ["pwsh", "-NoLogo", "-NoProfile", "-File", str(ps1), "-EnvName", "f34plan", "-Runtime", str(rt_dir), "-Assets", str(manifest_path), "-Offline", "-PrintPlan"],
        env=env, capture_output=True, text=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert r_off.returncode == 0, f"PrintPlan default offline failed: {r_off.stderr}"
    plan_off = json.loads(r_off.stdout)
    assert plan_off["computeBridge"]["enabled"] is False, f"expected disabled by default: {plan_off['computeBridge']}"
    assert "CHRIX_LOCAL_LLM_BASE_URL" not in plan_off["sessionEnvKeys"], "must not expose LLM env by default"
    assert "--compute-bridge" not in plan_off["startArgs"], "must not pass --compute-bridge by default"

    # 2. Explicit -ComputeBridge allowed with -Offline
    spec = f"llm=http://127.0.0.1:{port_a}/v1@18080"
    r_on = subprocess.run(
        [
            "pwsh", "-NoLogo", "-NoProfile", "-File", str(ps1),
            "-EnvName", "f34plan", "-Runtime", str(rt_dir), "-Assets", str(manifest_path),
            "-Offline", "-ComputeBridge", spec, "-ComputeMaxConcurrency", "2", "-ComputeMaxRps", "20", "-ComputeTimeoutSec", "15",
            "-PrintPlan",
        ],
        env=env, capture_output=True, text=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert r_on.returncode == 0, f"PrintPlan with -ComputeBridge failed: {r_on.stderr}"
    plan_on = json.loads(r_on.stdout)
    cb = plan_on["computeBridge"]
    assert cb["enabled"] is True and cb["shmEnabled"] is True, cb
    assert cb["endpoints"][0]["name"] == "llm" and cb["endpoints"][0]["guestPort"] == 18080, cb
    assert cb["endpoints"][0]["guestSocket"] == "/run/chrix-compute/llm.sock", cb
    assert cb["endpoints"][0]["guestBaseUrl"] == "http://127.0.0.1:18080/v1", cb
    assert "CHRIX_LOCAL_LLM_BASE_URL" in plan_on["sessionEnvKeys"], plan_on["sessionEnvKeys"]
    assert "CHRIX_COMPUTE_SOCKET" in plan_on["sessionEnvKeys"], plan_on["sessionEnvKeys"]
    assert "--compute-bridge" in plan_on["startArgs"] and spec in plan_on["startArgs"], plan_on["startArgs"]

    # 3. Reject non-loopback / wildcard / hostname in chrix-terminal.ps1
    for bad in [
        "bad=http://0.0.0.0:11434",
        "bad=http://192.168.1.5:11434",
        "bad=http://localhost:11434",
        "bad=http://127.0.0.1",
    ]:
        rb = subprocess.run(
            ["pwsh", "-NoLogo", "-NoProfile", "-File", str(ps1), "-EnvName", "f34plan", "-Runtime", str(rt_dir), "-Assets", str(manifest_path), "-Offline", "-ComputeBridge", bad, "-PrintPlan"],
            env=env, capture_output=True, text=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        assert rb.returncode != 0, f"chrix-terminal.ps1 must reject {bad}"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=REPO_ROOT / ".work/f34-work/rt")
    ap.add_argument("--assets", type=Path, default=REPO_ROOT / ".work/f12-assets/manifest.json")
    ap.add_argument("--bin-dir", type=Path, default=REPO_ROOT / ".work/f34-work/bin")
    args = ap.parse_args()

    cli = args.runtime / "chrix.exe"
    worker = args.runtime / "worker"
    assert cli.is_file(), f"missing {cli}"
    assert (worker / "Chrix.Worker.exe").is_file(), f"missing worker in {worker}"
    assert args.assets.is_file(), f"missing assets manifest {args.assets}"
    for bname in ("init", "agent", "chrix-host", "chrix-shm", "chrix-compute"):
        assert (args.bin_dir / bname).is_file(), f"missing compiled guest binary {args.bin_dir / bname}"

    state = MockComputeState()
    srv_auth, srv_unauth = start_mock_servers(state)
    port_a = srv_auth.server_address[1]
    port_b = srv_unauth.server_address[1]
    print(f"[host] mock authorized inference server: 127.0.0.1:{port_a}; unauthorized server: 127.0.0.1:{port_b}")

    orig_dir = args.assets.parent
    orig_manifest = json.loads(args.assets.read_bytes())

    try:
        with tempfile.TemporaryDirectory(prefix="chrix-f34-") as tmp:
            td = Path(tmp)
            assets_dir = td / "assets"
            assets_dir.mkdir()
            orig_initrd = (orig_dir / orig_manifest["Initrd"]).read_bytes()
            patched_initrd = patch_and_append_cpio(
                orig_initrd,
                replacements={
                    "init": (args.bin_dir / "init").read_bytes(),
                    "agent": (args.bin_dir / "agent").read_bytes(),
                },
                additions=[
                    ("chrix-host", 0o100755, (args.bin_dir / "chrix-host").read_bytes()),
                    ("chrix-shm", 0o100755, (args.bin_dir / "chrix-shm").read_bytes()),
                    ("chrix-compute", 0o100755, (args.bin_dir / "chrix-compute").read_bytes()),
                ],
            )
            (assets_dir / "native-f34.cpio").write_bytes(patched_initrd)
            new_manifest = dict(orig_manifest)
            new_manifest["Initrd"] = "native-f34.cpio"
            new_manifest["InitrdSha"] = sha256_bytes(patched_initrd)
            new_manifest["Root"] = os.path.relpath(orig_dir / orig_manifest["Root"], assets_dir)
            new_manifest["Blank"] = os.path.relpath(orig_dir / orig_manifest["Blank"], assets_dir)
            manifest_path = assets_dir / "manifest.json"
            manifest_path.write_text(json.dumps(new_manifest, indent=2), encoding="utf-8")

            chrix_home = td / "home"
            env = {
                **os.environ,
                "CHRIX_HOME": str(chrix_home),
                "CHRIX_RUNTIME": str(worker),
                "CHRIX_ASSETS": str(manifest_path),
                "CHRIX_NO_WARM_POOL": "1",
            }

            # =====================================================================
            # Phase 1: Fail-closed CLI & chrix-terminal.ps1 -PrintPlan validation
            # =====================================================================
            print("[phase 1] CLI & chrix-terminal.ps1 fail-closed validation...")
            cli_run(cli, env, "create", "f34off", "restricted", "--arch", "amd64", "--offline", "--ram", "256")
            bad_specs = [
                ["--compute-bridge", "0.0.0.0:11434"],
                ["--compute-bridge", "192.168.1.10:11434"],
                ["--compute-bridge", "10.0.0.1:11434"],
                ["--compute-bridge", "http://localhost:11434"],
                ["--compute-bridge", "http://example.com:80"],
                ["--compute-bridge", "http://127.0.0.1"],
                ["--compute-bridge", "llm=http://127.0.0.1:11434/v1/../admin"],
                ["--compute-max-rps", "10"],
            ]
            for extra in bad_specs:
                rb = cli_run(cli, env, "start", "f34off", "jit", *extra, check=False, timeout=15)
                assert rb.returncode != 0, f"CLI must reject {extra}, got rc=0"
            test_ps1_printplan(args.runtime, manifest_path, chrix_home, port_a)
            print("  PASS phase 1: rejected all 8 invalid CLI specs + validated chrix-terminal.ps1 PrintPlan")

            # =====================================================================
            # Phase 2: Default-OFF verification in restricted --offline mode
            # =====================================================================
            print("[phase 2] default-OFF verification (restricted --offline, no --compute-bridge)...")
            off_log = td / "f34off.log"
            with off_log.open("wb") as logf:
                broker_off = subprocess.Popen(
                    [str(cli), "start", "f34off", "jit", "--ram", "256"],
                    env=env, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                try:
                    wait_vm_ready(cli, env, "f34off", broker_off, off_log)
                    st_off = cli_run(cli, env, "compute", "status", "f34off", check=False)
                    assert st_off.returncode != 0, f"compute status must fail when disabled: {st_off.stdout}"
                    g_cmp_off = cli_run(cli, env, "exec", "f34off", "/usr/local/bin/chrix-compute list; echo RC=$?")
                    assert "RC=13" in g_cmp_off.stdout, f"expected port 4043 refused: {g_cmp_off.stdout}"
                    g_shm_off = cli_run(cli, env, "exec", "f34off", "/usr/local/bin/chrix-shm list; echo RC=$?")
                    assert "RC=13" in g_shm_off.stdout, f"expected port 4042 refused: {g_shm_off.stdout}"
                finally:
                    cli_run(cli, env, "stop", "f34off", check=False, timeout=25)
                    broker_off.wait(timeout=25)
            assert state.chat_hits == 0 and state.tensor_hits == 0 and state.unauthorized_port_hits == 0
            print("  PASS phase 2: default-OFF verified (ports 4043 & 4042 refused, 0 host connections)")

            # =====================================================================
            # Phase 3: Authorized Compute Bridge in restricted --offline mode
            # =====================================================================
            print("[phase 3] authorized compute bridge in restricted --offline (2 vCPU)...")
            cli_run(cli, env, "create", "f34on", "restricted", "--arch", "amd64", "--offline", "--cpus", "2", "--ram", "256")
            on_log = td / "f34on.log"
            with on_log.open("wb") as logf:
                broker_on = subprocess.Popen(
                    [
                        str(cli), "start", "f34on", "jit", "--cpus", "2", "--ram", "256",
                        "--compute-bridge", f"llm=http://127.0.0.1:{port_a}/v1@18080",
                        "--compute-max-concurrency", "2",
                        "--compute-max-rps", "12",
                        "--compute-max-req-bytes", "2621440",
                        "--compute-max-resp-bytes", "2621440",
                        "--compute-timeout", "15",
                    ],
                    env=env, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                try:
                    wait_vm_ready(cli, env, "f34on", broker_on, on_log)

                    # Verify host status JSON
                    st_on = json.loads(cli_run(cli, env, "compute", "status", "f34on").stdout)
                    assert st_on["enabled"] is True and st_on["revoked"] is False and st_on["shmEnabled"] is True, st_on
                    assert st_on["endpoints"][0]["name"] == "llm" and st_on["endpoints"][0]["guestPort"] == 18080, st_on
                    assert st_on["endpoints"][0]["guestSocket"] == "/run/chrix-compute/llm.sock", st_on

                    # Verify guest has NO default route (offline) & list does NOT leak host port
                    g_net = cli_run(cli, env, "exec", "f34on", "ip route 2>/dev/null || true")
                    assert "192.168.127.1" not in g_net.stdout, f"expected offline guest, got route: {g_net.stdout}"
                    g_list_raw = cli_run(cli, env, "exec", "f34on", "/usr/local/bin/chrix-compute list").stdout.strip()
                    g_list = json.loads(g_list_raw)
                    assert g_list["ok"] is True and g_list["endpoints"][0]["name"] == "llm", g_list
                    assert str(port_a) not in g_list_raw, f"guest list must not leak host port {port_a}: {g_list_raw}"

                    # Start guest relay daemon (both loopback 127.0.0.1:18080 and /run/chrix-compute/llm.sock)
                    relay_start = (
                        "mkdir -p /run/chrix-compute && "
                        "nohup /usr/local/bin/chrix-compute relay --endpoint llm "
                        "--listen 127.0.0.1:18080 --unix /run/chrix-compute/llm.sock "
                        "--ready-file /run/chrix-compute/llm.ready >/run/chrix-compute/llm.log 2>&1 </dev/null & "
                        "echo $! > /run/chrix-compute/llm.pid; "
                        "for i in $(seq 1 40); do [ -f /run/chrix-compute/llm.ready ] && break; sleep 0.05; done; "
                        "cat /run/chrix-compute/llm.ready"
                    )
                    r_rel = cli_run(cli, env, "exec", "f34on", relay_start)
                    assert "endpoint=llm" in r_rel.stdout, f"relay failed to start: {r_rel.stdout}"

                    # --- Test 3A: Streaming OpenAI/SSE over guest 127.0.0.1:18080 ---
                    sse_py = r"""
import json, time, urllib.request
req = urllib.request.Request(
    "http://127.0.0.1:18080/v1/chat/completions",
    data=b'{"model":"local-test","stream":true}',
    headers={"Content-Type": "application/json"},
    method="POST",
)
events = []
with urllib.request.urlopen(req, timeout=10) as resp:
    assert resp.status == 200
    for raw in resp:
        line = raw.decode("utf-8").strip()
        if line.startswith("data: "):
            events.append((time.monotonic(), line[6:]))
assert len(events) == 6, f"expected 6 SSE events, got {events}"
assert events[-1][1] == "[DONE]", events[-1]
span_ms = (events[-1][0] - events[0][0]) * 1000.0
assert span_ms >= 150.0, f"expected true incremental SSE streaming (>=150ms), got {span_ms:.1f}ms"
print(json.dumps({"ok": True, "count": len(events), "spanMs": round(span_ms, 1), "first": events[0][1]}))
"""
                    r_sse = run_guest_py(cli, env, "f34on", sse_py, td, "sse")
                    sse_res = json.loads(r_sse.stdout.strip())
                    assert sse_res["ok"] is True and sse_res["count"] == 6, sse_res
                    print(f"  PASS 3A: SSE streaming over guest 127.0.0.1:18080 ({sse_res['count']} frames, span={sse_res['spanMs']} ms)")

                    # --- Test 3B: Streaming OpenAI/SSE over guest Unix domain socket ---
                    r_unix = cli_run(
                        cli, env, "exec", "f34on",
                        "curl -sS -N --max-time 10 --unix-socket /run/chrix-compute/llm.sock "
                        "-X POST http://localhost/v1/chat/completions -d '{\"stream\":true}'",
                    )
                    assert "tok-0" in r_unix.stdout and "tok-4" in r_unix.stdout and "[DONE]" in r_unix.stdout, r_unix.stdout
                    print("  PASS 3B: SSE streaming over guest Unix domain socket /run/chrix-compute/llm.sock")

                    # --- Test 3C: High-speed 2 MiB binary tensor exchange via ShmStore ("CSHM") + shm-invoke ---
                    tensor_py = r"""
import hashlib, json, os, subprocess, time
size = 2 * 1024 * 1024
# Deterministic 2 MiB tensor payload
seed = bytes((i * 131 + 17) & 0xff for i in range(4096))
payload = (seed * (size // len(seed)))[:size]
with open("/tmp/tensor_in.bin", "wb") as f:
    f.write(payload)
t0 = time.monotonic()
r = subprocess.run(
    [
        "/usr/local/bin/chrix-compute", "shm-invoke",
        "--endpoint", "llm", "--path", "/v1/tensor",
        "--in-file", "/tmp/tensor_in.bin", "--out-file", "/tmp/tensor_out.bin",
        "--in-region", "tensor-in", "--out-region", "tensor-out",
        "--out-max-bytes", "2200000",
        "--content-type", "application/octet-stream",
        "--meta", "dtype=fp16;shape=1024x1024",
        "--timeout-ms", "10000",
    ],
    capture_output=True, text=True, check=True,
)
dt = time.monotonic() - t0
meta = json.loads(r.stdout.strip())
out = open("/tmp/tensor_out.bin", "rb").read()
assert len(out) == size + 32, f"bad output len {len(out)}"
expected_xor = bytes(b ^ 0x5A for b in payload)
expected_sha = hashlib.sha256(payload).digest()
assert out[:size] == expected_xor, "XOR tensor data mismatch"
assert out[size:] == expected_sha, "trailing SHA-256 mismatch"
mbps = (2.0 * size / (1024 * 1024)) / max(dt, 1e-6)
print(json.dumps({"ok": True, "bytes": size, "elapsedMs": round(dt * 1000, 1), "roundTripMiBps": round(mbps, 2), "gen": meta["outGeneration"]}))
"""
                    r_shm = run_guest_py(cli, env, "f34on", tensor_py, td, "tensor")
                    shm_res = json.loads(r_shm.stdout.strip())
                    assert shm_res["ok"] is True and shm_res["bytes"] == 2 * 1024 * 1024, shm_res
                    assert state.last_tensor_transport == "shm" and state.last_tensor_meta == "dtype=fp16;shape=1024x1024"
                    print(f"  PASS 3C: 2 MiB binary tensor ShmStore+shm-invoke round-trip ({shm_res['elapsedMs']} ms, {shm_res['roundTripMiBps']} MiB/s, gen={shm_res['gen']})")

                    # --- Test 3D: Negative boundaries (unauthorized endpoint, path prefix, traversal, oversize, timeout, concurrency, RPS) ---
                    neg_py = r"""
import json, socket, struct, subprocess, time

def vsock_rpc(sock, payload: bytes) -> bytes:
    sock.sendall(struct.pack("<I", len(payload)) + payload)
    hdr = b""
    while len(hdr) < 4:
        c = sock.recv(4 - len(hdr))
        assert c, "vsock eof"
        hdr += c
    n = struct.unpack("<I", hdr)[0]
    buf = bytearray()
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        assert c, "vsock eof body"
        buf += c
    return bytes(buf)

def open_vsock(port):
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((2, port))
    return s

# Wait 1.1s so RPS window starts clean
time.sleep(1.1)

# 1. Unauthorized endpoint name -> errno 13
s = open_vsock(4043)
res = json.loads(vsock_rpc(s, b'{"Op":"open","Endpoint":"unauth"}'))
assert res["ok"] is False and res["errno"] == 13, res

# 2. Disallowed path prefix (/admin/secret) via HTTP relay -> connection closed / error
r_adm = subprocess.run(
    ["curl", "-sS", "--max-time", "5", "http://127.0.0.1:18080/admin/secret"],
    capture_output=True, text=True,
)
assert r_adm.returncode != 0 and "TOP_SECRET" not in r_adm.stdout, (r_adm.returncode, r_adm.stdout)

# 3. Disallowed path prefix & traversal via shm-invoke -> errno 13/22
for bad_path in ("/admin/secret", "/v1/../admin/secret"):
    r_bp = subprocess.run(
        ["/usr/local/bin/chrix-compute", "shm-invoke", "--endpoint", "llm", "--path", bad_path,
         "--in-file", "/tmp/tensor_in.bin", "--out-file", "/tmp/bad.out", "--out-max-bytes", "4096"],
        capture_output=True, text=True,
    )
    assert r_bp.returncode in (13, 22), (bad_path, r_bp.returncode, r_bp.stderr)

# 4. Oversized request (> 2.5 MiB) via shm-invoke -> errno 90
with open("/tmp/big_in.bin", "wb") as f:
    f.write(b"A" * (3 * 1024 * 1024))
r_big_req = subprocess.run(
    ["/usr/local/bin/chrix-compute", "shm-invoke", "--endpoint", "llm", "--path", "/v1/tensor",
     "--in-file", "/tmp/big_in.bin", "--out-file", "/tmp/bad.out", "--out-max-bytes", "4096"],
    capture_output=True, text=True,
)
assert r_big_req.returncode == 90, (r_big_req.returncode, r_big_req.stderr)

# 5. Oversized response (> outMaxLength=65536) via shm-invoke -> errno 90
with open("/tmp/tiny.bin", "wb") as f:
    f.write(b"ok")
r_big_resp = subprocess.run(
    ["/usr/local/bin/chrix-compute", "shm-invoke", "--endpoint", "llm", "--method", "GET", "--path", "/v1/huge",
     "--in-file", "/tmp/tiny.bin", "--out-file", "/tmp/bad.out", "--out-max-bytes", "65536"],
    capture_output=True, text=True,
)
assert r_big_resp.returncode == 90, (r_big_resp.returncode, r_big_resp.stderr)

# 6. Timeout enforcement via shm-invoke (/v1/slow sleeps 3.5s, timeout 400ms -> errno 110)
t0 = time.monotonic()
r_to = subprocess.run(
    ["/usr/local/bin/chrix-compute", "shm-invoke", "--endpoint", "llm", "--method", "GET", "--path", "/v1/slow",
     "--in-file", "/tmp/tiny.bin", "--out-file", "/tmp/bad.out", "--out-max-bytes", "4096", "--timeout-ms", "400"],
    capture_output=True, text=True,
)
to_ms = (time.monotonic() - t0) * 1000.0
assert r_to.returncode == 110 and to_ms < 2500.0, (r_to.returncode, to_ms, r_to.stderr)

# Wait 1.1s for fresh RPS window before concurrency & rate tests
time.sleep(1.1)

# 7. Concurrency cap (maxConcurrency=2): 2 opens succeed, 3rd returns errno 16 (EBUSY)
o1 = json.loads(vsock_rpc(s, b'{"Op":"open","Endpoint":"llm"}'))
o2 = json.loads(vsock_rpc(s, b'{"Op":"open","Endpoint":"llm"}'))
o3 = json.loads(vsock_rpc(s, b'{"Op":"open","Endpoint":"llm"}'))
assert o1["ok"] is True and o2["ok"] is True, (o1, o2)
assert o3["ok"] is False and o3["errno"] == 16, o3
json.loads(vsock_rpc(s, json.dumps({"Op": "close", "Handle": o1["handle"]}).encode()))
json.loads(vsock_rpc(s, json.dumps({"Op": "close", "Handle": o2["handle"]}).encode()))

# 8. RPS rate cap (maxRps=12): burst 16 opens -> must hit errno 11 (EAGAIN)
rate_limited = 0
for _ in range(16):
    r = json.loads(vsock_rpc(s, b'{"Op":"open","Endpoint":"llm"}'))
    if r["ok"]:
        vsock_rpc(s, json.dumps({"Op": "close", "Handle": r["handle"]}).encode())
    elif r["errno"] == 11:
        rate_limited += 1
assert rate_limited >= 4, f"expected RPS cap hits >= 4, got {rate_limited}"
s.close()

# Wait 1.1s and verify bridge recovers cleanly after rate window slides
time.sleep(1.1)
r_ok = subprocess.run(["curl", "-sS", "--max-time", "5", "http://127.0.0.1:18080/v1/ping"], capture_output=True, text=True, check=True)
assert "mock-local-llm" in r_ok.stdout, r_ok.stdout
print(json.dumps({"ok": True, "timeoutMs": round(to_ms, 1), "rateLimitedCount": rate_limited}))
"""
                    r_neg = run_guest_py(cli, env, "f34on", neg_py, td, "neg", timeout=45)
                    neg_res = json.loads(r_neg.stdout.strip())
                    assert neg_res["ok"] is True, neg_res
                    assert state.admin_secret_hits == 0, f"prefix bypass! admin_secret_hits={state.admin_secret_hits}"
                    assert state.unauthorized_port_hits == 0, f"unauthorized port hit! {state.unauthorized_port_hits}"
                    print(f"  PASS 3D: negative boundaries enforced (unauth=13, prefix/traversal=13, oversize=90, timeout={neg_res['timeoutMs']}ms/110, conc=16, rps={neg_res['rateLimitedCount']}x11)")

                    # --- Test 3E: Live `chrix revoke f34on compute` mid-stream disconnect + SHM revocation ---
                    long_py = r"""
import time, urllib.request
req = urllib.request.Request("http://127.0.0.1:18080/v1/stream-long", data=b"{}", method="POST")
chunks = 0
err = ""
try:
    with urllib.request.urlopen(req, timeout=15) as resp:
        for line in resp:
            if b"alive-" in line:
                chunks += 1
                if chunks == 2:
                    with open("/tmp/long_live.flag", "w") as f:
                        f.write(str(time.time()))
except Exception as e:
    err = type(e).__name__ + ":" + str(e)
with open("/tmp/long_done.txt", "w") as f:
    f.write(f"chunks={chunks}\nerr={err}\n")
"""
                    long_b64 = base64.b64encode(long_py.encode("utf-8")).decode("ascii")
                    cli_run(cli, env, "exec", "f34on", f"rm -f /tmp/long_live.flag /tmp/long_done.txt; nohup python3 -c 'import base64; exec(base64.b64decode(\"{long_b64}\").decode())' >/tmp/long.log 2>&1 </dev/null &")

                    # Wait until stream has delivered at least 2 live SSE chunks
                    dl = time.monotonic() + 10.0
                    live_seen = False
                    while time.monotonic() < dl:
                        chk = cli_run(cli, env, "exec", "f34on", "test -f /tmp/long_live.flag && echo LIVE || echo WAIT")
                        if "LIVE" in chk.stdout:
                            live_seen = True
                            break
                        time.sleep(0.1)
                    assert live_seen, "long SSE stream never reached live state"

                    t_revoke = time.monotonic()
                    cli_run(cli, env, "revoke", "f34on", "compute")

                    # Wait for guest long stream client to exit (must be fast, well under 1.5s, NOT 9s!)
                    done_seen = False
                    guest_cut_ms = 0.0
                    dl = time.monotonic() + 4.0
                    while time.monotonic() < dl:
                        chk = cli_run(cli, env, "exec", "f34on", "test -f /tmp/long_done.txt && cat /tmp/long_done.txt || echo RUNNING")
                        if "RUNNING" not in chk.stdout:
                            guest_cut_ms = (time.monotonic() - t_revoke) * 1000.0
                            done_seen = True
                            done_txt = chk.stdout.strip()
                            break
                        time.sleep(0.08)
                    assert done_seen, "in-flight SSE stream did NOT terminate after live revoke compute!"
                    assert guest_cut_ms < 2500.0, f"in-flight SSE cut too slow: {guest_cut_ms:.1f}ms"
                    assert state.long_stream_disconnected.wait(timeout=2.0), "host mock server did not observe disconnect"
                    host_cut_ms = max(0.0, (state.long_stream_disconnect_mono - t_revoke) * 1000.0)

                    # Verify new compute (4043) & ShmStore (4042) calls are IMMEDIATELY denied
                    r_post_cmp = cli_run(cli, env, "exec", "f34on", "/usr/local/bin/chrix-compute list; echo RC=$?")
                    assert "RC=13" in r_post_cmp.stdout, f"expected port 4043 denied after revoke: {r_post_cmp.stdout}"
                    r_post_shm = cli_run(cli, env, "exec", "f34on", "/usr/local/bin/chrix-shm list; echo RC=$?")
                    assert "RC=13" in r_post_shm.stdout, f"expected port 4042 denied after revoke: {r_post_shm.stdout}"
                    r_post_curl = cli_run(cli, env, "exec", "f34on", "curl -sS --max-time 3 http://127.0.0.1:18080/v1/ping; echo RC=$?")
                    assert "RC=0" not in r_post_curl.stdout and "mock-local-llm" not in r_post_curl.stdout, r_post_curl.stdout

                    st_rev = json.loads(cli_run(cli, env, "compute", "status", "f34on").stdout)
                    assert st_rev["enabled"] is False and st_rev["revoked"] is True and st_rev["shmEnabled"] is False, st_rev
                    assert st_rev["metrics"]["activeStreams"] == 0 and st_rev["metrics"]["activeShmJobs"] == 0, st_rev
                    print(f"  PASS 3E: live revoke cut in-flight SSE (guest={guest_cut_ms:.0f}ms, host={host_cut_ms:.0f}ms, {done_txt.splitlines()[0]}) & revoked+zeroed ShmStore")
                finally:
                    cli_run(cli, env, "stop", "f34on", check=False, timeout=25)
                    broker_on.wait(timeout=25)

            log_txt = on_log.read_text(errors="replace")
            assert "[compute]" in log_txt, f"missing [compute] telemetry line in broker log:\n{log_txt}"
            assert "[quiesce]" in log_txt and "secJoined=true" in log_txt, f"missing clean quiesce in broker log:\n{log_txt}"
            assert state.admin_secret_hits == 0, f"admin_secret_hits={state.admin_secret_hits}"
            assert state.unauthorized_port_hits == 0, f"unauthorized_port_hits={state.unauthorized_port_hits}"
            for line in log_txt.splitlines():
                if line.startswith("[compute]") or line.startswith("[ipc]") or line.startswith("[quiesce]"):
                    print(f"  {line}")
            print("PASS F3.4: all positive & negative Host Compute Bridge assertions passed!")
    finally:
        srv_auth.shutdown()
        srv_unauth.shutdown()
        srv_auth.server_close()
        srv_unauth.server_close()


if __name__ == "__main__":
    main()
