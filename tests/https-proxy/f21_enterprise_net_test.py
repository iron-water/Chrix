# SPDX-License-Identifier: GPL-2.0-or-later
"""F2.1 Automated Enterprise Network Boundary Regression Suite.

Tests four isolated security & resilience domains without modifying host system proxy,
VPN, or Windows Firewall global settings (all proxy/PAC/origin fixtures run strictly on
host loopback; non-loopback inbound test binds only an ephemeral high port on a concrete
local host interface and releases it on revoke/exit):

  Suite A: Authenticated Enterprise HTTP/CONNECT Proxy
           - Valid Basic auth (HTTPS CONNECT + HTTP GET, zero Proxy-Authorization leak to origin)
           - Missing credentials -> 407 fail-closed, zero origin TCP accepts, zero automatic creds
           - Wrong credentials -> 407 fail-closed, zero origin TCP accepts, zero direct fallback
           - End-to-end TLS verification through authenticated CONNECT (untrusted CA & wrong SAN
             rejected before HTTP GET; proxy policy 403 -> zero origin accepts)
  Suite B: WPAD / PAC Fail-Closed Rejection
           - Valid DIRECT and single-proxy wpad.dat via real guest `chrix-host-proxy.py get`
           - 16 failing/malformed/hostile PAC & WPAD cases (404, 500, refused, timeout, empty body,
             JS syntax error, JS throw, missing fn, SOCKS5, SOCKS4, HTTPS, null, undefined,
             GARBAGE, PROXY;DIRECT, PROXY;PROXY) -> ALL fail closed with ZERO origin TCP accepts
           - Implicit WPAD auto-detect, static bypass, multi-proxy list & credential URL rejection
  Suite C: Simulated Upstream Outage / Gateway-Proxy Switch & Clean Resource Recovery
           - Mid-stream upstream RST detection
           - Refused/blackholed dial burst with TCPMaxInFlight recovery
           - Gateway/proxy switch A -> outage (fail-closed) -> B (1 MiB SHA-256 + SSE, no VM reboot)
           - Live `revoke network` under active proxy stream + clean stop (`brokerExit=0`)
  Suite D: Controlled Non-Loopback Inbound Binding & Revoke Boundary
           - Wildcard (0.0.0.0, 0.0.0.0/8), broadcast (255.255.255.255), multicast (224.0.0.0/4)
             rejected across CLI create/configure/admin-net inspect/chrix-terminal.ps1/chrix-net.exe
           - Non-loopback unicast blocked by default at start without `--allow-non-loopback-forward`
           - Unbindable non-local IP (192.0.2.1) fails closed before Worker launches
           - Explicit `--allow-non-loopback-forward` binds ONLY the concrete host interface
             (127.0.0.1:<port> stays unbound), passes live TCP payload, severs active connection &
             releases host socket on `chrix revoke network`, and stops cleanly.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import http.server
import importlib.util
import json
import os
import re
import select
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from contextlib import ExitStack, contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROXY_TOOL = ROOT / 'tools' / 'chrix-host-proxy.py'
TERMINAL_PS1 = ROOT / 'tools' / 'chrix-terminal.ps1'
HOST_GATEWAY_IP = '192.168.127.254'
ORIGIN_DNS = 'origin.chrix.internal'
WRONG_DNS = 'wrong.chrix.internal'
CORP_USER = 'corpuser'
CORP_PASS = 'corppass-2026'


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def reserve_free_port(bind_ip: str = '127.0.0.1') -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((bind_ip, 0))
        return s.getsockname()[1]


def find_concrete_non_loopback_ipv4() -> str | None:
    """Find a concrete bindable non-loopback unicast IPv4 on this host without modifying host network."""
    candidates: list[str] = []
    try:
        r = subprocess.run(
            ['pwsh', '-NoProfile', '-Command',
             "Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -ExpandProperty IPAddress"],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
        )
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                ip = line.strip()
                if re.match(r'^\d+\.\d+\.\d+\.\d+$', ip):
                    candidates.append(ip)
    except Exception:
        pass
    # Prefer standard private LAN / virtual switch IPv4 (192.168.*, 172.16-31.*, 10.*)
    def rank(ip: str) -> tuple[int, str]:
        if ip.startswith('192.168.'):
            return (0, ip)
        if ip.startswith('172.'):
            return (1, ip)
        if ip.startswith('10.'):
            return (2, ip)
        return (3, ip)

    for ip in sorted(set(candidates), key=rank):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((ip, 0))
                return ip
        except OSError:
            continue
    return None


def generate_pki(pki_dir: Path) -> dict[str, Path]:
    pki_dir.mkdir(parents=True, exist_ok=True)
    cfg = pki_dir / 'openssl.cnf'
    cfg.write_text('[req]\ndistinguished_name=dn\n[dn]\n', encoding='ascii')

    def openssl(*args: str) -> None:
        r = subprocess.run(
            ['openssl', *args], cwd=pki_dir, capture_output=True, text=True,
            env={**os.environ, 'OPENSSL_CONF': str(cfg)},
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
        )
        if r.returncode != 0:
            raise RuntimeError(f'openssl failed: {r.stderr}')

    openssl('req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-subj', '/CN=Chrix F2.1 Fixture CA',
            '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign',
            '-days', '2', '-keyout', 'ca.key', '-out', 'ca.pem')

    openssl('req', '-new', '-newkey', 'rsa:2048', '-noenc', '-subj', f'/CN={ORIGIN_DNS}',
            '-keyout', 'server.key', '-out', 'server.csr')
    (pki_dir / 'server.ext').write_text(
        'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n'
        'keyUsage=critical,digitalSignature,keyEncipherment\n'
        f'subjectAltName=DNS:{ORIGIN_DNS},DNS:host.chrix.internal,IP:{HOST_GATEWAY_IP},IP:127.0.0.1\n',
        encoding='ascii',
    )
    openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial', '101',
            '-days', '2', '-extfile', 'server.ext', '-out', 'server.pem')

    openssl('req', '-new', '-newkey', 'rsa:2048', '-noenc', '-subj', f'/CN={WRONG_DNS}',
            '-keyout', 'wrong.key', '-out', 'wrong.csr')
    (pki_dir / 'wrong.ext').write_text(
        'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n'
        'keyUsage=critical,digitalSignature,keyEncipherment\n'
        f'subjectAltName=DNS:{WRONG_DNS}\n',
        encoding='ascii',
    )
    openssl('x509', '-req', '-in', 'wrong.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial', '102',
            '-days', '2', '-extfile', 'wrong.ext', '-out', 'wrong.pem')

    openssl('req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-subj', '/CN=Chrix F2.1 Untrusted CA',
            '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign',
            '-days', '2', '-keyout', 'untrusted_ca.key', '-out', 'untrusted_ca.pem')
    openssl('req', '-new', '-newkey', 'rsa:2048', '-noenc', '-subj', f'/CN={ORIGIN_DNS}',
            '-keyout', 'untrusted.key', '-out', 'untrusted.csr')
    openssl('x509', '-req', '-in', 'untrusted.csr', '-CA', 'untrusted_ca.pem', '-CAkey', 'untrusted_ca.key',
            '-set_serial', '201', '-days', '2', '-extfile', 'server.ext', '-out', 'untrusted.pem')

    return {
        'ca': pki_dir / 'ca.pem',
        'server_cert': pki_dir / 'server.pem',
        'server_key': pki_dir / 'server.key',
        'wrong_cert': pki_dir / 'wrong.pem',
        'wrong_key': pki_dir / 'wrong.key',
        'untrusted_cert': pki_dir / 'untrusted.pem',
        'untrusted_key': pki_dir / 'untrusted.key',
    }


class ManagedTLSServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler_cls, ssl_ctx: ssl.SSLContext, stats: dict):
        self.ssl_ctx = ssl_ctx
        self.stats = stats
        self.stats_lock = threading.Lock()
        super().__init__(addr, handler_cls)

    def handle_error(self, request, client_address):
        # Expected TLS handshake aborts during negative CA/SAN verification tests.
        pass

    def get_request(self):
        sock, peer = super().get_request()
        with self.stats_lock:
            self.stats['accepts'] += 1
        sock.settimeout(30)
        return self.ssl_ctx.wrap_socket(sock, server_side=True), peer


class ManagedPlainServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Expected socket resets during forced mid-stream RST and revoke tests.
        pass


def make_origin_handler(stats: dict, lock: threading.Lock):
    blob_1m = bytes((i * 131 + 19) & 0xff for i in range(1024 * 1024))
    blob_1m_sha = hashlib.sha256(blob_1m).hexdigest()

    class OriginHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def do_GET(self):
            with lock:
                stats['requests'] += 1
                stats['paths'].append(self.path)
                for k in self.headers:
                    if k.lower() in ('authorization', 'proxy-authorization'):
                        stats['leaked_auth'].append(k)
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == '/health':
                body = json.dumps({
                    'ok': True, 'host': self.headers.get('Host', ''), 'path': self.path,
                    'via': self.headers.get('X-Proxy-Id', ''),
                }).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(body)
                return
            if parsed.path == '/blob':
                self.send_response(200)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Length', str(len(blob_1m)))
                self.send_header('X-SHA256', blob_1m_sha)
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(blob_1m)
                return
            if parsed.path == '/sse':
                count = int(qs.get('count', ['12'])[0])
                interval_ms = int(qs.get('interval_ms', ['40'])[0])
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Transfer-Encoding', 'chunked')
                self.send_header('Connection', 'close')
                self.end_headers()
                try:
                    for i in range(count):
                        if i > 0:
                            time.sleep(interval_ms / 1000.0)
                        ev = f'id: {i}\ndata: seq-{i}\n\n'.encode('utf-8')
                        self.wfile.write(f'{len(ev):x}\r\n'.encode('ascii') + ev + b'\r\n')
                        self.wfile.flush()
                    done = b'event: done\ndata: [DONE]\n\n'
                    self.wfile.write(f'{len(done):x}\r\n'.encode('ascii') + done + b'\r\n0\r\n\r\n')
                    self.wfile.flush()
                except (OSError, ssl.SSLError):
                    with lock:
                        stats['sse_disconnects'] += 1
                return
            if parsed.path == '/redirect':
                self.send_response(302)
                self.send_header('Location', f'https://{HOST_GATEWAY_IP}:{self.server.server_port}/not-granted')
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
                return
            body = b'F21-ORIGIN-OK'
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)

    return OriginHandler


class ProxyFixture:
    """Loopback HTTP/CONNECT proxy with optional Basic authentication and forced mid-stream RST support."""

    def __init__(self, proxy_id: str, allowed_targets: dict[str, tuple[str, int]],
                 require_auth: tuple[str, str] | None = None):
        self.proxy_id = proxy_id
        self.allowed_targets = dict(allowed_targets)
        self.require_auth = require_auth
        self.expected_hdr = (
            'Basic ' + base64.b64encode(f'{require_auth[0]}:{require_auth[1]}'.encode('utf-8')).decode('ascii')
            if require_auth else None
        )
        self.lock = threading.Lock()
        self.auth_missing = 0
        self.auth_wrong = 0
        self.auth_ok = 0
        self.connect_denied = 0
        self.tunnels: list[str] = []
        self.http_gets: list[str] = []
        self.auth_headers_seen: list[str | None] = []
        self.active_sockets: list[socket.socket] = []
        self.reset_gen = 0
        self.tunnel_disconnects = 0
        self.server: ManagedPlainServer | None = None
        self.thread: threading.Thread | None = None
        self.port = 0

    def _check_auth(self, handler: http.server.BaseHTTPRequestHandler) -> bool:
        hdr = handler.headers.get('Proxy-Authorization')
        with self.lock:
            self.auth_headers_seen.append(hdr)
        if self.expected_hdr is None:
            return True
        if hdr is None:
            with self.lock:
                self.auth_missing += 1
            handler.send_response(407, 'Proxy Authentication Required')
            handler.send_header('Proxy-Authenticate', f'Basic realm="Chrix-Corp-{self.proxy_id}"')
            handler.send_header('Content-Length', '0')
            handler.send_header('Connection', 'close')
            handler.end_headers()
            return False
        if hdr != self.expected_hdr:
            with self.lock:
                self.auth_wrong += 1
            handler.send_response(407, 'Proxy Authentication Required')
            handler.send_header('Proxy-Authenticate', f'Basic realm="Chrix-Corp-{self.proxy_id}"')
            handler.send_header('Content-Length', '0')
            handler.send_header('Connection', 'close')
            handler.end_headers()
            return False
        with self.lock:
            self.auth_ok += 1
        return True

    def start(self) -> int:
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def do_CONNECT(self):
                if not fixture._check_auth(self):
                    return
                with fixture.lock:
                    fixture.tunnels.append(self.path)
                target = fixture.allowed_targets.get(self.path)
                if target is None:
                    with fixture.lock:
                        fixture.connect_denied += 1
                    self.send_response(403, 'Forbidden')
                    self.send_header('Content-Length', '0')
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    return
                try:
                    upstream = socket.create_connection(target, timeout=15)
                except OSError:
                    self.send_response(502, 'Bad Gateway')
                    self.send_header('Content-Length', '0')
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    return
                with fixture.lock:
                    my_gen = fixture.reset_gen
                    fixture.active_sockets.extend([self.connection, upstream])
                try:
                    self.send_response_only(200, 'Connection Established')
                    self.send_header('X-Proxy-Id', fixture.proxy_id)
                    self.end_headers()
                    self.wfile.flush()
                    pair = [self.connection, upstream]
                    while True:
                        if fixture.reset_gen != my_gen:
                            self.close_connection = True
                            return
                        try:
                            r, _, _ = select.select(pair, [], [], 0.25)
                        except OSError:
                            self.close_connection = True
                            return
                        if not r:
                            continue
                        for s in r:
                            try:
                                data = s.recv(16384)
                            except OSError:
                                data = b''
                            if not data:
                                return
                            peer = upstream if s is self.connection else self.connection
                            try:
                                peer.sendall(data)
                            except OSError:
                                return
                finally:
                    with fixture.lock:
                        fixture.tunnel_disconnects += 1
                        for s in (self.connection, upstream):
                            if s in fixture.active_sockets:
                                fixture.active_sockets.remove(s)
                    try:
                        upstream.close()
                    except OSError:
                        pass

            def do_GET(self):
                if not fixture._check_auth(self):
                    return
                with fixture.lock:
                    fixture.http_gets.append(self.path)
                body = json.dumps({
                    'proxy': fixture.proxy_id,
                    'target': self.path,
                    'authStripped': True,
                }).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('X-Proxy-Id', fixture.proxy_id)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(body)

        self.server = ManagedPlainServer(('127.0.0.1', 0), Handler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.port

    def reset_active_tunnels(self) -> int:
        with self.lock:
            self.reset_gen += 1
            socks = list(self.active_sockets)
        n = 0
        for s in socks:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            except OSError:
                pass
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
                n += 1
            except OSError:
                pass
        return n

    def stop(self) -> None:
        self.reset_active_tunnels()
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None


class BlackholeServer:
    """Loopback TCP listener that accepts sockets and never sends bytes (simulates blackholed upstream)."""

    def __init__(self):
        self.sock: socket.socket | None = None
        self.port = 0
        self.stop_ev = threading.Event()
        self.accepted = 0
        self.conns: list[socket.socket] = []
        self.thread: threading.Thread | None = None

    def start(self) -> int:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', 0))
        s.listen(64)
        s.settimeout(0.2)
        self.sock = s
        self.port = s.getsockname()[1]

        def loop():
            while not self.stop_ev.is_set():
                try:
                    c, _ = s.accept()
                    self.accepted += 1
                    self.conns.append(c)
                except socket.timeout:
                    continue
                except OSError:
                    break

        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()
        return self.port

    def stop(self) -> None:
        self.stop_ev.set()
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass
        if self.thread:
            self.thread.join(timeout=5)


@contextmanager
def start_tls_server(cert: Path, key: Path, stats: dict, sni_list: list | None = None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    if sni_list is not None:
        ctx.set_servername_callback(lambda sock, name, _c: sni_list.append(name))
    lock = threading.Lock()
    srv = ManagedTLSServer(('127.0.0.1', 0), make_origin_handler(stats, lock), ctx, stats)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv.server_port
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


@contextmanager
def start_pac_server(routes: dict[str, tuple[int, str, float]]):
    class PacHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            entry = routes.get(self.path)
            if entry is None:
                self.send_error(404)
                return
            code, body, delay = entry
            if delay > 0:
                time.sleep(delay)
            data = body.encode('utf-8')
            try:
                self.send_response(code)
                self.send_header('Content-Type', 'application/x-ns-proxy-autoconfig')
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(data)
            except OSError:
                pass

    srv = ManagedPlainServer(('127.0.0.1', 0), PacHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv.server_port
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


def make_env(rt: Path, assets: Path, home: Path) -> dict[str, str]:
    env = dict(os.environ)
    env['CHRIX_HOME'] = str(home)
    env['CHRIX_RUNTIME'] = str(rt / 'worker')
    env['CHRIX_ASSETS'] = str(assets)
    env['CHRIX_NO_WARM_POOL'] = '1'
    # Keep host proxy env vars from leaking into CLI subprocesses unless explicitly set by test
    for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        env.pop(k, None)
    return env


def run_cli(rt: Path, env: dict[str, str], *args: str, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(
        [str(rt / 'chrix.exe'), *args], env=env, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
    )
    if check and r.returncode != 0:
        raise AssertionError(f'chrix {args} failed rc={r.returncode}\nout={r.stdout[-600:]!r}\nerr={r.stderr[-600:]!r}')
    return r


@contextmanager
def boot_guest(rt: Path, env: dict[str, str], name: str, log_path: Path, extra_start_args: list[str] | None = None):
    cmd = [str(rt / 'chrix.exe'), 'start', name, 'jit', '--cpus', '2', '--ram', '256', '--net-fast', *(extra_start_args or [])]
    with log_path.open('wb') as log:
        proc = subprocess.Popen(
            cmd, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
        )
        try:
            deadline = time.monotonic() + 90
            while proc.poll() is None and time.monotonic() < deadline:
                r = run_cli(rt, env, 'exec', name, 'printf READY', '--timeout', '4', timeout=15, check=False)
                if r.returncode == 0 and r.stdout == b'READY':
                    break
                time.sleep(0.3)
            else:
                tail = log_path.read_bytes()[-1200:].decode('utf-8', 'replace') if log_path.exists() else ''
                raise RuntimeError(f'guest {name} failed to become ready (rc={proc.poll()}):\n{tail}')
            yield proc
            run_cli(rt, env, 'stop', name, timeout=120)
            rc = proc.wait(timeout=30)
            need(rc == 0, f'guest {name} abnormal broker exit rc={rc}')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


def run_suite_b3_host_proxy_unit_checks(rt: Path, assets: Path, home: Path) -> dict:
    """Verify WPAD auto-detect, static bypass, multi-proxy list, credential URL, and chrix-terminal.ps1 fail-closed."""
    spec = importlib.util.spec_from_file_location('chrix_host_proxy', str(PROXY_TOOL))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # 1. Credential-bearing URL refused
    for bad_u in ('http://user:pass@127.0.0.1:8080/x', 'https://user@origin.chrix.internal/x', 'ftp://example.com/a'):
        try:
            mod.url(bad_u)
            raise AssertionError(f'expected url() rejection for {bad_u}')
        except ValueError:
            pass

    # 2. Ambiguous / unsupported static proxy endpoint lists refused
    for bad_ep in ('127.0.0.1:8080;127.0.0.1:8081', 'socks=127.0.0.1:1080', 'http=127.0.0.1:8080;http=127.0.0.1:8081', '127.0.0.1:8080;https=127.0.0.1:8443'):
        try:
            mod.endpoint(bad_ep, 'https')
            raise AssertionError(f'expected endpoint() rejection for {bad_ep}')
        except ValueError:
            pass
    need(mod.endpoint('http=127.0.0.1:8080;https=127.0.0.1:8081', 'https') == 'http://host.chrix.internal:8081', 'scheme selection failed')
    need(mod.endpoint('127.0.0.1:8080', 'https') == 'http://host.chrix.internal:8080', 'loopback rewrite failed')

    # 3. Mocked WinHttpGetIEProxyConfigForCurrentUser: implicit WPAD (detect=1) and static bypass MUST fail closed
    orig_lib = mod.lib
    orig_consume = mod.consume
    try:
        class FakeH:
            def __init__(self, detect, pac, proxy, bypass):
                self._cfg = (detect, pac, proxy, bypass)
            def WinHttpGetIEProxyConfigForCurrentUser(self, ptr):
                ie = ptr._obj
                ie.detect = self._cfg[0]
                ie.pac = self._cfg[1]
                ie.proxy = self._cfg[2]
                ie.bypass = self._cfg[3]
                return 1

        # Use sentinel integer pointers decoded by fake consume()
        table = {1: '', 2: '127.0.0.1:8080', 3: '<local>;*.corp'}
        mod.consume = lambda _k, p: table.get(p, '')

        # WPAD AutoDetect=True with no explicit PAC -> MUST refuse (never fall back to DIRECT or run WPAD implicitly)
        mod.lib = lambda: (FakeH(1, 0, 0, 0), None)
        try:
            mod.resolve('https://origin.chrix.internal/test')
            raise AssertionError('implicit WPAD detect=1 did not fail closed')
        except ValueError as e:
            need('WPAD' in str(e), f'unexpected WPAD error: {e}')

        # Static proxy + bypass rules -> MUST refuse (no direct fallback)
        mod.lib = lambda: (FakeH(0, 0, 2, 3), None)
        try:
            mod.resolve('https://origin.chrix.internal/test')
            raise AssertionError('static proxy with bypass did not fail closed')
        except ValueError as e:
            need('bypass' in str(e).lower(), f'unexpected bypass error: {e}')
    finally:
        mod.lib = orig_lib
        mod.consume = orig_consume

    # 4. Verify chrix-terminal.ps1 rejects 0.0.0.0, 0.1.2.3, 255.255.255.255, 224.0.0.1 and passes --allow-non-loopback-forward
    ps_env = make_env(rt, assets, home / 'ps-plan')
    (home / 'ps-plan').mkdir(parents=True, exist_ok=True)
    for bad_fw in ('0.0.0.0:18080=8080', '0.1.2.3:18080=8080', '255.255.255.255:18080=8080', '224.0.0.1:18080=8080'):
        r = subprocess.run(
            ['pwsh', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(TERMINAL_PS1),
             '-Runtime', str(rt), '-Assets', str(assets), '-Forward', bad_fw, '-AllowNonLoopbackForward', '-PrintPlan'],
            env=ps_env, capture_output=True, text=True, timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
        )
        need(r.returncode != 0, f'chrix-terminal.ps1 failed to reject {bad_fw}: rc=0')
    r_ok = subprocess.run(
        ['pwsh', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(TERMINAL_PS1),
         '-Runtime', str(rt), '-Assets', str(assets), '-Forward', '192.0.2.10:18080=8080', '-AllowNonLoopbackForward', '-PrintPlan'],
        env=ps_env, capture_output=True, text=True, timeout=30,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
    )
    need(r_ok.returncode == 0, f'chrix-terminal.ps1 explicit non-loopback plan failed: {r_ok.stderr}')
    plan = json.loads(r_ok.stdout)
    need('--allow-non-loopback-forward' in plan['startArgs'], f'missing --allow-non-loopback-forward in startArgs: {plan["startArgs"]}')

    return {
        'credentialUrlsRejected': True,
        'ambiguousStaticProxyRejected': True,
        'implicitWpadRefused': True,
        'staticBypassRefused': True,
        'terminalPs1WildcardMulticastRejected': True,
        'terminalPs1NonLoopbackFlagWired': True,
    }


def run_suite_d_non_loopback_inbound(rt: Path, assets: Path, work_dir: Path) -> dict:
    """Suite D: Wildcard/broadcast/multicast rejection, non-loopback opt-in gate, bind fail-closed, concrete bind + revoke."""
    home = work_dir / 'home-d'
    home.mkdir(parents=True, exist_ok=True)
    env = make_env(rt, assets, home)

    # D1: Wildcard, 0.0.0.0/8, broadcast, multicast rejected at CLI create, admin-net inspect, AND chrix-net.exe directly
    bad_forwards = [
        '0.0.0.0:18080=8080',
        'udp:0.0.0.0:18080=8080',
        '0.1.2.3:18080=8080',
        '255.255.255.255:18080=8080',
        '224.0.0.1:18080=8080',
    ]
    net_exe = rt / 'worker' / 'chrix-net.exe'
    for idx, fw in enumerate(bad_forwards):
        rc_c = run_cli(rt, env, 'create', f'badfw{idx}', 'trusted', '--arch', 'amd64', '--forward', fw, check=False)
        need(rc_c.returncode != 0, f'create accepted disallowed forward {fw}')
        rc_i = run_cli(rt, env, 'admin-net', 'inspect', '--forward', fw, '--allow-non-loopback-forward', check=False)
        need(rc_i.returncode != 0, f'admin-net inspect accepted disallowed forward {fw}')
        rc_g = subprocess.run(
            [str(net_exe), fw], stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
        )
        need(rc_g.returncode != 0, f'chrix-net.exe accepted disallowed forward {fw}')

    # D2: Non-loopback unicast gated by --allow-non-loopback-forward
    lan_ip = find_concrete_non_loopback_ipv4()
    need(lan_ip is not None, 'no bindable concrete non-loopback IPv4 interface found on host')
    lan_port = reserve_free_port(lan_ip)
    lan_spec = f'{lan_ip}:{lan_port}=18090'

    insp_deny = json.loads(run_cli(rt, env, 'admin-net', 'inspect', '--forward', lan_spec).stdout)
    need(insp_deny['hasNonLoopback'] is True and insp_deny['allowNonLoopbackForward'] is False and insp_deny['permitted'] is False,
         f'inspect should deny unopted non-loopback: {insp_deny}')
    insp_allow = json.loads(run_cli(rt, env, 'admin-net', 'inspect', '--forward', lan_spec, '--allow-non-loopback-forward').stdout)
    need(insp_allow['hasNonLoopback'] is True and insp_allow['allowNonLoopbackForward'] is True and insp_allow['permitted'] is True,
         f'inspect should permit opted-in non-loopback: {insp_allow}')

    run_cli(rt, env, 'create', 'f21nl', 'trusted', '--arch', 'amd64', '--forward', lan_spec)
    desk = json.loads(run_cli(rt, env, 'desktop', 'f21nl').stdout)
    need(desk['sshConfig'] is None, f'desktop should never advertise non-loopback SSH: {desk}')

    # Attempt start WITHOUT --allow-non-loopback-forward -> MUST fail closed immediately!
    r_noopt = run_cli(rt, env, 'start', 'f21nl', 'jit', '--net-fast', timeout=30, check=False)
    need(r_noopt.returncode != 0 and b'--allow-non-loopback-forward' in (r_noopt.stderr + r_noopt.stdout),
         f'start without --allow-non-loopback-forward did not fail closed: rc={r_noopt.returncode} err={r_noopt.stderr!r}')

    # D3: Non-local IP (192.0.2.1) bind failure MUST fail closed BEFORE Worker launches (SHM_READY ordering fix!)
    badip_port = reserve_free_port('127.0.0.1')
    run_cli(rt, env, 'create', 'f21badip', 'trusted', '--arch', 'amd64', '--forward', f'192.0.2.1:{badip_port}=18090')
    t0 = time.monotonic()
    r_badip = run_cli(rt, env, 'start', 'f21badip', 'jit', '--net-fast', '--allow-non-loopback-forward', timeout=30, check=False)
    badip_ms = round((time.monotonic() - t0) * 1000.0, 1)
    need(r_badip.returncode != 0, f'non-local IP 192.0.2.1 should fail closed before worker launch, got rc=0')
    need(b'[broker]' not in (r_badip.stderr + r_badip.stdout), 'Worker should never have booted after chrix-net bind failure')

    # D4: Live concrete non-loopback bind, interface isolation (127.0.0.1 unbound), payload, and live revoke!
    d4_log = work_dir / 'f21nl-boot.log'
    with boot_guest(rt, env, 'f21nl', d4_log, extra_start_args=['--allow-non-loopback-forward']):
        # Put & launch a clean multi-connection TCP server inside guest on 0.0.0.0:18090
        nl_srv_py = work_dir / 'nl_srv.py'
        nl_srv_py.write_text(
            "import os, socket, threading\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "s.bind(('0.0.0.0', 18090))\n"
            "s.listen(8)\n"
            "open('/tmp/nl_srv.ready', 'w').write(str(os.getpid()))\n"
            "def h(c):\n"
            "    try:\n"
            "        d = c.recv(64)\n"
            "        if d.startswith(b'PING:'):\n"
            "            c.sendall(b'PONG:' + d[5:])\n"
            "        elif d.startswith(b'HOLD'):\n"
            "            c.sendall(b'HELD\\n')\n"
            "            while c.recv(64):\n"
            "                pass\n"
            "    finally:\n"
            "        c.close()\n"
            "while True:\n"
            "    c, _ = s.accept()\n"
            "    threading.Thread(target=h, args=(c,), daemon=True).start()\n",
            encoding='utf-8',
        )
        run_cli(rt, env, 'put', 'f21nl', str(nl_srv_py), '/tmp/nl_srv.py')
        # Keep guest server alive in a dedicated exec thread so it cannot be reaped by exec exit
        srv_thread = threading.Thread(
            target=lambda: run_cli(rt, env, 'exec', 'f21nl', 'python3 /tmp/nl_srv.py', '--timeout', '45', timeout=55, check=False),
            daemon=True,
        )
        srv_thread.start()
        for _ in range(80):
            chk = run_cli(rt, env, 'exec', 'f21nl', 'test -f /tmp/nl_srv.ready && printf READY', '--timeout', '5', timeout=15, check=False)
            if chk.returncode == 0 and chk.stdout == b'READY':
                break
            time.sleep(0.1)
        else:
            raise AssertionError('guest /tmp/nl_srv.py did not become ready')

        # 1. Interface isolation: 127.0.0.1:<lan_port> MUST NOT be bound (proves NOT wildcard 0.0.0.0!)
        loopback_bindable = False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_lo:
                probe_lo.bind(('127.0.0.1', lan_port))
                loopback_bindable = True
        except OSError:
            loopback_bindable = False
        need(loopback_bindable, f'127.0.0.1:{lan_port} was unexpectedly bound — listener must bind ONLY {lan_ip}, not 0.0.0.0!')

        # 2. Concrete non-loopback connection succeeds with exact payload round-trip
        with socket.create_connection((lan_ip, lan_port), timeout=10) as c:
            c.sendall(b'PING:F21-NONLOOPBACK-OK\n')
            got = c.recv(128)
            need(got == b'PONG:F21-NONLOOPBACK-OK\n', f'unexpected non-loopback echo: {got!r}')

        # 3. Hold an active inbound non-loopback connection, then live revoke network!
        held = socket.create_connection((lan_ip, lan_port), timeout=10)
        held.settimeout(5.0)
        try:
            held.sendall(b'HOLD\n')
            need(held.recv(32) == b'HELD\n', 'failed to establish held non-loopback inbound connection')

            t_rev = time.monotonic()
            run_cli(rt, env, 'revoke', 'f21nl', 'network', timeout=15)
            revoke_ms = round((time.monotonic() - t_rev) * 1000.0, 2)
            need(revoke_ms < 5000.0, f'revoke took too long: {revoke_ms} ms')

            # Active inbound connection must sever promptly
            t_sev = time.monotonic()
            severed = False
            try:
                tail = held.recv(64)
                if tail == b'':
                    severed = True
            except OSError:
                severed = True
            sever_ms = round((time.monotonic() - t_sev) * 1000.0, 2)
            need(severed, 'active non-loopback inbound connection survived revoke!')
        finally:
            held.close()

        # 4. Listener socket on <lan_ip>:<lan_port> must be completely closed and re-bindable by host!
        post_conn_refused = False
        try:
            with socket.create_connection((lan_ip, lan_port), timeout=2):
                pass
        except OSError:
            post_conn_refused = True
        need(post_conn_refused, f'post-revoke connect to {lan_ip}:{lan_port} unexpectedly succeeded!')

        rebind_ok = False
        for _ in range(20):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_rebind:
                    probe_rebind.bind((lan_ip, lan_port))
                    rebind_ok = True
                    break
            except OSError:
                time.sleep(0.1)
        need(rebind_ok, f'host listener socket on {lan_ip}:{lan_port} was NOT released after revoke!')

        # Guest must still respond cleanly to exec after revoke
        r_alive = run_cli(rt, env, 'exec', 'f21nl', 'kill $(cat /tmp/nl_srv.ready) 2>/dev/null || true; printf ALIVE_AFTER_REVOKE', '--timeout', '10')
        need(r_alive.stdout == b'ALIVE_AFTER_REVOKE', 'guest unresponsive after network revoke')
        srv_thread.join(timeout=5)

    log_txt = d4_log.read_text(encoding='utf-8', errors='replace')
    need('exit=0' in log_txt, f'broker did not exit=0:\n{log_txt[-600:]}')
    listed = {x['Name']: x for x in json.loads(run_cli(rt, env, 'list').stdout)}
    need(listed['f21nl']['state'] == 'stopped', f'f21nl not stopped: {listed["f21nl"]}')

    return {
        'disallowedForwardsRejected': len(bad_forwards),
        'testedNonLoopbackIp': lan_ip,
        'testedHostPort': lan_port,
        'unoptedStartDenied': True,
        'nonLocalBindFailedBeforeWorkerMs': badip_ms,
        'loopbackUnboundIsolationVerified': loopback_bindable,
        'nonLoopbackRoundTripOk': True,
        'revokeCliMs': revoke_ms,
        'activeInboundSeverMs': sever_ms,
        'postRevokeRefusedAndSocketReleased': True,
        'finalState': 'stopped',
    }


def run_suites_abc(rt: Path, assets: Path, work_dir: Path) -> dict:
    pki = generate_pki(work_dir / 'pki')
    origin_stats = {'accepts': 0, 'requests': 0, 'paths': [], 'leaked_auth': [], 'sse_disconnects': 0}
    untrusted_stats = {'accepts': 0, 'requests': 0, 'paths': [], 'leaked_auth': [], 'sse_disconnects': 0}
    wrong_stats = {'accepts': 0, 'requests': 0, 'paths': [], 'leaked_auth': [], 'sse_disconnects': 0}
    sni_seen: list[str | None] = []

    home = work_dir / 'home-abc'
    home.mkdir(parents=True, exist_ok=True)
    env = make_env(rt, assets, home)
    run_cli(rt, env, 'create', 'f21net', 'trusted', '--arch', 'amd64')

    with ExitStack() as stack:
        origin_port = stack.enter_context(start_tls_server(pki['server_cert'], pki['server_key'], origin_stats, sni_seen))
        untrusted_port = stack.enter_context(start_tls_server(pki['untrusted_cert'], pki['untrusted_key'], untrusted_stats))
        wrong_port = stack.enter_context(start_tls_server(pki['wrong_cert'], pki['wrong_key'], wrong_stats))

        allowed_targets = {
            f'{ORIGIN_DNS}:{origin_port}': ('127.0.0.1', origin_port),
            f'host.chrix.internal:{origin_port}': ('127.0.0.1', origin_port),
            f'{ORIGIN_DNS}:{untrusted_port}': ('127.0.0.1', untrusted_port),
            f'{ORIGIN_DNS}:{wrong_port}': ('127.0.0.1', wrong_port),
        }
        # Note: HOST_GATEWAY_IP:origin_port is intentionally NOT in allowed_targets to test 403 policy denial!

        proxy_a = ProxyFixture('A', allowed_targets, require_auth=(CORP_USER, CORP_PASS))
        proxy_a_port = proxy_a.start()
        stack.callback(proxy_a.stop)

        proxy_b = ProxyFixture('B', allowed_targets, require_auth=(CORP_USER, CORP_PASS))
        proxy_b_port = proxy_b.start()
        stack.callback(proxy_b.stop)

        # Unauthenticated proxy solely for B1 positive wpad.dat test (chrix-host-proxy.py intentionally sends no auth)
        proxy_open = ProxyFixture('OPEN', allowed_targets, require_auth=None)
        proxy_open_port = proxy_open.start()
        stack.callback(proxy_open.stop)

        blackhole = BlackholeServer()
        blackhole_port = blackhole.start()
        stack.callback(blackhole.stop)

        refused_port = reserve_free_port('127.0.0.1')

        pac_routes = {
            '/direct.pac': (200, 'function FindProxyForURL(u,h){ return "DIRECT"; }', 0.0),
            '/wpad.dat': (200, f'function FindProxyForURL(u,h){{ return "PROXY 127.0.0.1:{proxy_open_port}"; }}', 0.0),
            '/auth-proxy.pac': (200, f'function FindProxyForURL(u,h){{ return "PROXY 127.0.0.1:{proxy_a_port}"; }}', 0.0),
            '/404.pac': (404, 'not found', 0.0),
            '/500.pac': (500, 'internal error', 0.0),
            '/slow.pac': (200, 'function FindProxyForURL(u,h){ return "DIRECT"; }', 9.0),
            '/empty-body.pac': (200, '', 0.0),
            '/syntax-err.pac': (200, 'function FindProxyForURL(u,h){ return (((; }', 0.0),
            '/throw-err.pac': (200, 'function FindProxyForURL(u,h){ throw new Error("pac boom"); }', 0.0),
            '/wrong-fn.pac': (200, 'function WrongName(u,h){ return "DIRECT"; }', 0.0),
            '/socks5.pac': (200, 'function FindProxyForURL(u,h){ return "SOCKS5 127.0.0.1:1080"; }', 0.0),
            '/socks4.pac': (200, 'function FindProxyForURL(u,h){ return "SOCKS 127.0.0.1:1080"; }', 0.0),
            '/https-proxy.pac': (200, 'function FindProxyForURL(u,h){ return "HTTPS 127.0.0.1:8443"; }', 0.0),
            '/null-ret.pac': (200, 'function FindProxyForURL(u,h){ return null; }', 0.0),
            '/undef-ret.pac': (200, 'function FindProxyForURL(u,h){ }', 0.0),
            '/bogus-ret.pac': (200, 'function FindProxyForURL(u,h){ return "BOGUS 1.2.3.4:80"; }', 0.0),
            '/proxy-direct.pac': (200, f'function FindProxyForURL(u,h){{ return "PROXY 127.0.0.1:{proxy_open_port}; DIRECT"; }}', 0.0),
            '/two-proxies.pac': (200, f'function FindProxyForURL(u,h){{ return "PROXY 127.0.0.1:{proxy_open_port}; PROXY 127.0.0.1:{proxy_b_port}"; }}', 0.0),
        }
        pac_port = stack.enter_context(start_pac_server(pac_routes))

        boot_log = work_dir / 'f21net-boot.log'
        with boot_guest(rt, env, 'f21net', boot_log):
            run_cli(rt, env, 'put', 'f21net', str(pki['ca']), '/tmp/f21-ca.pem')

            def gexec(cmd: str, timeout: int = 30, check: bool = True) -> subprocess.CompletedProcess:
                return run_cli(rt, env, 'exec', 'f21net', cmd, '--timeout', str(timeout), timeout=timeout + 20, check=check)

            # ==================== SUITE A: Authenticated Enterprise HTTP Proxy ====================
            # A1: Valid Basic auth over HTTPS CONNECT + plain HTTP GET
            auth_proxy_url = f'http://{CORP_USER}:{CORP_PASS}@host.chrix.internal:{proxy_a_port}'
            r_a1_https = gexec(
                f'HTTPS_PROXY={auth_proxy_url} curl -fsS --cacert /tmp/f21-ca.pem --max-time 15 '
                f'https://{ORIGIN_DNS}:{origin_port}/health'
            )
            a1_json = json.loads(r_a1_https.stdout.decode('utf-8'))
            need(a1_json['ok'] is True and a1_json['path'] == '/health', f'A1 HTTPS health mismatch: {a1_json}')
            need(sni_seen and sni_seen[-1] == ORIGIN_DNS, f'A1 SNI mismatch: {sni_seen}')
            need(not origin_stats['leaked_auth'], f'Proxy-Authorization leaked to TLS origin: {origin_stats["leaked_auth"]}')

            r_a1_http = gexec(
                f'http_proxy={auth_proxy_url} curl -fsS --max-time 15 http://example.invalid/plain-auth'
            )
            a1_http_json = json.loads(r_a1_http.stdout.decode('utf-8'))
            need(a1_http_json['proxy'] == 'A' and a1_http_json['target'] == 'http://example.invalid/plain-auth',
                 f'A1 plain HTTP auth mismatch: {a1_http_json}')

            # A2: Missing credentials -> 407 fail-closed, ZERO origin TCP accepts, ZERO automatic credentials
            acc_before = origin_stats['accepts']
            r_a2_curl = gexec(
                f'HTTPS_PROXY=http://host.chrix.internal:{proxy_a_port} curl -sS --cacert /tmp/f21-ca.pem --max-time 10 '
                f'https://{ORIGIN_DNS}:{origin_port}/no-auth',
                check=False,
            )
            need(r_a2_curl.returncode != 0 and b'407' in (r_a2_curl.stdout + r_a2_curl.stderr),
                 f'A2 curl missing creds should fail 407: rc={r_a2_curl.returncode} out={r_a2_curl.stdout!r}')
            need(origin_stats['accepts'] == acc_before, 'A2 missing creds leaked TCP connect to origin!')

            # Also test chrix-host-proxy.py against auth-requiring proxy via PAC -> MUST NOT auto-authenticate!
            hdr_len_before = len(proxy_a.auth_headers_seen)
            r_a2_tool = subprocess.run(
                [sys.executable, str(PROXY_TOOL), 'get', f'https://{ORIGIN_DNS}:{origin_port}/tool-no-auth',
                 '--environment', 'f21net', '--bin', str(rt),
                 '--pac', f'http://127.0.0.1:{pac_port}/auth-proxy.pac',
                 '--guest-ca-file', '/tmp/f21-ca.pem'],
                env=env, capture_output=True, timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
            )
            need(r_a2_tool.returncode != 0 and b'407' in (r_a2_tool.stdout + r_a2_tool.stderr),
                 f'A2 chrix-host-proxy should fail 407: rc={r_a2_tool.returncode} out={r_a2_tool.stdout!r} err={r_a2_tool.stderr!r}')
            need(origin_stats['accepts'] == acc_before, 'A2 chrix-host-proxy leaked TCP connect to origin!')
            need(proxy_a.auth_headers_seen[hdr_len_before:] == [None],
                 f'chrix-host-proxy sent unexpected Proxy-Authorization: {proxy_a.auth_headers_seen[hdr_len_before:]}')

            # A3: Wrong credentials -> 407 fail-closed (both HTTPS CONNECT and plain HTTP), ZERO origin accepts
            bad_auth_url = f'http://{CORP_USER}:WRONG-PASS@host.chrix.internal:{proxy_a_port}'
            r_a3_https = gexec(
                f'HTTPS_PROXY={bad_auth_url} curl -sS --cacert /tmp/f21-ca.pem --max-time 10 '
                f'https://{ORIGIN_DNS}:{origin_port}/wrong-auth',
                check=False,
            )
            need(r_a3_https.returncode != 0 and b'407' in (r_a3_https.stdout + r_a3_https.stderr),
                 f'A3 wrong creds HTTPS should fail 407: rc={r_a3_https.returncode} out={r_a3_https.stdout!r}')
            need(origin_stats['accepts'] == acc_before, 'A3 wrong creds leaked TCP connect to origin!')

            r_a3_http = gexec(
                f'http_proxy={bad_auth_url} curl -sS -o /dev/null -w "%{{http_code}}" --max-time 10 http://example.invalid/wrong-plain',
                check=False,
            )
            need(r_a3_http.stdout.strip() == b'407', f'A3 wrong creds plain HTTP expected 407, got {r_a3_http.stdout!r}')

            # A4: End-to-end TLS verification through authenticated CONNECT tunnel
            # A4a: Untrusted CA behind authenticated tunnel -> tunnel connects, TLS fails BEFORE HTTP GET
            r_a4_ca = gexec(
                f'HTTPS_PROXY={auth_proxy_url} curl -sS --cacert /tmp/f21-ca.pem --max-time 10 '
                f'https://{ORIGIN_DNS}:{untrusted_port}/must-not-get',
                check=False,
            )
            need(r_a4_ca.returncode == 60, f'A4 untrusted CA expected curl rc=60, got {r_a4_ca.returncode} {r_a4_ca.stdout!r}')
            need(untrusted_stats['accepts'] == 1 and untrusted_stats['requests'] == 0,
                 f'A4 untrusted CA stats mismatch: {untrusted_stats}')

            # A4b: Trusted CA + wrong SAN hostname behind authenticated tunnel -> rejected BEFORE HTTP GET
            r_a4_san = gexec(
                f'HTTPS_PROXY={auth_proxy_url} curl -sS --cacert /tmp/f21-ca.pem --max-time 10 '
                f'https://{ORIGIN_DNS}:{wrong_port}/must-not-get',
                check=False,
            )
            need(r_a4_san.returncode == 60, f'A4 wrong SAN expected curl rc=60, got {r_a4_san.returncode} {r_a4_san.stdout!r}')
            need(wrong_stats['accepts'] == 1 and wrong_stats['requests'] == 0,
                 f'A4 wrong SAN stats mismatch: {wrong_stats}')

            # A5: Authenticated proxy policy 403 -> ZERO new TCP accepts at reachable origin
            acc_a5 = origin_stats['accepts']
            r_a5 = gexec(
                f'HTTPS_PROXY={auth_proxy_url} curl -sS --cacert /tmp/f21-ca.pem --max-time 10 '
                f'https://{HOST_GATEWAY_IP}:{origin_port}/policy-denied',
                check=False,
            )
            need(r_a5.returncode != 0 and b'403' in (r_a5.stdout + r_a5.stderr),
                 f'A5 proxy 403 expected failure: rc={r_a5.returncode} out={r_a5.stdout!r}')
            need(origin_stats['accepts'] == acc_a5 and proxy_a.connect_denied >= 1,
                 f'A5 proxy 403 leaked origin connect! accepts={origin_stats["accepts"]} vs {acc_a5}')

            suite_a = {
                'validBasicAuthHttpsAndHttpOk': True,
                'leakedProxyAuthToOrigin': len(origin_stats['leaked_auth']),
                'missingCreds407ZeroOriginAccepts': True,
                'hostProxyToolNoAutoAuth407': True,
                'wrongCreds407ZeroOriginAccepts': True,
                'authTunnelUntrustedCaBlockedBeforeGet': True,
                'authTunnelWrongSanBlockedBeforeGet': True,
                'authTunnelPolicy403ZeroOriginAccepts': True,
                'proxyAAuthCounts': {
                    'ok': proxy_a.auth_ok,
                    'missing': proxy_a.auth_missing,
                    'wrong': proxy_a.auth_wrong,
                    'denied403': proxy_a.connect_denied,
                },
            }
            print('[PASS] Suite A (Enterprise Auth Proxy): Basic auth, 407 fail-closed, 0 auto-creds, 0 origin leaks, TLS CA/SAN through CONNECT, 403 fail-closed', flush=True)

            # ==================== SUITE B: WPAD / PAC Fail-Closed Rejection ====================
            def run_host_proxy_get(target_url: str, pac_url: str) -> subprocess.CompletedProcess:
                return subprocess.run(
                    [sys.executable, str(PROXY_TOOL), 'get', target_url,
                     '--environment', 'f21net', '--bin', str(rt),
                     '--pac', pac_url, '--guest-ca-file', '/tmp/f21-ca.pem'],
                    env=env, capture_output=True, timeout=30,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
                )

            # B1: Valid DIRECT and valid single-proxy wpad.dat succeed
            r_b1_dir = run_host_proxy_get(f'https://{HOST_GATEWAY_IP}:{origin_port}/pac-direct', f'http://127.0.0.1:{pac_port}/direct.pac')
            need(r_b1_dir.returncode == 0 and r_b1_dir.stdout == b'F21-ORIGIN-OK', f'B1 direct.pac failed: {r_b1_dir.returncode} {r_b1_dir.stderr!r}')
            r_b1_wpad = run_host_proxy_get(f'https://{ORIGIN_DNS}:{origin_port}/wpad-ok', f'http://127.0.0.1:{pac_port}/wpad.dat')
            need(r_b1_wpad.returncode == 0 and r_b1_wpad.stdout == b'F21-ORIGIN-OK', f'B1 wpad.dat failed: {r_b1_wpad.returncode} {r_b1_wpad.stderr!r}')
            need(proxy_open.tunnels == [f'{ORIGIN_DNS}:{origin_port}'], f'B1 wpad.dat did not traverse open proxy: {proxy_open.tunnels}')

            # B2: ALL 16 failing/malformed/hostile PAC/WPAD URLs MUST fail closed with ZERO origin TCP accepts!
            # Target is REACHABLE DIRECTLY (https://192.168.127.254:<origin>), so ANY silent direct fallback
            # would immediately increment origin_stats['accepts']!
            fail_pac_cases = [
                ('http_404', f'http://127.0.0.1:{pac_port}/404.pac'),
                ('http_500', f'http://127.0.0.1:{pac_port}/500.pac'),
                ('port_refused', f'http://127.0.0.1:{refused_port}/wpad.dat'),
                ('fetch_timeout', f'http://127.0.0.1:{pac_port}/slow.pac'),
                ('empty_body', f'http://127.0.0.1:{pac_port}/empty-body.pac'),
                ('js_syntax_error', f'http://127.0.0.1:{pac_port}/syntax-err.pac'),
                ('js_runtime_throw', f'http://127.0.0.1:{pac_port}/throw-err.pac'),
                ('missing_function', f'http://127.0.0.1:{pac_port}/wrong-fn.pac'),
                ('socks5_unsupported', f'http://127.0.0.1:{pac_port}/socks5.pac'),
                ('socks4_unsupported', f'http://127.0.0.1:{pac_port}/socks4.pac'),
                ('https_proxy_unsupported', f'http://127.0.0.1:{pac_port}/https-proxy.pac'),
                ('null_return', f'http://127.0.0.1:{pac_port}/null-ret.pac'),
                ('undefined_return', f'http://127.0.0.1:{pac_port}/undef-ret.pac'),
                ('garbage_return', f'http://127.0.0.1:{pac_port}/bogus-ret.pac'),
                ('proxy_then_direct_chain', f'http://127.0.0.1:{pac_port}/proxy-direct.pac'),
                ('multi_proxy_list', f'http://127.0.0.1:{pac_port}/two-proxies.pac'),
            ]
            acc_b2_start = origin_stats['accepts']
            b2_details = {}
            for label, pac_url in fail_pac_cases:
                r_fail = run_host_proxy_get(f'https://{HOST_GATEWAY_IP}:{origin_port}/fail-{label}', pac_url)
                need(r_fail.returncode != 0, f'B2 case {label} unexpectedly succeeded! out={r_fail.stdout!r}')
                need(origin_stats['accepts'] == acc_b2_start,
                     f'B2 case {label} SILENTLY FELL BACK TO DIRECT! origin accepts jumped {acc_b2_start} -> {origin_stats["accepts"]}')
                b2_details[label] = (r_fail.stderr or r_fail.stdout).decode('utf-8', 'replace').strip()[:120]

            suite_b = {
                'validDirectAndWpadOk': True,
                'failClosedCasesPassed': len(fail_pac_cases),
                'zeroOriginAcceptsAcrossAllFailures': origin_stats['accepts'] == acc_b2_start,
                'caseErrors': b2_details,
            }
            print(f'[PASS] Suite B (WPAD/PAC Fail-Closed): valid direct + wpad.dat OK; {len(fail_pac_cases)}/{len(fail_pac_cases)} malformed/failing PAC cases rejected with 0 direct fallbacks', flush=True)

            # ==================== SUITE C: Simulated Upstream Outage / Switch & Resource Reclamation ====================
            # C1: Mid-stream upstream RST during HTTPS SSE through Proxy A
            c1_done = {}

            def run_c1_guest():
                cmd = (
                    f"HTTPS_PROXY={auth_proxy_url} python3 -c \""
                    "import http.client, ssl, time, base64\n"
                    f"ctx=ssl.create_default_context(cafile='/tmp/f21-ca.pem')\n"
                    f"c=http.client.HTTPSConnection('host.chrix.internal', {proxy_a_port}, timeout=8, context=ctx)\n"
                    f"auth='Basic '+base64.b64encode(b'{CORP_USER}:{CORP_PASS}').decode()\n"
                    f"c.set_tunnel('{ORIGIN_DNS}', {origin_port}, headers={{'Proxy-Authorization': auth}})\n"
                    f"c.request('GET', '/sse?count=60&interval_ms=80', headers={{'Host': '{ORIGIN_DNS}:{origin_port}'}})\n"
                    "r=c.getresponse(); seen=0; t_drop=None\n"
                    "try:\n"
                    "  while True:\n"
                    "    line=r.readline()\n"
                    "    if not line:\n"
                    "      t_drop='EOF'; break\n"
                    "    if line.startswith(b'id:'):\n"
                    "      seen+=1\n"
                    "      if seen==3: open('/tmp/c1_seen3','w').write('ok')\n"
                    "except Exception as e:\n"
                    "  t_drop=type(e).__name__\n"
                    "finally:\n"
                    "  c.close()\n"
                    "print(f'C1_RESULT:{seen}:{t_drop}')\""
                )
                c1_done['r'] = gexec(cmd, timeout=25, check=False)

            t_c1 = threading.Thread(target=run_c1_guest, daemon=True)
            t_c1.start()
            # Wait until guest received frame 3, then force-RST Proxy A's active tunnel!
            for _ in range(80):
                chk = gexec('test -f /tmp/c1_seen3 && printf YES', timeout=5, check=False)
                if chk.returncode == 0 and chk.stdout == b'YES':
                    break
                time.sleep(0.1)
            t_rst = time.monotonic()
            rst_count = proxy_a.reset_active_tunnels()
            t_c1.join(timeout=15)
            c1_detect_ms = round((time.monotonic() - t_rst) * 1000.0, 2)
            need(rst_count >= 1 and 'r' in c1_done and b'C1_RESULT:' in c1_done['r'].stdout,
                 f'C1 mid-stream RST failed: rst_count={rst_count} out={c1_done.get("r")}')
            c1_tag = c1_done['r'].stdout.decode('utf-8', 'replace').strip().splitlines()[-1]
            need(c1_detect_ms < 5000.0, f'C1 RST detection took too long: {c1_detect_ms} ms')

            # C2: Refused + blackholed dial burst -> verify TCPMaxInFlight does NOT exhaust or wedge chrix-net!
            c2_cmd = (
                "python3 -c \""
                "import concurrent.futures, socket\n"
                f"def dial(port, t):\n"
                "  try:\n"
                "    s=socket.create_connection(('192.168.127.254', port), timeout=t)\n"
                "    s.settimeout(t)\n"
                "    try: s.recv(16)\n"
                "    except Exception: pass\n"
                "    s.close(); return 'ok'\n"
                "  except Exception as e:\n"
                "    return type(e).__name__\n"
                "with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:\n"
                f"  futs=[ex.submit(dial, {refused_port}, 1.5) for _ in range(24)] + [ex.submit(dial, {blackhole_port}, 0.6) for _ in range(6)]\n"
                "  res=[f.result() for f in futs]\n"
                "print('C2_DONE:' + str(len(res)))\""
            )
            r_c2 = gexec(c2_cmd, timeout=25)
            need(b'C2_DONE:30' in r_c2.stdout, f'C2 dial burst failed: {r_c2.stdout!r}')

            # C3: Simulated gateway/proxy switch A -> Outage -> B (zero VM reboot!)
            acc_before_outage = origin_stats['accepts']
            proxy_a.stop()
            # Proxy A is now down -> MUST fail closed with ZERO direct hits to origin
            r_c3_down = gexec(
                f'HTTPS_PROXY={auth_proxy_url} curl -sS --cacert /tmp/f21-ca.pem --max-time 6 '
                f'https://{ORIGIN_DNS}:{origin_port}/during-outage',
                check=False,
            )
            need(r_c3_down.returncode != 0, 'C3 dead Proxy A unexpectedly succeeded!')
            need(origin_stats['accepts'] == acc_before_outage, 'C3 dead Proxy A silently fell back to direct!')

            # Switch to Proxy B -> HTTP GET + 1 MiB HTTPS blob SHA-256 + 12-frame SSE all pass cleanly!
            proxy_b_url = f'http://{CORP_USER}:{CORP_PASS}@host.chrix.internal:{proxy_b_port}'
            r_c3_http = gexec(f'http_proxy={proxy_b_url} curl -fsS --max-time 10 http://example.invalid/after-switch')
            need(json.loads(r_c3_http.stdout.decode('utf-8'))['proxy'] == 'B', 'C3 Proxy B HTTP switch failed')

            want_blob_sha = hashlib.sha256(bytes((i * 131 + 19) & 0xff for i in range(1024 * 1024))).hexdigest()
            r_c3_blob = gexec(
                f'HTTPS_PROXY={proxy_b_url} curl -fsS --cacert /tmp/f21-ca.pem --max-time 20 '
                f'https://{ORIGIN_DNS}:{origin_port}/blob | sha256sum'
            )
            got_blob_sha = r_c3_blob.stdout.decode('utf-8').strip().split()[0]
            need(got_blob_sha == want_blob_sha, f'C3 1 MiB blob SHA mismatch: {got_blob_sha} != {want_blob_sha}')

            r_c3_sse = gexec(
                f'HTTPS_PROXY={proxy_b_url} curl -fsSN --cacert /tmp/f21-ca.pem --max-time 15 '
                f'https://{ORIGIN_DNS}:{origin_port}/sse?count=12&interval_ms=30'
            )
            need(b'data: [DONE]' in r_c3_sse.stdout and b'data: seq-11' in r_c3_sse.stdout,
                 f'C3 Proxy B SSE incomplete: {r_c3_sse.stdout[-200:]!r}')

            # C4: Live `revoke network` under active Proxy B stream -> immediate upstream disconnect & post-revoke fail-closed
            c4_proc_res = {}

            def run_c4_stream():
                cmd = (
                    f'HTTPS_PROXY={proxy_b_url} curl -sSN --cacert /tmp/f21-ca.pem --max-time 15 '
                    f'https://{ORIGIN_DNS}:{origin_port}/sse?count=200&interval_ms=80'
                )
                c4_proc_res['r'] = gexec(cmd, timeout=20, check=False)

            t_c4 = threading.Thread(target=run_c4_stream, daemon=True)
            t_c4.start()
            # Wait until Proxy B has an active tunnel
            for _ in range(50):
                with proxy_b.lock:
                    if proxy_b.active_sockets:
                        break
                time.sleep(0.1)
            disc_before = proxy_b.tunnel_disconnects
            t_rev = time.monotonic()
            run_cli(rt, env, 'revoke', 'f21net', 'network', timeout=15)
            c4_revoke_ms = round((time.monotonic() - t_rev) * 1000.0, 2)
            # Wait for Proxy B to observe tunnel disconnect
            for _ in range(50):
                if proxy_b.tunnel_disconnects > disc_before:
                    break
                time.sleep(0.05)
            c4_disc_ms = round((time.monotonic() - t_rev) * 1000.0, 2)
            need(proxy_b.tunnel_disconnects > disc_before, 'Proxy B did not detect disconnect after revoke!')
            t_c4.join(timeout=20)

            # Post-revoke outbound request MUST fail closed
            r_c4_after = gexec(
                f'HTTPS_PROXY={proxy_b_url} curl -sS --cacert /tmp/f21-ca.pem --max-time 3 '
                f'https://{ORIGIN_DNS}:{origin_port}/after-revoke',
                check=False,
            )
            need(r_c4_after.returncode != 0, 'post-revoke outbound request unexpectedly succeeded!')
            r_c4_alive = gexec('printf STILL_OK', timeout=10)
            need(r_c4_alive.stdout == b'STILL_OK', 'guest not alive after network revoke')

            suite_c = {
                'c1MidStreamRstTag': c1_tag,
                'c1RstDetectMs': c1_detect_ms,
                'c2Burst30FailedAndBlackholedRecovered': True,
                'c2BlackholeAccepted': blackhole.accepted,
                'c3OutageFailClosedZeroDirectHits': True,
                'c3SwitchToProxyB1MiBSha256Match': True,
                'c3SwitchToProxyBSseOk': True,
                'c4RevokeCliMs': c4_revoke_ms,
                'c4UpstreamDisconnectMs': c4_disc_ms,
                'c4PostRevokeDenied': True,
            }
            print(f'[PASS] Suite C (Upstream Outage/Switch & Recovery): mid-stream RST ({c1_detect_ms} ms), 30-dial burst recovery, Proxy A->Outage->B 1MiB+SSE, live revoke ({c4_revoke_ms} ms / disconnect {c4_disc_ms} ms)', flush=True)

        log_txt = boot_log.read_text(encoding='utf-8', errors='replace')
        need('exit=0' in log_txt, f'f21net broker did not exit=0:\n{log_txt[-600:]}')
        listed = {x['Name']: x for x in json.loads(run_cli(rt, env, 'list').stdout)}
        need(listed['f21net']['state'] == 'stopped', f'f21net not stopped: {listed["f21net"]}')
        suite_c['finalState'] = 'stopped'

    return {'suiteA': suite_a, 'suiteB': suite_b, 'suiteC': suite_c}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--runtime', type=Path, default=ROOT / '.work/f21-rt')
    ap.add_argument('--assets', type=Path, default=ROOT / '.work/f12-assets/manifest.json')
    ap.add_argument('--work', type=Path, default=ROOT / '.work/f21-work')
    a = ap.parse_args()

    rt = a.runtime.resolve()
    assets = a.assets.resolve()
    work = a.work.resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)

    b3 = run_suite_b3_host_proxy_unit_checks(rt, assets, work)
    print('[PASS] Suite B3 (WPAD/Static/Terminal Policy Unit Checks): implicit WPAD refused, static bypass refused, multi-proxy/cred URL refused, terminal.ps1 hardened', flush=True)

    abc = run_suites_abc(rt, assets, work)
    abc['suiteB']['unitPolicyChecks'] = b3

    suite_d = run_suite_d_non_loopback_inbound(rt, assets, work)
    print(f'[PASS] Suite D (Non-Loopback Inbound Boundary): {suite_d["disallowedForwardsRejected"]} wildcard/bcast/mcast rejected across CLI+Go, unopted start denied, 192.0.2.1 bind failed closed ({suite_d["nonLocalBindFailedBeforeWorkerMs"]} ms), concrete {suite_d["testedNonLoopbackIp"]}:{suite_d["testedHostPort"]} isolated+echoed+revoked ({suite_d["revokeCliMs"]} ms)', flush=True)

    report = {
        'passed': True,
        'suiteA_authProxy': abc['suiteA'],
        'suiteB_wpadPacFailClosed': abc['suiteB'],
        'suiteC_upstreamSwitchRecovery': abc['suiteC'],
        'suiteD_nonLoopbackInbound': suite_d,
    }
    (work / 'f21-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2), flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
