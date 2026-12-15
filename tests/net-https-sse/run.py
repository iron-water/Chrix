#!/usr/bin/env python3
"""F0.3 Automated Verification: Chrix --net-fast Outbound HTTPS/TLS + SSE + Proxy + Revoke.

Runs in a completely isolated CHRIX_HOME (never touches R:\\chrix-home\\chrix or any live Chrix instance).
Requires OpenSSL 3.x on host PATH. Zero third-party Python dependencies.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import http.client
import json
import os
import re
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
import uuid
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOST_GATEWAY_IP = "192.168.127.254"
HOST_DNS_NAME = "host.chrix.internal"
WRONG_DNS_NAME = "wrong-domain.invalid"


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def pct(samples: list[float], p: float) -> float:
    if not samples:
        return 0.0
    s = sorted(samples)
    idx = min(len(s) - 1, int(round((len(s) - 1) * p)))
    return round(s[idx], 3)


def generate_pki(pki_dir: Path) -> dict[str, Path]:
    """Generate throwaway current-time CA + server certs (no 1970 clock workaround)."""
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

    # Trusted fixture CA (standard current-time validity: now .. +2 days)
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-noenc",
        "-subj", "/CN=Chrix F0.3 Fixture CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
        "-days", "2",
        "-keyout", "ca.key", "-out", "ca.pem",
    )

    # Server cert signed by trusted CA with matching host.chrix.internal + gateway/loopback IP SANs
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-noenc",
        "-subj", f"/CN={HOST_DNS_NAME}",
        "-keyout", "server.key", "-out", "server.csr",
    )
    (pki_dir / "server.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "extendedKeyUsage=serverAuth\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        f"subjectAltName=DNS:{HOST_DNS_NAME},IP:{HOST_GATEWAY_IP},IP:127.0.0.1\n",
        encoding="ascii",
    )
    openssl(
        "x509", "-req", "-in", "server.csr",
        "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "1001",
        "-days", "2", "-extfile", "server.ext", "-out", "server.pem",
    )

    # Wrong-hostname cert signed by the SAME trusted CA (only SAN/CN differs)
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-noenc",
        "-subj", f"/CN={WRONG_DNS_NAME}",
        "-keyout", "wrong.key", "-out", "wrong.csr",
    )
    (pki_dir / "wrong.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "extendedKeyUsage=serverAuth\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        f"subjectAltName=DNS:{WRONG_DNS_NAME}\n",
        encoding="ascii",
    )
    openssl(
        "x509", "-req", "-in", "wrong.csr",
        "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "1002",
        "-days", "2", "-extfile", "wrong.ext", "-out", "wrong.pem",
    )

    # Untrusted CA + server cert with MATCHING hostname (only CA is untrusted)
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-noenc",
        "-subj", "/CN=Chrix F0.3 Untrusted CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
        "-days", "2",
        "-keyout", "untrusted_ca.key", "-out", "untrusted_ca.pem",
    )
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-noenc",
        "-subj", f"/CN={HOST_DNS_NAME}",
        "-keyout", "untrusted_server.key", "-out", "untrusted_server.csr",
    )
    openssl(
        "x509", "-req", "-in", "untrusted_server.csr",
        "-CA", "untrusted_ca.pem", "-CAkey", "untrusted_ca.key", "-set_serial", "2001",
        "-days", "2", "-extfile", "server.ext", "-out", "untrusted_server.pem",
    )

    return {
        "ca": pki_dir / "ca.pem",
        "server_cert": pki_dir / "server.pem",
        "server_key": pki_dir / "server.key",
        "wrong_cert": pki_dir / "wrong.pem",
        "wrong_key": pki_dir / "wrong.key",
        "untrusted_cert": pki_dir / "untrusted_server.pem",
        "untrusted_key": pki_dir / "untrusted_server.key",
    }


class TestServerState:
    def __init__(self, bulk_mb: int):
        self.lock = threading.Lock()
        self.bulk_chunk = (bytes(range(256)) * 1024)  # 256 KiB deterministic pattern
        self.bulk_mb = bulk_mb
        self.bulk_digests: dict[int, str] = {}
        self.get_bulk_digest(bulk_mb)
        self.get_bulk_digest(max(1, bulk_mb // 4))

        self.origin_accepts = 0
        self.origin_requests = 0
        self.sni_names: list[str | None] = []
        self.wrong_accepts = 0
        self.wrong_requests = 0
        self.untrusted_accepts = 0
        self.untrusted_requests = 0
        self.http_requests = 0
        self.proxy_connects: list[tuple[str, int]] = []
        self.proxy_http_urls: list[str] = []
        self.sse_streams: dict[str, dict] = {}
        self.active_sockets: list[socket.socket] = []

    def get_bulk_digest(self, mb: int) -> str:
        with self.lock:
            if mb in self.bulk_digests:
                return self.bulk_digests[mb]
        h = hashlib.sha256()
        total = mb * 1024 * 1024
        rem = total
        while rem > 0:
            n = min(len(self.bulk_chunk), rem)
            h.update(self.bulk_chunk[:n])
            rem -= n
        d = h.hexdigest()
        with self.lock:
            self.bulk_digests[mb] = d
        return d

    def note_stream(self, sid: str, **kw) -> None:
        with self.lock:
            entry = self.sse_streams.setdefault(sid, {})
            entry.update(kw)

    def get_stream(self, sid: str) -> dict:
        with self.lock:
            return dict(self.sse_streams.get(sid, {}))


class ManagedTLSServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler_cls, ssl_ctx: ssl.SSLContext, on_accept=None):
        self.ssl_ctx = ssl_ctx
        self.on_accept = on_accept
        super().__init__(addr, handler_cls)

    def get_request(self):
        sock, peer = super().get_request()
        if self.on_accept:
            self.on_accept(peer)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        sock.settimeout(90)
        return self.ssl_ctx.wrap_socket(sock, server_side=True), peer


class ManagedPlainServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def get_request(self):
        sock, peer = super().get_request()
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        sock.settimeout(90)
        return sock, peer


def make_origin_handler(state: TestServerState, is_tls: bool, counter_attr: str):
    class OriginHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass

        def _send_json(self, code: int, obj: dict):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

        def _start_sse(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()

        def _sse_write(self, data: bytes):
            if not data:
                return
            self.wfile.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
            self.wfile.flush()

        def _sse_end(self):
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()

        def do_GET(self):
            with state.lock:
                setattr(state, counter_attr, getattr(state, counter_attr) + 1)
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            path = parsed.path

            if path == "/health":
                self._send_json(200, {
                    "ok": True,
                    "tls": is_tls,
                    "host": self.headers.get("Host", ""),
                    "path": self.path,
                })
                return

            if path == "/bulk":
                mb = max(1, min(256, int(qs.get("mb", [str(state.bulk_mb)])[0])))
                total = mb * 1024 * 1024
                digest = state.get_bulk_digest(mb)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(total))
                self.send_header("X-Content-SHA256", digest)
                self.send_header("Connection", "close")
                self.end_headers()
                rem = total
                chunk = state.bulk_chunk
                clen = len(chunk)
                try:
                    while rem > 0:
                        n = clen if rem >= clen else rem
                        self.wfile.write(chunk if n == clen else chunk[:n])
                        rem -= n
                    self.wfile.flush()
                except (OSError, ssl.SSLError):
                    pass
                return

            if path == "/sse/stream":
                count = max(1, min(500, int(qs.get("count", ["40"])[0])))
                interval_ms = max(5, min(2000, int(qs.get("interval_ms", ["50"])[0])))
                pad_len = max(0, min(65536, int(qs.get("pad", ["128"])[0])))
                pad = "x" * pad_len
                self._start_sse()
                t0 = time.monotonic()
                try:
                    for i in range(count):
                        if i > 0:
                            target = t0 + (i * interval_ms) / 1000.0
                            dt = target - time.monotonic()
                            if dt > 0:
                                time.sleep(dt)
                        rel_ms = round((time.monotonic() - t0) * 1000.0, 3)
                        payload = json.dumps({"seq": i, "server_rel_ms": rel_ms, "pad": pad}, separators=(",", ":"))
                        frame = f"id: {i}\nevent: delta\ndata: {payload}\n\n".encode("utf-8")
                        self._sse_write(frame)
                    self._sse_write(b"event: done\ndata: [DONE]\n\n")
                    self._sse_end()
                except (OSError, ssl.SSLError):
                    pass
                return

            if path == "/sse/idle":
                sleep_s = max(1.0, min(120.0, float(qs.get("sleep_s", ["35"])[0])))
                self._start_sse()
                try:
                    t0 = time.monotonic()
                    self._sse_write(b'id: 0\nevent: phase\ndata: {"phase":"before_idle","server_rel_ms":0.0}\n\n')
                    time.sleep(sleep_s)
                    slept_ms = round((time.monotonic() - t0) * 1000.0, 3)
                    ev1 = json.dumps({"phase": "after_idle", "server_rel_ms": slept_ms}, separators=(",", ":"))
                    self._sse_write(f"id: 1\nevent: phase\ndata: {ev1}\n\n".encode("utf-8"))
                    time.sleep(0.05)
                    ev2 = json.dumps({"phase": "done", "server_rel_ms": round((time.monotonic() - t0) * 1000.0, 3)}, separators=(",", ":"))
                    self._sse_write(f"id: 2\nevent: done\ndata: {ev2}\n\n".encode("utf-8"))
                    self._sse_end()
                except (OSError, ssl.SSLError):
                    pass
                return

            if path == "/sse/drop-reconnect":
                mode = qs.get("mode", ["eof"])[0]
                split = max(1, int(qs.get("split", ["3"])[0]))
                total = max(split + 1, int(qs.get("total", ["6"])[0]))
                interval_ms = max(10, int(qs.get("interval_ms", ["40"])[0]))
                last_id_hdr = self.headers.get("Last-Event-ID", "").strip()
                last_id = int(last_id_hdr) if last_id_hdr.isdigit() else 0
                self._start_sse()
                try:
                    if last_id == 0:
                        for i in range(1, split + 1):
                            if i > 1:
                                time.sleep(interval_ms / 1000.0)
                            ev = json.dumps({"seq": i, "attempt": 1}, separators=(",", ":"))
                            self._sse_write(f"id: {i}\nevent: delta\ndata: {ev}\n\n".encode("utf-8"))
                        time.sleep(interval_ms / 1000.0)
                        if mode == "rst":
                            try:
                                self.connection.setsockopt(
                                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                                )
                            except OSError:
                                pass
                            self.connection.close()
                        else:
                            # Mid-stream server disconnect WITHOUT chunked 0-terminator or [DONE]
                            self.close_connection = True
                        return
                    else:
                        for i in range(last_id + 1, total + 1):
                            if i > last_id + 1:
                                time.sleep(interval_ms / 1000.0)
                            ev = json.dumps({"seq": i, "attempt": 2, "resumed_from": last_id}, separators=(",", ":"))
                            self._sse_write(f"id: {i}\nevent: delta\ndata: {ev}\n\n".encode("utf-8"))
                        self._sse_write(b"event: done\ndata: [DONE]\n\n")
                        self._sse_end()
                        return
                except (OSError, ssl.SSLError):
                    pass
                return

            if path == "/sse/continuous":
                sid = qs.get("sid", [uuid.uuid4().hex[:8]])[0]
                interval_ms = max(20, min(1000, int(qs.get("interval_ms", ["100"])[0])))
                max_events = max(10, min(5000, int(qs.get("max_events", ["600"])[0])))
                self._start_sse()
                t0 = time.monotonic()
                state.note_stream(
                    sid, connectedAt=t0, eventsSent=0, disconnectedAt=None, disconnectReason=None
                )
                try:
                    for i in range(max_events):
                        ev = json.dumps({"seq": i, "sid": sid, "server_rel_ms": round((time.monotonic() - t0) * 1000.0, 2)}, separators=(",", ":"))
                        self._sse_write(f"id: {i}\nevent: tick\ndata: {ev}\n\n".encode("utf-8"))
                        state.note_stream(sid, eventsSent=i + 1)
                        time.sleep(interval_ms / 1000.0)
                    self._sse_end()
                    state.note_stream(sid, disconnectedAt=time.monotonic(), disconnectReason="max_events")
                except (OSError, ssl.SSLError) as exc:
                    state.note_stream(
                        sid,
                        disconnectedAt=time.monotonic(),
                        disconnectReason=f"{type(exc).__name__}: {exc}",
                    )
                return

            self._send_json(404, {"error": "not found", "path": path})

    return OriginHandler


def make_proxy_handler(state: TestServerState, https_port: int, http_port: int):
    allowed_connect = {
        f"{HOST_DNS_NAME}:{https_port}",
        f"{HOST_GATEWAY_IP}:{https_port}",
        f"127.0.0.1:{https_port}",
    }
    allowed_http_hosts = {
        f"{HOST_DNS_NAME}:{http_port}",
        f"{HOST_GATEWAY_IP}:{http_port}",
        f"127.0.0.1:{http_port}",
    }

    class AllowlistedProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass

        def do_CONNECT(self):
            authority = self.path.strip()
            if authority not in allowed_connect:
                with state.lock:
                    state.proxy_connects.append((authority, 403))
                self.send_response(403, "Forbidden")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            with state.lock:
                state.proxy_connects.append((authority, 200))
            upstream = socket.create_connection(("127.0.0.1", https_port), timeout=15)
            try:
                upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                upstream.settimeout(None)
                self.connection.settimeout(None)
                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.wfile.flush()

                def pipe(src: socket.socket, dst: socket.socket):
                    try:
                        while True:
                            data = src.recv(65536)
                            if not data:
                                break
                            dst.sendall(data)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                t1 = threading.Thread(target=pipe, args=(self.connection, upstream), daemon=True)
                t2 = threading.Thread(target=pipe, args=(upstream, self.connection), daemon=True)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
            finally:
                try:
                    upstream.close()
                except OSError:
                    pass
                self.close_connection = True

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.scheme != "http" or parsed.netloc not in allowed_http_hosts:
                self.send_response(403, "Forbidden")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            with state.lock:
                state.proxy_http_urls.append(self.path)
            target_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=30)
            try:
                conn.request("GET", target_path or "/", headers={"Host": parsed.netloc})
                resp = conn.getresponse()
                body = resp.read()
                self.send_response(resp.status, resp.reason)
                self.send_header("Content-Type", resp.getheader("Content-Type", "application/octet-stream"))
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Via-Proxy", "f03-test-proxy")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
            finally:
                conn.close()

    return AllowlistedProxyHandler


def start_server(srv: ThreadingHTTPServer, stack: ExitStack) -> int:
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()
    def _stop():
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)
    stack.callback(_stop)
    return int(srv.server_port)


# Guest helper script uploaded to /tmp/f03_guest.py inside the Chrix guest (and reused in WSL2 for throughput parity).
GUEST_HELPER = r'''#!/usr/bin/env python3
import ctypes
import hashlib
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, int(round((len(s) - 1) * p)))
    return round(s[idx], 3)


def make_ssl_ctx(cafile=None):
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def open_https_socket(host, port, cafile, proxy=None, timeout=30.0, connect_host=None):
    ctx = make_ssl_ctx(cafile)
    if proxy:
        pu = urllib.parse.urlsplit(proxy)
        phost, pport = pu.hostname, pu.port or 8080
        raw = socket.create_connection((phost, pport), timeout=timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw.settimeout(timeout)
        req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode("ascii")
        raw.sendall(req)
        hdr = bytearray()
        while b"\r\n\r\n" not in hdr:
            b = raw.recv(4096)
            if not b:
                raw.close()
                raise RuntimeError("proxy closed during CONNECT")
            hdr += b
        status_line = bytes(hdr).split(b"\r\n", 1)[0].decode("latin1", "replace")
        parts = status_line.split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if code != 200:
            raw.close()
            raise RuntimeError(f"CONNECT failed: {status_line}")
        tls = ctx.wrap_socket(raw, server_hostname=host)
        return tls
    dial = connect_host or host
    raw = socket.create_connection((dial, port), timeout=timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    raw.settimeout(timeout)
    return ctx.wrap_socket(raw, server_hostname=host)


def read_http_headers(sock):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("EOF before response headers")
        buf += chunk
    head_bytes, rest = bytes(buf).split(b"\r\n\r\n", 1)
    lines = head_bytes.decode("latin1").split("\r\n")
    status_code = int(lines[0].split()[1])
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, rest


def iter_http_body(sock, initial_rest, chunked):
    if not chunked:
        if initial_rest:
            yield initial_rest
        while True:
            b = sock.recv(16384)
            if not b:
                return
            yield b
        return
    raw = bytearray(initial_rest)
    def need(n):
        while len(raw) < n:
            b = sock.recv(16384)
            if not b:
                raise EOFError("premature EOF in chunked stream")
            raw.extend(b)
    while True:
        while b"\r\n" not in raw:
            b = sock.recv(16384)
            if not b:
                raise EOFError("premature EOF before chunk size")
            raw.extend(b)
        idx = raw.index(b"\r\n")
        sz_line = bytes(raw[:idx]).split(b";", 1)[0].strip()
        del raw[:idx + 2]
        sz = int(sz_line, 16)
        if sz == 0:
            need(2)
            return
        need(sz + 2)
        data = bytes(raw[:sz])
        del raw[:sz + 2]
        yield data


def iter_sse_events(sock, initial_rest=b"", headers=None):
    chunked = bool(headers and "chunked" in headers.get("transfer-encoding", "").lower())
    buf = bytearray()
    for part in iter_http_body(sock, initial_rest, chunked):
        buf += part
        while b"\n\n" in buf:
            idx = buf.index(b"\n\n")
            raw_ev = bytes(buf[:idx])
            del buf[:idx + 2]
            t_recv = time.monotonic()
            ev_id = None
            ev_type = "message"
            data_lines = []
            for ln in raw_ev.decode("utf-8", "replace").split("\n"):
                ln = ln.rstrip("\r")
                if ln.startswith("id:"):
                    ev_id = ln[3:].strip()
                elif ln.startswith("event:"):
                    ev_type = ln[6:].strip()
                elif ln.startswith("data:"):
                    data_lines.append(ln[5:].lstrip())
            yield t_recv, ev_id, ev_type, "\n".join(data_lines)


def cmd_dns_tls(args):
    host = args["host"]
    port = args["httpsPort"]
    wrong_port = args["wrongPort"]
    untrusted_port = args["untrustedPort"]
    cafile = args["cafile"]
    offline = args.get("offline", False)

    out = {"clock": {}, "dns": {}, "localTls": {}, "externalTls": {}}

    # Clock & SYS_time check
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.time.restype = ctypes.c_long
    t_libc = libc.time(None)
    e_libc = ctypes.get_errno() if t_libc < 0 else 0
    out["clock"] = {
        "pythonTime": round(time.time(), 3),
        "libcTime": int(t_libc),
        "libcTimeErrno": int(e_libc),
        "sysTimeOk": t_libc > 1700000000,
    }

    # 1. Protected internal zone DNS + deterministic NXDOMAIN
    t0 = time.monotonic()
    ip_host = socket.gethostbyname(host)
    out["dns"]["internalHost"] = {"name": host, "ip": ip_host, "ms": round((time.monotonic() - t0) * 1000, 2), "ok": ip_host == "192.168.127.254"}

    t0 = time.monotonic()
    try:
        r = socket.getaddrinfo("nonexistent.chrix.internal", 443, socket.AF_INET)
        out["dns"]["internalNxdomain"] = {"ok": False, "unexpected": str(r)}
    except socket.gaierror as exc:
        out["dns"]["internalNxdomain"] = {"ok": True, "error": str(exc), "ms": round((time.monotonic() - t0) * 1000, 2)}

    # 2. Real upstream DNS
    if not offline:
        ext_dns = {}
        for dom in ("example.com", "cloudflare.com"):
            t0 = time.monotonic()
            try:
                infos = socket.getaddrinfo(dom, 443, socket.AF_INET)
                ips = sorted({x[4][0] for x in infos})
                ext_dns[dom] = {"ok": len(ips) > 0, "ips": ips, "ms": round((time.monotonic() - t0) * 1000, 2)}
            except Exception as exc:
                ext_dns[dom] = {"ok": False, "error": str(exc)}
        out["dns"]["external"] = ext_dns

    # 3. Local TLS: valid CA + matching SAN (Python + curl)
    def py_get(h, p, ca):
        s = open_https_socket(h, p, cafile=ca, timeout=15.0)
        try:
            ver = s.version()
            cipher = s.cipher()[0] if s.cipher() else ""
            s.sendall(f"GET /health HTTP/1.1\r\nHost: {h}:{p}\r\nConnection: close\r\n\r\n".encode("ascii"))
            code, _, rest = read_http_headers(s)
            body = bytearray(rest)
            while True:
                b = s.recv(4096)
                if not b:
                    break
                body += b
            return {"ok": code == 200, "status": code, "tlsVersion": ver, "cipher": cipher, "body": body.decode("utf-8", "replace")}
        finally:
            s.close()

    def curl_get(url, ca=None, extra=None):
        cmd = ["curl", "-fsS", "--max-time", "15", "-w", "\n%{http_code} %{ssl_verify_result}"]
        if ca:
            cmd += ["--cacert", ca]
        if extra:
            cmd += extra
        cmd.append(url)
        r = subprocess.run(cmd, capture_output=True, text=True)
        return {"rc": r.returncode, "stdout": r.stdout.strip(), "stderr": r.stderr.strip()[-300:]}

    try:
        out["localTls"]["validPython"] = py_get(host, port, cafile)
    except Exception as exc:
        out["localTls"]["validPython"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    c_ok = curl_get(f"https://{host}:{port}/health", ca=cafile)
    c_ok["ok"] = (c_ok["rc"] == 0 and '"ok": true' in c_ok["stdout"])
    out["localTls"]["validCurl"] = c_ok

    # 4. Untrusted CA rejection (Python + curl)
    try:
        py_get(host, untrusted_port, cafile)
        out["localTls"]["untrustedPython"] = {"ok": False, "error": "unexpectedly succeeded"}
    except ssl.SSLCertVerificationError as exc:
        out["localTls"]["untrustedPython"] = {"ok": True, "verifyCode": exc.verify_code, "reason": exc.verify_message}

    c_untrusted = curl_get(f"https://{host}:{untrusted_port}/health", ca=cafile)
    c_untrusted["ok"] = (c_untrusted["rc"] == 60)
    out["localTls"]["untrustedCurl"] = c_untrusted

    # Also verify system default CA bundle rejects our local throwaway CA cert
    try:
        py_get(host, port, None)
        out["localTls"]["systemCaRejectsLocalPython"] = {"ok": False, "error": "unexpectedly succeeded"}
    except ssl.SSLCertVerificationError as exc:
        out["localTls"]["systemCaRejectsLocalPython"] = {"ok": True, "verifyCode": exc.verify_code, "reason": exc.verify_message}

    c_sys_rej = curl_get(f"https://{host}:{port}/health", ca=None)
    c_sys_rej["ok"] = (c_sys_rej["rc"] == 60)
    out["localTls"]["systemCaRejectsLocalCurl"] = c_sys_rej

    # 5. Wrong hostname / SAN mismatch rejection (signed by trusted fixture CA!)
    try:
        py_get(host, wrong_port, cafile)
        out["localTls"]["wrongHostPython"] = {"ok": False, "error": "unexpectedly succeeded"}
    except ssl.SSLCertVerificationError as exc:
        out["localTls"]["wrongHostPython"] = {"ok": True, "verifyCode": exc.verify_code, "reason": exc.verify_message}

    c_wrong = curl_get(f"https://{host}:{wrong_port}/health", ca=cafile)
    c_wrong["ok"] = (c_wrong["rc"] == 60)
    out["localTls"]["wrongHostCurl"] = c_wrong

    # 6. External real HTTPS with system CA bundle (when online)
    if not offline:
        c_ext = curl_get("https://example.com/", ca=None, extra=["-I"])
        c_ext["ok"] = (c_ext["rc"] == 0 and "HTTP/" in c_ext["stdout"])
        out["externalTls"]["exampleCurl"] = c_ext
        try:
            s = open_https_socket("example.com", 443, cafile=None, timeout=15.0)
            try:
                ver = s.version()
                s.sendall(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                code, _, _ = read_http_headers(s)
                out["externalTls"]["examplePython"] = {"ok": 200 <= code < 400, "status": code, "tlsVersion": ver}
            finally:
                s.close()
        except Exception as exc:
            out["externalTls"]["examplePython"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    print("RESULT " + json.dumps(out))


def run_sse_stream_py(host, port, cafile, count, interval_ms, proxy=None, pad=128):
    t_conn0 = time.monotonic()
    s = open_https_socket(host, port, cafile=cafile, proxy=proxy, timeout=30.0)
    t_conn_ms = round((time.monotonic() - t_conn0) * 1000.0, 2)
    try:
        path = f"/sse/stream?count={count}&interval_ms={interval_ms}&pad={pad}"
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n".encode("ascii"))
        code, headers, rest = read_http_headers(s)
        assert code == 200, f"bad status {code}"
        seqs = []
        recv_ts = []
        srv_rel = []
        done_seen = False
        pad_ok = True
        for t_recv, ev_id, ev_type, data in iter_sse_events(s, rest, headers):
            if ev_type == "done" and data == "[DONE]":
                done_seen = True
                break
            obj = json.loads(data)
            if len(obj.get("pad", "")) != pad:
                pad_ok = False
            seqs.append(obj["seq"])
            recv_ts.append(t_recv)
            srv_rel.append(float(obj["server_rel_ms"]))
        assert seqs == list(range(count)), f"seq mismatch len={len(seqs)}"
        assert done_seen, "missing [DONE]"
        assert pad_ok, "pad length mismatch"
        gaps = [round((recv_ts[i] - recv_ts[i - 1]) * 1000.0, 3) for i in range(1, len(recv_ts))]
        cli_rel = [(t - recv_ts[0]) * 1000.0 for t in recv_ts]
        drifts = [round(cli_rel[i] - srv_rel[i], 3) for i in range(len(cli_rel))]
        abs_drifts = [abs(d) for d in drifts]
        return {
            "ok": True,
            "connectTlsMs": t_conn_ms,
            "events": len(seqs),
            "padBytes": pad,
            "doneSeen": done_seen,
            "gapMs": {
                "min": round(min(gaps), 3),
                "p50": pct(gaps, 0.50),
                "p95": pct(gaps, 0.95),
                "max": round(max(gaps), 3),
            },
            "driftFromServerMs": {
                "p50": pct(abs_drifts, 0.50),
                "p95": pct(abs_drifts, 0.95),
                "max": round(max(abs_drifts), 3),
            },
            "totalStreamMs": round((recv_ts[-1] - recv_ts[0]) * 1000.0, 2),
        }
    finally:
        s.close()


def run_sse_stream_curl(host, port, cafile, count, interval_ms, proxy=None):
    url = f"https://{host}:{port}/sse/stream?count={count}&interval_ms={interval_ms}&pad=128"
    cmd = ["curl", "-fsS", "-N", "--no-buffer", "--max-time", "30", "--cacert", cafile, url]
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    if proxy:
        env["HTTPS_PROXY"] = proxy
        env["https_proxy"] = proxy
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, bufsize=0)
    buf = bytearray()
    seqs = []
    recv_ts = []
    srv_rel = []
    done_seen = False
    while True:
        chunk = p.stdout.read(256)
        if not chunk:
            break
        buf += chunk
        while b"\n\n" in buf:
            idx = buf.index(b"\n\n")
            raw_ev = bytes(buf[:idx])
            del buf[:idx + 2]
            t_recv = time.monotonic()
            ev_type = "message"
            data = ""
            for ln in raw_ev.decode("utf-8", "replace").split("\n"):
                ln = ln.rstrip("\r")
                if ln.startswith("event:"):
                    ev_type = ln[6:].strip()
                elif ln.startswith("data:"):
                    data = ln[5:].lstrip()
            if ev_type == "done" and data == "[DONE]":
                done_seen = True
            elif data.startswith("{"):
                obj = json.loads(data)
                seqs.append(obj["seq"])
                recv_ts.append(t_recv)
                srv_rel.append(float(obj["server_rel_ms"]))
    stderr = p.stderr.read().decode("utf-8", "replace").strip()
    rc = p.wait(timeout=10)
    gaps = [round((recv_ts[i] - recv_ts[i - 1]) * 1000.0, 3) for i in range(1, len(recv_ts))]
    cli_rel = [(t - recv_ts[0]) * 1000.0 for t in recv_ts] if recv_ts else []
    abs_drifts = [abs(round(cli_rel[i] - srv_rel[i], 3)) for i in range(len(cli_rel))]
    return {
        "ok": rc == 0 and seqs == list(range(count)) and done_seen,
        "rc": rc,
        "stderr": stderr[-300:],
        "events": len(seqs),
        "doneSeen": done_seen,
        "gapMs": {
            "min": round(min(gaps), 3) if gaps else 0.0,
            "p50": pct(gaps, 0.50),
            "p95": pct(gaps, 0.95),
            "max": round(max(gaps), 3) if gaps else 0.0,
        },
        "driftFromServerMs": {
            "p50": pct(abs_drifts, 0.50),
            "p95": pct(abs_drifts, 0.95),
            "max": round(max(abs_drifts), 3) if abs_drifts else 0.0,
        },
    }


def cmd_sse_stream(args):
    host, port, cafile = args["host"], args["httpsPort"], args["cafile"]
    count = args.get("count", 40)
    interval_ms = args.get("intervalMs", 50)
    # Concurrent 4-stream SSE check
    conc_res = [None] * 4
    def conc_worker(idx):
        try:
            conc_res[idx] = run_sse_stream_py(host, port, cafile, count=20, interval_ms=50, pad=256)
        except Exception as exc:
            conc_res[idx] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    ts = [threading.Thread(target=conc_worker, args=(i,)) for i in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    out = {
        "python": run_sse_stream_py(host, port, cafile, count, interval_ms),
        "curl": run_sse_stream_curl(host, port, cafile, count, interval_ms),
        "largeFrame16k": run_sse_stream_py(host, port, cafile, count=10, interval_ms=30, pad=16384),
        "concurrent4": {
            "ok": all(r and r.get("ok") for r in conc_res),
            "maxGapMs": max((r["gapMs"]["max"] for r in conc_res if r and r.get("ok")), default=0.0),
            "streams": conc_res,
        },
    }
    print("RESULT " + json.dumps(out))


def cmd_sse_idle(args):
    host, port, cafile = args["host"], args["httpsPort"], args["cafile"]
    sleep_s = float(args.get("sleepSec", 35.0))
    s = open_https_socket(host, port, cafile=cafile, timeout=sleep_s + 30.0)
    try:
        s.sendall(f"GET /sse/idle?sleep_s={sleep_s} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n".encode("ascii"))
        code, headers, rest = read_http_headers(s)
        assert code == 200, f"bad status {code}"
        events = []
        for t_recv, ev_id, ev_type, data in iter_sse_events(s, rest, headers):
            obj = json.loads(data)
            events.append({"id": ev_id, "type": ev_type, "t": t_recv, "data": obj})
        assert len(events) == 3, f"expected 3 events, got {len(events)}: {events}"
        assert events[0]["data"]["phase"] == "before_idle"
        assert events[1]["data"]["phase"] == "after_idle"
        assert events[2]["data"]["phase"] == "done"
        client_idle_ms = round((events[1]["t"] - events[0]["t"]) * 1000.0, 2)
        server_idle_ms = float(events[1]["data"]["server_rel_ms"])
        wake_delta_ms = round(client_idle_ms - server_idle_ms, 2)
        print("RESULT " + json.dumps({
            "ok": True,
            "requestedSleepSec": sleep_s,
            "serverIdleMs": server_idle_ms,
            "clientIdleMs": client_idle_ms,
            "postIdleWakeDeltaMs": wake_delta_ms,
            "events": len(events),
        }))
    finally:
        s.close()


def cmd_sse_reconnect(args):
    host, port, cafile = args["host"], args["httpsPort"], args["cafile"]
    results = {}
    for mode in ("eof", "rst"):
        received = []
        last_id = None
        drop_reason = None
        t_drop_detect_ms = None
        for attempt in (1, 2):
            s = open_https_socket(host, port, cafile=cafile, timeout=15.0)
            try:
                hdrs = f"GET /sse/drop-reconnect?mode={mode}&split=3&total=6&interval_ms=40 HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: text/event-stream\r\nConnection: close\r\n"
                if last_id is not None:
                    hdrs += f"Last-Event-ID: {last_id}\r\n"
                hdrs += "\r\n"
                s.sendall(hdrs.encode("ascii"))
                code, headers, rest = read_http_headers(s)
                assert code == 200
                t_last = time.monotonic()
                done_seen = False
                try:
                    for t_recv, ev_id, ev_type, data in iter_sse_events(s, rest, headers):
                        t_last = t_recv
                        if ev_type == "done" and data == "[DONE]":
                            done_seen = True
                            break
                        obj = json.loads(data)
                        received.append(obj["seq"])
                        last_id = ev_id
                    if not done_seen:
                        drop_reason = "clean_eof_mid_stream"
                        t_drop_detect_ms = round((time.monotonic() - t_last) * 1000.0, 2)
                except (EOFError, OSError, ssl.SSLError) as exc:
                    drop_reason = f"{type(exc).__name__}: {exc}"
                    t_drop_detect_ms = round((time.monotonic() - t_last) * 1000.0, 2)
                if done_seen:
                    break
            finally:
                s.close()
        results[mode] = {
            "ok": received == [1, 2, 3, 4, 5, 6] and drop_reason is not None,
            "receivedSeqs": received,
            "dropReason": drop_reason,
            "dropDetectAfterLastEventMs": t_drop_detect_ms,
        }
    print("RESULT " + json.dumps(results))


def cmd_proxy(args):
    host = args["host"]
    https_port = args["httpsPort"]
    http_port = args["httpPort"]
    proxy_port = args["proxyPort"]
    wrong_port = args["wrongPort"]
    cafile = args["cafile"]
    proxy_url = f"http://{host}:{proxy_port}"

    out = {}
    base_env = dict(os.environ)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"):
        base_env.pop(k, None)

    # 1. Plain HTTP via http_proxy (curl ignores uppercase HTTP_PROXY per HTTPoxy mitigation) + HTTP_PROXY (Python urllib)
    r_http = subprocess.run(
        ["curl", "-fsS", "-D", "-", "--max-time", "15", f"http://{host}:{http_port}/health"],
        env={**base_env, "http_proxy": proxy_url},
        capture_output=True, text=True,
    )
    out["httpProxyCurl"] = {
        "ok": r_http.returncode == 0 and "X-Via-Proxy: f03-test-proxy" in r_http.stdout and '"ok": true' in r_http.stdout,
        "rc": r_http.returncode,
        "stderr": r_http.stderr.strip()[-200:],
    }
    r_http_py = subprocess.run(
        [
            "python3", "-c",
            f"import urllib.request; r=urllib.request.urlopen('http://{host}:{http_port}/health', timeout=15); "
            f"print(r.status, r.headers.get('X-Via-Proxy'), r.read().decode())",
        ],
        env={**base_env, "HTTP_PROXY": proxy_url},
        capture_output=True, text=True,
    )
    out["httpProxyPython"] = {
        "ok": r_http_py.returncode == 0 and "f03-test-proxy" in r_http_py.stdout and '"ok": true' in r_http_py.stdout,
        "rc": r_http_py.returncode,
        "stderr": r_http_py.stderr.strip()[-200:],
    }

    # 2. NO_PROXY bypasses http_proxy
    r_bypass = subprocess.run(
        ["curl", "-fsS", "-D", "-", "--max-time", "15", f"http://{host}:{http_port}/health"],
        env={**base_env, "http_proxy": proxy_url, "NO_PROXY": host, "no_proxy": host},
        capture_output=True, text=True,
    )
    out["noProxyBypassCurl"] = {
        "ok": r_bypass.returncode == 0 and "X-Via-Proxy" not in r_bypass.stdout and '"ok": true' in r_bypass.stdout,
        "rc": r_bypass.returncode,
    }

    # 3. HTTPS SSE streaming over HTTPS_PROXY CONNECT (Python + curl)
    out["httpsProxySsePython"] = run_sse_stream_py(host, https_port, cafile, count=20, interval_ms=50, proxy=proxy_url)
    out["httpsProxySseCurl"] = run_sse_stream_curl(host, https_port, cafile, count=20, interval_ms=50, proxy=proxy_url)

    # 4. Disallowed CONNECT target rejected 403 fail-closed
    r_deny = subprocess.run(
        ["curl", "-fsS", "--max-time", "10", "--cacert", cafile, f"https://{host}:{wrong_port}/health"],
        env={**base_env, "HTTPS_PROXY": proxy_url},
        capture_output=True, text=True,
    )
    out["disallowedConnectCurl"] = {
        "ok": r_deny.returncode != 0 and ("403" in r_deny.stderr or "CONNECT" in r_deny.stderr),
        "rc": r_deny.returncode,
        "stderr": r_deny.stderr.strip()[-240:],
    }
    print("RESULT " + json.dumps(out))


def bulk_one_flow(proto, host, connect_host, port, cafile, mb, out_list, idx):
    try:
        t0 = time.perf_counter()
        if proto == "https":
            s = open_https_socket(host, port, cafile=cafile, timeout=120.0, connect_host=connect_host)
        else:
            s = socket.create_connection((connect_host or host, port), timeout=120.0)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(120.0)
        try:
            s.sendall(f"GET /bulk?mb={mb} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode("ascii"))
            code, hdrs, rest = read_http_headers(s)
            assert code == 200, f"status {code}"
            want_len = int(hdrs["content-length"])
            want_sha = hdrs["x-content-sha256"]
            h = hashlib.sha256()
            h.update(rest)
            got = len(rest)
            while got < want_len:
                b = s.recv(min(262144, want_len - got))
                if not b:
                    break
                h.update(b)
                got += len(b)
            dt = max(time.perf_counter() - t0, 1e-6)
            ok = (got == want_len and h.hexdigest() == want_sha)
            out_list[idx] = {
                "ok": ok,
                "bytes": got,
                "sec": round(dt, 4),
                "mbps": round((got / 1048576.0) / dt, 2),
            }
        finally:
            s.close()
    except Exception as exc:
        out_list[idx] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def cmd_bulk(args):
    host = args["host"]
    connect_host = args.get("connectHost") or host
    https_port = args["httpsPort"]
    http_port = args["httpPort"]
    cafile = args["cafile"]
    total_mb = int(args.get("mb", 32))
    rounds = int(args.get("rounds", 3))

    def measure_py(proto, port, flows):
        per_mb = max(1, total_mb // flows)
        samples = []
        for _ in range(rounds):
            res = [None] * flows
            t0 = time.perf_counter()
            ts = [threading.Thread(target=bulk_one_flow, args=(proto, host, connect_host, port, cafile, per_mb, res, i)) for i in range(flows)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            wall = max(time.perf_counter() - t0, 1e-6)
            ok = all(r and r.get("ok") for r in res)
            total_bytes = sum(r.get("bytes", 0) for r in res if r)
            agg_mbps = round((total_bytes / 1048576.0) / wall, 2)
            samples.append({"ok": ok, "wallSec": round(wall, 4), "aggMBps": agg_mbps, "perFlow": res})
        mbps_vals = [x["aggMBps"] for x in samples if x["ok"]]
        return {
            "ok": all(x["ok"] for x in samples),
            "flows": flows,
            "totalMB": per_mb * flows,
            "medianMBps": pct(mbps_vals, 0.50),
            "maxMBps": round(max(mbps_vals), 2) if mbps_vals else 0.0,
            "samplesMBps": mbps_vals,
        }

    # Also measure curl 1-flow HTTPS RX
    curl_env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    curl_samples = []
    for _ in range(rounds):
        url = f"https://{host}:{https_port}/bulk?mb={total_mb}"
        cmd = ["curl", "-fsS", "--max-time", "120", "--cacert", cafile, "-o", "/dev/null", "-w", "%{size_download} %{time_total} %{speed_download}"]
        if connect_host != host:
            cmd += ["--resolve", f"{host}:{https_port}:{connect_host}"]
        cmd.append(url)
        r = subprocess.run(cmd, env=curl_env, capture_output=True, text=True)
        if r.returncode == 0:
            parts = r.stdout.strip().split()
            sz = int(parts[0])
            sec = float(parts[1])
            mbps = round((sz / 1048576.0) / max(sec, 1e-6), 2)
            curl_samples.append({"ok": sz == total_mb * 1048576, "mbps": mbps, "sec": round(sec, 4)})
        else:
            curl_samples.append({"ok": False, "rc": r.returncode, "stderr": r.stderr.strip()[-200:]})
    curl_mbps = [x["mbps"] for x in curl_samples if x.get("ok")]

    out = {
        "https1fPython": measure_py("https", https_port, 1),
        "https4fPython": measure_py("https", https_port, 4),
        "http1fPython": measure_py("http", http_port, 1),
        "http4fPython": measure_py("http", http_port, 4),
        "https1fCurl": {
            "ok": all(x.get("ok") for x in curl_samples),
            "totalMB": total_mb,
            "medianMBps": pct(curl_mbps, 0.50),
            "maxMBps": round(max(curl_mbps), 2) if curl_mbps else 0.0,
            "samplesMBps": curl_mbps,
        },
    }
    print("RESULT " + json.dumps(out))


def cmd_revoke_sse_client(args):
    host, port, cafile = args["host"], args["httpsPort"], args["cafile"]
    sid = args["sid"]
    ready_file = args["readyFile"]
    out_file = args["outFile"]
    read_timeout = float(args.get("readTimeoutSec", 2.5))

    s = open_https_socket(host, port, cafile=cafile, timeout=15.0)
    s.settimeout(read_timeout)
    events = []
    err_str = None
    t_first = None
    t_last_ev = None
    t_end = None
    try:
        s.sendall(f"GET /sse/continuous?sid={sid}&interval_ms=100&max_events=600 HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n".encode("ascii"))
        code, headers, rest = read_http_headers(s)
        assert code == 200
        for t_recv, ev_id, ev_type, data in iter_sse_events(s, rest, headers):
            obj = json.loads(data)
            events.append({"seq": obj["seq"], "t": round(t_recv, 4)})
            if t_first is None:
                t_first = t_recv
            t_last_ev = t_recv
            if len(events) == 5:
                with open(ready_file, "w") as f:
                    f.write(json.dumps({"events": len(events), "lastSeq": obj["seq"], "t": t_recv}))
    except Exception as exc:
        err_str = f"{type(exc).__name__}: {exc}"
    finally:
        t_end = time.monotonic()
        try:
            s.close()
        except OSError:
            pass
    res = {
        "eventsCount": len(events),
        "firstSeq": events[0]["seq"] if events else None,
        "lastSeq": events[-1]["seq"] if events else None,
        "error": err_str,
        "stalledAfterLastEventMs": round((t_end - t_last_ev) * 1000.0, 2) if t_last_ev else None,
        "readTimeoutSec": read_timeout,
    }
    with open(out_file, "w") as f:
        json.dump(res, f)
    print("RESULT " + json.dumps(res))


def main():
    mode = sys.argv[1]
    args = json.loads(sys.argv[2])
    if mode == "dns_tls":
        cmd_dns_tls(args)
    elif mode == "sse_stream":
        cmd_sse_stream(args)
    elif mode == "sse_idle":
        cmd_sse_idle(args)
    elif mode == "sse_reconnect":
        cmd_sse_reconnect(args)
    elif mode == "proxy":
        cmd_proxy(args)
    elif mode == "bulk":
        cmd_bulk(args)
    elif mode == "revoke_sse_client":
        cmd_revoke_sse_client(args)
    else:
        raise SystemExit(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
'''


def parse_result(stdout: str) -> dict:
    for line in reversed(stdout.splitlines()):
        if line.startswith("RESULT "):
            return json.loads(line[7:])
    raise RuntimeError(f"missing RESULT marker in guest output:\n{stdout[-800:]}")


class ChrixRunner:
    def __init__(self, runtime_dir: Path, assets: Path, home_dir: Path, name: str, cpus: int, ram: int, net_mode: str):
        self.runtime_dir = runtime_dir
        self.cli = runtime_dir / "chrix.exe"
        self.assets = assets
        self.home = home_dir
        self.name = name
        self.cpus = cpus
        self.ram = ram
        self.net_mode = net_mode  # "net-fast" or "net-wintun"
        self.env = {
            **os.environ,
            "CHRIX_HOME": str(self.home),
            "CHRIX_RUNTIME": str(self.runtime_dir / "worker"),
            "CHRIX_ASSETS": str(self.assets),
            "CHRIX_NO_WARM_POOL": "1",
        }
        # Strip ambient proxy env vars from broker/CLI environment so nothing leaks implicitly
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            self.env.pop(k, None)
        self.boot_log = self.home / f"boot-{name}.log"
        self.proc: subprocess.Popen | None = None
        self._log_file = None

    def run_cli(self, *args: str, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess:
        r = subprocess.run(
            [str(self.cli), *args],
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if check and r.returncode != 0:
            raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}\nSTDOUT:\n{r.stdout[-800:]}\nSTDERR:\n{r.stderr[-800:]}")
        return r

    def start(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        self.run_cli("create", self.name, "trusted", "--arch", "amd64", "--ram", str(self.ram), "--cpus", str(self.cpus))
        start_args = [str(self.cli), "start", self.name, "jit", "--init", "chrix", "--cpus", str(self.cpus)]
        if self.net_mode == "net-wintun":
            start_args += ["--admin-opt-in", "--net-wintun"]
        else:
            start_args += ["--net-fast"]
        self._log_file = self.boot_log.open("wb")
        self.proc = subprocess.Popen(
            start_args,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline and self.proc.poll() is None:
            r = self.run_cli("exec", self.name, "printf READY", "--timeout", "5", timeout=20, check=False)
            if r.returncode == 0 and r.stdout.strip() == "READY":
                return
            time.sleep(0.25)
        tail = self.boot_log.read_text(encoding="utf-8", errors="replace")[-1200:]
        raise RuntimeError(f"guest {self.name} did not become ready (poll={self.proc.poll()}):\n{tail}")

    def exec(self, cmd: str, timeout: int = 90, check: bool = True) -> subprocess.CompletedProcess:
        return self.run_cli("exec", self.name, cmd, "--timeout", str(timeout), timeout=timeout + 25, check=check)

    def put_text(self, text: str, guest_path: str) -> None:
        tmp = self.home / f"upload-{uuid.uuid4().hex[:8]}"
        tmp.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))
        try:
            self.run_cli("put", self.name, str(tmp), guest_path, timeout=45)
        finally:
            tmp.unlink(missing_ok=True)

    def put_file(self, local_path: Path, guest_path: str) -> None:
        self.run_cli("put", self.name, str(local_path), guest_path, timeout=45)

    def call_helper(self, mode: str, payload: dict, timeout: int = 90) -> dict:
        b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        cmd = f"python3 /tmp/f03_guest.py {mode} \"$(printf '%s' '{b64}' | base64 -d)\""
        r = self.exec(cmd, timeout=timeout)
        return parse_result(r.stdout)

    def stop(self) -> dict:
        info = {"brokerExit": None, "brokerLine": None, "denied": None, "netMode": None}
        if self.proc is not None:
            try:
                self.run_cli("stop", self.name, timeout=60, check=False)
                self.proc.wait(timeout=45)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=15)
            info["brokerExit"] = self.proc.returncode
            self.proc = None
        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None
        if self.boot_log.exists():
            lines = self.boot_log.read_text(encoding="utf-8", errors="replace").splitlines()
            broker_lines = [ln for ln in lines if "[broker]" in ln]
            if broker_lines:
                bl = broker_lines[-1]
                info["brokerLine"] = bl
                m_den = re.search(r"\bdenied=(\d+)\b", bl)
                m_nm = re.search(r"\bnetMode=(\S+)\b", bl)
                if m_den:
                    info["denied"] = int(m_den.group(1))
                if m_nm:
                    info["netMode"] = m_nm.group(1)
        return info


def run_wsl_bulk_baseline(wsl_distro: str, ca_path: Path, https_port: int, http_port: int, mb: int, rounds: int) -> dict:
    # Convert Windows paths to WSL paths via wslpath or write helper/CA into /tmp inside WSL
    helper_b64 = base64.b64encode(GUEST_HELPER.encode("utf-8")).decode("ascii")
    ca_b64 = base64.b64encode(ca_path.read_bytes()).decode("ascii")
    payload = {
        "host": HOST_DNS_NAME,
        "connectHost": "127.0.0.1",
        "httpsPort": https_port,
        "httpPort": http_port,
        "cafile": "/tmp/f03-wsl-ca.pem",
        "mb": mb,
        "rounds": rounds,
    }
    payload_b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    script = (
        f"printf '%s' '{helper_b64}' | base64 -d > /tmp/f03_wsl_guest.py\n"
        f"printf '%s' '{ca_b64}' | base64 -d > /tmp/f03-wsl-ca.pem\n"
        f"python3 /tmp/f03_wsl_guest.py bulk \"$(printf '%s' '{payload_b64}' | base64 -d)\"\n"
    )
    r = subprocess.run(
        ["wsl", "-d", wsl_distro, "--", "bash", "-s"],
        input=script.encode("utf-8"),
        capture_output=True,
        timeout=180,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    out_s = r.stdout.decode("utf-8", "replace")
    err_s = r.stderr.decode("utf-8", "replace")
    if r.returncode != 0:
        raise RuntimeError(f"WSL2 bulk baseline failed rc={r.returncode}:\n{out_s}\n{err_s}")
    return parse_result(out_s)


def run_suite(args: argparse.Namespace) -> dict:
    work_dir = Path(args.work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    pki = generate_pki(work_dir / "pki")
    state = TestServerState(bulk_mb=args.bulk_mb)

    report: dict = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "runtime": str(Path(args.runtime).resolve()),
        "assets": str(Path(args.assets).resolve()),
        "workDir": str(work_dir),
        "netModeRequested": "net-wintun" if args.net_wintun else "net-fast",
        "isAdmin": is_admin(),
        "offline": args.offline,
        "idleSec": args.idle_sec,
        "bulkMB": args.bulk_mb,
        "bulkRounds": args.bulk_rounds,
        "checks": {},
        "passed": False,
    }

    if args.net_wintun and not is_admin():
        report["skipped"] = True
        report["skipReason"] = "--net-wintun requires an elevated Administrator session (IsAdmin=False)"
        return report

    with ExitStack() as stack:
        # 1. Primary HTTPS + SSE server
        ctx_main = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx_main.load_cert_chain(pki["server_cert"], pki["server_key"])
        def on_sni(sock, name, ctx):
            with state.lock:
                state.sni_names.append(name)
        ctx_main.set_servername_callback(on_sni)

        def inc_origin(_peer):
            with state.lock:
                state.origin_accepts += 1

        https_srv = ManagedTLSServer(("127.0.0.1", 0), make_origin_handler(state, True, "origin_requests"), ctx_main, on_accept=inc_origin)
        https_port = start_server(https_srv, stack)

        # 2. Wrong-hostname HTTPS server (signed by trusted fixture CA)
        ctx_wrong = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx_wrong.load_cert_chain(pki["wrong_cert"], pki["wrong_key"])
        def inc_wrong(_peer):
            with state.lock:
                state.wrong_accepts += 1
        wrong_srv = ManagedTLSServer(("127.0.0.1", 0), make_origin_handler(state, True, "wrong_requests"), ctx_wrong, on_accept=inc_wrong)
        wrong_port = start_server(wrong_srv, stack)

        # 3. Untrusted-CA HTTPS server (matching hostname)
        ctx_untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx_untrusted.load_cert_chain(pki["untrusted_cert"], pki["untrusted_key"])
        def inc_untrusted(_peer):
            with state.lock:
                state.untrusted_accepts += 1
        untrusted_srv = ManagedTLSServer(("127.0.0.1", 0), make_origin_handler(state, True, "untrusted_requests"), ctx_untrusted, on_accept=inc_untrusted)
        untrusted_port = start_server(untrusted_srv, stack)

        # 4. Plain HTTP server (HTTP_PROXY & plain bulk baseline)
        http_srv = ManagedPlainServer(("127.0.0.1", 0), make_origin_handler(state, False, "http_requests"))
        http_port = start_server(http_srv, stack)

        # 5. Allowlisted HTTP/CONNECT proxy
        proxy_srv = ManagedPlainServer(("127.0.0.1", 0), make_proxy_handler(state, https_port, http_port))
        proxy_port = start_server(proxy_srv, stack)

        report["ports"] = {
            "https": https_port, "wrongHostHttps": wrong_port,
            "untrustedCaHttps": untrusted_port, "http": http_port, "proxy": proxy_port,
        }

        # Optional WSL2 same-server throughput baseline
        if args.compare_wsl:
            print(f"[1/6] Measuring WSL2 ({args.wsl_distro}) HTTPS/HTTP RX baseline ({args.bulk_mb} MiB x {args.bulk_rounds})...", flush=True)
            report["wsl2Bulk"] = run_wsl_bulk_baseline(
                args.wsl_distro, pki["ca"], https_port, http_port, args.bulk_mb, args.bulk_rounds
            )
            print(
                f"      WSL2 median RX: HTTPS 1f Py={report['wsl2Bulk']['https1fPython']['medianMBps']} MB/s, "
                f"HTTPS 1f curl={report['wsl2Bulk']['https1fCurl']['medianMBps']} MB/s, "
                f"HTTPS 4f Py={report['wsl2Bulk']['https4fPython']['medianMBps']} MB/s, "
                f"HTTP 1f Py={report['wsl2Bulk']['http1fPython']['medianMBps']} MB/s, "
                f"HTTP 4f Py={report['wsl2Bulk']['http4fPython']['medianMBps']} MB/s",
                flush=True,
            )

        # Boot isolated Chrix guest
        home_dir = work_dir / f"home-{uuid.uuid4().hex[:8]}"
        env_name = f"f03net{uuid.uuid4().hex[:6]}"
        net_mode = "net-wintun" if args.net_wintun else "net-fast"
        runner = ChrixRunner(Path(args.runtime).resolve(), Path(args.assets).resolve(), home_dir, env_name, args.cpus, args.ram, net_mode)
        print(f"[2/6] Booting isolated Chrix guest ({env_name}, --{net_mode}, cpus={args.cpus}, CHRIX_HOME={home_dir})...", flush=True)
        runner.start()
        try:
            runner.put_text(GUEST_HELPER, "/tmp/f03_guest.py")
            runner.put_file(pki["ca"], "/tmp/f03-ca.pem")
            base_payload = {
                "host": HOST_DNS_NAME,
                "httpsPort": https_port,
                "wrongPort": wrong_port,
                "untrustedPort": untrusted_port,
                "httpPort": http_port,
                "proxyPort": proxy_port,
                "cafile": "/tmp/f03-ca.pem",
                "offline": args.offline,
            }

            # Check 1: DNS + TLS certificate validation (valid, untrusted CA, wrong hostname, real external)
            print("[3/6] Running DNS + TLS certificate verification (valid / untrusted CA / wrong SAN / external)...", flush=True)
            dns_tls = runner.call_helper("dns_tls", base_payload, timeout=60)
            with state.lock:
                dns_tls["serverAudit"] = {
                    "wrongHostAccepts": state.wrong_accepts,
                    "wrongHostRequests": state.wrong_requests,
                    "untrustedAccepts": state.untrusted_accepts,
                    "untrustedRequests": state.untrusted_requests,
                }
            report["checks"]["dnsTls"] = dns_tls
            print(
                f"      SYS_time={dns_tls['clock']['libcTime']} (ok={dns_tls['clock']['sysTimeOk']}), "
                f"validPy={dns_tls['localTls']['validPython']['ok']}, validCurl={dns_tls['localTls']['validCurl']['ok']}, "
                f"untrustedRej={dns_tls['localTls']['untrustedPython']['ok']}/{dns_tls['localTls']['untrustedCurl']['ok']} (srvReq={state.untrusted_requests}), "
                f"wrongHostRej={dns_tls['localTls']['wrongHostPython']['ok']}/{dns_tls['localTls']['wrongHostCurl']['ok']} (srvReq={state.wrong_requests})",
                flush=True,
            )

            # Check 2: Continuous SSE streaming + >30s idle keep-alive + server disconnect & reconnect
            print(f"[4/6] Running HTTPS SSE stream (40x50ms), idle keep-alive ({args.idle_sec}s), and EOF/RST reconnect...", flush=True)
            sse_stream = runner.call_helper("sse_stream", {**base_payload, "count": 40, "intervalMs": 50}, timeout=60)
            report["checks"]["sseStream"] = sse_stream
            print(
                f"      SSE stream: Py gap p50={sse_stream['python']['gapMs']['p50']}ms max={sse_stream['python']['gapMs']['max']}ms driftP95={sse_stream['python']['driftFromServerMs']['p95']}ms | "
                f"curl ok={sse_stream['curl']['ok']} gap p50={sse_stream['curl']['gapMs']['p50']}ms max={sse_stream['curl']['gapMs']['max']}ms | "
                f"16KiB ok={sse_stream['largeFrame16k']['ok']} maxGap={sse_stream['largeFrame16k']['gapMs']['max']}ms | "
                f"4-stream ok={sse_stream['concurrent4']['ok']} maxGap={sse_stream['concurrent4']['maxGapMs']}ms",
                flush=True,
            )

            sse_idle = runner.call_helper("sse_idle", {**base_payload, "sleepSec": args.idle_sec}, timeout=int(args.idle_sec) + 45)
            report["checks"]["sseIdle"] = sse_idle
            print(
                f"      SSE idle ({args.idle_sec}s): ok={sse_idle['ok']} server={sse_idle['serverIdleMs']}ms client={sse_idle['clientIdleMs']}ms wakeDelta={sse_idle['postIdleWakeDeltaMs']}ms",
                flush=True,
            )

            sse_reconn = runner.call_helper("sse_reconnect", base_payload, timeout=60)
            report["checks"]["sseReconnect"] = sse_reconn
            print(
                f"      SSE reconnect: EOF ok={sse_reconn['eof']['ok']} ({sse_reconn['eof']['dropDetectAfterLastEventMs']}ms) | "
                f"RST ok={sse_reconn['rst']['ok']} ({sse_reconn['rst']['dropDetectAfterLastEventMs']}ms)",
                flush=True,
            )

            # Check 3: HTTP_PROXY / HTTPS_PROXY forwarding & SSE over CONNECT + large body RX throughput
            print(f"[5/6] Running HTTP_PROXY/HTTPS_PROXY forwarding & {args.bulk_mb} MiB bulk RX throughput...", flush=True)
            with state.lock:
                wrong_accepts_before_proxy = state.wrong_accepts
            proxy_res = runner.call_helper("proxy", base_payload, timeout=90)
            with state.lock:
                proxy_res["proxyAudit"] = {
                    "connects": list(state.proxy_connects),
                    "httpUrls": list(state.proxy_http_urls),
                    "wrongHostNewAccepts": state.wrong_accepts - wrong_accepts_before_proxy,
                    "sniSawHost": HOST_DNS_NAME in state.sni_names,
                }
            report["checks"]["proxy"] = proxy_res
            print(
                f"      Proxy: httpCurl={proxy_res['httpProxyCurl']['ok']}, httpPy={proxy_res['httpProxyPython']['ok']}, "
                f"noProxyBypass={proxy_res['noProxyBypassCurl']['ok']}, "
                f"httpsSsePy={proxy_res['httpsProxySsePython']['ok']}, httpsSseCurl={proxy_res['httpsProxySseCurl']['ok']} "
                f"(rc={proxy_res['httpsProxySseCurl']['rc']} ev={proxy_res['httpsProxySseCurl']['events']} err={proxy_res['httpsProxySseCurl']['stderr']!r}), "
                f"deny403={proxy_res['disallowedConnectCurl']['ok']} (wrongNewAccepts={proxy_res['proxyAudit']['wrongHostNewAccepts']})",
                flush=True,
            )

            bulk_res = runner.call_helper("bulk", {**base_payload, "mb": args.bulk_mb, "rounds": args.bulk_rounds}, timeout=120)
            report["checks"]["bulk"] = bulk_res
            print(
                f"      Chrix RX ({args.bulk_mb} MiB median): HTTPS 1f Py={bulk_res['https1fPython']['medianMBps']} MB/s, "
                f"HTTPS 1f curl={bulk_res['https1fCurl']['medianMBps']} MB/s, "
                f"HTTPS 4f Py={bulk_res['https4fPython']['medianMBps']} MB/s, "
                f"HTTP 1f Py={bulk_res['http1fPython']['medianMBps']} MB/s, "
                f"HTTP 4f Py={bulk_res['http4fPython']['medianMBps']} MB/s",
                flush=True,
            )

            if "wsl2Bulk" in report:
                w = report["wsl2Bulk"]
                report["rxComparisonVsWsl2"] = {
                    "https1fPythonRatio": round(bulk_res["https1fPython"]["medianMBps"] / max(w["https1fPython"]["medianMBps"], 0.01), 4),
                    "https1fCurlRatio": round(bulk_res["https1fCurl"]["medianMBps"] / max(w["https1fCurl"]["medianMBps"], 0.01), 4),
                    "https4fPythonRatio": round(bulk_res["https4fPython"]["medianMBps"] / max(w["https4fPython"]["medianMBps"], 0.01), 4),
                    "http1fPythonRatio": round(bulk_res["http1fPython"]["medianMBps"] / max(w["http1fPython"]["medianMBps"], 0.01), 4),
                    "http4fPythonRatio": round(bulk_res["http4fPython"]["medianMBps"] / max(w["http4fPython"]["medianMBps"], 0.01), 4),
                }

            # Check 4: Live revoke network during active SSE long connection
            print("[6/6] Running live `chrix revoke network` during active HTTPS SSE stream...", flush=True)
            sid = "rev-" + uuid.uuid4().hex[:8]
            rev_payload = {
                **base_payload,
                "sid": sid,
                "readyFile": "/tmp/f03-rev.ready",
                "outFile": "/tmp/f03-rev.out",
                "readTimeoutSec": 2.5,
            }
            rev_b64 = base64.b64encode(json.dumps(rev_payload).encode("utf-8")).decode("ascii")
            runner.exec(
                f"rm -f /tmp/f03-rev.ready /tmp/f03-rev.out; "
                f"(nohup python3 /tmp/f03_guest.py revoke_sse_client \"$(printf '%s' '{rev_b64}' | base64 -d)\" >/tmp/f03-rev.log 2>&1 </dev/null &)",
                timeout=15,
            )
            # Wait until guest SSE client confirmed receiving >= 5 live events
            wait_end = time.monotonic() + 20
            ready_info = None
            while time.monotonic() < wait_end:
                r = runner.exec("cat /tmp/f03-rev.ready 2>/dev/null || true", timeout=10)
                if r.stdout.strip().startswith("{"):
                    ready_info = json.loads(r.stdout.strip())
                    break
                time.sleep(0.15)
            if ready_info is None:
                log_r = runner.exec("cat /tmp/f03-rev.log 2>/dev/null || true", timeout=10)
                raise RuntimeError(f"active SSE client did not reach 5 events before revoke: {log_r.stdout}")

            srv_before_revoke = state.get_stream(sid)
            t_revoke_start = time.monotonic()
            runner.run_cli("revoke", env_name, "network", timeout=15)
            t_revoke_done = time.monotonic()
            revoke_cli_ms = round((t_revoke_done - t_revoke_start) * 1000.0, 2)

            # Wait up to 3s for server side to record disconnect
            srv_drop_end = time.monotonic() + 3.0
            srv_after = state.get_stream(sid)
            while srv_after.get("disconnectedAt") is None and time.monotonic() < srv_drop_end:
                time.sleep(0.05)
                srv_after = state.get_stream(sid)

            srv_drop_ms = (
                round((srv_after["disconnectedAt"] - t_revoke_start) * 1000.0, 2)
                if srv_after.get("disconnectedAt") is not None
                else None
            )

            # Wait for guest SSE client to exit and write /tmp/f03-rev.out
            out_end = time.monotonic() + 12.0
            guest_sse_out = None
            while time.monotonic() < out_end:
                r = runner.exec("cat /tmp/f03-rev.out 2>/dev/null || true", timeout=10)
                if r.stdout.strip().startswith("{"):
                    guest_sse_out = json.loads(r.stdout.strip())
                    break
                time.sleep(0.2)

            # Verify new HTTPS/TCP connection is refused after revoke
            post_https = runner.exec(
                f"curl -fsS --connect-timeout 2 --max-time 3 --cacert /tmp/f03-ca.pem https://{HOST_DNS_NAME}:{https_port}/health",
                timeout=10,
                check=False,
            )
            post_tcp = runner.exec(
                f"python3 -c \"import socket; socket.create_connection(('{HOST_GATEWAY_IP}', {https_port}), timeout=2)\"",
                timeout=10,
                check=False,
            )
            alive = runner.exec("echo STILL_ALIVE", timeout=10)

            revoke_res = {
                "readyBeforeRevoke": ready_info,
                "serverEventsBeforeRevoke": srv_before_revoke.get("eventsSent"),
                "serverEventsTotal": srv_after.get("eventsSent"),
                "revokeCliMs": revoke_cli_ms,
                "serverDisconnectMsFromRevoke": srv_drop_ms,
                "serverDisconnectReason": srv_after.get("disconnectReason"),
                "guestSseResult": guest_sse_out,
                "postRevokeHttpsRejected": post_https.returncode != 0,
                "postRevokeHttpsRc": post_https.returncode,
                "postRevokeTcpRejected": post_tcp.returncode != 0,
                "guestStillAlive": alive.stdout.strip() == "STILL_ALIVE",
            }
            report["checks"]["revokeNetwork"] = revoke_res
            print(
                f"      Revoke: cliMs={revoke_cli_ms}ms, srvDropMs={srv_drop_ms}ms ({srv_after.get('disconnectReason')}), "
                f"guestSseErr={guest_sse_out.get('error') if guest_sse_out else None}, "
                f"postHttpsRej={revoke_res['postRevokeHttpsRejected']}, alive={revoke_res['guestStillAlive']}",
                flush=True,
            )
        finally:
            stop_info = runner.stop()
            report["stop"] = stop_info
            if not args.keep_home:
                shutil.rmtree(home_dir, ignore_errors=True)

    # Evaluate automatic pass/fail assertions
    c = report["checks"]
    assertions: list[tuple[str, bool, str]] = []

    def req(name: str, cond: bool, detail: str = ""):
        assertions.append((name, bool(cond), detail))

    dt = c["dnsTls"]
    req("sys_time_implemented", dt["clock"]["sysTimeOk"], str(dt["clock"]))
    req("dns_internal_host", dt["dns"]["internalHost"]["ok"], str(dt["dns"]["internalHost"]))
    req("dns_internal_nxdomain", dt["dns"]["internalNxdomain"]["ok"], str(dt["dns"]["internalNxdomain"]))
    if not args.offline:
        ext_dns = dt["dns"].get("external", {})
        req("dns_external_resolve", all(v.get("ok") for v in ext_dns.values()) and len(ext_dns) >= 2, str(ext_dns))
        req("tls_external_curl", dt["externalTls"].get("exampleCurl", {}).get("ok", False), str(dt["externalTls"].get("exampleCurl")))
        req("tls_external_python", dt["externalTls"].get("examplePython", {}).get("ok", False), str(dt["externalTls"].get("examplePython")))
    req("tls_local_valid_python", dt["localTls"]["validPython"]["ok"], str(dt["localTls"]["validPython"]))
    req("tls_local_valid_curl", dt["localTls"]["validCurl"]["ok"], str(dt["localTls"]["validCurl"]))
    req("tls_untrusted_ca_rejected", dt["localTls"]["untrustedPython"]["ok"] and dt["localTls"]["untrustedCurl"]["ok"] and dt["serverAudit"]["untrustedRequests"] == 0, str(dt["serverAudit"]))
    req("tls_system_ca_rejects_local", dt["localTls"]["systemCaRejectsLocalPython"]["ok"] and dt["localTls"]["systemCaRejectsLocalCurl"]["ok"])
    req("tls_wrong_host_rejected", dt["localTls"]["wrongHostPython"]["ok"] and dt["localTls"]["wrongHostCurl"]["ok"] and dt["serverAudit"]["wrongHostRequests"] == 0, str(dt["serverAudit"]))

    ss = c["sseStream"]
    req("sse_stream_python_ok", ss["python"]["ok"] and ss["python"]["gapMs"]["max"] < 350.0 and ss["python"]["driftFromServerMs"]["p95"] < 80.0, str(ss["python"]))
    req("sse_stream_curl_ok", ss["curl"]["ok"] and ss["curl"]["gapMs"]["max"] < 350.0 and ss["curl"]["driftFromServerMs"]["p95"] < 80.0, str(ss["curl"]))
    req("sse_stream_large_16k_ok", ss["largeFrame16k"]["ok"] and ss["largeFrame16k"]["gapMs"]["max"] < 350.0, str(ss["largeFrame16k"]))
    req("sse_stream_concurrent4_ok", ss["concurrent4"]["ok"] and ss["concurrent4"]["maxGapMs"] < 500.0, str(ss["concurrent4"]))

    si = c["sseIdle"]
    req("sse_idle_keepalive", si["ok"] and si["clientIdleMs"] >= (args.idle_sec - 1.0) * 1000.0 and abs(si["postIdleWakeDeltaMs"]) < 1500.0, str(si))

    sr = c["sseReconnect"]
    req("sse_reconnect_eof", sr["eof"]["ok"] and sr["eof"]["dropDetectAfterLastEventMs"] < 2000.0, str(sr["eof"]))
    req("sse_reconnect_rst", sr["rst"]["ok"] and sr["rst"]["dropDetectAfterLastEventMs"] < 2000.0, str(sr["rst"]))

    pr = c["proxy"]
    req("proxy_http_forward_curl", pr["httpProxyCurl"]["ok"], str(pr["httpProxyCurl"]))
    req("proxy_http_forward_python", pr["httpProxyPython"]["ok"], str(pr["httpProxyPython"]))
    req("proxy_no_proxy_bypass", pr["noProxyBypassCurl"]["ok"], str(pr["noProxyBypassCurl"]))
    req("proxy_https_sse_python", pr["httpsProxySsePython"]["ok"] and pr["httpsProxySsePython"]["gapMs"]["max"] < 350.0, str(pr["httpsProxySsePython"]))
    req("proxy_https_sse_curl", pr["httpsProxySseCurl"]["ok"] and pr["httpsProxySseCurl"]["gapMs"]["max"] < 350.0, str(pr["httpsProxySseCurl"]))
    req("proxy_connect_deny_403", pr["disallowedConnectCurl"]["ok"] and pr["proxyAudit"]["wrongHostNewAccepts"] == 0, str(pr["proxyAudit"]))

    bk = c["bulk"]
    req("bulk_https_1f_py", bk["https1fPython"]["ok"], str(bk["https1fPython"]))
    req("bulk_https_4f_py", bk["https4fPython"]["ok"], str(bk["https4fPython"]))
    req("bulk_https_1f_curl", bk["https1fCurl"]["ok"], str(bk["https1fCurl"]))
    req("bulk_http_1f_py", bk["http1fPython"]["ok"], str(bk["http1fPython"]))
    req("bulk_http_4f_py", bk["http4fPython"]["ok"], str(bk["http4fPython"]))

    rv = c["revokeNetwork"]
    req("revoke_cli_fast", rv["revokeCliMs"] <= 5000.0, f"cliMs={rv['revokeCliMs']}")
    req("revoke_server_drops_immediately", rv["serverDisconnectMsFromRevoke"] is not None and rv["serverDisconnectMsFromRevoke"] <= 1500.0, str(rv))
    req("revoke_guest_sse_terminated", rv["guestSseResult"] is not None and rv["guestSseResult"].get("error") is not None, str(rv["guestSseResult"]))
    req("revoke_post_connections_rejected", rv["postRevokeHttpsRejected"] and rv["postRevokeTcpRejected"], str(rv))
    req("revoke_guest_alive", rv["guestStillAlive"])

    st = report["stop"]
    req("broker_clean_exit", st["brokerExit"] == 0 and (st["denied"] or 0) > 0, str(st))
    expected_net_mode = "shm-wintun" if args.net_wintun else "shm-fast"
    req("net_transport_mode", st["netMode"] == expected_net_mode, f"got={st['netMode']} want={expected_net_mode}")

    failed = [{"name": n, "detail": d} for n, ok, d in assertions if not ok]
    report["assertionsTotal"] = len(assertions)
    report["assertionsPassed"] = len(assertions) - len(failed)
    report["failures"] = failed
    report["passed"] = len(failed) == 0
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", required=True, help="Isolated Chrix runtime directory containing chrix.exe and worker/")
    ap.add_argument("--assets", required=True, help="Path to amd64 assets manifest.json")
    ap.add_argument("--work-dir", default="", help="Isolated scratch directory (default: temp dir)")
    ap.add_argument("--cpus", type=int, default=2)
    ap.add_argument("--ram", type=int, default=256)
    ap.add_argument("--idle-sec", type=float, default=35.0, help="Silent SSE idle keep-alive duration in seconds (>30s)")
    ap.add_argument("--bulk-mb", type=int, default=32, help="Bulk download payload size in MiB")
    ap.add_argument("--bulk-rounds", type=int, default=3, help="Number of rounds for bulk RX throughput")
    ap.add_argument("--offline", action="store_true", help="Skip external internet DNS/HTTPS checks")
    ap.add_argument("--compare-wsl", action="store_true", help="Also run same-server bulk RX throughput in WSL2")
    ap.add_argument("--wsl-distro", default="Ubuntu-26.04")
    ap.add_argument("--net-wintun", action="store_true", help="Test elevated --net-wintun instead of --net-fast")
    ap.add_argument("--keep-home", action="store_true", help="Keep isolated CHRIX_HOME after run")
    ap.add_argument("--out", default="", help="Write JSON report to this path")
    args = ap.parse_args()

    tmp_ctx = None
    if not args.work_dir:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="chrix-f03-")
        args.work_dir = tmp_ctx.name
    try:
        report = run_suite(args)
        txt = json.dumps(report, indent=2, ensure_ascii=False)
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(txt + "\n", encoding="utf-8")
        print("\n=== F0.3 SUMMARY ===", flush=True)
        print(f"passed={report['passed']} ({report.get('assertionsPassed', 0)}/{report.get('assertionsTotal', 0)})", flush=True)
        if report.get("failures"):
            print("FAILURES:", json.dumps(report["failures"], indent=2), flush=True)
        return 0 if report["passed"] or report.get("skipped") else 1
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    sys.exit(main())
