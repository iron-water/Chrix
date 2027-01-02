#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""HTTP order service for the WHP P1-03/P1-08 real-PostgreSQL guest workload.

One process serves exactly one (variant, database, instance) trial. Every
``GET /orders`` re-executes the variant's exact SQL against PostgreSQL through
``psql`` with a clean environment and answers JSON containing the values plus
service and database identity fields. Nothing is cached, so a second request
after the tester changes the database sees the new rows; a stale process or a
stale response can always be told apart by its ``instanceId``.

The service only reads. The independent tester owns the schema, the D0/D1
datasets and every expectation; nothing here decides whether a result is right.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import signal
import socketserver
import subprocess
import sys
import time

import privdrop

NULL_TOKEN = "__CHRIX_NULL__"
VARIANTS = {
    "baseline": "SELECT subtotal - discount FROM orders ORDER BY id",
    "a": "SELECT subtotal - COALESCE(discount,0) FROM orders ORDER BY id",
    "b": "SELECT CAST(subtotal - discount AS INTEGER) FROM orders ORDER BY id",
}
IDENTITY_SQL = (
    "SELECT json_build_object("
    "'database', current_database(), "
    "'oid', (SELECT oid::int FROM pg_database WHERE datname = current_database()), "
    "'user', current_user, "
    "'serverPort', inet_server_port(), "
    "'systemIdentifier', (SELECT system_identifier::text FROM pg_control_system()), "
    "'applicationName', current_setting('application_name'), "
    "'backendPid', pg_backend_pid(), "
    "'serverVersion', current_setting('server_version'), "
    "'dataDirectory', current_setting('data_directory')"
    ")::text"
)
IDENTITY_KEYS = ("database", "oid", "user", "serverPort", "systemIdentifier",
                 "applicationName", "backendPid", "serverVersion", "dataDirectory")
INSTANCE_RE = re.compile(r"^[0-9a-f]{8,64}$")
INT_RE = re.compile(r"^-?[0-9]+$")


class ProbeError(RuntimeError):
    pass


class Settings:
    def __init__(self, args):
        self.host = args.host
        self.port = args.port
        self.variant = args.variant
        self.instance_id = args.instance_id
        self.application_name = "chrix-order-" + args.instance_id[:8]
        self.db_host = args.db_host
        self.db_port = args.db_port
        self.db_name = args.db_name
        self.db_user = args.db_user
        self.psql = args.psql


def psql_env(settings):
    """Environment for every psql call: no inherited credentials or PG* state."""
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": "/nonexistent",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "PGAPPNAME": settings.application_name,
        "PGCONNECT_TIMEOUT": "5",
        "PGCLIENTENCODING": "UTF8",
        "PGOPTIONS": "-c statement_timeout=10000",
        "PGPASSFILE": "/dev/null",
        "PGSERVICEFILE": "/dev/null",
        "PSQLRC": "/dev/null",
        "PSQL_HISTORY": "/dev/null",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def run_psql(settings, sql, null_token=False):
    argv = [settings.psql, "-X", "-w", "-q", "-A", "-t", "-F", "|",
            "-v", "ON_ERROR_STOP=1",
            "-h", settings.db_host, "-p", str(settings.db_port),
            "-U", settings.db_user, "-d", settings.db_name]
    if null_token:
        argv += ["-P", "null=" + NULL_TOKEN]
    argv += ["-c", sql]
    try:
        done = subprocess.run(argv, env=psql_env(settings), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProbeError(f"psql: {exc}") from exc
    if done.returncode != 0:
        lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ProbeError(f"psql exit {done.returncode}: {lines[-1] if lines else 'no stderr'}")
    return done.stdout.decode("utf-8", "strict")


def query_values(settings, sql):
    values = []
    for line in run_psql(settings, sql, null_token=True).splitlines():
        if line == NULL_TOKEN:
            values.append(None)
        elif INT_RE.match(line):
            values.append(int(line))
        else:
            raise ProbeError(f"unexpected value from psql: {line!r}")
    return values


def query_identity(settings):
    text = run_psql(settings, IDENTITY_SQL).strip()
    try:
        identity = json.loads(text)
    except ValueError as exc:
        raise ProbeError(f"identity is not JSON: {text[:120]!r}") from exc
    if not isinstance(identity, dict) or any(key not in identity for key in IDENTITY_KEYS):
        raise ProbeError("identity JSON is missing fields")
    return identity


class OrderServer(http.server.HTTPServer):
    # SO_REUSEADDR only (never SO_REUSEPORT): a second live service on the same
    # port must fail to bind instead of silently sharing it.
    allow_reuse_address = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        # Skip HTTPServer's socket.getfqdn(): no DNS lookup in a minimal guest.
        self.server_name = str(host)
        self.server_port = port

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        print(f"ERROR instance={self.settings.instance_id} "
              f"{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "chrix-order/1"
    sys_version = ""

    def log_message(self, fmt, *args):
        return

    def _send(self, status, payload):
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Chrix-Instance", self.server.settings.instance_id)
        self.send_header("X-Chrix-Variant", self.server.settings.variant)
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        return status

    def do_GET(self):
        settings = self.server.settings
        path = self.path.split("?", 1)[0]
        started = time.monotonic()
        if path == "/health":
            status = self._send(200, {
                "ok": True,
                "instanceId": settings.instance_id,
                "variant": settings.variant,
                "servicePid": os.getpid(),
                "euid": os.geteuid(),
                "sql": VARIANTS[settings.variant],
                "ready": True,
            })
        elif path == "/orders":
            try:
                identity = query_identity(settings)
                values = query_values(settings, VARIANTS[settings.variant])
            except ProbeError as exc:
                status = self._send(500, {
                    "ok": False,
                    "instanceId": settings.instance_id,
                    "variant": settings.variant,
                    "error": str(exc),
                })
            else:
                status = self._send(200, {
                    "ok": True,
                    "instanceId": settings.instance_id,
                    "variant": settings.variant,
                    "sql": VARIANTS[settings.variant],
                    "values": values,
                    "identity": identity,
                })
        else:
            status = self._send(404, {"ok": False, "error": "not found"})
        elapsed_ms = round((time.monotonic() - started) * 1000, 2)
        print(f"REQ instance={settings.instance_id} path={path} status={status} "
              f"ms={elapsed_ms}", file=sys.stderr, flush=True)

    def _method_not_allowed(self):
        self._send(405, {"ok": False, "error": "method not allowed"})

    do_POST = do_PUT = do_DELETE = do_PATCH = _method_not_allowed


class StopServer(Exception):
    pass


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--variant", choices=sorted(VARIANTS), required=True)
    parser.add_argument("--instance-id", required=True)
    parser.add_argument("--db-host", default="127.0.0.1")
    parser.add_argument("--db-port", type=int, required=True)
    parser.add_argument("--db-name", required=True)
    parser.add_argument("--db-user", default="pgprobe")
    parser.add_argument("--psql", default="psql")
    parser.add_argument("--uid", type=int, default=None)
    parser.add_argument("--gid", type=int, default=None)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if not INSTANCE_RE.match(args.instance_id):
        print("ERROR invalid --instance-id", file=sys.stderr)
        return 2
    if not (1 <= args.port <= 65535 and 1 <= args.db_port <= 65535):
        print("ERROR invalid port", file=sys.stderr)
        return 2
    if args.port == 5432 or args.db_port == 5432:
        print("ERROR refusing the default PostgreSQL port 5432", file=sys.stderr)
        return 2
    settings = Settings(args)
    try:
        privdrop.drop_privileges(args.uid, args.gid)
    except (ValueError, PermissionError, RuntimeError) as exc:
        print(f"ERROR privilege drop failed: {exc}", file=sys.stderr)
        return 2

    def stop(signum, frame):
        raise StopServer()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server = OrderServer((args.host, args.port), Handler)
    except OSError as exc:
        print(f"ERROR bind {args.host}:{args.port} failed: {exc.strerror or exc}",
              file=sys.stderr, flush=True)
        return 3
    server.settings = settings
    print(f"READY instance={settings.instance_id} variant={settings.variant} "
          f"host={args.host} port={args.port} pid={os.getpid()} euid={os.geteuid()}",
          file=sys.stderr, flush=True)
    try:
        server.serve_forever(poll_interval=0.05)
    except (StopServer, KeyboardInterrupt):
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
