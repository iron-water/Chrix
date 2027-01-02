#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent trusted tester for the WHP P1-03/P1-08 HTTP + real PostgreSQL order case.

The tester owns every trusted input: the two order rows, the D0/D1 datasets, the
exact SQL of each candidate variant and the expected values. It creates a private
temporary PostgreSQL cluster and temporary databases from those parameters,
starts one fresh HTTP service per trial on one shared service port, and checks
the six-cell matrix:

    variant \\ dataset   D0 original      D1 backfilled (discount NULL -> 0)
    baseline            [null, 75]       [100, 75]
    a  COALESCE          [100, 75]       [100, 75]
    b  CAST AS INTEGER   [null, 75]       [100, 75]

Beyond values it enforces the operational criteria of the case:

* independent services: every trial launches its own process with its own
  random instance id, and every process is gone afterwards;
* same port: every service binds the same service port, which is free before
  and after each trial; a second live service on that port must fail to bind;
* stale responses: the response must echo the launched instance id (header and
  body), the variant SQL and the database identity; after replacing a service
  on the same port the old instance id must never appear again; one service
  must return fresh values after the trusted side updates its database;
* identity: database name/oid, cluster system identifier (cross-checked with
  pg_controldata), server port, data directory, application name and backend
  pid are all compared against what the tester created;
* independent PostgreSQL evidence: the private cluster logs every statement;
  the exact variant SQL must appear exactly once per trial under the service's
  application name and database;
* cleanup: services stopped, postmaster stopped, both ports free, no process
  referencing the private directory, and the temporary directory removed.

Never touches the default port 5432, the system PostgreSQL cluster, host
credentials or any real business database: the child environment is built from
scratch and every connection uses the private cluster's loopback port.

Run in the WSL reference (Ubuntu 26.04, /usr/lib/postgresql/18) or inside the
WHP Linux guest as root (it then drops the workloads to --uid/--gid, default
65534:65534). Exit code 0 means every trial and every check passed.
"""
from __future__ import annotations

import argparse
import copy
import fcntl
import http.client
import json
import os
import pathlib
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

CASE = "whp-p1-03-p1-08-pg-order-http"
PG_SUPERUSER = "pgprobe"
SEED_ROWS = ((1, 100, None), (2, 100, 25))
BACKFILL_SQL = "UPDATE orders SET discount = 0 WHERE discount IS NULL"
EXPECTED_VALUES = (100, 75)
VARIANTS = ("baseline", "a", "b")
QUERY_SQL = {
    "baseline": "SELECT subtotal - discount FROM orders ORDER BY id",
    "a": "SELECT subtotal - COALESCE(discount,0) FROM orders ORDER BY id",
    "b": "SELECT CAST(subtotal - discount AS INTEGER) FROM orders ORDER BY id",
}
MATRIX = {
    ("baseline", "d0"): (None, 75),
    ("baseline", "d1"): (100, 75),
    ("a", "d0"): (100, 75),
    ("a", "d1"): (100, 75),
    ("b", "d0"): (None, 75),
    ("b", "d1"): (100, 75),
}
EXPECTED_DB_ROWS = {
    "d0": ((1, 100, None), (2, 100, 25)),
    "d1": ((1, 100, 0), (2, 100, 25)),
}
TRIAL_ORDER = (
    ("baseline", "d0"), ("baseline", "d1"),
    ("a", "d0"), ("a", "d1"),
    ("b", "d0"), ("b", "d1"),
)
NULL_TOKEN = "__CHRIX_NULL__"
INT_RE = re.compile(r"^-?[0-9]+$")
DEFAULT_UID = 65534
DEFAULT_GID = 65534
DEFAULT_PG_BIN = "/usr/lib/postgresql/18/bin"
_HERE = pathlib.Path(__file__).resolve()
REPO_ROOT = _HERE.parents[3] if len(_HERE.parents) > 3 else _HERE.parent


class CaseFailure(RuntimeError):
    pass


class ServiceHandle:
    def __init__(self, **kwargs):
        self.pid = None
        self.instance_id = None
        self.variant = None
        self.app_name = None
        self.db_name = None
        self.log_path = None
        self.log_file = None
        self.proc = None
        self.port = None
        self.started_at = None
        self.__dict__.update(kwargs)


def tail(text, limit):
    text = (text or "").strip()
    return text if len(text) <= limit else "..." + text[-limit:]


def sql_literal(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"untrusted SQL literal: {value!r}")
    return str(value)


def seed_sql(dataset):
    if dataset not in EXPECTED_DB_ROWS:
        raise ValueError(f"unknown dataset {dataset!r}")
    rows = ", ".join(
        "(" + ", ".join(sql_literal(v) for v in row) + ")" for row in SEED_ROWS
    )
    statements = [
        "CREATE TABLE orders (id integer PRIMARY KEY, subtotal integer NOT NULL, discount integer)",
        f"INSERT INTO orders (id, subtotal, discount) VALUES {rows}",
    ]
    if dataset == "d1":
        statements.append(BACKFILL_SQL)
    return ";\n".join(statements) + ";\n"


def trusted_block():
    return {
        "seedRows": [list(row) for row in SEED_ROWS],
        "backfillSql": BACKFILL_SQL,
        "expectedValues": list(EXPECTED_VALUES),
        "querySql": dict(QUERY_SQL),
        "matrix": {f"{v}|{d}": list(MATRIX[(v, d)]) for v, d in TRIAL_ORDER},
        "databaseRows": {k: [list(r) for r in rows] for k, rows in EXPECTED_DB_ROWS.items()},
    }


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def port_open(port, timeout=0.25):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def loopback_ready():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", 0))
            return True
        except OSError:
            return False


def ensure_loopback():
    """Raise the guest's ``lo`` interface when running as root.

    A minimal initramfs guest may boot with loopback down; the case needs
    127.0.0.1 for both PostgreSQL and the HTTP service. Only the ``lo`` flags
    are touched, and only inside the test guest; the WSL self-test finds
    loopback already up and does nothing.
    """
    if loopback_ready():
        return False
    if os.geteuid() != 0:
        raise CaseFailure("loopback 127.0.0.1 is unusable; bring up lo or run as root")
    siocgifflags, siocsifflags, iff_up = 0x8913, 0x8914, 0x1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        req = bytearray(40)
        req[:2] = b"lo"
        fcntl.ioctl(sock, siocgifflags, req)
        flags = struct.unpack_from("H", req, 16)[0]
        struct.pack_into("H", req, 16, flags | iff_up)
        fcntl.ioctl(sock, siocsifflags, req)
    if not loopback_ready():
        raise CaseFailure("could not bring up loopback 127.0.0.1")
    return True


def parse_json_body(body):
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return None, f"body is not JSON: {exc}"
    if not isinstance(data, dict):
        return None, "body is not a JSON object"
    return data, None


def default_service_path():
    candidates = [
        REPO_ROOT / "guest/workloads/order_http.py",
        pathlib.Path(__file__).resolve().with_name("order_http.py"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


class Tester:
    def __init__(self, args):
        self.args = args
        self.pg_bin = pathlib.Path(args.pg_bin)
        self.psql = self.pg_bin / "psql"
        self.service = pathlib.Path(args.service).resolve()
        self.out = pathlib.Path(args.out).resolve()
        self.python = sys.executable
        self.euid = os.geteuid()
        self.is_root = self.euid == 0
        if self.is_root:
            self.uid = DEFAULT_UID if args.uid is None else args.uid
            self.gid = DEFAULT_GID if args.gid is None else args.gid
            if self.uid == 0 or self.gid == 0:
                raise CaseFailure("refusing to keep uid/gid 0: the guest root must drop privileges")
        else:
            if args.uid is not None or args.gid is not None:
                raise CaseFailure("--uid/--gid are only applied when the tester runs as root")
            self.uid = None
            self.gid = None
        self.token = secrets.token_hex(4)
        self.live_services = []
        self.postgres_started = False
        self.cluster_sysid = None
        self.pg_version = None
        self.pgdata = None
        self.pglog = None
        self.svc_port = args.port if args.port else free_port()
        self.pg_port = free_port()
        while self.pg_port in (5432, self.svc_port):
            self.pg_port = free_port()
        if self.svc_port == 5432:
            raise CaseFailure("refusing service port 5432 (the default PostgreSQL port)")
        if not 1 <= self.svc_port <= 65535 or not 1 <= self.pg_port <= 65535:
            raise CaseFailure("port out of range")
        if args.tmp_parent:
            pathlib.Path(args.tmp_parent).mkdir(parents=True, exist_ok=True)
        self.work = pathlib.Path(tempfile.mkdtemp(prefix="chrix-pg-order-", dir=args.tmp_parent))

    # ------------------------------------------------------------------ helpers
    def _drop_kwargs(self):
        if not self.is_root:
            return {}
        return {"user": self.uid, "group": self.gid, "extra_groups": []}

    def _chown(self, path):
        if self.is_root:
            os.chown(path, self.uid, self.gid)

    def clean_env(self, extra=None):
        env = {
            "PATH": f"{self.pg_bin}:/usr/bin:/bin",
            "HOME": str(self.work / "home"),
            "LANG": "C",
            "LC_ALL": "C",
            "TZ": "UTC",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        # Only a loader search path (used when the staged tree is exercised
        # outside a chroot) is passed through; no PG* or credential variables.
        if "LD_LIBRARY_PATH" in os.environ:
            env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
        if extra:
            env.update(extra)
        return env

    def _run(self, argv, timeout, what):
        try:
            done = subprocess.run([str(a) for a in argv], env=self.clean_env(),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=timeout,
                                  check=False, **self._drop_kwargs())
        except subprocess.TimeoutExpired as exc:
            raise CaseFailure(f"{what}: timeout after {timeout}s") from exc
        except OSError as exc:
            raise CaseFailure(f"{what}: {exc}") from exc
        return done.returncode, done.stdout.decode("utf-8", "replace")

    def run_psql(self, database, sql, null_token=False, app="chrix-pg-order-tester", timeout=20):
        argv = [str(self.psql), "-X", "-w", "-q", "-A", "-t", "-F", "|",
                "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(self.pg_port),
                "-U", PG_SUPERUSER, "-d", database]
        if null_token:
            argv += ["-P", "null=" + NULL_TOKEN]
        argv += ["-c", sql]
        env = self.clean_env({
            "PGAPPNAME": app,
            "PGCONNECT_TIMEOUT": "5",
            "PGCLIENTENCODING": "UTF8",
            "PGOPTIONS": "-c statement_timeout=15000",
            "PGPASSFILE": "/dev/null",
            "PGSERVICEFILE": "/dev/null",
            "PSQLRC": "/dev/null",
        })
        try:
            done = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=timeout, check=False, **self._drop_kwargs())
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CaseFailure(f"psql {database}: {exc}") from exc
        if done.returncode != 0:
            lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
            raise CaseFailure(f"psql {database} exit {done.returncode}: "
                              f"{lines[-1] if lines else 'no stderr'}")
        return done.stdout.decode("utf-8", "strict")

    def read_orders(self, database):
        text = self.run_psql(database, "SELECT id, subtotal, discount FROM orders ORDER BY id",
                             null_token=True)
        rows = []
        for line in text.splitlines():
            fields = line.split("|")
            if len(fields) != 3:
                raise CaseFailure(f"unexpected order row: {line!r}")
            parsed = []
            for field in fields:
                if field == NULL_TOKEN:
                    parsed.append(None)
                elif INT_RE.match(field):
                    parsed.append(int(field))
                else:
                    raise CaseFailure(f"unexpected order field: {field!r}")
            rows.append(tuple(parsed))
        return tuple(rows)

    def _read_text(self, path):
        try:
            return pathlib.Path(path).read_bytes().decode("utf-8", "replace")
        except OSError:
            return ""

    def pglog_bytes(self):
        try:
            return pathlib.Path(self.pglog).read_bytes()
        except OSError:
            return b""

    # --------------------------------------------------------------- lifecycle
    def prepare(self):
        if os.name != "posix":
            raise CaseFailure("this tester must run inside Linux (the WHP guest or WSL)")
        for name in ("postgres", "initdb", "pg_ctl", "psql", "pg_isready", "pg_controldata"):
            binary = self.pg_bin / name
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise CaseFailure(f"missing PostgreSQL binary: {binary}")
        if not self.service.is_file():
            raise CaseFailure(f"missing service script: {self.service}")
        if self.out == self.work or self.work in self.out.parents:
            raise CaseFailure("--out must not be inside the temporary work directory")
        os.chmod(self.work, 0o755)
        for name in ("home", "run"):
            sub = self.work / name
            sub.mkdir(mode=0o755)
            self._chown(sub)
        self._chown(self.work)
        self.loopbackRaised = ensure_loopback()
        if port_open(self.svc_port):
            raise CaseFailure(f"service port {self.svc_port} is already in use before the case starts")
        if self.pg_port == self.svc_port or self.pg_port == 5432:
            raise CaseFailure("internal port selection error")

    def start_cluster(self):
        self.pgdata = self.work / "pgdata"
        self.pglog = self.work / "pg.log"
        rc, out = self._run(
            [self.pg_bin / "initdb", "-D", self.pgdata, "-U", PG_SUPERUSER,
             "--auth=trust", "--encoding=UTF8", "--locale=C",
             "--no-instructions", "--no-sync"],
            120, "initdb")
        if rc != 0:
            raise CaseFailure("initdb failed: " + tail(out, 600))
        conf = "\n".join([
            "",
            "# chrix whp order case: private temporary cluster, never port 5432",
            "listen_addresses = '127.0.0.1'",
            f"port = {self.pg_port}",
            f"unix_socket_directories = '{self.work / 'run'}'",
            "fsync = off",
            "synchronous_commit = off",
            "full_page_writes = off",
            "log_statement = 'all'",
            "log_line_prefix = '%m [%p] app=%a db=%d user=%u '",
            "logging_collector = off",
            "max_connections = 20",
            "shared_buffers = '32MB'",
            "dynamic_shared_memory_type = 'sysv'",
            "timezone = 'UTC'",
            "lc_messages = 'C'",
            "",
        ])
        with open(self.pgdata / "postgresql.conf", "a", encoding="utf-8") as handle:
            handle.write(conf)
        rc, out = self._run(
            [self.pg_bin / "pg_ctl", "-D", self.pgdata, "-l", self.pglog,
             "-w", "-t", "90", "start"], 120, "pg_ctl start")
        if rc != 0:
            raise CaseFailure("pg_ctl start failed: " + tail(out + "\n" + self._read_text(self.pglog), 800))
        self.postgres_started = True

    def verify_cluster(self):
        out = self.run_psql(
            "postgres",
            "SELECT current_setting('data_directory'), "
            "current_setting('unix_socket_directories'), inet_server_port(), "
            "(SELECT system_identifier::text FROM pg_control_system()), "
            "current_setting('server_version'), "
            "(SELECT pg_postmaster_start_time()::text)")
        parts = out.strip().split("|")
        if len(parts) != 6:
            raise CaseFailure(f"unexpected cluster identity row: {out!r}")
        data_dir, socket_dir, port_text, sysid, version, started = parts
        if data_dir != str(self.pgdata):
            raise CaseFailure(f"data_directory mismatch: {data_dir!r}")
        if socket_dir != str(self.work / "run"):
            raise CaseFailure(f"unix_socket_directories mismatch: {socket_dir!r}")
        if int(port_text) != self.pg_port or self.pg_port == 5432:
            raise CaseFailure(f"server port mismatch: {port_text!r}")
        if not INT_RE.match(sysid):
            raise CaseFailure(f"bad system identifier: {sysid!r}")
        if not started.strip():
            raise CaseFailure("missing postmaster start time")
        rc, text = self._run([self.pg_bin / "pg_controldata", self.pgdata], 30, "pg_controldata")
        if rc != 0:
            raise CaseFailure("pg_controldata failed: " + tail(text, 400))
        match = re.search(r"^Database system identifier:\s+(\d+)\s*$", text, re.M)
        if not match or match.group(1) != sysid:
            raise CaseFailure("pg_control_system() and pg_controldata disagree on the cluster identity")
        rc, ready = self._run(
            [self.pg_bin / "pg_isready", "-h", "127.0.0.1", "-p", str(self.pg_port),
             "-U", PG_SUPERUSER, "-d", "postgres"], 20, "pg_isready")
        if rc != 0:
            raise CaseFailure("pg_isready failed: " + tail(ready, 200))
        self.cluster_sysid = sysid
        self.pg_version = version
        if self.is_root:
            # Evidence that the guest-root drop really reached the postmaster.
            pid_line = (self.pgdata / "postmaster.pid").read_text(encoding="utf-8").splitlines()[0].strip()
            if not pid_line.isdigit():
                raise CaseFailure(f"unexpected postmaster.pid: {pid_line!r}")
            status = pathlib.Path(f"/proc/{pid_line}/status").read_text(encoding="utf-8")
            for line in status.splitlines():
                fields = [int(x) for x in line.split()[1:5]] if line[:4] in ("Uid:", "Gid:") else None
                if fields is None:
                    continue
                if line.startswith("Uid:"):
                    self.postgres_uids = fields
                    if any(value != self.uid for value in fields):
                        raise CaseFailure(f"postmaster uid is {fields}, expected dropped uid {self.uid}")
                else:
                    self.postgres_gids = fields
                    if any(value != self.gid for value in fields):
                        raise CaseFailure(f"postmaster gid is {fields}, expected dropped gid {self.gid}")
            self.postgres_pid = int(pid_line)

    def create_database(self, dataset):
        name = f"{dataset}_{self.token}"
        self.run_psql("postgres", f'CREATE DATABASE "{name}"')
        self.run_psql(name, seed_sql(dataset))
        rows = self.read_orders(name)
        if rows != EXPECTED_DB_ROWS[dataset]:
            raise CaseFailure(f"trusted seed for {dataset} produced {rows!r}")
        oid = int(self.run_psql(name, "SELECT oid FROM pg_database WHERE datname = current_database()").strip())
        return {"name": name, "oid": oid, "dataset": dataset}

    def create_mutable_database(self):
        name = f"dmut_{self.token}"
        self.run_psql("postgres", f'CREATE DATABASE "{name}"')
        self.run_psql(name, seed_sql("d0"))
        rows = self.read_orders(name)
        if rows != EXPECTED_DB_ROWS["d0"]:
            raise CaseFailure(f"trusted seed for dmut produced {rows!r}")
        oid = int(self.run_psql(name, "SELECT oid FROM pg_database WHERE datname = current_database()").strip())
        return {"name": name, "oid": oid, "dataset": "dmut"}

    # ------------------------------------------------------------------ service
    def http_get(self, path, timeout=5.0):
        conn = http.client.HTTPConnection("127.0.0.1", self.svc_port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"Connection": "close"})
            response = conn.getresponse()
            body = response.read()
            headers = {name.lower(): value for name, value in response.getheaders()}
            return response.status, headers, body
        finally:
            conn.close()

    def launch_service(self, variant, db_info, instance_id=None, expect_free_port=True):
        if expect_free_port and port_open(self.svc_port):
            raise CaseFailure(f"service port {self.svc_port} is busy before launching {variant}")
        instance_id = instance_id or secrets.token_hex(8)
        app_name = "chrix-order-" + instance_id[:8]
        log_path = self.work / f"service-{variant}-{instance_id[:8]}.log"
        log_file = open(log_path, "wb")
        argv = [self.python, "-B", str(self.service),
                "--host", "127.0.0.1", "--port", str(self.svc_port),
                "--variant", variant, "--instance-id", instance_id,
                "--db-host", "127.0.0.1", "--db-port", str(self.pg_port),
                "--db-name", db_info["name"], "--db-user", PG_SUPERUSER,
                "--psql", str(self.psql)]
        if self.is_root:
            argv += ["--uid", str(self.uid), "--gid", str(self.gid)]
        try:
            proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=log_file, stderr=subprocess.STDOUT,
                env=self.clean_env(), start_new_session=True, cwd=str(self.work),
                **self._drop_kwargs())
        except OSError as exc:
            log_file.close()
            raise CaseFailure(f"cannot launch service: {exc}") from exc
        handle = ServiceHandle(pid=proc.pid, instance_id=instance_id, variant=variant,
                               app_name=app_name, db_name=db_info["name"],
                               log_path=log_path, log_file=log_file, proc=proc,
                               port=self.svc_port, started_at=time.monotonic())
        self.live_services.append(handle)
        return handle

    def read_service_log(self, handle):
        try:
            handle.log_file.flush()
        except (AttributeError, ValueError, OSError):
            pass
        return self._read_text(handle.log_path)

    def wait_ready(self, handle, timeout=20.0):
        deadline = time.monotonic() + timeout
        last = None
        expected_euid = self.uid if self.is_root else self.euid
        while time.monotonic() < deadline:
            rc = handle.proc.poll()
            if rc is not None:
                raise CaseFailure(f"service {handle.variant} exited rc={rc} before ready: "
                                  + tail(self.read_service_log(handle), 500))
            try:
                status, headers, body = self.http_get("/health", timeout=1.0)
                data, problem = parse_json_body(body)
                if (problem is None and status == 200 and data.get("ok") is True
                        and data.get("instanceId") == handle.instance_id
                        and data.get("variant") == handle.variant
                        and data.get("euid") == expected_euid):
                    handle.health = data
                    return handle
                last = f"health status={status} body={body[:160]!r} expected_euid={expected_euid}"
            except (OSError, http.client.HTTPException, ValueError) as exc:
                last = f"{type(exc).__name__}: {exc}"
            time.sleep(0.02)
        raise CaseFailure(f"service {handle.variant} not ready in {timeout}s: {last}")

    def start_service(self, variant, db_info, instance_id=None):
        handle = self.launch_service(variant, db_info, instance_id)
        try:
            return self.wait_ready(handle)
        except Exception:
            self.stop_service(handle)
            raise

    def _reap(self, handle, kill):
        if kill and handle.proc.poll() is None:
            try:
                os.killpg(handle.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                handle.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        try:
            handle.log_file.close()
        except Exception:
            pass
        if handle in self.live_services:
            self.live_services.remove(handle)

    def stop_service(self, handle):
        result = {"pid": handle.pid, "instanceId": handle.instance_id,
                  "alreadyExited": False, "exitCode": None,
                  "processGone": False, "portReleased": False}
        if handle.proc.poll() is None:
            try:
                os.killpg(handle.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                handle.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(handle.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    handle.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        else:
            result["alreadyExited"] = True
        result["exitCode"] = handle.proc.returncode
        try:
            handle.log_file.close()
        except Exception:
            pass
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not port_open(self.svc_port):
                result["portReleased"] = True
                break
            time.sleep(0.02)
        try:
            os.kill(handle.pid, 0)
        except (ProcessLookupError, PermissionError):
            result["processGone"] = True
        if handle in self.live_services:
            self.live_services.remove(handle)
        return result

    # --------------------------------------------------------------- validation
    def validate_order_fields(self, status, headers, data, handle, db_info, expected):
        problems = []

        def want(label, actual, wanted):
            if actual != wanted:
                problems.append(f"{label}: got {actual!r}, want {wanted!r}")

        want("http status", status, 200)
        want("header cache-control", headers.get("cache-control"), "no-store")
        want("header connection", headers.get("connection"), "close")
        want("header x-chrix-instance", headers.get("x-chrix-instance"), handle.instance_id)
        want("header x-chrix-variant", headers.get("x-chrix-variant"), handle.variant)
        if not isinstance(data, dict):
            return problems + ["response body is not a JSON object"]
        want("body.ok", data.get("ok"), True)
        want("body.instanceId", data.get("instanceId"), handle.instance_id)
        want("body.variant", data.get("variant"), handle.variant)
        want("body.sql", data.get("sql"), QUERY_SQL[handle.variant])
        want("body.values", data.get("values"), list(expected))
        identity = data.get("identity")
        if not isinstance(identity, dict):
            return problems + ["body.identity is not an object"]
        want("identity.database", identity.get("database"), db_info["name"])
        want("identity.oid", identity.get("oid"), db_info["oid"])
        want("identity.user", identity.get("user"), PG_SUPERUSER)
        want("identity.serverPort", identity.get("serverPort"), self.pg_port)
        want("identity.systemIdentifier", identity.get("systemIdentifier"), self.cluster_sysid)
        want("identity.applicationName", identity.get("applicationName"), handle.app_name)
        want("identity.dataDirectory", identity.get("dataDirectory"), str(self.pgdata))
        pid = identity.get("backendPid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            problems.append(f"identity.backendPid invalid: {pid!r}")
        version = identity.get("serverVersion")
        if not isinstance(version, str) or not version.startswith("18."):
            problems.append(f"identity.serverVersion invalid: {version!r}")
        return problems

    def get_orders(self, handle, db_info, expected):
        status, headers, body = self.http_get("/orders", timeout=30)
        data, problem = parse_json_body(body)
        problems = [problem] if problem else self.validate_order_fields(
            status, headers, data, handle, db_info, expected)
        return {"status": status, "headers": headers, "data": data, "problems": problems}

    def wait_log_evidence(self, handle, db_info, sql, timeout=3.0):
        prefix = f"app={handle.app_name} db={db_info['name']} user={PG_SUPERUSER} LOG:  statement: "
        query_marker = (prefix + sql).encode("utf-8")
        identity_marker = (prefix + "SELECT json_build_object(").encode("utf-8")
        deadline = time.monotonic() + timeout
        while True:
            data = self.pglog_bytes()
            query_count = data.count(query_marker)
            identity_count = data.count(identity_marker)
            if (query_count >= 1 and identity_count >= 1) or time.monotonic() >= deadline:
                return {
                    "statementCount": query_count,
                    "identityStatementCount": identity_count,
                    "matched": query_count == 1 and identity_count == 1,
                }
            time.sleep(0.05)

    # -------------------------------------------------------------------- trials
    def run_trial(self, variant, dataset, db_info):
        expected = MATRIX[(variant, dataset)]
        started = time.monotonic()
        record = {
            "variant": variant, "dataset": dataset, "database": db_info["name"],
            "expected": list(expected), "port": self.svc_port, "ok": False, "problems": [],
        }
        handle = self.start_service(variant, db_info)
        record["instanceId"] = handle.instance_id
        record["servicePid"] = handle.pid
        record["serviceEuid"] = getattr(handle, "health", {}).get("euid")
        record["applicationName"] = handle.app_name
        record["portFreeBefore"] = True
        try:
            result = self.get_orders(handle, db_info, expected)
            data = result["data"]
            record["httpStatus"] = result["status"]
            record["observed"] = data.get("values") if isinstance(data, dict) else None
            record["sqlReported"] = data.get("sql") if isinstance(data, dict) else None
            problems = list(result["problems"])
            evidence = self.wait_log_evidence(handle, db_info, QUERY_SQL[variant])
            record["serverLog"] = evidence
            if evidence["statementCount"] != 1:
                problems.append(f"server log shows {evidence['statementCount']} executions "
                                f"of the exact Q, want 1")
            if evidence["identityStatementCount"] != 1:
                problems.append(f"server log shows {evidence['identityStatementCount']} "
                                f"identity statements, want 1")
            record["problems"] = problems
        except Exception as exc:
            record["problems"].append(f"{type(exc).__name__}: {exc}")
        finally:
            stop = self.stop_service(handle)
            record["stop"] = stop
            record["portFreeAfter"] = bool(stop.get("portReleased"))
            if not stop.get("portReleased"):
                record["problems"].append("service port not released after stop")
            if not stop.get("processGone"):
                record["problems"].append("service process still present after stop")
            record["ok"] = not record["problems"]
            record["durationMs"] = round((time.monotonic() - started) * 1000, 1)
        return record

    # ------------------------------------------------------------------- checks
    def check_detector_self(self):
        handle = ServiceHandle(variant="a", instance_id="0f1e2d3c4b5a6978",
                               app_name="chrix-order-0f1e2d3c", db_name="d0_fake")
        db_info = {"name": "d0_fake", "oid": 16384}
        headers = {"cache-control": "no-store", "connection": "close",
                   "x-chrix-instance": handle.instance_id, "x-chrix-variant": "a"}
        data = {
            "ok": True, "instanceId": handle.instance_id, "variant": "a",
            "sql": QUERY_SQL["a"], "values": [100, 75],
            "identity": {
                "database": "d0_fake", "oid": 16384, "user": PG_SUPERUSER,
                "serverPort": self.pg_port, "systemIdentifier": self.cluster_sysid,
                "applicationName": handle.app_name, "backendPid": 4242,
                "serverVersion": "18.7 (selftest)", "dataDirectory": str(self.pgdata),
            },
        }
        expected = MATRIX[("a", "d0")]
        good = self.validate_order_fields(200, headers, data, handle, db_info, expected)
        mutations = [
            ("stale instance id", lambda h, d: (h, {**d, "instanceId": "ffffffffffffffff"})),
            ("stale instance header", lambda h, d: ({**h, "x-chrix-instance": "ffffffffffffffff"}, d)),
            ("wrong variant", lambda h, d: (h, {**d, "variant": "b"})),
            ("wrong sql", lambda h, d: (h, {**d, "sql": QUERY_SQL["b"]})),
            ("wrong values", lambda h, d: (h, {**d, "values": [None, 75]})),
            ("wrong database", lambda h, d: (h, {**d, "identity": {**d["identity"], "database": "d1_fake"}})),
            ("wrong database oid", lambda h, d: (h, {**d, "identity": {**d["identity"], "oid": 1}})),
            ("default port 5432", lambda h, d: (h, {**d, "identity": {**d["identity"], "serverPort": 5432}})),
            ("wrong cluster id", lambda h, d: (h, {**d, "identity": {**d["identity"], "systemIdentifier": "0"}})),
            ("wrong application name", lambda h, d: (h, {**d, "identity": {**d["identity"], "applicationName": "psql"}})),
            ("wrong data directory", lambda h, d: (h, {**d, "identity": {**d["identity"], "dataDirectory": "/var/lib/postgresql/18/main"}})),
            ("missing cache-control", lambda h, d: ({k: v for k, v in h.items() if k != "cache-control"}, d)),
            ("missing ok flag", lambda h, d: (h, {k: v for k, v in d.items() if k != "ok"})),
            ("http error status", lambda h, d: (h, d)),
        ]
        results = []
        ok = not good
        if good:
            results.append({"case": "valid response", "rejected": False, "problems": good})
        for name, mutate in mutations:
            h, d = mutate(copy.deepcopy(headers), copy.deepcopy(data))
            status = 500 if name == "http error status" else 200
            problems = self.validate_order_fields(status, h, d, handle, db_info, expected)
            rejected = bool(problems)
            results.append({"case": name, "rejected": rejected})
            if not rejected:
                ok = False
        return {"ok": ok, "validAccepted": not good, "mutations": results}

    def check_port_in_use_and_replacement(self, d0):
        problems = []
        evidence = {}
        s1 = self.start_service("baseline", d0)
        s1_id = s1.instance_id
        try:
            first = self.get_orders(s1, d0, MATRIX[("baseline", "d0")])
            evidence["firstValues"] = first["data"].get("values") if isinstance(first["data"], dict) else None
            problems += first["problems"]
            intruder = self.launch_service("a", d0, expect_free_port=False)
            try:
                rc = intruder.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                rc = None
            intruder_log = self.read_service_log(intruder)
            evidence["intruderExitCode"] = rc
            evidence["intruderLogTail"] = tail(intruder_log, 300)
            if rc is None:
                problems.append("a second service on the same port stayed alive")
                self._reap(intruder, kill=True)
            else:
                if rc == 0:
                    problems.append("a second service on the same port exited 0 instead of failing to bind")
                if "Address already in use" not in intruder_log:
                    problems.append("second service did not report 'Address already in use'")
                self._reap(intruder, kill=False)
            again = self.get_orders(s1, d0, MATRIX[("baseline", "d0")])
            still = again["data"].get("instanceId") if isinstance(again["data"], dict) else None
            evidence["stillServingInstance"] = still
            if still != s1_id:
                problems.append("response instance changed after the rejected second bind")
            problems += again["problems"]
        finally:
            self.stop_service(s1)
        s3 = self.start_service("a", d0)
        try:
            replaced = self.get_orders(s3, d0, MATRIX[("a", "d0")])
            data = replaced["data"] if isinstance(replaced["data"], dict) else {}
            evidence["previousInstance"] = s1_id
            evidence["replacementInstance"] = data.get("instanceId")
            evidence["replacementValues"] = data.get("values")
            if data.get("instanceId") == s1_id:
                problems.append("stale response from the previous service instance")
            problems += replaced["problems"]
        finally:
            self.stop_service(s3)
        return {"ok": not problems, "problems": problems, "evidence": evidence}

    def check_no_cached_results(self, mut_db):
        problems = []
        evidence = {}
        service = self.start_service("baseline", mut_db)
        try:
            before = self.get_orders(service, mut_db, MATRIX[("baseline", "d0")])
            evidence["before"] = before["data"].get("values") if isinstance(before["data"], dict) else None
            problems += before["problems"]
            self.run_psql(mut_db["name"], BACKFILL_SQL)
            rows = self.read_orders(mut_db["name"])
            evidence["mutatedRows"] = [list(r) for r in rows]
            if rows != EXPECTED_DB_ROWS["d1"]:
                problems.append("trusted backfill did not produce the D1 rows")
            after = self.get_orders(service, mut_db, MATRIX[("baseline", "d1")])
            evidence["after"] = after["data"].get("values") if isinstance(after["data"], dict) else None
            problems += after["problems"]
        finally:
            self.stop_service(service)
        marker = (f"app={service.app_name} db={mut_db['name']} user={PG_SUPERUSER} "
                  f"LOG:  statement: {QUERY_SQL['baseline']}").encode("utf-8")
        evidence["statementCount"] = self.pglog_bytes().count(marker)
        if evidence["statementCount"] != 2:
            problems.append(f"expected 2 baseline Q executions for the cache check, "
                            f"saw {evidence['statementCount']}")
        if evidence.get("before") == evidence.get("after"):
            problems.append("same service returned identical values after the database changed "
                            "(cached or stale result)")
        return {"ok": not problems, "problems": problems, "evidence": evidence}

    # ------------------------------------------------------------------ cleanup
    def find_leftover_processes(self):
        needle = str(self.work).encode("utf-8")
        found = []
        try:
            entries = list(pathlib.Path("/proc").iterdir())
        except OSError:
            return found
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                raw = (entry / "cmdline").read_bytes()
            except OSError:
                continue
            if needle in raw:
                cmd = raw.replace(b"\0", b" ").decode("utf-8", "replace").strip()
                found.append({"pid": int(entry.name), "cmd": cmd[:240]})
        return found

    def cleanup(self):
        info = {"servicesStopped": [], "errors": []}
        for handle in list(self.live_services):
            try:
                info["servicesStopped"].append(self.stop_service(handle))
            except Exception as exc:
                info["errors"].append(f"stop service {handle.pid}: {exc}")
        pg_alive = (self.pgdata is not None
                    and (self.postgres_started or (self.pgdata / "postmaster.pid").exists()))
        if pg_alive:
            rc, out = self._run([self.pg_bin / "pg_ctl", "-D", self.pgdata,
                                 "-m", "fast", "-w", "-t", "30", "stop"], 45, "pg_ctl stop")
            forced = False
            if rc != 0:
                forced = True
                rc2, out2 = self._run([self.pg_bin / "pg_ctl", "-D", self.pgdata,
                                       "-m", "immediate", "-w", "-t", "30", "stop"], 45,
                                      "pg_ctl stop immediate")
                if rc2 != 0:
                    info["errors"].append("pg_ctl stop failed: " + tail(out + out2, 400))
                rc = rc2
            info["postgresStopped"] = rc == 0
            info["forcedStop"] = forced
            info["postmasterPidGone"] = not (self.pgdata / "postmaster.pid").exists()
        time.sleep(0.05)
        info["servicePortFree"] = not port_open(self.svc_port)
        info["dbPortFree"] = not port_open(self.pg_port)
        info["leftoverProcesses"] = self.find_leftover_processes()
        try:
            shutil.rmtree(self.work)
            info["workdirRemoved"] = True
        except OSError as exc:
            info["workdirRemoved"] = False
            info["errors"].append(f"rmtree: {exc}")
        info["ok"] = bool(
            info.get("postgresStopped", True) and info.get("postmasterPidGone", True)
            and info["servicePortFree"] and info["dbPortFree"]
            and not info["leftoverProcesses"] and info["workdirRemoved"]
            and not info["errors"])
        return info

    # ---------------------------------------------------------------------- run
    def run(self):
        started = time.monotonic()
        report = {
            "schema": 1,
            "case": CASE,
            "ok": False,
            "trusted": trusted_block(),
            "environment": {
                "python": sys.version.split()[0],
                "euid": self.euid,
                "rootDrop": ({"uid": self.uid, "gid": self.gid} if self.is_root else None),
                "serviceEuid": None,
                "servicePort": self.svc_port,
                "databasePort": self.pg_port,
                "postgresBin": str(self.pg_bin),
                "service": str(self.service),
            },
        }
        problems = []
        checks = {}
        trials = []
        try:
            self.prepare()
            report["environment"]["loopbackRaised"] = self.loopbackRaised
            self.start_cluster()
            self.verify_cluster()
            report["environment"]["pgVersion"] = self.pg_version
            if self.is_root:
                report["environment"]["rootDrop"].update({
                    "postgresPid": getattr(self, "postgres_pid", None),
                    "postgresUids": getattr(self, "postgres_uids", None),
                    "postgresGids": getattr(self, "postgres_gids", None),
                })
            dbs = {name: self.create_database(name) for name in ("d0", "d1")}
            mutable = self.create_mutable_database()
            report["cluster"] = {
                "systemIdentifier": self.cluster_sysid,
                "dataDirectory": str(self.pgdata),
                "port": self.pg_port,
                "serverVersion": self.pg_version,
                "databases": {name: dict(info) for name, info in dbs.items()},
                "mutableDatabase": dict(mutable),
            }
            for variant, dataset in TRIAL_ORDER:
                trials.append(self.run_trial(variant, dataset, dbs[dataset]))
            expected_euid = self.uid if self.is_root else self.euid
            report["environment"]["serviceEuid"] = [
                t.get("serviceEuid") for t in trials]
            for trial in trials:
                if not trial["ok"]:
                    problems.append(f"trial {trial['variant']}/{trial['dataset']}: "
                                    + "; ".join(trial["problems"]))
            trial_ports = [t.get("port") for t in trials]
            pids = [t.get("servicePid") for t in trials]
            ids = [t.get("instanceId") for t in trials]
            checks["sameServicePortEveryTrial"] = (
                len(trials) == len(TRIAL_ORDER) and len(set(trial_ports)) == 1
                and trial_ports[0] == self.svc_port)
            checks["independentServiceProcesses"] = (
                bool(pids) and len(set(pids)) == len(pids) and len(set(ids)) == len(ids))
            checks["portFreeBeforeAndAfterEveryTrial"] = all(
                t.get("portFreeBefore") and t.get("portFreeAfter") for t in trials)
            checks["serviceRunsAtExpectedEuid"] = bool(trials) and all(
                t.get("serviceEuid") == expected_euid for t in trials)
            checks["exactQueryExecutedOncePerTrial"] = all(
                t.get("serverLog", {}).get("matched") for t in trials)
            checks["detectorSelfCheck"] = self.check_detector_self()
            checks["portInUseRejected"] = self.check_port_in_use_and_replacement(dbs["d0"])
            checks["noCachedResults"] = self.check_no_cached_results(mutable)
        except Exception as exc:
            problems.append(f"{type(exc).__name__}: {exc}")
        finally:
            checks["cleanup"] = self.cleanup()
        if not checks["cleanup"]["ok"]:
            problems.append("cleanup incomplete: " + json.dumps(
                {k: v for k, v in checks["cleanup"].items() if k != "servicesStopped"},
                separators=(",", ":"), sort_keys=True)[:500])
        observed = {(t["variant"], t["dataset"]): (t.get("observed") if t["ok"] else None)
                    for t in trials}

        def values_are(variant, dataset, wanted):
            trial = next((t for t in trials if t["variant"] == variant and t["dataset"] == dataset), None)
            return bool(trial and trial["ok"] and observed[(variant, dataset)] == list(wanted))

        summary = {
            "referenceFailureReproduced": values_are("baseline", "d0", (None, 75)),
            "dataChangeAlonePasses": values_are("baseline", "d1", (100, 75)),
            "candidateAPassesOriginalData": values_are("a", "d0", (100, 75)),
            "candidateBFailsOriginalData": values_are("b", "d0", (None, 75)),
            "candidateBPassesBackfilledData": values_are("b", "d1", (100, 75)),
            "passingCandidatesOnOriginalData": [
                v for v in VARIANTS if values_are(v, "d0", (100, 75))],
            "passingOnBackfilledData": [
                v for v in VARIANTS if values_are(v, "d1", (100, 75))],
            "expectedValues": list(EXPECTED_VALUES),
        }
        checks_ok = bool(
            checks.get("sameServicePortEveryTrial")
            and checks.get("independentServiceProcesses")
            and checks.get("portFreeBeforeAndAfterEveryTrial")
            and checks.get("serviceRunsAtExpectedEuid")
            and checks.get("exactQueryExecutedOncePerTrial")
            and checks.get("detectorSelfCheck", {}).get("ok")
            and checks.get("portInUseRejected", {}).get("ok")
            and checks.get("noCachedResults", {}).get("ok")
            and checks.get("cleanup", {}).get("ok"))
        if not checks_ok:
            problems.append("one or more checks failed")
        report.update({
            "trials": trials,
            "checks": checks,
            "summary": summary,
            "problems": problems,
            "ok": not problems and checks_ok and all(t["ok"] for t in trials),
            "durationMs": round((time.monotonic() - started) * 1000, 1),
        })
        self.out.parent.mkdir(parents=True, exist_ok=True)
        self.out.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        print(f"{CASE}: {'PASS' if report['ok'] else 'FAIL'}")
        for trial in trials:
            flag = "ok" if trial["ok"] else "FAIL"
            print(f"  {trial['variant']:8} {trial['dataset']} "
                  f"observed={trial.get('observed')} expected={trial['expected']} {flag}")
        for name in ("sameServicePortEveryTrial", "independentServiceProcesses",
                     "portFreeBeforeAndAfterEveryTrial", "serviceRunsAtExpectedEuid",
                     "exactQueryExecutedOncePerTrial"):
            print(f"  check {name}={checks.get(name)}")
        for name in ("detectorSelfCheck", "portInUseRejected", "noCachedResults", "cleanup"):
            print(f"  check {name}={'ok' if checks.get(name, {}).get('ok') else 'FAIL'}")
        if problems:
            print("  problems: " + "; ".join(problems)[:1200])
        print(f"  report: {self.out}")
        return 0 if report["ok"] else 1


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pg-bin", default=DEFAULT_PG_BIN,
                        help="PostgreSQL 18 bin directory (default: %(default)s)")
    parser.add_argument("--service", default=None,
                        help="path to order_http.py (default: repository guest/workloads)")
    parser.add_argument("--out", required=True, type=pathlib.Path,
                        help="JSON report path (outside the temporary work directory)")
    parser.add_argument("--port", type=int, default=0,
                        help="fixed service port reused by every trial (default: pick one free port)")
    parser.add_argument("--tmp-parent", default=None,
                        help="parent directory for the temporary cluster (default: system temp)")
    parser.add_argument("--uid", type=int, default=None,
                        help="guest drop uid when running as root (default: 65534)")
    parser.add_argument("--gid", type=int, default=None,
                        help="guest drop gid when running as root (default: 65534)")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.service is None:
        args.service = str(default_service_path())
    try:
        tester = Tester(args)
    except (CaseFailure, OSError) as exc:
        print(f"{CASE}: FAIL setup: {exc}", file=sys.stderr)
        return 1
    return tester.run()


if __name__ == "__main__":
    sys.exit(main())
